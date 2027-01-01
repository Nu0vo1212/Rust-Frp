use super::types::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use super::*;

// 客户端握手
// ---------------------------------------------------------------------------

/// 客户端建立控制连接，返回 `(连接, run_id, udp_binary)`。
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake(
    stream: BoxStream,
    version: WireVersion,
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    caps: msg::NfrpCaps,
) -> Result<(FrpConn, String, bool, msg::NfrpCaps)> {
    client_handshake_with(
        stream, version, cred, client_id, user, metas, pool_count, caps, None,
    )
    .await
}

/// [`client_handshake`] + NLink preamble。
///
/// `pre` 为 `Some` 时会在**任何协议字节之前**先把 preamble 写出去（v2 的
/// 魔术字也在它之后）。服务端的协商结果仍然搭 `LoginResp` 回来，所以
/// 全程没有新增往返。
#[allow(clippy::too_many_arguments)]
pub async fn client_handshake_with(
    stream: BoxStream,
    version: WireVersion,
    cred: &crate::security::Credential,
    client_id: &str,
    user: &str,
    metas: &std::collections::HashMap<String, String>,
    pool_count: i32,
    caps: msg::NfrpCaps,
    pre: Option<nlink::Preamble>,
) -> Result<(FrpConn, String, bool, msg::NfrpCaps)> {
    let mut conn = FrpConn::new(stream, version);
    let ts = now_unix_secs() as i64;
    let mut login = build_login(cred, client_id, user, metas, pool_count, ts);
    // 只是"声明支持"，真正开不开由服务端在 LoginResp 里回显决定
    login.nfrp = if caps.any() { Some(caps) } else { None };

    // NLink preamble 必须最先写：它要早于 v2 魔术字 / v1 的 Login。
    if let Some(p) = pre {
        conn.write_preamble(&p).await?;
    }

    // ---------------------------------------------------------------- v1
    if version == WireVersion::V1 {
        conn.send_msg(&FrpMessage::Login(login)).await?;
        let login_resp: LoginResp = match conn.recv_msg().await? {
            Some(FrpMessage::LoginResp(r)) => r,
            Some(other) => bail!("期望 LoginResp，收到 {}", other.name()),
            None => bail!("服务端在 LoginResp 之前断开连接"),
        };
        if !login_resp.error.is_empty() {
            return Err(login_rejected(login_resp.error));
        }
        if login_resp.run_id.is_empty() {
            return Err(login_rejected("服务端未下发 run_id"));
        }
        // 官方时序：Login / LoginResp 明文，之后的控制消息才走 CFB
        conn.enable_v1_crypto(cred.raw())?;
        // v1 的二进制 UDP 只有在**服务端回显**了才算数：连官方 frps 时
        // 它不会回这个字段，于是这里拿到 default()，行为与以前完全一致。
        let accepted = login_resp.nfrp.clone().unwrap_or_default();
        conn.set_v1_udp_binary(accepted.udp_binary);
        apply_nlink_ack(&mut conn, &login_resp);
        return Ok((conn, login_resp.run_id, accepted.udp_binary, accepted));
    }

    // ---------------------------------------------------------------- v2
    conn.write_magic().await?;

    let hello = wire::new_client_hello("tcp", false, false);
    let hello_payload = serde_json::to_vec(&hello)?;
    conn.write_frame(FRAME_CLIENT_HELLO, &hello_payload).await?;

    conn.send_msg(&FrpMessage::Login(login)).await?;

    // 1) ServerHello
    let (ft, sh_payload) = conn
        .read_frame()
        .await?
        .ok_or_else(|| anyhow!("服务端在 ServerHello 之前断开"))?;
    if ft != FRAME_SERVER_HELLO {
        bail!("期望 ServerHello 帧，实际收到帧类型 {ft}");
    }
    let server_hello: ServerHello = serde_json::from_slice(&sh_payload)?;
    if !server_hello.error.is_empty() {
        return Err(login_rejected(format!(
            "ServerHello 返回错误: {}",
            server_hello.error
        )));
    }
    wire::validate_server_hello(&hello, &server_hello)?;
    let algorithm = server_hello.selected.crypto.algorithm.clone();

    // 2) LoginResp（仍然是明文）
    let login_resp: LoginResp = match conn.recv_msg().await? {
        Some(FrpMessage::LoginResp(r)) => r,
        Some(other) => bail!("期望 LoginResp，收到 {}", other.name()),
        None => bail!("服务端在 LoginResp 之前断开连接"),
    };
    if !login_resp.error.is_empty() {
        bail!("登录失败: {}", login_resp.error);
    }
    if login_resp.run_id.is_empty() {
        bail!("服务端未下发 run_id");
    }

    // 3) 协商出的 UDP 报文编码：官方 frps 默认选二进制
    let udp_binary =
        server_hello.selected.message.udp_packet_codec == wire::UDP_PACKET_CODEC_BINARY;
    conn.set_udp_codec(udp_binary);

    // 4) 切换到加密帧流
    let transcript = transcript_hash(&hello_payload, &sh_payload);
    // 加密密钥与"线上凭证"必须同源：token 方式用共享密钥，OIDC 方式用 access token。
    // 服务端用 `AuthProvider::control_key(login.privilege_key)` 得到同样的字节。
    let (c2s, s2c) = derive_control_keys(cred.raw().as_bytes(), &algorithm, &transcript)?;
    conn.upgrade(s2c, c2s)?; // 客户端用 s2c 读、c2s 写

    // 5) 私有能力：仍然只认服务端回显的那一份
    let accepted = login_resp.nfrp.clone().unwrap_or_default();
    apply_nlink_ack(&mut conn, &login_resp);
    Ok((conn, login_resp.run_id, udp_binary, accepted))
}

/// 服务端对一次 preamble 的协商结果。
pub(super) struct NegotiatedNLink {
    /// 要回显给客户端的协商结果。
    ///
    /// 只有打开 `nlink` feature 时 `LoginResp` 才有这个字段可写；
    /// 关掉时它无处安放，所以单独放行"未读取"。
    #[cfg_attr(not(feature = "nlink"), allow(dead_code))]
    pub(super) ack: nlink::LoginAck,
    pub(super) caps: nlink::Caps,
    pub(super) session: nlink::ConnectionId,
    pub(super) trace: nlink::TraceId,
    pub(super) resume: bool,
    /// 客户端出示的一次性续传令牌（preamble TLV 带上来）。
    ///
    /// `None` 有两种可能：普通首连（本来就没有令牌），或 0.7.1 及更早的
    /// 客户端（那时还没有这个机制）。服务端看到 `None` 会走旧式校验并记 warn。
    pub(super) resume_token: Option<String>,
}

/// 计算协商结果：编译期实现 ∩ 对端声明 ∩ 运行期允许。
///
/// 返回 `None` 的情况（都等价于"这次连接没有 NLink"）：
/// * 对端没发 preamble（官方 frpc / 老版 NFrp）；
/// * 运行期没开（`nlink_enabled == None`）；
/// * 对端 preamble 显式标了"不启用"；
/// * 交集为空。
pub(super) fn negotiate_nlink(
    pre: Option<nlink::Preamble>,
    enabled: Option<u64>,
) -> Option<NegotiatedNLink> {
    if !cfg!(feature = "nlink") {
        return None;
    }
    let pre = pre?;
    let mask = enabled?;
    if !pre.enabled() {
        return None;
    }
    let caps = nlink::Caps::agree(nlink::compiled_caps(), pre.caps, nlink::Caps::new(mask));
    if !caps.any() {
        return None;
    }
    let trace = pre
        .tlvs
        .get(nlink::frame::TAG_TRACE_ID)
        .and_then(|v| <[u8; 16]>::try_from(v).ok())
        .map(nlink::TraceId::from_bytes)
        .unwrap_or_else(nlink::TraceId::random);
    Some(NegotiatedNLink {
        ack: nlink::LoginAck {
            version: nlink::PROTOCOL_VERSION,
            caps: caps.bits(),
            trace_id: trace.to_hex(),
            session: pre.session.to_hex(),
        },
        caps,
        session: pre.session,
        trace,
        resume: pre.wants_resume(),
        resume_token: pre
            .tlvs
            .get_str(nlink::frame::TAG_RESUME_TOKEN)
            .filter(|s| !s.is_empty()),
    })
}

/// 把 `LoginResp._nlink` 的协商结果落到连接状态上。
///
/// 只有服务端回显了**非空能力**才启用；回显为空 / 没有这个字段（官方 frps）
/// 一律视为未协商。
fn apply_nlink_ack(conn: &mut FrpConn, resp: &LoginResp) {
    #[cfg(feature = "nlink")]
    {
        let Some(ack) = resp.nlink.as_ref() else {
            return;
        };
        let caps = nlink::Caps::new(ack.caps);
        if !caps.any() {
            return;
        }
        let session = nlink::TraceId::parse(&ack.session)
            .map(|t| nlink::ConnectionId::from_bytes(*t.as_bytes()))
            .unwrap_or_else(nlink::ConnectionId::random);
        let trace = nlink::TraceId::parse(&ack.trace_id).unwrap_or_else(nlink::TraceId::random);
        conn.enable_nlink(NLinkState::new(caps, session, trace));
        tracing::debug!(
            caps = %caps,
            trace = %trace,
            "NLink 协商成功"
        );
    }
    #[cfg(not(feature = "nlink"))]
    {
        let _ = (conn, resp);
    }
}

// ---------------------------------------------------------------------------
