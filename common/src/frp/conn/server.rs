use super::client::negotiate_nlink;
use super::types::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use super::*;

// 服务端握手
// ---------------------------------------------------------------------------

/// 服务端接受一条连接后的分类。
pub enum ServerAccept {
    /// 控制连接（已通过 token 校验并升级加密）
    Control {
        conn: FrpConn,
        /// 装箱：`Login` 是这个枚举里最大的成员，直接内联会把整个枚举撑大
        /// （clippy::large_enum_variant）。只有控制连接会用到它，装箱零代价。
        login: Box<Login>,
        /// 本次会话的角色（RBAC）。未启用 RBAC 时是「全权」角色。
        role: crate::security::Role,
        /// 本次会话协商出的 UDP 报文编码（true = 二进制）
        udp_binary: bool,
        /// 服务端**确认**启用的 NFrp 私有能力。
        ///
        /// 官方 frpc 不会在 Login 里声明能力，所以这里永远是 `default()`
        /// （全关）—— 于是它发这些私有消息的路径根本不会打开。
        caps: msg::NfrpCaps,
    },
    /// 工作连接（明文，等待分配代理后回 StartWorkConn）
    Work { conn: FrpConn, msg: NewWorkConn },
    /// visitor 连接（stcp / xtcp / sudp 的接入方，明文，等待校验后回 NewVisitorConnResp）。
    ///
    /// 注意 `conn` 上已经带着这条控制会话协商出的 UDP 报文编码；配对 SUDP 时
    /// **不要**再去覆盖它——工作连接那侧也各自继承自己的协商值，两边本就一致。
    Visitor { conn: FrpConn, msg: NewVisitorConn },
}

/// 服务端握手。**自动探测**对端是 v1 还是 v2（与官方 frps 一致）。
///
/// * `run_id` —— 本次会话的标识，会写进 LoginResp 下发给客户端。
/// * `max_clock_skew_secs` —— 登录时间戳允许的偏差（0 = 不校验）。
pub async fn server_handshake(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    max_clock_skew_secs: u64,
) -> Result<ServerAccept> {
    // 不做授权：任何通过认证的用户都拿到全权角色，等价于"没启用 RBAC"。
    server_handshake_authz(
        stream,
        auth,
        run_id,
        |_| Ok(crate::security::Role::unrestricted()),
        max_clock_skew_secs,
    )
    .await
}
/// 带授权的服务端握手。
///
/// `authorize` 在**认证通过之后、`LoginResp` 发出之前**被调用 —— 只有它返回
/// `Ok` 才会回"登录成功"，否则回一条带 `error` 的 `LoginResp`。
///
/// 这个顺序是硬要求。把授权放在响应之后（先回 OK 再断开）会出现一个很难查的
/// 现象：客户端认为自己**登录成功**了，于是这次断开只当成普通掉线，
/// 转入无限重连 —— 而 `loginFailExit`（默认 true，NetTool 那类宿主靠
/// "看子进程活没活"判断成败）永远不会触发，表现为"显示绿灯但实际不可用"。
pub async fn server_handshake_authz<F>(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    authorize: F,
    max_clock_skew_secs: u64,
) -> Result<ServerAccept>
where
    F: FnOnce(&str) -> std::result::Result<crate::security::Role, String>,
{
    server_handshake_authz_ext(
        stream,
        auth,
        run_id,
        authorize,
        max_clock_skew_secs,
        None,
        None,
        None,
    )
    .await
}

/// [`server_handshake_authz`] + 官方 `[[httpPlugins]]` 的 Login 钩子。
///
/// 插件在**认证之前**执行：它可以拒绝登录（`reject`）或改写登录内容
/// （例如把 `user` 换成插件查出来的账号）。这与官方 `Control.worker()`
/// 的顺序一致 —— 插件先于 token/OIDC 校验。
///
/// `peer` 只用于插件响应的 `client_address` 字段；`None` 时留空。
///
/// `nlink_enabled` 是**运行期允许启用的能力位**（`None` = 运行期关掉 NLink）。
/// 协商结果 = 编译期实现 ∩ 对端声明 ∩ 运行期允许，三者缺一不可。
///
/// 参数确实多（连接、认证、run_id、授权闭包、时钟容差、插件、对端地址、
/// NLink 能力位），但每个都是握手必需的独立输入。打包成结构体只会把
/// 同一组参数搬到另一处定义，所以这里放行。
#[allow(clippy::too_many_arguments)]
pub async fn server_handshake_authz_ext<F>(
    stream: BoxStream,
    auth: &crate::security::AuthProvider,
    run_id: &str,
    authorize: F,
    max_clock_skew_secs: u64,
    plugins: Option<&crate::plugin::PluginManager>,
    peer: Option<std::net::SocketAddr>,
    nlink_enabled: Option<u64>,
) -> Result<ServerAccept>
where
    F: FnOnce(&str) -> std::result::Result<crate::security::Role, String>,
{
    // 先用 v1 建连接对象：探测只在 raw 缓冲区上做事，跟协议无关
    let mut conn = FrpConn::new(stream, WireVersion::V1);
    let version = conn.detect_version().await?;

    // NLink：preamble 已经在 detect_version 里吃掉，这里只做"是否同意"。
    // 注意协商发生在**认证之前**也没问题：它只决定"能不能用扩展"，
    // 不携带任何身份信息，认证仍然在下面照常做。
    let negotiated = negotiate_nlink(conn.take_preamble(), nlink_enabled);

    // 首帧/首消息的解析：v2 要先处理 ClientHello，v1 直接就是消息
    let (type_id, body, crypto_state) = if version.is_v2() {
        let (ft, payload) = conn
            .read_frame()
            .await?
            .ok_or_else(|| anyhow!("客户端在发送首帧前断开"))?;

        let mut msg_payload: Option<Vec<u8>> = None;
        let crypto_state = if ft == FRAME_CLIENT_HELLO {
            let hello: ClientHello = serde_json::from_slice(&payload)?;
            let server_hello = match wire::new_server_hello(&hello) {
                Ok(h) => h,
                Err(e) => {
                    let mut h = ServerHello::default();
                    h.selected.message.codec = wire::MESSAGE_CODEC_JSON.to_string();
                    h.error = e.to_string();
                    h
                }
            };
            let sh_payload = serde_json::to_vec(&server_hello)?;
            conn.write_frame(FRAME_SERVER_HELLO, &sh_payload).await?;
            if !server_hello.error.is_empty() {
                bail!("ServerHello 协商失败: {}", server_hello.error);
            }
            let algorithm = server_hello.selected.crypto.algorithm.clone();
            // 与 frp 一致：客户端宣告支持 binary 就选 binary
            let udp_binary =
                server_hello.selected.message.udp_packet_codec == wire::UDP_PACKET_CODEC_BINARY;
            conn.set_udp_codec(udp_binary);

            let next = conn
                .read_frame()
                .await?
                .ok_or_else(|| anyhow!("客户端在发送 Login 前断开"))?;
            if next.0 != FRAME_MESSAGE {
                bail!("期望消息帧，实际收到帧类型 {}", next.0);
            }
            msg_payload = Some(next.1);
            // ClientHello 的原始字节要留着算 transcript 哈希（v2 密钥派生的输入）
            Some((payload.clone(), sh_payload, algorithm, udp_binary))
        } else {
            None
        };

        let payload = msg_payload.unwrap_or(payload);
        if payload.len() < 2 {
            bail!("消息帧负载过短");
        }
        (
            u16::from_be_bytes([payload[0], payload[1]]),
            payload[2..].to_vec(),
            crypto_state,
        )
    } else {
        // v1：第一条就是消息本身（类型字节 + 长度 + JSON），已由探测阶段
        // 留在缓冲区里，这里直接解析。
        loop {
            let taken = {
                let buf = &mut conn.raw;
                v1::take_msg(buf)?
            };
            if let Some((byte, body)) = taken {
                break (v1::type_id(byte).expect("take_msg 已校验"), body, None);
            }
            if !conn.fill().await? {
                bail!("客户端在发送第一条消息前断开");
            }
        }
    };

    // ---- 工作连接：不允许携带 ClientHello ----
    if type_id == msg::TYPE_NEW_WORK_CONN {
        if crypto_state.is_some() {
            bail!("工作连接不允许携带 ClientHello");
        }
        let m = FrpMessage::decode(type_id, &body)?;
        match m {
            FrpMessage::NewWorkConn(nwc) => return Ok(ServerAccept::Work { conn, msg: nwc }),
            _ => unreachable!(),
        }
    }

    // ---- visitor 连接：同样不允许携带 ClientHello ----
    if type_id == msg::TYPE_NEW_VISITOR_CONN {
        if crypto_state.is_some() {
            bail!("visitor 连接不允许携带 ClientHello");
        }
        let m = FrpMessage::decode(type_id, &body)?;
        match m {
            FrpMessage::NewVisitorConn(nvc) => {
                return Ok(ServerAccept::Visitor { conn, msg: nvc });
            }
            _ => unreachable!(),
        }
    }

    if type_id != msg::TYPE_LOGIN {
        bail!("期望 Login 或 NewWorkConn，收到 type_id {type_id}");
    }
    let mut login = match FrpMessage::decode(type_id, &body)? {
        FrpMessage::Login(l) => l,
        _ => unreachable!(),
    };

    // ---- 官方 `[[httpPlugins]]`：Login 钩子 ----
    //
    // 必须在 token / OIDC 校验之前，与官方 frps 的 `Control.worker()` 一致。
    // 插件可以：① 直接拒绝（用户管理 / 黑名单）；② 改写 user 等字段，让
    // 后面的认证按插件给定的身份执行。失败/拒绝时明文回 LoginResp，
    // 让客户端明确知道"登录被拒"而不是无限重连。
    if let Some(plugins) = plugins {
        if !plugins.is_empty() {
            let content = crate::plugin::login_content(
                &login,
                &peer.map(|p| p.to_string()).unwrap_or_default(),
            )?;
            match plugins
                .handle_mutable(crate::plugin::OP_LOGIN, content)
                .await
            {
                Ok(mut new_content) => {
                    // 插件通常会原样带回 `client_address`，但把它去掉更稳妥：
                    // Login 结构里本来就没有这个字段，serde 会忽略，不过
                    // 这里显式移除能避免插件把任意大对象塞回来。
                    if let Some(obj) = new_content.as_object_mut() {
                        obj.remove("client_address");
                    }
                    crate::plugin::apply_login_content(&mut login, new_content)?;
                }
                Err(e) => {
                    let reason = e.to_string();
                    let _ = conn
                        .send_msg(&FrpMessage::LoginResp(LoginResp {
                            error: reason.clone(),
                            ..Default::default()
                        }))
                        .await;
                    bail!("HTTP 插件拒绝登录：{reason}");
                }
            }
        }
    }

    // **先校验时间戳新鲜性**，
    //   再比凭证。
    //
    // 顺序有讲究：先判时间成本更低，而且能让"过期"与"凭证错"两种失败
    // 在日志里**分开**，便于运维定位（时钟不准 vs 配置错）。
    //
    // 为什么必须加这一步：v1 的凭证是 `md5(token + ts)`，原先只用报文
    // 自报的 ts 重算比对、**不做新鲜性校验**；而 `Login` 在加密建立之前
    // **明文发送**。⇒ 同链路嗅探到一条 Login 就能**原样重放**拿到完整会话
    // （无期限），并且每个候选 token 只需 1 次 MD5 即可离线验证。
    //
    // `max_clock_skew_secs == 0` 表示关闭（逃生开关，给时钟严重不准的设备）。
    // 官方 frpc 的 `Login.Timestamp` 就是发报文时的 unix 时间，
    // 默认 ±300 秒窗口对它**零感知**。
    //
    // **这一步不再单独调用** ——
    //   新鲜性校验已经并进 `verify_login` 内部（见那里的长注释）。
    //
    //   为什么并进去：原先它是**独立的一步**，于是"想校验凭证就顺手调一下"
    //   成了调用方的责任，而**另外四条凭证路径全都忘了**（vnet / 工作连接 /
    //   visitor 签名 / p2p 打洞签名），实测可无限期重放并打通双向 MITM。
    //   现在 `verify_login` 的 `skew` 是必需参数，**没有"只校验凭证"的入口**。
    //
    //   两种失败在日志里仍然分得开（错误文案不同），所以原设计的收益没丢。

    // 认证：token 方式比 `md5(secret+ts)`，OIDC 方式验签 access token。
    //
    // 失败时回的文案与官方 frps **逐字一致**（token 方式下），因为第三方
    // 平台的错误提示会拿它做匹配 —— 换了措辞用户会以为是自己配置错了。
    let subject = match auth.verify_login(
        &login.privilege_key,
        login.timestamp,
        run_id,
        max_clock_skew_secs,
    ) {
        Ok(s) => s,
        Err(e) => {
            // 官方 frps 也是明文回这条错误（此时还没建立加密）
            let _ = conn
                .send_msg(&FrpMessage::LoginResp(LoginResp {
                    error: e.to_string(),
                    ..Default::default()
                }))
                .await;
            bail!("认证失败：{e}");
        }
    };
    if !subject.is_empty() {
        tracing::debug!(subject = %subject, user = %login.user, "OIDC 登录成功");
    }

    // 授权（RBAC / 用户白名单）。必须在这里做 —— 见函数注释：
    // 落到 LoginResp 之后，客户端就会把"被拒"当成"连上又掉线"。
    let role = match authorize(&login.user) {
        Ok(r) => r,
        Err(e) => {
            // 此刻还没升级加密，LoginResp 明文发（与认证失败路径一致）
            let _ = conn
                .send_msg(&FrpMessage::LoginResp(LoginResp {
                    error: e.clone(),
                    ..Default::default()
                }))
                .await;
            bail!("授权失败：{e}");
        }
    };

    // 能力协商：客户端声明了、且服务端也支持，才回显 —— 回显了才算生效。
    let declared = login.nfrp.clone().unwrap_or_default();
    let mut caps = msg::NfrpCaps::default();
    if declared.server_cmd {
        caps.server_cmd = true;
    }
    // 回显"工作连接必须带凭证"。
    //
    // 这是**服务端对这条会话的期待**，由客户端自己在 Login 里声明
    // （NFrp ≥ 0.5.5 恒声明）。回显之后服务端就知道：这条会话的
    // 工作连接**必须**带正确凭证，空凭证一律拒绝。
    //
    // 官方 frpc 不声明这个位 ⇒ 不会回显 ⇒ 服务端对它的工作连接
    // 退回"源 IP 一致"校验（官方默认不带凭证，实测一刀切会把它挡死）。
    if declared.work_conn_cred {
        caps.work_conn_cred = true;
    }
    // v2 的二进制 UDP 是握手协商出来的，与 Login 里的声明无关；
    // v1 没有握手协商这一步，只能靠这里。
    if version == WireVersion::V1 && declared.udp_binary {
        caps.udp_binary = true;
        conn.set_v1_udp_binary(true);
    }

    // LoginResp 必须明文发送（客户端此时还没升级加密）。
    // 多挂一个 `_nfrp` 字段：官方 frpc 会忽略未知字段，而 NFrp 客户端
    // 只认**回显**过来的能力 —— 这是"连官方 frps 时行为不变"的关键。
    conn.send_msg(&FrpMessage::LoginResp(LoginResp {
        version: super::FRP_WIRE_VERSION.to_string(),
        run_id: run_id.to_string(),
        nfrp: if caps.any() { Some(caps.clone()) } else { None },
        #[cfg(feature = "nlink")]
        nlink: negotiated.as_ref().map(|n| n.ack.clone()),
        ..Default::default()
    }))
    .await?;

    // 控制通道加密密钥：token 方式 = 共享密钥，OIDC 方式 = access token
    let control_key = auth.control_key(&login.privilege_key);
    let udp_binary = crypto_state
        .as_ref()
        .map(|(_, _, _, udp_binary)| *udp_binary)
        .unwrap_or(false);
    match crypto_state {
        // v2：用 transcript 派生 AEAD 密钥
        Some((ch_payload, sh_payload, algorithm, _)) => {
            let transcript = transcript_hash(&ch_payload, &sh_payload);
            let (c2s, s2c) = derive_control_keys(control_key.as_bytes(), &algorithm, &transcript)?;
            conn.upgrade(c2s, s2c)?; // 服务端用 c2s 读、s2c 写
        }
        // v1：套 PBKDF2 + AES-128-CFB
        None => conn.enable_v1_crypto(&control_key)?,
    }

    // NLink 状态在加密**之后**落到连接上：之后的扩展帧都走密文，
    // 与标准消息同一条路径。
    if let Some(n) = negotiated {
        let mut st = NLinkState::new(n.caps, n.session, n.trace);
        st.resume = n.resume;
        // 客户端出示的一次性续传令牌，服务端在续传判定时要校验并消费它
        st.resume_token = n.resume_token;
        conn.enable_nlink(st);
    }

    Ok(ServerAccept::Control {
        conn,
        login: Box::new(login),
        role,
        udp_binary,
        caps,
    })
}

// ---------------------------------------------------------------------------
