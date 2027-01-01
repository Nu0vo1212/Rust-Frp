use super::types::*;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use super::*;

// 工作连接握手（助手）
// ---------------------------------------------------------------------------

/// 客户端建立一条工作连接并等待 `StartWorkConn`。
///
/// 返回 `(stream, leftover, start_msg)`：之后直接在这条流上转发原始字节。
pub async fn client_work_conn(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    token: &str,
    ts: i64,
) -> Result<(BoxStream, Vec<u8>, StartWorkConn)> {
    client_work_conn_with(
        stream,
        version,
        run_id,
        &crate::security::Credential::Token(token.to_string()),
        ts,
        None,
    )
    .await
}

/// [`client_work_conn`] + NLink 身份令牌。
///
/// 会话协商了 `CAP_IDENTITY` 时，服务端会**要求**这张令牌；没协商时传 `None`，
/// 报文与 0.6.x 逐字节一致（`_nlink` 字段不会出现）。
pub async fn client_work_conn_with(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    // 这里必须是 `Credential` 而不是 `&str`：
    //   token 模式发 `auth_key(token, ts)` 派生值，OIDC 模式必须发**原始 JWT**
    //   （服务端 OIDC 分支要解析签名与 sub）。0.7.6 及以前固定发派生值，
    //   导致 OIDC 部署下所有工作连接被服务端以「不是合法的 JWT」拒掉 ——
    //   控制连接能登录、代理列表也显示已注册，但**一条隧道都用不了**。
    credential: &crate::security::Credential,
    ts: i64,
    // 关掉 `nlink` feature 时这个参数用不上（下面整段被 cfg 掉），
    // 但签名保持一致，免得调用点也要跟着写 `#[cfg]`。
    #[cfg_attr(not(feature = "nlink"), allow(unused_variables))] nlink_identity: Option<&str>,
) -> Result<(BoxStream, Vec<u8>, StartWorkConn)> {
    let mut conn = FrpConn::new(stream, version);
    // v2 要求每条连接都先发魔术字；v1 什么都不发，直接上消息
    conn.write_magic().await?;
    let privilege_key = credential.wire_value(ts);
    // 两种 feature 配置下字段数不同，所以整个构造函数写两遍。
    // 用 `#[cfg]` 而不是 `..Default::default()`：后者在默认配置下会被
    // clippy 判成"所有字段都已指定、这行没作用"（needless_update）。
    #[cfg(feature = "nlink")]
    let new_work = NewWorkConn {
        run_id: run_id.to_string(),
        privilege_key,
        timestamp: ts,
        nlink: nlink_identity.map(str::to_string),
    };
    #[cfg(not(feature = "nlink"))]
    let new_work = NewWorkConn {
        run_id: run_id.to_string(),
        privilege_key,
        timestamp: ts,
    };
    conn.send_msg(&FrpMessage::NewWorkConn(new_work)).await?;

    match conn.recv_msg().await? {
        Some(FrpMessage::StartWorkConn(s)) => {
            if !s.error.is_empty() {
                bail!("StartWorkConn 返回错误: {}", s.error);
            }
            let (stream, leftover) = conn.into_stream();
            Ok((stream, leftover, s))
        }
        Some(other) => bail!("期望 StartWorkConn，收到 {}", other.name()),
        None => bail!("服务端在工作连接握手完成前断开"),
    }
}

/// 客户端建立一条 **visitor 连接**（stcp / xtcp 的接入通道）。
///
/// 时序与工作连接类似，但首帧是 `NewVisitorConn`，服务端回 `NewVisitorConnResp`。
/// 校验通过后这条连接直接变成裸字节通道（服务端会把它与 provider 的工作连接对接）。
///
/// 返回 `(stream, leftover)`：leftover 是已经读进来但还没消费的字节
/// （visitor 收到 Resp 后可能立刻开始发数据，必须原样交给转发方）。
pub async fn client_visitor_conn(
    stream: BoxStream,
    version: WireVersion,
    run_id: &str,
    proxy_name: &str,
    secret_key: &str,
) -> Result<(BoxStream, Vec<u8>)> {
    let mut conn = FrpConn::new(stream, version);
    conn.write_magic().await?;

    let ts = now_unix_secs() as i64;
    conn.send_msg(&FrpMessage::NewVisitorConn(NewVisitorConn {
        run_id: run_id.to_string(),
        proxy_name: proxy_name.to_string(),
        // 与官方 frpc 一致：hex(md5(secret_key + timestamp))
        sign_key: msg::auth_key(secret_key, ts),
        timestamp: ts,
        ..Default::default()
    }))
    .await?;

    match conn.recv_msg().await? {
        Some(FrpMessage::NewVisitorConnResp(r)) => {
            if !r.error.is_empty() {
                bail!("NewVisitorConnResp 返回错误: {}", r.error);
            }
            let (stream, leftover) = conn.into_stream();
            Ok((stream, leftover))
        }
        Some(other) => bail!("期望 NewVisitorConnResp，收到 {}", other.name()),
        None => bail!("服务端在 visitor 连接握手完成前断开"),
    }
}
