use super::*;

// ---------------------------------------------------------------------------
// 枚举封装
// ---------------------------------------------------------------------------

/// 一条 frp 消息。
///
/// `NewProxy` 明显大于其他变体（HTTP 相关字段多），不过消息一经解出就会立刻
/// 被消费掉，不值得为省这点栈空间在热路径上加一层 `Box`。
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum FrpMessage {
    Login(Login),
    LoginResp(LoginResp),
    NewProxy(NewProxy),
    NewProxyResp(NewProxyResp),
    CloseProxy(CloseProxy),
    NewWorkConn(NewWorkConn),
    ReqWorkConn,
    StartWorkConn(StartWorkConn),
    NewVisitorConn(NewVisitorConn),
    NewVisitorConnResp(NewVisitorConnResp),
    Ping(Ping),
    Pong(Pong),
    UdpPacket(UdpPacket),
    NatHoleVisitor(NatHoleVisitor),
    NatHoleClient(NatHoleClient),
    NatHoleResp(NatHoleResp),
    NatHoleSid(NatHoleSid),
    NatHoleReport(NatHoleReport),
    ServerCmd(ServerCmd),
    ServerCmdResp(ServerCmdResp),
}

impl FrpMessage {
    /// 对应的 v2 type_id。
    pub fn type_id(&self) -> u16 {
        match self {
            Self::Login(_) => TYPE_LOGIN,
            Self::LoginResp(_) => TYPE_LOGIN_RESP,
            Self::NewProxy(_) => TYPE_NEW_PROXY,
            Self::NewProxyResp(_) => TYPE_NEW_PROXY_RESP,
            Self::CloseProxy(_) => TYPE_CLOSE_PROXY,
            Self::NewWorkConn(_) => TYPE_NEW_WORK_CONN,
            Self::ReqWorkConn => TYPE_REQ_WORK_CONN,
            Self::StartWorkConn(_) => TYPE_START_WORK_CONN,
            Self::NewVisitorConn(_) => TYPE_NEW_VISITOR_CONN,
            Self::NewVisitorConnResp(_) => TYPE_NEW_VISITOR_CONN_RESP,
            Self::Ping(_) => TYPE_PING,
            Self::Pong(_) => TYPE_PONG,
            Self::UdpPacket(_) => TYPE_UDP_PACKET,
            Self::NatHoleVisitor(_) => TYPE_NAT_HOLE_VISITOR,
            Self::NatHoleClient(_) => TYPE_NAT_HOLE_CLIENT,
            Self::NatHoleResp(_) => TYPE_NAT_HOLE_RESP,
            Self::NatHoleSid(_) => TYPE_NAT_HOLE_SID,
            Self::NatHoleReport(_) => TYPE_NAT_HOLE_REPORT,
            Self::ServerCmd(_) => TYPE_SERVER_CMD,
            Self::ServerCmdResp(_) => TYPE_SERVER_CMD_RESP,
        }
    }

    /// 编码**消息体**（纯 JSON，不含任何类型前缀）。
    ///
    /// v1 与 v2 的消息体是同一份 JSON，差别只在外层容器：
    /// * v1 外层是 `[类型字节][i64 长度]`；
    /// * v2 外层是 `[u16 类型号][JSON]` 的帧载荷。
    ///
    /// 所以两套协议共用这一个函数，谁也别自己拼 JSON。
    pub fn encode_body(&self) -> Result<Vec<u8>, crate::error::Error> {
        Ok(match self {
            Self::Login(m) => serde_json::to_vec(m)?,
            Self::LoginResp(m) => serde_json::to_vec(m)?,
            Self::NewProxy(m) => serde_json::to_vec(m)?,
            Self::NewProxyResp(m) => serde_json::to_vec(m)?,
            Self::CloseProxy(m) => serde_json::to_vec(m)?,
            Self::NewWorkConn(m) => serde_json::to_vec(m)?,
            // Go 侧 `json.Marshal(&msg.ReqWorkConn{})` 产出 `{}` 而不是空串，
            // 官方 frpc 对空 body 会报 "unexpected end of JSON input"，必须保持一致。
            Self::ReqWorkConn => br"{}".to_vec(),
            Self::StartWorkConn(m) => serde_json::to_vec(m)?,
            Self::NewVisitorConn(m) => serde_json::to_vec(m)?,
            Self::NewVisitorConnResp(m) => serde_json::to_vec(m)?,
            Self::Ping(m) => serde_json::to_vec(m)?,
            Self::Pong(m) => serde_json::to_vec(m)?,
            Self::UdpPacket(m) => serde_json::to_vec(m)?,
            Self::NatHoleVisitor(m) => serde_json::to_vec(m)?,
            Self::NatHoleClient(m) => serde_json::to_vec(m)?,
            Self::NatHoleResp(m) => serde_json::to_vec(m)?,
            Self::NatHoleSid(m) => serde_json::to_vec(m)?,
            Self::NatHoleReport(m) => serde_json::to_vec(m)?,
            Self::ServerCmd(m) => serde_json::to_vec(m)?,
            Self::ServerCmdResp(m) => serde_json::to_vec(m)?,
        })
    }

    /// 编码为 **v2** 的消息帧载荷：`2 字节 type_id + JSON`。
    pub fn encode(&self) -> Result<Vec<u8>, crate::error::Error> {
        let body = self.encode_body()?;
        let mut out = Vec::with_capacity(2 + body.len());
        out.extend_from_slice(&self.type_id().to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// 从消息帧负载解码。
    pub fn decode(type_id: u16, body: &[u8]) -> Result<Self, crate::error::Error> {
        let msg = match type_id {
            TYPE_LOGIN => Self::Login(serde_json::from_slice(body)?),
            TYPE_LOGIN_RESP => Self::LoginResp(serde_json::from_slice(body)?),
            TYPE_NEW_PROXY => Self::NewProxy(serde_json::from_slice(body)?),
            TYPE_NEW_PROXY_RESP => Self::NewProxyResp(serde_json::from_slice(body)?),
            TYPE_CLOSE_PROXY => Self::CloseProxy(serde_json::from_slice(body)?),
            TYPE_NEW_WORK_CONN => Self::NewWorkConn(serde_json::from_slice(body)?),
            TYPE_REQ_WORK_CONN => Self::ReqWorkConn,
            TYPE_START_WORK_CONN => Self::StartWorkConn(serde_json::from_slice(body)?),
            TYPE_NEW_VISITOR_CONN => Self::NewVisitorConn(serde_json::from_slice(body)?),
            TYPE_NEW_VISITOR_CONN_RESP => Self::NewVisitorConnResp(serde_json::from_slice(body)?),
            TYPE_PING => Self::Ping(serde_json::from_slice(body)?),
            TYPE_PONG => Self::Pong(serde_json::from_slice(body)?),
            TYPE_UDP_PACKET => Self::UdpPacket(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_VISITOR => Self::NatHoleVisitor(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_CLIENT => Self::NatHoleClient(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_RESP => Self::NatHoleResp(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_SID => Self::NatHoleSid(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_REPORT => Self::NatHoleReport(serde_json::from_slice(body)?),
            TYPE_SERVER_CMD => Self::ServerCmd(serde_json::from_slice(body)?),
            TYPE_SERVER_CMD_RESP => Self::ServerCmdResp(serde_json::from_slice(body)?),
            other => {
                return Err(crate::error::Error::Protocol(format!(
                    "未知的 frp 消息 type_id: {other}"
                )))
            }
        };
        Ok(msg)
    }

    /// 人类可读的名字，用于日志。
    pub fn name(&self) -> &'static str {
        match self {
            Self::Login(_) => "Login",
            Self::LoginResp(_) => "LoginResp",
            Self::NewProxy(_) => "NewProxy",
            Self::NewProxyResp(_) => "NewProxyResp",
            Self::CloseProxy(_) => "CloseProxy",
            Self::NewWorkConn(_) => "NewWorkConn",
            Self::ReqWorkConn => "ReqWorkConn",
            Self::StartWorkConn(_) => "StartWorkConn",
            Self::NewVisitorConn(_) => "NewVisitorConn",
            Self::NewVisitorConnResp(_) => "NewVisitorConnResp",
            Self::Ping(_) => "Ping",
            Self::Pong(_) => "Pong",
            Self::UdpPacket(_) => "UdpPacket",
            Self::NatHoleVisitor(_) => "NatHoleVisitor",
            Self::NatHoleClient(_) => "NatHoleClient",
            Self::NatHoleResp(_) => "NatHoleResp",
            Self::NatHoleSid(_) => "NatHoleSid",
            Self::NatHoleReport(_) => "NatHoleReport",
            Self::ServerCmd(_) => "ServerCmd",
            Self::ServerCmdResp(_) => "ServerCmdResp",
        }
    }
}

// ---------------------------------------------------------------------------
// token 鉴权：hex(md5(token + timestamp))
// ---------------------------------------------------------------------------

/// 计算 frp token 鉴权 key，等价于 Go `util.GetAuthKey`。
pub fn auth_key(token: &str, timestamp: i64) -> String {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(token.as_bytes());
    h.update(timestamp.to_string().as_bytes());
    let digest = h.finalize();
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// 常量时间字符串比较。
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        acc |= x ^ y;
    }
    acc == 0
}
