//! frp 协议消息定义、编解码与鉴权辅助。
//!
//! 主职责：
//! 1. 消息类型常量与 serde 谓词（constants）
//! 2. 登录、代理、工作连接等控制消息（control）
//! 3. visitor 连接消息（visitor）
//! 4. NAT 打洞消息（nathole）
//! 5. 服务端命令消息（server_cmd）
//! 6. UDP 地址、数据包与二进制编解码（udp）
//! 7. FrpMessage 统一枚举与鉴权辅助（frame）
//! 8. 单元测试（tests）

mod constants;
mod control;
mod frame;
mod nathole;
mod server_cmd;
mod udp;
mod visitor;

#[cfg(test)]
mod tests;

pub(crate) use std::collections::HashMap;

pub(crate) use serde::{Deserialize, Serialize};

pub(crate) use crate::config::ProxyConfig;

// v2 消息 type_id（pkg/msg/wire_v2.go）

#[allow(unused_imports)]
pub(crate) use constants::*;
#[allow(unused_imports)]
pub(crate) use control::*;
#[allow(unused_imports)]
pub(crate) use frame::*;
#[allow(unused_imports)]
pub(crate) use nathole::*;
#[allow(unused_imports)]
pub(crate) use server_cmd::*;
#[allow(unused_imports)]
pub(crate) use udp::*;
#[allow(unused_imports)]
pub(crate) use visitor::*;

pub use constants::{
    TYPE_CLOSE_PROXY, TYPE_LOGIN, TYPE_LOGIN_RESP, TYPE_NAT_HOLE_CLIENT, TYPE_NAT_HOLE_REPORT,
    TYPE_NAT_HOLE_RESP, TYPE_NAT_HOLE_SID, TYPE_NAT_HOLE_VISITOR, TYPE_NEW_PROXY,
    TYPE_NEW_PROXY_RESP, TYPE_NEW_VISITOR_CONN, TYPE_NEW_VISITOR_CONN_RESP, TYPE_NEW_WORK_CONN,
    TYPE_PING, TYPE_PONG, TYPE_REQ_WORK_CONN, TYPE_SERVER_CMD, TYPE_SERVER_CMD_RESP,
    TYPE_START_WORK_CONN, TYPE_UDP_PACKET, TYPE_UDP_PACKET_BINARY,
};
pub use control::{
    CloseProxy, Login, LoginResp, NewProxy, NewProxyResp, NewWorkConn, NfrpCaps, Ping, Pong,
    StartWorkConn,
};
pub use frame::{auth_key, constant_time_eq, FrpMessage};
pub use nathole::{
    NatHoleClient, NatHoleDetectBehavior, NatHoleReport, NatHoleResp, NatHoleSid, NatHoleVisitor,
    PortsRange,
};
pub use server_cmd::{ServerCmd, ServerCmdResp, CMD_ADD_PROXY, CMD_REMOVE_PROXY};
pub use udp::{decode_udp_binary, encode_udp_binary, UdpAddr, UdpPacket, MAX_UDP_PAYLOAD_SIZE};
pub use visitor::{NewVisitorConn, NewVisitorConnResp};
