use super::*;

pub const TYPE_LOGIN: u16 = 1;
pub const TYPE_LOGIN_RESP: u16 = 2;
pub const TYPE_NEW_PROXY: u16 = 3;
pub const TYPE_NEW_PROXY_RESP: u16 = 4;
pub const TYPE_CLOSE_PROXY: u16 = 5;
pub const TYPE_NEW_WORK_CONN: u16 = 6;
pub const TYPE_REQ_WORK_CONN: u16 = 7;
pub const TYPE_START_WORK_CONN: u16 = 8;
pub const TYPE_NEW_VISITOR_CONN: u16 = 9;
pub const TYPE_NEW_VISITOR_CONN_RESP: u16 = 10;
pub const TYPE_PING: u16 = 11;
pub const TYPE_PONG: u16 = 12;
pub const TYPE_UDP_PACKET: u16 = 13;
/// xtcp 打洞协调用的 5 种消息（`pkg/msg/wire_v2.go` 14~18）。
pub const TYPE_NAT_HOLE_VISITOR: u16 = 14;
pub const TYPE_NAT_HOLE_CLIENT: u16 = 15;
pub const TYPE_NAT_HOLE_RESP: u16 = 16;
pub const TYPE_NAT_HOLE_SID: u16 = 17;
pub const TYPE_NAT_HOLE_REPORT: u16 = 18;
/// UDP 报文的**二进制**编码（v2 握手协商后默认用它）：
/// `pkg/msg/udp_binary.go` 的 `V2TypeUDPPacketBinary`。
pub const TYPE_UDP_PACKET_BINARY: u16 = 19;
/// NFrp 私有的服务端管理命令（面板增删代理）。
///
/// 从 100 起步是故意的：官方 frp 目前只用到 19，留足空间避免将来撞号。
/// 而且它只会出现在**双方都声明了能力**的会话里（见 [`NfrpCaps`]），
/// 官方 frpc 一辈子也不会收到这个 type_id。
pub const TYPE_SERVER_CMD: u16 = 100;
/// [`TYPE_SERVER_CMD`] 的回执。
pub const TYPE_SERVER_CMD_RESP: u16 = 101;

pub(crate) fn is_false(b: &bool) -> bool {
    !*b
}
pub(crate) fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
pub(crate) fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
pub(crate) fn is_empty_str(s: &str) -> bool {
    s.is_empty()
}
pub(crate) fn is_empty_map(m: &HashMap<String, String>) -> bool {
    m.is_empty()
}
