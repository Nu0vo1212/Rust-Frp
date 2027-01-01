//! frp 连接：帧读写、明密文阶段切换、两套线协议（v1 / v2）的握手流程。
//!
//! 主职责：
//! 1. 连接状态、事件与拒绝原因类型（types）
//! 2. 客户端登录与握手（client）
//! 3. 服务端握手与鉴权（server）
//! 4. 工作连接与访客连接（work）
//! 5. 单元测试（tests）

mod client;
mod server;
mod types;
mod work;

#[cfg(test)]
mod tests;

use crate::frp::stream::BoxStream;
pub(crate) use crate::util::now_unix_secs;
pub(crate) use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(crate) use crate::frp::crypto::{derive_control_keys, transcript_hash, AeadReader, AeadWriter};
pub(crate) use crate::frp::msg;
pub(crate) use crate::frp::msg::{
    FrpMessage, Login, LoginResp, NewVisitorConn, NewWorkConn, StartWorkConn,
};
pub(crate) use crate::frp::v1;
pub(crate) use crate::frp::wire::{
    self, ClientHello, ServerHello, FRAME_CLIENT_HELLO, FRAME_MESSAGE, FRAME_SERVER_HELLO, MAGIC_V2,
};
pub(crate) use crate::frp::WireVersion;

pub(crate) use crate::frp::FRP_WIRE_VERSION;
pub(crate) use crate::nlink;
pub(crate) use anyhow::{anyhow, bail, Result};

pub use client::{client_handshake, client_handshake_with};
pub use server::{
    server_handshake, server_handshake_authz, server_handshake_authz_ext, ServerAccept,
};
#[allow(unused_imports)]
pub(crate) use types::{build_login, login_rejected, take_frame, MAX_PLAIN};
pub use types::{ConnEvent, FrpConn, LoginRejected, NLinkState};
pub use work::{client_visitor_conn, client_work_conn, client_work_conn_with};
