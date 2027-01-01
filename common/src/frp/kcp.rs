//! KCP 可靠 UDP 协议实现与异步流封装。
//!
//! 主职责：
//! 1. 协议常量（constants）
//! 2. 分段编解码与错误类型（seg）
//! 3. KCP 状态机（kcp）
//! 4. 异步流封装（stream）
//! 5. UDP 会话监听（listener）
//! 6. 单元测试（tests）

mod constants;
#[allow(clippy::module_inception)]
mod kcp;
mod listener;
mod seg;
mod stream;

#[cfg(test)]
mod tests;

pub(crate) use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::Duration,
};

pub(crate) use bytes::Bytes;
pub(crate) use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    time::interval,
};

pub(crate) use crate::util::RateLimited;

#[allow(unused_imports)]
pub(crate) use constants::*;
#[allow(unused_imports)]
pub(crate) use kcp::*;
#[allow(unused_imports)]
pub(crate) use listener::*;
#[allow(unused_imports)]
pub(crate) use seg::*;
#[allow(unused_imports)]
pub(crate) use stream::*;

pub use kcp::Kcp;
pub use listener::{conv_from_sid, KcpListener, MAX_KCP_SESSIONS, MIN_KCP_SESSIONS};
pub use seg::KcpError;
pub use stream::KcpStream;
