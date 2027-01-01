//! HTTP 虚拟主机：路径校验、内置响应与代理转发。
//!
//! 主职责：
//! 1. 路径校验（validation）
//! 2. 内置错误响应（response）
//! 3. 代理转发主流程（proxy）
//! 4. 单元测试（tests）

mod proxy;
mod response;
mod validation;

#[cfg(test)]
mod tests;

pub(crate) use std::{net::SocketAddr, sync::Arc};

pub(crate) use anyhow::{Context, Result};
pub(crate) use nfrp_common::frp::{
    conn::FrpConn,
    msg::{constant_time_eq, FrpMessage, StartWorkConn},
};
// HTTP 报文的读写原语住在 common 里 —— 客户端的 http2http / https2http 那组插件
// 需要**一模一样**的能力（读头、按框架读体、原样转发），复制一份就得修两遍 bug。
pub(crate) use nfrp_common::http_relay::{
    connection_tokens, relay_fixed, relay_until_eof, wants_keep_alive, HeadParts, HttpIo,
    HOP_BY_HOP,
};
pub(crate) use tokio::io::AsyncWriteExt;
pub(crate) use tracing::{debug, warn};

pub(crate) use crate::registry::Registry;

use super::{
    conn::{canonical_host, record_bytes, wrap_work_stream, ConnGuard},
    listen::VhostOpts,
    router::{VhostKind, VhostTable},
};

#[allow(unused_imports)]
pub(crate) use proxy::*;
#[allow(unused_imports)]
pub(crate) use response::*;
#[allow(unused_imports)]
pub(crate) use validation::*;
