//! 客户端本地管理面板（`[webServer]`）。
//!
//! 主职责：
//! 1. 请求/响应类型与常量（types）
//! 2. 监听、鉴权与路由分发（serve）
//! 3. 代理增删会话逻辑（session）
//! 4. JSON / HTML 输出（render）
//! 5. 单元测试（tests）

mod render;
mod serve;
mod session;
mod types;

#[cfg(test)]
mod tests;

pub(crate) use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(crate) use nfrp_common::{
    config::{ClientConfig, ProxyConfig},
    frp::{
        conn::FrpConn,
        msg::{CloseProxy, FrpMessage, NewProxy},
    },
    http1, util,
};
pub(crate) use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{mpsc, oneshot},
};
pub(crate) use tokio_rustls::TlsAcceptor;
pub(crate) use tracing::{debug, info, warn};

pub(crate) use crate::{health, registry::ProxyTable, store::Store, ClientSession, ServerLink};

#[allow(unused_imports)]
pub(crate) use render::*;
#[allow(unused_imports)]
pub(crate) use serve::*;
#[allow(unused_imports)]
pub(crate) use session::*;
#[allow(unused_imports)]
pub(crate) use types::*;

pub use serve::{handle_request, run, run_with_tls, CSRF_HEADER};
#[allow(unused_imports)]
pub use types::{Hub, RegState, Reply, Request, SessionGuard, HEALTHZ_PATH};
