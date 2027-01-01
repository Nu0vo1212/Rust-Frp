//! 内置可观测面板：`/metrics`（Prometheus）、`/api/status`（JSON）、`/`（HTML 面板）。
//!
//! 主职责：
//! 1. 监听入口、并发闸门与 TLS 接受（serve）
//! 2. HTTP 请求解析、鉴权与路由分发（http）
//! 3. 安全响应头、状态/指标输出与静态资源解析（static_file）
//! 4. 内嵌 HTML 面板生成（html）
//! 5. 单元测试（tests）
//!
//! 数据面 ACL：见 `dashboard/http.rs` 中的 `sec.check_ip(peer.ip())` 调用。

#[doc = "ACL 归属：dashboard/http.rs；sec.check_ip(peer.ip())"]
mod html;
mod http;
mod serve;
mod static_file;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

#[allow(unused_imports)]
use crate::{
    admin, api_v2,
    observability::{encode_json, encode_prometheus, Snapshot},
    registry::Registry,
};
#[allow(unused_imports)]
use nfrp_common::config::ServerConfig;
#[allow(unused_imports)]
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
#[allow(unused_imports)]
use tokio_rustls::TlsAcceptor;
#[allow(unused_imports)]
use tracing::{debug, warn};

/// 面板的鉴权信息；`None` 表示不校验（只建议在回环地址上这样配）。
pub type DashboardAuth = Arc<RwLock<Option<(String, String)>>>;

/// 健康检查路径。
pub const HEALTHZ_PATH: &str = "/api/healthz";
/// Prometheus 指标名前缀。
pub(crate) const METRIC_PREFIX: &str = "nfrp";
/// 面板所有响应都会带的**安全响应头**。
pub(crate) const SEC_HEADERS: &[(&str, &str)] = &[
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    (
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    ),
    (
        "Content-Security-Policy",
        "default-src 'none'; script-src 'unsafe-inline'; \
         style-src 'unsafe-inline'; img-src 'self' data:; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    ),
];
/// 单条请求行的最大长度。
pub(crate) const MAX_LINE: usize = 8 * 1024;
/// 面板能同时处理的连接数上限。
pub(crate) const MAX_DASHBOARD_CONNS: usize = 128;
/// 读完整请求头的总超时。
pub(crate) const HEAD_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub use serve::{run, run_with_tls};

#[cfg(test)]
#[cfg(test)]
#[cfg(test)]
pub(crate) use html::html_page;

#[cfg(test)]
pub(crate) use http::{
    basic_auth_of, constant_time_eq, handle, header_value, parse_request_line, query_of,
    unique_header, SEC_HEADERS_WITH_ALLOW, SEC_HEADERS_WITH_AUTH,
};
#[cfg(test)]
pub(crate) use static_file::{load_asset, status_json};
