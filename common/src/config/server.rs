//! 服务端配置结构与 Debug/Default 实现。
//!
//! 主职责：
//! 1. HTTP 插件与 SSH 隧道网关配置（plugin）
//! 2. ServerConfig 结构定义（config）
//! 3. Debug / Default 与配置方法（methods）

mod config;
mod methods;
mod plugin;

pub(crate) use std::path::Path;

pub(crate) use serde::{Deserialize, Serialize};

pub(crate) use crate::error::Result;

use super::client::{WebServerConfig, WebTlsConfig};
use super::defaults::{
    default_bind_addr, default_control_port, default_heartbeat_timeout, default_log_level,
    default_log_max_days, default_max_clock_skew, default_nathole_analysis_reserve_hours,
    default_tcp_keepalive, default_tcp_mux_keepalive_interval, default_transport_protocol,
    default_true, default_udp_packet_size, default_user_conn_timeout, default_vhost_http_timeout,
    default_work_conn_idle_timeout, default_work_port,
};
use super::parse::parse_server_toml;
use super::ports::{de_port_ranges, port_allowed, PortRange};
use super::protocol::Protocol;

#[allow(unused_imports)]
pub(crate) use config::*;
#[allow(unused_imports)]
pub(crate) use methods::*;
#[allow(unused_imports)]
pub(crate) use plugin::*;

#[allow(unused_imports)]
pub use config::ServerConfig;
#[allow(unused_imports)]
pub use methods::has_dashboard_creds;
#[allow(unused_imports)]
pub use plugin::{HttpPluginConfig, SshTunnelGatewayConfig};
