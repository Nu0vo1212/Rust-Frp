//! 服务端 VirtualNet：会话注册、网关转发与虚拟网络统计。
//!
//! 主职责：
//! 1. 会话键、Hub 与统计类型（types）
//! 2. 连接循环与转发（serve）
//! 3. 离开守卫与地址辅助（util）
//! 4. 单元测试（tests）

#[doc = "ACL 归属：vnet/serve.rs；sec.check_ip(peer.ip())"]
mod serve;
mod types;
mod util;

#[cfg(test)]
mod tests;

pub(crate) use std::collections::HashMap;
pub(crate) use std::net::{Ipv4Addr, SocketAddr};
pub(crate) use std::sync::{Arc, Mutex};

pub(crate) use anyhow::{Context, Result};
pub(crate) use nfrp_common::config::ServerConfig;
pub(crate) use nfrp_common::vnet::{
    self, encode_frame, take_frame, IpPool, Subnet, Switch, VnetRegister, VnetRegisterResp,
};
pub(crate) use tokio::io::{AsyncReadExt, AsyncWriteExt};
pub(crate) use tokio::net::{TcpListener, TcpStream};
pub(crate) use tokio::sync::mpsc;
pub(crate) use tracing::{debug, info, warn};

pub(crate) use crate::guard::SecurityContext;
pub(crate) use crate::registry::Registry;

#[allow(unused_imports)]
pub(crate) use serve::*;
#[allow(unused_imports)]
pub(crate) use types::*;
#[allow(unused_imports)]
pub(crate) use util::*;

#[allow(unused_imports)]
pub use serve::run;
#[allow(unused_imports)]
pub use types::{Joined, SessionKey, VnetHub, VnetStats};
#[allow(unused_imports)]
pub use util::{client_server_port, gateway_ip};
