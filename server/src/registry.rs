//! 全局注册表：客户端、端口占用、负载均衡、挂起会话与限额守卫。
//!
//! 主职责：
//! 1. 限额与客户端信息类型（types）
//! 2. Registry 核心状态与方法（registry）
//! 3. 后端、端口组与限额守卫（ports）
//! 4. 单元测试（tests）

mod ports;
#[allow(clippy::module_inception)]
mod registry;
mod types;

#[cfg(test)]
mod tests;

pub(crate) use std::{
    collections::{hash_map::Entry, HashMap},
    sync::atomic::{AtomicU8, AtomicUsize, Ordering},
    sync::{Arc, Mutex},
    time::Instant,
};

pub(crate) use crate::{
    guard::SecurityContext,
    limits::Limit,
    observability::{self, Metrics},
    p2p::P2PHub,
    pool::ClientState,
    vhost::VhostTable,
    visitor::VisitorTable,
};
pub(crate) use nfrp_common::nlink::session::ConnectionId;
pub(crate) use nfrp_common::plugin::PluginManager;
pub(crate) use tracing::{debug, warn};

#[allow(unused_imports)]
pub(crate) use ports::*;
#[allow(unused_imports)]
pub(crate) use registry::*;
#[allow(unused_imports)]
pub(crate) use types::*;

pub use ports::{Backend, ClientGuard, LbPolicy, LimitGuard, LoadGuard, PortClaim};
pub use types::{ClientInfo, Registry, ServerLimits, SuspendedSession};
