//! 服务端连接池：客户端状态、代理注册、限额与工作连接配对。
//!
//! 主职责：
//! 1. 池内数据类型（types）
//! 2. ClientState 生命周期与状态（lifecycle）
//! 3. 能力与限额（caps）
//! 4. 代理注册与管理（proxies）
//! 5. 工作连接配对与停止（work）
//! 6. 单元测试（tests）

mod caps;
mod lifecycle;
mod proxies;
mod types;
mod work;

pub(crate) use tracing::debug;

#[cfg(test)]
mod tests;

pub(crate) use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

pub(crate) use portable_atomic::AtomicU64;

pub(crate) use nfrp_common::frp::{
    conn::FrpConn,
    msg::{FrpMessage, NfrpCaps},
    stream::BoxStream,
    WireVersion,
};
pub(crate) use tokio::sync::mpsc;

pub(crate) use crate::limits::{Limit, Permit};

#[allow(unused_imports)]
pub(crate) use caps::*;
#[allow(unused_imports)]
pub(crate) use lifecycle::*;
#[allow(unused_imports)]
pub(crate) use proxies::*;
#[allow(unused_imports)]
pub(crate) use types::*;
#[allow(unused_imports)]
pub(crate) use work::*;

#[allow(unused_imports)]
pub use types::{ClientState, ConnSlot, CtrlCmd, PairedBox, PendingUser, Submit, WorkItem};

/// 为单元测试构造一个"不需要真连接"的 [`ClientState`]。
#[cfg(test)]
pub(crate) fn dummy_client(run_id: &str) -> Arc<ClientState> {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    // 必须持有 rx，否则 tx.send() 立刻失败（虽然 submit_user 并不依赖它成功）
    std::mem::forget(rx);
    Arc::new(ClientState::new(
        run_id.to_string(),
        run_id.to_string(),
        String::new(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        nfrp_common::frp::WireVersion::V1,
        Limit::unlimited(),
        Limit::unlimited(),
        0,
        Limit::unlimited(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    ))
}
