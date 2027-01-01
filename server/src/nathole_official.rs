//! 官方 NAT 打洞（nathole）协议的会话、行为推断与打洞流程。
//!
//! 主职责：
//! 1. 会话表与分析记录（session）
//! 2. 行为组合表（behaviors）
//! 3. NAT 特性分类（nat）
//! 4. 打洞记录、评分与报告（records）
//! 5. 对外入口（entry）
//! 6. 单元测试（tests）

mod behaviors;
mod entry;
mod nat;
mod records;
mod session;

#[cfg(test)]
mod tests;

pub(crate) use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

pub(crate) use nfrp_common::frp::msg::{
    FrpMessage, NatHoleClient, NatHoleDetectBehavior, NatHoleReport, NatHoleResp, NatHoleSid,
    NatHoleVisitor, PortsRange, StartWorkConn,
};
pub(crate) use tracing::{debug, info, warn};

pub(crate) use crate::{pool::ClientState, visitor::VisitorEntry};

#[allow(unused_imports)]
pub(crate) use behaviors::*;
#[allow(unused_imports)]
pub(crate) use entry::*;
#[allow(unused_imports)]
pub(crate) use nat::*;
#[allow(unused_imports)]
pub(crate) use records::*;
#[allow(unused_imports)]
pub(crate) use session::*;

pub use entry::{handle_client, precheck, start_session};
pub use records::handle_report;
pub use session::configure_analysis_reserve;

/// 清理会话表（测试与进程退出前用；正常超时由 spawn 的任务负责）。
#[cfg(test)]
pub(crate) fn clear_sessions() {
    lock_sessions().clear();
}

#[cfg(test)]
pub(crate) fn clear_analysis() {
    analysis().lock().unwrap_or_else(|e| e.into_inner()).clear();
}

#[cfg(test)]
pub(crate) fn analysis_snapshot() -> Vec<(String, u64, u64)> {
    analysis()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(k, r)| (k.clone(), r.attempts, r.successes))
        .collect()
}
