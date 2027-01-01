//! 新版 API v2：版本化路由、统一错误与分页。
//!
//! 主职责：
//! 1. 常量、错误与分页类型（types）
//! 2. 路由与分发（router）
//! 3. 读接口响应（query）
//! 4. 写接口响应（action）
//! 5. 单元测试（tests）

mod action;
mod query;
mod router;
mod types;

#[cfg(test)]
mod tests;

pub(crate) use std::{collections::BTreeMap, sync::Arc};

pub(crate) use nfrp_common::config::{ProxyConfig, ServerConfig};

pub(crate) use crate::{admin, audit::AuditFilter, observability::encode_json, registry::Registry};

#[allow(unused_imports)]
pub(crate) use action::*;
#[allow(unused_imports)]
pub(crate) use query::*;
#[allow(unused_imports)]
pub(crate) use router::*;
#[allow(unused_imports)]
pub(crate) use types::*;

#[allow(unused_imports)]
pub use router::route;
#[allow(unused_imports)]
pub use types::{
    code, parse_query, ApiError, Page, Query, Response, DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, PREFIX,
};
