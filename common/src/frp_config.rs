//! 原版 frp（Go 版）TOML 配置兼容层。
//!
//! 主职责：
//! 1. TOML 表操作辅助函数（helpers）
//! 2. 客户端配置归一化（client）
//! 3. 服务端配置归一化（server）
//! 4. 单元测试（tests）

mod client;
mod helpers;
mod server;

#[cfg(test)]
pub(crate) use client::{
    CLIENT_TOP, PROXY_FIELDS, UNSUPPORTED_CLIENT_FIELDS, UNSUPPORTED_SERVER_FIELDS, VISITOR_FIELDS,
};
#[cfg(test)]
pub(crate) use server::SERVER_TOP;
#[cfg(test)]
mod tests;

use toml::Value;

/// 键名搬家表：`(frp 的键, NFrp 的键)`。
type Renames = &'static [(&'static str, &'static str)];

// ---------------------------------------------------------------------------

pub use client::{normalize_client, unsupported_fields, unsupported_fields_ini};
pub use client::{unsupported_server_fields, unsupported_server_fields_ini};
pub use server::normalize_server;
