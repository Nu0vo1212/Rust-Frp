//! 旧版 INI 配置兼容：解析与转换为原生 TOML 值。
//!
//! 主职责：
//! 1. INI 数据模型与解析（ini）
//! 2. 取值与错误辅助（helpers）
//! 3. common / proxies / visitors 段转换（sections）
//! 4. range 模板展开（range）
//! 5. 对外入口（entry）
//! 6. 单元测试（tests）

mod entry;
mod helpers;
mod ini;
mod range;
mod sections;

#[cfg(test)]
mod tests;

pub(crate) use std::collections::HashSet;

pub(crate) use toml::Value;

pub(crate) use crate::error::{Error, Result};

// ---------------------------------------------------------------------------

#[allow(unused_imports)]
pub(crate) use entry::*;
#[allow(unused_imports)]
pub(crate) use helpers::*;
#[allow(unused_imports)]
pub(crate) use ini::*;
#[allow(unused_imports)]
pub(crate) use range::*;
#[allow(unused_imports)]
pub(crate) use sections::*;

pub use entry::{legacy_client_to_value, legacy_server_to_value};
pub use ini::{is_legacy_ini, parse_ini, Ini, IniSection};
pub use range::parse_range_numbers;
