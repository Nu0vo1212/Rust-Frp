//! OIDC 认证：配置、令牌获取、JWT 验签与声明校验。
//!
//! 主职责：
//! 1. 服务端/客户端配置类型（config）
//! 2. 客户端取 token 与缓存（token）
//! 3. OIDC 验证器与 JWKS 缓存（verifier）
//! 4. JWT 解析与签名验证（jwt）
//! 5. 单元测试（tests）

mod config;
mod jwt;
mod token;
mod verifier;

#[cfg(test)]
mod tests;

pub(crate) use std::sync::{Arc, RwLock};
pub(crate) use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) use anyhow::{anyhow, bail, Context, Result};

pub(crate) use crate::httpc;

#[allow(unused_imports)]
pub(crate) use config::*;
#[allow(unused_imports)]
pub(crate) use jwt::*;
#[allow(unused_imports)]
pub(crate) use token::*;
#[allow(unused_imports)]
pub(crate) use verifier::*;

pub use config::{ClientOidcConfig, ServerOidcConfig};
pub use token::TokenSource;
pub use verifier::OidcVerifier;
