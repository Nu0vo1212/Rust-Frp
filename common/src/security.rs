//! 认证方式、IP 访问控制与基于角色的权限模型（RBAC）。
//!
//! 主职责：
//! 1. 认证方式、令牌来源与客户端/服务端认证配置（auth）
//! 2. 凭证、认证提供者与新鲜性校验（provider）
//! 3. CIDR 与 IP 访问控制（acl）
//! 4. 角色、权限与审计配置（rbac）
//! 5. 单元测试（tests）

mod acl;
mod auth;
mod provider;
mod rbac;

#[cfg(test)]
mod tests;

use crate::auth::oidc::{ClientOidcConfig, ServerOidcConfig};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub use acl::{AclConfig, Cidr, CompiledAcl};
pub use auth::{
    default_scopes, AuthMethod, ClientAuthConfig, ExecEnvVar, ExecSource, FileSource,
    ServerAuthConfig, ValueSource,
};
pub use provider::{check_freshness, verify_shared_secret_proof, AuthProvider, Credential};
pub use rbac::{AuditConfig, CompiledRbac, PortRange, RbacConfig, Role, RoleConfig};
