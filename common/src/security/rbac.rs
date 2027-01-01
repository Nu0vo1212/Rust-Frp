use super::*;

/// 一个角色的权限集合。
///
/// 所有字段都是"留空/默认 = 不限制"，所以只写 `name` 就是一个"什么都能干"
/// 的角色；要收紧再逐条加限制。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleConfig {
    /// 角色名（仅用于日志与面板展示）。
    pub name: String,
    /// 适用的用户名列表（对应 `Login.user`）。支持 `*` 通配全部。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// 允许注册的代理类型，如 `["tcp", "http"]`。留空 = 全部允许。
    #[serde(
        default,
        rename = "allowProxyTypes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allow_proxy_types: Vec<String>,
    /// 允许占用的**服务端**端口范围，如 `"20000-30000"`，也可以是单端口 `"8080"`。
    /// 留空 = 不限。
    #[serde(default, rename = "portRange", skip_serializing_if = "Option::is_none")]
    pub port_range: Option<String>,
    /// 是否允许通过面板管理本客户端的代理（服务端写接口 / 客户端 webServer）。
    #[serde(default, rename = "allowManage")]
    pub allow_manage: bool,
    /// 是否允许注册 stcp / xtcp 访客（需要服务端 `allow_users` 配合）。
    #[serde(default = "default_true_role", rename = "allowVisitors")]
    pub allow_visitors: bool,
    /// 该角色可注册的代理数上限（0 = 用服务端全局上限）。
    #[serde(default, rename = "maxProxies")]
    pub max_proxies: usize,
}

fn default_true_role() -> bool {
    true
}

/// 端口范围，闭区间。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub lo: u16,
    pub hi: u16,
}

impl PortRange {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (lo, hi) = match s.split_once('-') {
            Some((a, b)) => (
                a.trim()
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("端口范围下界非法：{a:?}"))?,
                b.trim()
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("端口范围上界非法：{b:?}"))?,
            ),
            None => {
                let v = s
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("端口非法：{s:?}"))?;
                (v, v)
            }
        };
        if lo > hi {
            anyhow::bail!("端口范围下界 {lo} 大于上界 {hi}");
        }
        Ok(Self { lo, hi })
    }

    pub fn contains(&self, port: u16) -> bool {
        port >= self.lo && port <= self.hi
    }
}

/// 权限模型配置（服务端 `[[roles]]`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RbacConfig {
    /// 角色表。**按顺序匹配，先命中先用**，所以把最具体的角色写在前面。
    #[serde(default)]
    pub roles: Vec<RoleConfig>,
    /// 没有任何角色匹配时使用的角色名；留空且 `deny_unknown = true` 时拒绝。
    #[serde(
        default,
        rename = "defaultRole",
        skip_serializing_if = "String::is_empty"
    )]
    pub default_role: String,
    /// 配了角色表但一个都没匹配上时，是否直接拒绝登录。
    #[serde(default, rename = "denyUnknown")]
    pub deny_unknown: bool,
}

impl RbacConfig {
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    /// 编译成可复用的权限表。
    pub fn compile(&self) -> anyhow::Result<CompiledRbac> {
        let mut roles = Vec::with_capacity(self.roles.len());
        for r in &self.roles {
            if r.name.trim().is_empty() {
                anyhow::bail!("[[roles]] 里每一项都必须有 name");
            }
            let range = match &r.port_range {
                Some(s) if !s.trim().is_empty() => Some(PortRange::parse(s)?),
                _ => None,
            };
            roles.push(Role {
                name: r.name.clone(),
                users: r.users.clone(),
                allow_proxy_types: r
                    .allow_proxy_types
                    .iter()
                    .map(|t| t.to_ascii_lowercase())
                    .collect(),
                port_range: range,
                allow_manage: r.allow_manage,
                allow_visitors: r.allow_visitors,
                max_proxies: r.max_proxies,
            });
        }
        Ok(CompiledRbac {
            roles,
            default_role: self.default_role.clone(),
            deny_unknown: self.deny_unknown,
        })
    }
}

/// 一个角色编译后的形态（端口范围已解析成数字）。
#[derive(Debug, Clone)]
pub struct Role {
    pub name: String,
    pub users: Vec<String>,
    pub allow_proxy_types: Vec<String>,
    pub port_range: Option<PortRange>,
    pub allow_manage: bool,
    pub allow_visitors: bool,
    pub max_proxies: usize,
}

impl Role {
    /// 什么都能干的角色 —— 未启用 RBAC 时用它，保证行为零变化。
    pub fn unrestricted() -> Self {
        Self {
            name: "unrestricted".into(),
            users: vec!["*".into()],
            allow_proxy_types: Vec::new(),
            port_range: None,
            allow_manage: true,
            allow_visitors: true,
            max_proxies: 0,
        }
    }

    pub fn matches_user(&self, user: &str) -> bool {
        self.users.iter().any(|u| u == "*" || u == user)
    }

    /// 能不能注册这种类型的代理。
    pub fn allow_proxy_type(&self, ty: &str) -> bool {
        self.allow_proxy_types.is_empty()
            || self
                .allow_proxy_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(ty))
    }

    /// 能不能占用这个服务端端口。
    pub fn allow_port(&self, port: u16) -> bool {
        match self.port_range {
            Some(r) => r.contains(port),
            None => true,
        }
    }
}

/// 编译后的权限表。
#[derive(Debug, Clone, Default)]
pub struct CompiledRbac {
    roles: Vec<Role>,
    default_role: String,
    deny_unknown: bool,
}

impl CompiledRbac {
    /// 未启用 RBAC 的实例：任何用户名 → 全权角色。
    ///
    /// 单独给个名字是为了在调用点**显式**表达"这里没做授权检查"，
    /// 而不是让人去猜 `CompiledRbac::default()` 到底是"全拒"还是"全放"。
    pub fn default_unrestricted() -> Self {
        Self::default()
    }

    /// RBAC 没启用（角色表为空）——此时任何用户名都拿到全权角色。
    pub fn is_disabled(&self) -> bool {
        self.roles.is_empty()
    }

    /// 为某个用户名解析角色。用户可能匹配到多个角色，取**第一个**命中的。
    pub fn role_for(&self, user: &str) -> anyhow::Result<Role> {
        if self.roles.is_empty() {
            return Ok(Role::unrestricted());
        }
        if let Some(r) = self.roles.iter().find(|r| r.matches_user(user)) {
            return Ok(r.clone());
        }
        if !self.default_role.is_empty() {
            if let Some(r) = self.roles.iter().find(|r| r.name == self.default_role) {
                return Ok(r.clone());
            }
            anyhow::bail!(
                "defaultRole = {:?} 在 [[roles]] 里不存在",
                self.default_role
            );
        }
        if self.deny_unknown {
            anyhow::bail!("用户 {user:?} 没有匹配到任何角色（denyUnknown = true）");
        }
        // 没配 denyUnknown 又没命中：退回"不限制"，保持向后兼容
        Ok(Role::unrestricted())
    }

    /// 注册代理前的完整检查。
    ///
    /// `used_proxies` 是该客户端**当前已注册**的代理数（不含正要注册的这条）。
    /// 角色的 `maxProxies` 靠它落地 —— 服务端全局的 `maxProxiesPerClient`
    /// 是另一层配额，两层都要过。
    pub fn check_proxy(
        &self,
        role: &Role,
        name: &str,
        ty: &str,
        port: u16,
        used_proxies: usize,
    ) -> anyhow::Result<()> {
        let ty_l = ty.to_ascii_lowercase();
        if !role.allow_proxy_type(&ty_l) {
            anyhow::bail!(
                "角色 {:?} 不允许注册 {ty} 类型代理（允许：{}）",
                role.name,
                role.allow_proxy_types.join(", ")
            );
        }
        // 只有真正占服务端端口的类型才检查端口范围
        if matches!(ty_l.as_str(), "tcp" | "udp") && port != 0 && !role.allow_port(port) {
            anyhow::bail!(
                "角色 {:?} 不允许占用端口 {port}（允许范围：{}）",
                role.name,
                role.port_range
                    .map(|r| if r.lo == r.hi {
                        r.lo.to_string()
                    } else {
                        format!("{}-{}", r.lo, r.hi)
                    })
                    .unwrap_or_else(|| "不限".into())
            );
        }
        // **判据必须走唯一真源**。
        //
        // 原先这里是就地硬编码 `matches!(ty_l.as_str(), "stcp" | "xtcp")`
        // —— **漏了 `sudp`**。而项目自己在三处都把 `sudp` 定义为访客类：
        //
        // | 位置 | 定义 |
        // |---|---|
        // | `config.rs` 的 `SUPPORTED_VISITOR_TYPES` | `["stcp","xtcp","sudp"]` |
        // | `frp_legacy.rs` 的 `LEGACY_VISITOR_TYPES` | `["stcp","xtcp","sudp"]` |
        // | `serve.rs` 的注册分派 | `"sudp" => register_visitor_proxy(...)` |
        //
        // **唯独 RBAC 这一处漏了** —— 类型集合漂移，语法上完全看不出来。
        //
        // 危害被放大的一点：`sudp` **不占公网端口**，因此不受 `allowPorts` /
        // `portRange` 约束（上面的端口检查只对 `tcp|udp` 生效）。
        // ⇒ `allowVisitors` 是管理员**唯一**能关掉访客类代理的开关，
        //   而它恰恰漏了 `sudp` ⇒ 配了 `allowVisitors = false` 的部署
        //   可以被 `type = "sudp"` 完整绕过。
        if !role.allow_visitors && crate::config::is_visitor_type(&ty_l) {
            anyhow::bail!("角色 {:?} 不允许注册 {name}（访客类代理被禁用）", role.name);
        }
        // 角色级代理数配额（0 = 不限，退给服务端全局的 maxProxiesPerClient 兜底）。
        //
        // 这个字段曾经是**死字段**：从配置读进来、编译进 Role，但没有任何
        // 生产代码读它 —— 管理员写了 `maxProxies = 5` 以为限住了，实际没限。
        // 判据用 `>=`：`used_proxies` 不含当前这条，所以"已用 5 条、再注册第 6 条"
        // 时 `5 >= 5` 命中，允许的总数正好是 max_proxies 条。
        if role.max_proxies > 0 && used_proxies >= role.max_proxies {
            anyhow::bail!(
                "角色 {:?} 的代理数已达上限 {}（已注册 {used_proxies} 条）",
                role.name,
                role.max_proxies
            );
        }
        Ok(())
    }
}

/// 审计日志配置（服务端 `[audit]`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// 是否启用。默认**关**：不写文件、不留内存，行为与老版本一致。
    #[serde(default)]
    pub enable: bool,
    /// JSONL 落盘路径。留空 = 只留内存（面板可查，重启即失）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// 内存里保留多少条（面板查询用）。默认 1000。
    #[serde(default = "default_audit_capacity", rename = "maxEntries")]
    pub max_entries: usize,
    /// 审计文件轮转阈值（MB）。默认 64；`0` = 不轮转。
    ///
    /// 轮转保留**上一份**备份（`<path>.1`），磁盘占用上界 ≈ 2×。
    ///
    /// 原先只有内存环形上限，审计文件**无上界** ——
    /// 实测 ~1000 行/s、约 37 MB/h 可持续增长，这是一条可被利用的磁盘
    /// 耗尽路径（审计默认关闭，但开启后就再无保护）。有了默认上限后
    /// 占用可预期，且**事件不丢**（旧内容在 `.1` 里）。
    #[serde(default = "default_audit_max_file_mb", rename = "maxFileMB")]
    pub max_file_mb: u64,
}

fn default_audit_capacity() -> usize {
    1000
}

fn default_audit_max_file_mb() -> u64 {
    64
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: String::new(),
            max_entries: default_audit_capacity(),
            max_file_mb: default_audit_max_file_mb(),
        }
    }
}

// ---------------------------------------------------------------------------
