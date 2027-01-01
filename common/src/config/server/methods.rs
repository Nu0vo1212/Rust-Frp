use super::*;

impl std::fmt::Debug for ServerConfig {
    /// `token` / `dashboard_pwd` 永不进日志。
    ///
    /// 这两个字段原来会随 `#[derive(Debug)]` 一起打出来 ——
    /// 任何一句 `tracing::debug!(?cfg)` 都会把面板口令写进日志文件。
    /// 只保留"有没有配、多长"这类排障够用的信息。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(s: &str) -> String {
            if s.is_empty() {
                "<empty>".to_string()
            } else {
                format!("<redacted:{} chars>", s.chars().count())
            }
        }
        f.debug_struct("ServerConfig")
            .field("bind_addr", &self.bind_addr)
            .field("bind_port", &self.bind_port)
            .field("control_port", &self.control_port)
            .field("token", &redact(&self.token))
            .field("dashboard_port", &self.dashboard_port)
            .field("dashboard_user", &self.dashboard_user)
            .field("dashboard_pwd", &redact(&self.dashboard_pwd))
            .field("web_server", &self.web_server)
            .field("allow_insecure_dashboard", &self.allow_insecure_dashboard)
            .field("allow_insecure_no_auth", &self.allow_insecure_no_auth)
            .field("hot_reload", &self.hot_reload)
            .field("log_level", &self.log_level)
            .field("auth", &self.auth)
            .field("acl", &self.acl)
            .field("roles", &self.roles.len())
            .field("audit", &self.audit)
            .finish_non_exhaustive()
    }
}

impl ServerConfig {
    /// frp 模式实际监听的端口。
    pub fn frp_bind_port(&self) -> u16 {
        self.bind_port.unwrap_or(self.control_port)
    }

    /// 实际生效的面板端口。
    ///
    /// 显式的 `dashboard_port` 优先；否则使用官方写法
    /// `[webServer] port`。两者都为 0/空时面板不启动。
    pub fn effective_dashboard_port(&self) -> Option<u16> {
        self.dashboard_port
            .filter(|p| *p != 0)
            .or_else(|| (self.web_server.port != 0).then_some(self.web_server.port))
    }

    /// 实际生效的面板 Basic Auth 凭据。
    ///
    /// 显式 `dashboard_user` / `dashboard_pwd` 优先；都为空时回退到
    /// 官方 `[webServer] user` / `password`。
    pub fn effective_dashboard_creds(&self) -> (String, String) {
        if has_dashboard_creds(&self.dashboard_user, &self.dashboard_pwd) {
            (self.dashboard_user.clone(), self.dashboard_pwd.clone())
        } else if has_dashboard_creds(&self.web_server.user, &self.web_server.password) {
            (
                self.web_server.user.clone(),
                self.web_server.password.clone(),
            )
        } else {
            (self.dashboard_user.clone(), self.dashboard_pwd.clone())
        }
    }

    /// 面板静态资源目录：官方 `[webServer] assetsDir` 可作为顶层
    /// `assets_dir` 的备用值。
    pub fn effective_assets_dir(&self) -> &str {
        if self.assets_dir.trim().is_empty() {
            &self.web_server.assets_dir
        } else {
            &self.assets_dir
        }
    }

    /// 面板 pprof：顶层开关或官方 `[webServer] pprofEnable` 任一开启。
    pub fn effective_pprof_enable(&self) -> bool {
        self.pprof_enable || self.web_server.pprof_enable
    }

    /// 面板 HTTPS 配置（官方 `[webServer.tls]`）。
    pub fn web_tls(&self) -> &WebTlsConfig {
        &self.web_server.tls
    }

    /// 实际生效的认证配置。
    ///
    /// 顶层 `token` 是历史写法（也正好是官方 frps 的 `auth.token` 展开），
    /// `[auth] token` 是新写法。**新的优先，旧的兜底** —— 于是两种配置
    /// 混着写不会出现"明明配了 token 却认证失败"。
    pub fn effective_auth(&self) -> crate::security::ServerAuthConfig {
        let mut a = self.auth.clone();
        if a.token.is_empty() {
            a.token = self.token.clone();
        }
        a
    }

    /// 把顶层的角色 / 兜底项组装成可编译的 RBAC 配置。
    pub fn rbac_config(&self) -> crate::security::RbacConfig {
        crate::security::RbacConfig {
            roles: self.roles.clone(),
            default_role: self.default_role.clone(),
            deny_unknown: self.deny_unknown,
        }
    }

    /// VirtualNet 是否可用。
    ///
    /// 顶层 `vnet_port` 与 `[vnet] serverPort` 等价，写哪个都认；
    /// 都没写就是不启用（默认），此时一个字节都不监听、老行为完全不变。
    pub fn vnet_enabled(&self) -> bool {
        self.vnet_listen_port().is_some()
    }

    /// 实际生效的 VirtualNet 监听端口。
    pub fn vnet_listen_port(&self) -> Option<u16> {
        self.vnet_port
            .filter(|p| *p != 0)
            .or(if self.vnet.server_port != 0 {
                Some(self.vnet.server_port)
            } else {
                None
            })
    }

    /// 客户端申请的远端端口是否被 `allowPorts` 放行（空名单 = 全放行）。
    pub fn port_allowed(&self, port: u16) -> bool {
        port_allowed(&self.allow_ports, port)
    }

    /// 回给客户端的错误文案：`detailed_errors_to_client = false` 时换成短句。
    ///
    /// `summary` 与官方 `util.GenerateResponseErrorString` 的第一个参数对齐
    /// （官方写法见 `server/control.go` 的 `handleNewProxy` / `handlePing`）。
    pub fn error_to_client(&self, summary: &str, detail: &str) -> String {
        if self.detailed_errors_to_client {
            detail.to_string()
        } else {
            summary.to_string()
        }
    }

    /// vhost HTTP 等待内网响应头的超时；0 表示不限。
    pub fn vhost_http_timeout(&self) -> Option<std::time::Duration> {
        (self.vhost_http_timeout > 0)
            .then(|| std::time::Duration::from_secs(self.vhost_http_timeout))
    }

    /// 数据面实际生效的监听地址：代理端口 / 虚拟主机 / tcpmux 都绑它
    /// （对应 frp `proxyBindAddr`）。
    ///
    /// 与官方一致：**空 = 跟随 `bind_addr`**（官方 `Complete()` 的
    /// `if ProxyBindAddr == "" { ProxyBindAddr = BindAddr }`）。
    pub fn effective_proxy_bind_addr(&self) -> &str {
        if self.proxy_bind_addr.trim().is_empty() {
            &self.bind_addr
        } else {
            &self.proxy_bind_addr
        }
    }

    /// 用户连接等待工作连接的超时（对应 frp `userConnTimeout`，官方默认 10 秒）。
    ///
    /// `0` 按官方 `Complete()` 的 `util.EmptyOr(..., 10)` 口径**折算为默认值 10**，
    /// 而不是"不限" —— 不设等待上限会让对端瘫掉时用户连接永远挂着。
    pub fn user_conn_timeout(&self) -> std::time::Duration {
        let secs = if self.user_conn_timeout == 0 {
            10
        } else {
            self.user_conn_timeout
        };
        std::time::Duration::from_secs(secs)
    }
}

/// **唯一判据**：这对面板 / 管理界面凭据能不能用来鉴权。
///
/// # 为什么必须是"用户名与密码都非空"
///
/// 两处鉴权都是把用户名和密码**拼成 `"user:pwd"`** 再与 HTTP Basic 头比较
/// （`server/src/dashboard.rs` 与 `client/src/web.rs`）。于是密码为空时期望值
/// 就是 `"admin:"` —— 攻击者随手可构造。
/// **空密码不是弱密码，是"没有密码"**：鉴权退化成"知道用户名就能进"，
/// 而用户名往往是默认的 `admin`。
///
/// # 为什么必须抽成唯一真源
///
/// 这个判定原先在**四处各写了一遍**，每处都只判了用户名：
///
/// | 位置 | 用途 |
/// |---|---|
/// | `server/src/reload.rs` 的热重载闸门 | 拒绝"运行期清空凭据" |
/// | `server/src/reload.rs` 的 `dashboard_is_exposed` | 暴露判定 |
/// | `server/src/main.rs` 的启动校验 | 拒绝启动 |
/// | `client/src/main.rs` 的 `check_web_server_is_safe` | 客户端界面拒绝启动 |
///
/// 四处都漏了密码，于是存在一条**不需要任何配置疏漏**的攻击链：
/// 攻击者热重载时**只清空密码**（用户名保持 `admin`），
/// 闸门判 `"admin".is_empty()` 为 false ⇒ 不拦 ⇒ `auth` 被写成 `("admin", "")`
/// ⇒ 匿名者用 `admin:` 即可进面板拿到全部写权限。
///
/// ⇒ 判定散在多处就一定会漂移 —— 这正是本项目反复出现的那个模式
///   （"防线写对了，但没有铺满它声称保护的所有字段 / 路径"）。
///
/// # trim 只用于"有没有配凭据"，凭据本身**逐字比对**
///
/// 密码里的空格是**合法字符**（`dashboard_pwd = " a "` 是三个字符的密码），
/// 把它 trim 掉会让用户配的密码与期望值对不上。用户名同理：`user.trim()`
/// 在这里只参与**非空判定**（全空白的用户名 = 没配上），真正的比对在
/// `dashboard.rs` —— 用配置里的**原样**字符串拼 `user:password` 再定长比较。
///
/// ⇒ `dashboard_user = " admin "` 的部署**不能**用 `admin` 登录，必须发
/// 字面量 `" admin "`。原先这里的注释写成
///   "用户名惯例允许两侧空白"，与实现不符，会给排障指错方向。
pub fn has_dashboard_creds(user: &str, pwd: &str) -> bool {
    !user.trim().is_empty() && !pwd.is_empty()
}

impl ServerConfig {
    /// **唯一判据**：本服务端是不是处于"**没有任何认证**"的状态
    ///
    /// # 为什么需要它
    ///
    /// "有没有配置认证"这件事原先在**两处用了两套口径**：
    ///
    /// | 位置 | 口径 |
    /// |---|---|
    /// | `server/src/guard.rs` 的启动告警 | `auth.method() == Token && effective_auth().token.is_empty()` |
    /// | `server/src/main.rs` 的启动告警 | `cfg.token.is_empty()` —— **只看顶层字段，且不看 method** |
    ///
    /// 后者的后果：**纯 OIDC 部署**（`[auth] method = "oidc"` + `issuer`，
    /// **不配 token —— 这是完全正确的配置**）下 `cfg.token` 为空 ⇒
    /// 进入分支 ⇒ 打出"未配置 token 且正在监听对外地址 —— **任何人**都能
    /// 连上来注册代理、申请公网端口"。
    ///
    /// **而事实是 OIDC 认证已正确启用。告警与事实完全相反。**
    ///
    /// 二级危害是这类"狼来了"告警会训练管理员忽略同类告警，
    /// 或者为了"消掉告警"随手塞一个多余 token —— 后者会**改变认证语义**。
    ///
    /// `effective_auth()` 会做字段合并（`[auth] token` 为空时回落到顶层
    ///   `token`），所以判据必须用它，而不是直接读 `self.token`。
    /// 必须同时判 `method`：OIDC 模式下没有 token 是**正常**的。
    pub fn has_no_auth(&self) -> bool {
        let eff = self.effective_auth();
        eff.method == crate::security::AuthMethod::Token && eff.token.is_empty()
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            nlink: crate::nlink::ServerNLinkConfig::default(),
            // 默认（没从文件读过）⇒ 视为"用户没显式写过"
            bind_addr_explicitly_set: false,
            // 空 = 跟随 bind_addr（与官方 proxyBindAddr 的语义一致）
            proxy_bind_addr: String::new(),
            control_port: default_control_port(),
            work_port: default_work_port(),
            token: String::new(),
            heartbeat_timeout: default_heartbeat_timeout(),
            work_conn_idle_timeout: default_work_conn_idle_timeout(),
            user_conn_timeout: default_user_conn_timeout(),
            max_pool_count: 0,
            tcp_mux_keepalive_interval: default_tcp_mux_keepalive_interval(),
            tcp_keepalive: default_tcp_keepalive(),
            bind_port: None,
            protocol: Protocol::default(),
            tcp_mux: true,
            tls_force: false,
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            tls_trusted_ca_file: String::new(),
            vhost_http_port: None,
            vhost_https_port: None,
            tcpmux_http_connect_port: None,
            tcpmux_passthrough: false,
            vhost_http_timeout: default_vhost_http_timeout(),
            custom_404_page: String::new(),
            subdomain_host: String::new(),
            log_level: default_log_level(),
            log_to: String::new(),
            max_days: default_log_max_days(),
            disable_print_color: false,
            transport_protocol: default_transport_protocol(),
            kcp_bind_port: None,
            quic_bind_port: None,
            max_total_conns: 0,
            max_clients: 0,
            max_conns_per_client: 0,
            max_pending_per_client: 0,
            max_proxies_per_client: 0,
            // 空串 = roundrobin（与官方 frp 的 group 行为一致）
            lb_policy: String::new(),
            // 0 = 用默认值 1024
            kcp_max_sessions: 0,
            allow_ports: Vec::new(),
            max_ports_per_client: 0,
            detailed_errors_to_client: true,
            p2p_port: None,
            dashboard_port: None,
            web_server: WebServerConfig::default(),
            enable_prometheus: false,
            udp_packet_size: default_udp_packet_size(),
            assets_dir: String::new(),
            pprof_enable: false,
            nathole_analysis_data_reserve_hours: default_nathole_analysis_reserve_hours(),
            http_plugins: Vec::new(),
            ssh_tunnel_gateway: SshTunnelGatewayConfig::default(),
            dashboard_user: String::new(),
            dashboard_pwd: String::new(),
            allow_insecure_dashboard: false,
            allow_insecure_no_auth: false,
            // 默认 ±300 秒的登录时间戳窗口（0 = 关闭）
            max_clock_skew_secs: default_max_clock_skew(),
            hot_reload: false,
            auth: Default::default(),
            acl: Default::default(),
            roles: Vec::new(),
            default_role: String::new(),
            deny_unknown: false,
            audit: Default::default(),
            websocket: Default::default(),
            vnet: Default::default(),
            vnet_port: None,
            unsupported_fields: Vec::new(),
        }
    }
}

impl ServerConfig {
    /// 从 TOML 文件加载。
    ///
    /// 走 [`parse_server_toml`]，因此**原版 frps 的配置文件可以直接用**。
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(crate::error::Error::Io)?;
        parse_server_toml(&raw)
    }

    /// 写入一份带注释的示例配置。
    pub fn write_example<P: AsRef<Path>>(path: P) -> Result<()> {
        std::fs::write(path.as_ref(), Self::example_toml()).map_err(crate::error::Error::Io)?;
        Ok(())
    }

    /// 示例配置文本。
    /// 示例配置。
    ///
    /// 这里**手写**而不是序列化 `Default`：toml 会把 `None` / 空值整项跳过，
    /// 于是 P2P、面板、资源上限这些"默认关闭但很重要"的能力在示例里根本看不见，
    /// 用户也就永远不知道它们存在。
    pub fn example_toml() -> String {
        r##"# nfrp-server 示例配置
# 用法：nfrp-server -c server.toml
# 生成：nfrp-server --gen-config server.toml

# ---- 基础 ----
bind_addr = "0.0.0.0"
bind_port = 7000
token = "your_secret_token"
log_level = "info"

# ---- 线协议 ----
# 不需要配：服务端和官方 frps 一样，靠**魔术字自动识别**对端是 v1 还是 v2
# （读 8 字节比对，不是 v2 魔术字就回填当 v1 的消息前缀）。
# 所以同一个端口上，官方 frpc（默认 v1）和 nfrp（可配 v2）都能连。
# 这一项留着只是为了"原版 frps 的配置文件能直接喂进来"。
# protocol = "frp-v1"

# ---- 虚拟主机（http / https 代理共用端口）----
vhost_http_port = 8080
# vhost_https_port = 8443
# subdomain_host = "example.com"

# ---- xtcp 真 P2P ----
# 牵线用的 UDP 端口。配置后 xtcp 才会尝试 UDP 打洞 + QUIC 直连；
# 不配置时 xtcp 退化为中继（与 stcp 相同），并会明确告知访客回退。
# 注意：防火墙要放行这个 UDP 端口。
p2p_port = 7002

# ---- 内置面板与指标（/metrics 为 Prometheus 格式）----
dashboard_port = 7500
dashboard_user = "admin"
dashboard_pwd = "change_me"

# ---- 配置热重载：改完 log_level / 面板密码不用重启 ----
hot_reload = true

# ---- 资源上限（0 或不填 = 不限）----
max_clients = 100            # 同时在线的客户端数
max_proxies_per_client = 50  # 单个客户端可注册的代理数
max_conns_per_client = 200   # 单个客户端同时转发的连接数
max_total_conns = 5000       # 全局同时转发的连接数
max_pending_per_client = 64  # 单个客户端排队等工作连接的请求数

# ---- 端口管控（安全相关，对外提供服务时强烈建议配）----
# ★ 不配 allow_ports 的话，**任何**拿到 token 的客户端都能申请 22 / 3306
#   这类端口并直接暴露到公网。写法与官方 frps.toml 一致，也接受字符串形式。
allow_ports = [
  { start = 20000, end = 30000 },
  # { single = 8443 },
]
# 单个客户端最多占用几个公网端口（0 = 不限）。注意它与 max_proxies_per_client
# 不是一回事：http / https / tcpmux / stcp 这些不占公网端口的只算代理数。
max_ports_per_client = 20

# ---- 虚拟主机行为 ----
vhost_http_timeout = 60          # 等内网服务**响应头**的秒数（0 = 不限）
# custom_404_page = "/etc/nfrp/404.html"   # 没有代理匹配时返回这个文件

# ---- 回给客户端的错误要不要带上细节 ----
# false 时只回 `new proxy [xxx] error` / `invalid ping`，不会把
# "这个域名已被别的代理占用"这类**别人的隧道名**泄露出去。默认 true（与官方一致）。
# detailed_errors_to_client = true

# ---- 日志 ----
# log_level 也可以写在下面这个 [log] 段里（与官方 frps.toml 一致）：
# [log]
# to = "/var/log/nfrps.log"   # 默认 console；配了文件就写文件，按天轮转
# maxDays = 3                 # 备份日志保留天数（<=0 = 不清理）
# level = "info"
"##
        .to_string()
    }
}
