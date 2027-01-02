use super::*;

// ---------------------------------------------------------------------------
// 消息体
// ---------------------------------------------------------------------------

// **手工实现 `Debug`，`privilege_key` 打码**。
//
// 去掉 `derive(Debug)` 是为了不让 `privilege_key` 进日志。它是一条
// **可直接用来重放登录**的凭据（M3 把重放窗口压到 5 分钟，但没有消除重放），
// 一旦被 `tracing::debug!("{login:?}")` 打出来就等于把凭据写进日志文件。
//
// 这是**同一类坑的第三处**：`ServerAuthConfig` 与 `ClientAuthConfig`
//   都因为同样的原因手工实现了 `Debug`（各自带 `不得泄漏_token` 的锁定测试）。
//   本处目前**不可达**（全仓没有生产代码打印 `Login`），所以定 Low ——
//   但"等它能被打出来时再修"就晚了，而且下一个人加一行 debug 日志
//   不会有任何提示。
//
// 参照那两处的做法：敏感字段显示为 `<redacted>`，
//   非敏感字段照常显示（否则排查问题时日志毫无用处）。
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Login {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub version: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub os: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub arch: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub user: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub privilege_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub metas: HashMap<String, String>,
    #[serde(default)]
    pub pool_count: i32,
    /// 本端**支持**的 NFrp 私有能力（能力清单见 [`NfrpCaps`]）。
    ///
    /// 注意这只是"我支持"，**不等于已启用**：必须由服务端在 `LoginResp` 里
    /// 回显才算协商成功。理由见 [`NfrpCaps`] 的文档。
    #[serde(rename = "_nfrp", default, skip_serializing_if = "Option::is_none")]
    pub nfrp: Option<NfrpCaps>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("version", &self.version)
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("arch", &self.arch)
            .field("user", &self.user)
            // 凭据**绝不**进日志。空/非空也区分显示 ——
            //   长度本身是可用信息（能区分"没带凭证"与"带了错的"），
            //   所以只区分"空"与"非空"，不暴露长度。
            .field(
                "privilege_key",
                &if self.privilege_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("timestamp", &self.timestamp)
            .field("run_id", &self.run_id)
            .field("client_id", &self.client_id)
            .field("metas", &self.metas)
            .field("pool_count", &self.pool_count)
            .field("nfrp", &self.nfrp)
            .finish()
    }
}

/// NFrp 的**私有能力协商**。
///
/// # 为什么可以往官方消息里塞字段
///
/// 官方 frps / frpc 与市面上所有第三方 frps 都是 Go 写的，解析消息用
/// `encoding/json` —— 它对**未知字段是直接忽略**的，不会因为多了一个键就报错。
/// 所以往 `Login` / `LoginResp` 里挂一个额外字段是零风险的：
///
/// * 对方是官方 frps → 它看不见这个字段，也就**永远不会回显**能力；
///   客户端拿不到回显就不开启，行为与今天完全一致；
/// * 对方是 NFrp 服务端 → 双方协商，开启增强能力。
///
/// 反过来说：**绝不能只看客户端自己声明了就启用**。否则连官方 frps 时
/// 客户端会按"已协商"行事（比如发二进制 UDP），而服务端回的是 JSON，
/// 两边直接鸡同鸭讲。所以必须由**服务端回显**才算数。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NfrpCaps {
    /// v1 线协议下也用二进制 UDP 报文编码。
    ///
    /// v2 本来就有（握手协商出来的），v1 官方只支持 JSON —— 而 JSON 版要把
    /// 载荷做 base64，每个包多出 ~33% 的体积加几十字节字段名。UDP 代理在
    /// v1（也就是**默认**协议）下正是最需要省这几个字节的场景。
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_binary: bool,
    /// 支持服务端下发管理命令（面板上增删代理 / 踢人）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub server_cmd: bool,
    /// 本客户端会在**工作连接**上携带 `privilege_key`。
    ///
    /// 为什么需要这个能力位：工作连接原先只凭 `run_id` 接入
    /// （`run_id` 还是明文 `LoginResp` 下发的），于是拿到它的人可以往
    /// 受害者的空闲工作连接池里灌自己的连接 ⇒ 用户流量被中继到攻击者（MITM）。
    ///
    /// 修这个问题有个**互通约束**：官方 frpc 默认**不给工作连接带凭证**
    /// （官方 `pkg/auth/token.go` 的 `SetNewWorkConn`：未配
    /// `additionalScopes = ["NewWorkConns"]` 时直接 `return nil`）。
    /// 实测第一版"一律要求凭证"的修法**把官方 frpc 挡死了**
    /// （服务端日志 `工作连接凭证不符` ⇒ tcp 代理完全不通）。
    ///
    /// 所以用这个能力位来**区分该期待什么**：
    ///
    /// * 客户端声明了它（NFrp ≥ 0.5.5）⇒ 它的工作连接**必须**带正确凭证，
    ///   空凭证也拒。攻击者伪造"我是官方客户端"没有用 ——
    ///   这个位是**受害者自己**登录时声明的，攻击者改不了；
    /// * 没声明（官方 frpc、或老版 NFrp）⇒ 退回"要求源 IP 与控制连接一致"，
    ///   官方 frpc 天然满足，**零兼容代价**。
    ///
    /// 这比"一律要求凭证"精确（不伤互通），也比"只看源 IP"强（有真凭证兜底），
    /// 而且对老版 NFrp 客户端向后兼容（它们不声明 ⇒ 走源 IP 回退）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub work_conn_cred: bool,
}

impl NfrpCaps {
    /// 有没有任何一项被打开；没有就整个字段都不往报文里写。
    pub fn any(&self) -> bool {
        self.udp_binary || self.server_cmd || self.work_conn_cred
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoginResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub version: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
    /// 服务端**确认**启用的 NFrp 私有能力（见 [`NfrpCaps`]）。
    ///
    /// 只有这里出现了的能力才算协商成功。官方 frps 不会回这个字段。
    #[serde(rename = "_nfrp", default, skip_serializing_if = "Option::is_none")]
    pub nfrp: Option<NfrpCaps>,
    /// NLink v1 的协商结果（见 [`crate::nlink::LoginAck`]）。
    ///
    /// 编译期关掉 `nlink` feature 时这个字段**不存在**，报文与 0.6.x
    /// 逐字节一致；运行期没协商成功时是 `None`，同样不写进 JSON。
    #[cfg(feature = "nlink")]
    #[serde(rename = "_nlink", default, skip_serializing_if = "Option::is_none")]
    pub nlink: Option<crate::nlink::LoginAck>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewProxy {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_type: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_encryption: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_compression: bool,
    /// 带宽上限的字符串写法（`1MB` / `500KB` / `25MB`…）。
    ///
    /// 对应官方 frpc `ProxyBaseConfig.MarshalToMsg` 里的
    /// `m.BandwidthLimit = c.Transport.BandwidthLimit.String()` —— 配了才发，
    /// 没配就是空串（`omitempty` 直接省略）。第三方平台会照它做限流校验，
    /// 所以本地配了 `[proxies.transport] bandwidthLimit` 就得原样带上去。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub bandwidth_limit: String,
    /// 限流在哪一端执行：`client`（默认）/ `server`。
    ///
    /// 官方 frpc **只在值不等于默认的 `client` 时才发**
    /// （`MarshalToMsg` 里写着 `if c.Transport.BandwidthLimitMode != "client"`）。
    /// 所以发之前必须把 `client` 归一化成空串，否则报文和官方 frpc 不一致。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub bandwidth_limit_mode: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub group: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub group_key: String,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub metas: HashMap<String, String>,
    /// 注解键值对（frp 0.71 的 `annotations`；官方 `msg.go` 里紧跟 `Metas`）。
    ///
    /// 官方 frps 收下后**只存不查**（`server/` 下没有任何读取点，0.71 实测），
    /// 这里同样只做透传 —— 保持与官方 frpc 的报文逐字段一致。
    /// 客户端侧的键名 / 大小校验见 `config.rs` 的 `reject_bad_annotations`。
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub annotations: HashMap<String, String>,
    /// 仅 tcp / udp 使用。
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub remote_port: u16,

    // ---- http / https 使用（Go: pkg/msg/msg.go NewProxy）----
    /// 自定义域名列表，对应 frpc 的 `customDomains`。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_domains: Vec<String>,
    /// 泛域名子域前缀，配合服务端 `subdomain_host` 使用。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub subdomain: String,
    /// 路由前缀（默认 `/`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<String>,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub http_user: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub http_pwd: String,
    /// 转发时重写 Host 头。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub host_header_rewrite: String,
    /// 追加的请求头 / 响应头。
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub headers: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub response_headers: HashMap<String, String>,
    /// 按 HTTP Basic Auth 用户名路由。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub route_by_http_user: String,

    // ---- tcpmux 使用（Go: NewProxy 的 Multiplexer）----
    /// 多路复用器类型，官方目前只有 `httpconnect` 一种。
    ///
    /// 这是 `tcpmux` 代理**必须有**的字段：`tcpmux` 本身不绑端口，它把工作连接
    /// 挂到服务端 `tcpmuxHTTPConnectPort` 那个 HTTP CONNECT 复用器上，
    /// 由复用器按 CONNECT 的 host 分发。少了它服务端会报
    /// `unknown multiplexer []`（官方 `server/proxy/tcpmux.go` 的 `Run()`）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub multiplexer: String,

    // ---- stcp / xtcp / sudp 使用（Go: NewProxy 的 Sk / AllowUsers）----
    /// 共享密钥：visitor 必须提供相同的 `sk` 算出签名才能接入。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sk: String,
    /// 允许的访客用户列表；空表示只允许同用户的访客。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_users: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewProxyResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub remote_addr: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloseProxy {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct NewWorkConn {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub privilege_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    /// NLink 零信任身份令牌（`v1.<exp>.<hmac>`）。
    ///
    /// 只有会话协商了 `CAP_IDENTITY` 才出现；官方 frps 用 Go 的
    /// `encoding/json` 解析，未知字段直接忽略，所以多挂这个键对它零影响。
    ///
    /// 与 [`LoginResp::nlink`] 一样按 feature gating：编译期关掉 `nlink`
    /// 后这个字段不存在，`NewWorkConn` 的 JSON 与 0.6.x 逐字节一致。
    #[cfg(feature = "nlink")]
    #[serde(rename = "_nlink", default, skip_serializing_if = "Option::is_none")]
    pub nlink: Option<String>,
}

/// `Debug` 输出绝不回显认证凭证（`privilege_key` / NLink 身份令牌）。
/// serde 线上格式完全不受影响（只改 `Debug` impl）。
pub(crate) fn redact_debug(s: &str) -> String {
    if s.is_empty() {
        "<empty>".to_string()
    } else {
        format!("<redacted:{} chars>", s.chars().count())
    }
}

impl std::fmt::Debug for NewWorkConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("NewWorkConn");
        d.field("run_id", &self.run_id)
            .field("privilege_key", &redact_debug(&self.privilege_key))
            .field("timestamp", &self.timestamp);
        #[cfg(feature = "nlink")]
        d.field("nlink", &self.nlink.as_deref().map(redact_debug));
        d.finish()
    }
}

impl std::fmt::Debug for Ping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ping")
            .field("privilege_key", &redact_debug(&self.privilege_key))
            .field("timestamp", &self.timestamp)
            .finish()
    }
}

impl NewWorkConn {
    /// 只读访问 NLink 零信任身份令牌；关掉 `nlink` feature 时没有 `nlink` 字段，
    /// 恒返回 `None`，让"取令牌"的代码不必到处写 `#[cfg]`。
    pub fn nlink(&self) -> Option<&str> {
        #[cfg(feature = "nlink")]
        {
            self.nlink.as_deref()
        }
        #[cfg(not(feature = "nlink"))]
        {
            None
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartWorkConn {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub src_addr: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub dst_addr: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub src_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Ping {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub privilege_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pong {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}
