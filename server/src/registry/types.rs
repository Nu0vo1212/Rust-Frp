use super::*;

/// 由配置折算出来的服务端资源上限（`0` 表示不限）。
#[derive(Debug, Clone, Default)]
pub struct ServerLimits {
    /// 跨所有客户端的同时活跃转发连接数上限（0 = 不限）。
    pub max_total_conns: usize,
    /// 同时在线的客户端数上限（0 = 不限）。
    pub max_clients: usize,
    /// 单客户端同时活跃转发连接数上限（0 = 不限）。
    pub max_conns_per_client: usize,
    /// 单客户端待配对队列长度上限（0 = 不限）。
    pub max_pending_per_client: usize,
    /// 单客户端可注册的代理数上限（0 = 不限）。
    pub max_proxies_per_client: usize,
}

impl ServerLimits {
    /// 派生出单客户端用的三档上限。
    pub fn per_client(&self) -> (Limit, Limit, Limit) {
        (
            Limit::new(self.max_conns_per_client),
            Limit::new(self.max_pending_per_client),
            Limit::new(self.max_proxies_per_client),
        )
    }
}

/// 一个在线客户端的只读快照（面板展示用，不持有任何句柄）。
#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub run_id: String,
    pub client_id: String,
    pub user: String,
    pub proxies: Vec<String>,
    /// 正在排队等工作连接的用户连接数。
    pub backlog: usize,
    /// 池里空闲的工作连接数。
    pub idle_work_conns: usize,
    /// 这个客户端能不能接受面板的管理命令（增删代理）。
    ///
    /// 官方 frpc 不会协商这个能力，所以永远是 false —— 面板据此把按钮
    /// 置灰并给出解释，而不是让用户点了才发现没反应。
    pub managed: bool,
}

pub struct Registry {
    pub(super) clients: Mutex<HashMap<String, Arc<ClientState>>>,
    /// TCP + UDP 共用一份端口占用表，避免同一个端口号被两种协议同时申领。
    ///
    /// 值不是简单的"占用标记"，而是该端口背后的**一组客户端** ——
    /// 同 `group` 的多个代理可以共享一个端口，用户连接按轮询分摊到它们身上。
    pub(super) ports: Mutex<HashMap<u16, PortGroup>>,
    /// HTTP / HTTPS 虚拟主机路由表（启动时若配置了 vhost 端口才挂上）。
    pub(super) vhosts: Mutex<Option<Arc<VhostTable>>>,
    /// stcp / xtcp 的 visitor 接入表（始终可用，不需要额外端口配置）。
    pub visitors: Arc<VisitorTable>,
    /// 全局转发连接数上限。
    pub conn_limit: Limit,
    /// 客户端数上限。
    pub client_limit: Limit,
    /// 指标收集器。
    pub observ: observability::Registry,
    /// xtcp 打洞的牵线中心；未配置 `p2p_port` 时为 None（xtcp 自动退化成中继）。
    pub(super) p2p: Mutex<Option<Arc<P2PHub>>>,
    /// VirtualNet 的转发中枢；未配置 `vnet_port` 时为 None。
    #[cfg(feature = "vnet")]
    pub(super) vnet: Mutex<Option<Arc<crate::vnet::VnetHub>>>,
    pub(super) limits: ServerLimits,
    /// 安全上下文：认证 / IP 白黑名单 / 角色权限 / 审计日志。
    ///
    /// 放在 `Mutex<Arc<..>>` 而不是 `Arc<..>` 里，是为了让**配置热重载**
    /// 能整体换掉它（改 AclConfig / 审计路径都不该要求重启）。
    /// 读侧只取一次锁再克隆 Arc，热路径上没有额外开销。
    pub(super) security: Mutex<Arc<SecurityContext>>,
    /// group 负载均衡策略。
    ///
    /// 放 `AtomicU8` 而不是 `Mutex`：热路径上每次用户连接都要读它，
    /// 而它只在启动 / 热重载时写一次。用原子量避免在 `pick` 里多取一把锁。
    pub(super) lb_policy: AtomicU8,
    /// 官方 `[[httpPlugins]]`。热重载时整体换掉，读侧克隆 `Arc`。
    pub(super) plugins: Mutex<Arc<PluginManager>>,
    /// NLink v1 的运行期状态（限流器 / 敲门放行表 / 续传表 / 身份密钥）。
    ///
    /// 默认是「全关」的实例：未配置 `[nlink]` 时，`enabled_mask()` 返回 `None`，
    /// 握手阶段连协商都不会发生 —— 行为与 0.6.x 逐字节一致。
    pub(super) nlink: Mutex<Arc<crate::nlink::NLinkRuntime>>,
    /// 控制连接断开后、等待续传的会话。
    ///
    /// 与 `nlink` 分开放：`nlink` 会在配置热重载时整体替换，而这里挂的是
    /// **活的监听器与端口** —— 被热重载顺手丢掉就会永久泄漏。
    pub(super) suspended: Mutex<HashMap<ConnectionId, SuspendedSession>>,
}

/// 一个暂停中、等待客户端续传的会话。
pub struct SuspendedSession {
    /// 仍然是同一份 `ClientState`：代理表、监听器、端口都挂在它上面。
    pub client: Arc<ClientState>,
    /// 保留客户端名额；过期回收时 drop 即归还。
    pub slot: Option<LimitGuard>,
    /// 暂停前的 run_id（日志与清理用）。
    pub run_id: String,
    /// 绑定校验：续传必须来自同一 user + client_id。
    pub user: String,
    pub client_id: String,
    pub expires_at: Instant,
}
