use super::*;

/// 发给控制连接所在 task 的命令。
///
/// 控制连接只有一处（`handle_control` 的 select 循环），其他路径
/// （tcp 监听器、xtcp 打洞协调）要往客户端发消息都得走这条通道。
#[derive(Debug)]
pub enum CtrlCmd {
    /// 索要一条工作连接。
    RequestWork,
    /// 把这条消息原样发给客户端。
    ///
    /// 装箱是因为 `FrpMessage` 有几十个变体，裸放在这里会把整个枚举撑到几百字节；
    /// 而绝大多数命令都是只有 1 字节语义的 `RequestWork`。
    Send(Box<FrpMessage>),
    /// 面板下发管理命令，并等客户端的回执。
    ///
    /// `ack` 拿到的是客户端**自己报的**结果（成功 / 为什么失败），
    /// 服务端据此决定要不要把刚开的资源收回去。
    /// 另一端被 drop（比如控制连接断了）时 `ack` 会返回 Err，
    /// 调用方据此把这次操作判为失败。
    ServerCmd {
        cmd: Box<nfrp_common::frp::msg::ServerCmd>,
        ack: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
}

/// 一条已握手完成、等待分配代理的工作连接。
pub struct WorkItem {
    pub conn: FrpConn,
    pub at: Instant,
    /// 这条空闲工作连接占的配额凭证。
    ///
    /// 它与其它配额一样靠 **drop 归还** —— 被配对取走、被 `reap` 超时清掉、
    /// 或连接本身断开时，`WorkItem` 一 drop，名额就回到池子里。
    /// 这样"池子满了"不会变成"池子永久卡死"。
    ///
    /// `None` 表示该条不是经 `submit_work` 入池的（不占池子配额）。
    pub(crate) idle_permit: Option<Permit>,
}

impl WorkItem {
    /// 新增构造入口。
    ///
    /// 之所以不让调用方写结构体字面量：`idle_permit` 是**内部记账**，
    /// 调用方（`serve.rs::handle_work`）不该、也无法正确填它 ——
    /// 它由 `submit_work` 在入池那一刻决定。
    /// 把字段设成私有 + 提供构造函数，就从类型上保证了这一点。
    pub fn new(conn: FrpConn) -> Self {
        Self {
            conn,
            at: Instant::now(),
            idle_permit: None,
        }
    }

    /// 附带空闲池配额（`submit_work` 入池时用）。
    pub(crate) fn with_idle_permit(mut self, permit: Permit) -> Self {
        self.idle_permit = Some(permit);
        self
    }
}

/// 一个已经连进来、等待工作连接的用户连接。
///
/// `stream` 可能是：
/// * 公网端口上进来的 TCP（tcp / udp / http / https 走这条）；
/// * visitor 连接（stcp / xtcp）：握手完成后它本身就是裸字节通道。
pub struct PendingUser {
    pub proxy: String,
    /// 代理类型与所属客户端身份，`NewUserConn` 插件需要。
    pub proxy_type: String,
    pub client_user: String,
    pub client_run_id: String,
    /// 数据面是否加密（`NewProxy.use_encryption`）。
    ///
    /// 随用户连接一起带下来，因为真正做 relay 的
    /// [`crate::serve::bridge`] 拿不到 `ClientState` / `SecurityContext`。
    pub use_encryption: bool,
    /// 数据面是否压缩（`NewProxy.use_compression`）。
    pub use_compression: bool,
    /// 已派生的数据面密钥（仅在 `use_encryption` 时是 `Some`）。
    ///
    /// 这里直接存**派生结果**而不是 token 本身：bridge 那一层不该接触明文 token。
    pub data_key: Option<[u8; 16]>,
    pub remote_port: u16,
    pub stream: BoxStream,
    pub peer: SocketAddr,
    pub at: Instant,
    /// 这条转发所占用的配额（全局 + 单客户端两种），连接结束时随 PendingUser drop 归还。
    pub slot: Option<ConnSlot>,
    /// 排队等待工作连接时持有的队列配额。
    pub queue_permit: Option<Permit>,
    /// group 负载均衡用的"在途连接数"计数。
    ///
    /// 与 `slot` 一样靠 drop 归还：只要这条 PendingUser 还在，
    /// 它选中的那个后端就被记着一条在途连接，下一轮 `pick` 会据此让路。
    pub load: Option<crate::registry::LoadGuard>,
}

/// 一条转发连接同时占用的两档配额。
///
/// 必须**同时**拿不到才允许转发：只限全局会让一个客户端吃满；
/// 只限单客户端会让十个客户端各跑一千条把机器压垮。
/// 这两个字段只读代理/Object 不完全 参与任何计算 —— 它们的存在本身就是目的：
/// 只要 ConnSlot 还活着，配额就还在手上，drop 时自动归还。
#[derive(Default)]
pub struct ConnSlot {
    #[allow(dead_code)]
    pub(crate) global: Option<Permit>,
    #[allow(dead_code)]
    pub(crate) client: Option<Permit>,
}

impl ConnSlot {
    /// 同时领一个上限各自的名额；任一边满了都算拿不到（此时另一个必须归还）。
    pub fn acquire(global_limit: &Limit, client: &ClientState) -> Option<Self> {
        let global = global_limit.try_acquire()?;
        match client.try_acquire_conn() {
            Some(client) => Some(Self {
                global: Some(global),
                client: Some(client),
            }),
            None => {
                // 关键：别把 global 令牌吞掉，否则会永久泄漏一个全局名额
                drop(global);
                None
            }
        }
    }
}

/// 一个已登记的代理：占住的名额 + 它使用的公网端口。
///
/// 这里**不**持有监听器句柄 —— `tcp` / `udp` 的监听器归端口所有，
/// 由 [`crate::registry::Registry`] 托管（见 `PortGroup::handle`）。
/// 组内成员各自掉线时只需把自己从端口上摘掉，端口本身继续服务其他成员。
pub(crate) struct ProxyEntry {
    /// 只在 drop 时起作用：代理存在期间名额被占，注销时自动归还。
    #[allow(dead_code)]
    pub(crate) slot: Permit,
    /// 占用的公网端口；`http` / `https` / `stcp` / `xtcp` 这类没有公网端口的为 `None`。
    pub(crate) port: Option<u16>,
    /// 数据面是否加密（来自客户端 `NewProxy.use_encryption`）。
    ///
    /// 服务端必须知道它，否则工作连接的另一端不知道要解密 ——
    /// 客户端加密、服务端明文透传，用户会得到"能连上、数据全乱"。
    pub(crate) use_encryption: bool,
    /// 数据面是否压缩（来自 `NewProxy.use_compression`）。
    pub(crate) use_compression: bool,
    /// 代理类型（`tcp` / `http` / `stcp` ...）。给 `NewUserConn` 插件用。
    pub(crate) proxy_type: String,
    /// 注册时回给客户端的 `remote_addr` 文案。
    ///
    /// 续传命中时客户端会把同样的 `NewProxy` 再发一遍；服务端据此原样回
    /// 成功，而不是重复 bind（那会直接 `Address already in use`）。
    pub(crate) remote_addr: String,
    /// `NewProxy` 的规范化指纹。同名但配置变了（换端口 / 换域名 / 换密钥）
    /// 必须重新注册，不能盲目复用旧监听器。
    pub(crate) signature: String,
    /// 最后一次被"续传后重新注册 / 复用"确认时的代次（见 `resume_epoch`）。
    pub(crate) seen_epoch: u64,
}

/// 一对已经配对成功的（用户连接，工作连接）。
pub struct PairedBox {
    pub user: PendingUser,
    pub work: WorkItem,
}

/// 投递用户连接的结果。
pub enum Submit {
    /// 池里正好有空闲工作连接，可以立刻开始转发。
    Paired(Box<PairedBox>),
    /// 已入队等工作连接；调用方需要据此向客户端索要新连接。
    Queued,
    /// 待处理队列已满，必须立刻拒绝这条连接。
    ///
    /// `PendingUser` 带着 stream、地址、token 等一堆字段；不装箱会让整个
    /// `Submit` 枚举按最大变体分配 264 字节，正常命中 `Paired` / `Queued`
    /// 的路径也要扛这个体积。拒绝路径本来就是冷路径，装箱只多一次分配。
    Full(Box<PendingUser>),
}

#[derive(Default)]
pub(crate) struct PoolState {
    pub(crate) work: VecDeque<WorkItem>,
    pub(crate) users: VecDeque<PendingUser>,
}

impl PoolState {
    /// 丢弃超时的空闲工作连接与排队用户，避免半开连接无限堆积。
    ///
    /// 两个超时是**两个不同的量**：
    /// * `work_timeout`（`work_conn_idle_timeout`，nfrp 自有字段）：空闲工作
    ///   连接在池里能躺多久 —— 躺太久说明客户端预建的连接早已失效；
    /// * `user_timeout`（`userConnTimeout`，对齐官方 `GetWorkConn()` 默认 10 秒）：
    ///   排队用户等多久配不到工作连接就放弃。
    ///
    /// 原先两者共用 `idle_timeout`：用户连接要傻等 60 秒才被清理，而官方
    /// 10 秒就放弃了 —— 等得越久，占着内存的半开连接越多。
    pub(crate) fn reap(&mut self, work_timeout: Duration, user_timeout: Duration) {
        let now = Instant::now();
        while self
            .work
            .front()
            .map(|w| now.duration_since(w.at) > work_timeout)
            .unwrap_or(false)
        {
            self.work.pop_front();
        }
        while self
            .users
            .front()
            .map(|u| now.duration_since(u.at) > user_timeout)
            .unwrap_or(false)
        {
            self.users.pop_front();
        }
    }

    pub(crate) fn backlog(&self) -> usize {
        self.users.len()
    }
}

/// 一个已登录客户端的全部状态。
pub struct ClientState {
    /// 本次控制连接的 run_id。
    ///
    /// **可写**：断线续传命中时服务端会给新控制连接签发新的 run_id，
    /// 但代理 / 监听器都挂在同一个 `ClientState` 上 —— 只换身份、不重建资源。
    /// 面板「踢出」、工作连接查找都用这个值，所以必须跟着新会话走。
    pub(crate) run_id: RwLock<String>,
    pub client_id: String,
    /// 客户端在 Login 里声明的用户名，用于 stcp/xtcp 的 `allow_users` 白名单匹配。
    pub user: String,
    /// 代理监听器用它通知控制连接"需要一条工作连接"，或者转发一条下行消息。
    ///
    /// 续传命中时整体换成新控制连接的发送端；旧连接已经关闭，留着只会
    /// 让 `request_work_conn` 静默失败。
    pub(crate) req_tx: Mutex<mpsc::UnboundedSender<CtrlCmd>>,
    pub(crate) pool: Mutex<PoolState>,
    /// 已登记的代理（占住的名额 + 占用的端口）。
    ///
    /// 名额必须**活着**：代理一注销就 drop，名额才真正回到池子里。
    /// 同理端口也要记着，客户端主动 `CloseProxy` 时才知道该归还哪一个。
    pub(crate) proxies: Mutex<HashMap<String, ProxyEntry>>,
    /// 本会话**协商成功**的 NFrp 私有能力（见 [`NfrpCaps`]）。
    ///
    /// 只有这里为真，服务端才可以往这个客户端发管理命令。
    /// 官方 frpc 不会声明能力，所以永远是全关。
    pub(crate) caps: NfrpCaps,
    /// 本次会话协商出的 UDP 报文编码（true = 二进制），工作连接要跟着用。
    ///
    /// 只有 **v2** 才有这套协商；v1 永远是 JSON。
    pub(crate) udp_binary: bool,
    /// 本控制会话用的线协议。工作连接必须与之一致（与官方 frps 的
    /// `work connection wire protocol mismatch` 检查对齐）。
    pub(crate) wire_version: WireVersion,
    /// 有新工作连接入池 / 代理被停止时唤醒等待者（UDP 与 HTTP 都要主动取工作连接）。
    pub(crate) work_notify: tokio::sync::Notify,
    pub(crate) stopped: AtomicBool,
    pub(crate) idle_timeout: Duration,
    /// 用户连接等待工作连接的超时（对应 frp `userConnTimeout`，官方默认 10 秒）。
    ///
    /// 替掉三处硬编码 —— visitor 路径等 10s、vhost / UDP 路径
    /// 等 15s、排队用户由 `idle_timeout`（默认 60s）兜底。全部统一到本字段，
    /// 与官方 `GetWorkConn()` 的语义对齐（等不到工作连接就放弃这条用户连接）。
    pub(crate) user_conn_timeout: Duration,
    /// 本客户端的同时活跃转发连接上限。
    pub(crate) conn_limit: Limit,
    /// 本客户端的排队上限（用户连接排着等工作连接）。
    pub(crate) backlog_limit: Limit,
    /// **空闲工作连接池的上限**。
    ///
    /// # 为什么需要它
    ///
    /// `submit_work` 入池时原先**没有任何闸门**（对照 `submit_user` 有
    /// `backlog_limit.try_acquire()`）：
    ///
    /// ```ignore
    /// // 修前
    /// None => { g.work.push_back(w); None }   // ← 无条件入池
    /// ```
    ///
    /// 而 `reap` 只在**下一次** submit 时按 `idle_timeout`（默认 60s）回收。
    /// 再加上 `handle_work` **不经过** `max_clients` / `max_total_conns` /
    /// `max_conns_per_client`（那些只在**用户**连接侧的 `ConnSlot::acquire`）
    /// ⇒ **工作连接方向完全没有配额闸门**。
    ///
    /// # 实测（C 组 `c13c_workpool_cost.py`，主审已核对源码与数据）
    ///
    /// 把**全部四个**用户侧配额设到最小值（`max_clients=4`、`max_total_conns=8`、
    /// `max_conns_per_client=4`、`max_pending_per_client=4`）仍然拦不住：
    ///
    /// | 灌入 | idle_work_conns | 服务端句柄 | 内存 |
    /// |---|---|---|---|
    /// | 200 | 200 | — | — |
    /// | 2000 | 2000 | +2066 | +3.3 MB |
    /// | 4000 | 4000 | +4129 | +6.5 MB |
    /// | **6000** | **6000** | — | 仍正常、无降级 |
    ///
    /// 单条成本 ≈ **1.03 个句柄 + 1.6 KB 内存**，200→6000 全部**线性**，
    /// 未观测到拐点。⇒ 任何持合法 token 的租户都能用一条脚本把服务端 fd 耗尽。
    ///
    /// 曾写下"`idle_work_conns` 持续累积、fd/内存缓慢增长"
    ///   这句话，但**只修了超时的上界**（`clamp(5,3600)`），
    ///   **从未加过数量上界** ⇒ 该面从未被真正修过。
    ///
    /// # 取值
    ///
    /// 复用 `max_pending_per_client` 的语义（"这个客户端的待处理容量"）——
    /// 空闲工作连接与排队用户是**同一枚硬币的两面**（都在等配对），
    /// 用同一个数封顶最自然。
    ///
    /// 再叠加官方 `maxPoolCount`（`ServerConfig:max_pool_count`），
    /// 两者**取更小**（任一为 0 = 该侧不设限；两侧都 0 = 不限制）。官方口径是
    /// "池容量 = min(客户端 poolCount, maxPoolCount) + 10 余量"，这里映射成
    /// 空闲池闸门 —— 默认（都没配）时与原行为完全一致。
    pub(crate) idle_work_limit: Limit,
    /// 本客户端可注册的代理数上限。
    pub(crate) proxy_limit: Limit,
    /// 这个客户端的角色是否允许**面板管理**它（RBAC 的 `allowManage`）。
    ///
    /// 曾经是死字段：`Role::allow_manage` 从配置读进来、编译进角色，
    /// 但没有任何生产代码读它 —— 管理员写 `allowManage = false` 以为禁掉了
    /// 面板增删这个客户端代理的能力，实际照做不误。角色在握手期解析一次，
    /// 之后就丢了，所以这里随会话存一份。
    ///
    /// 用 `AtomicBool` 而不是普通 `bool`：客户端建好之后要由控制连接那边
    /// 补写（角色是在握手函数内部解析出来的，`ClientState::new` 时还拿不到）。
    pub(crate) allow_manage: AtomicBool,
    /// 控制连接的**源 IP**。
    ///
    /// 用途：官方 frpc 在默认配置下**不给工作连接带 `privilege_key`**
    /// （见官方 `pkg/auth/token.go` 的 `SetNewWorkConn`：未配
    /// `additionalScopes = ["NewWorkConns"]` 时直接 `return nil`）。
    /// 所以"要求凭证"这条策略不能一刀切 —— 会把官方客户端挡在门外
    /// （实测：`工作连接凭证不符` ⇒ 官方 frpc 的 tcp 代理完全不通）。
    ///
    /// 折中方案：**凭证为空时，要求工作连接的源 IP 与控制连接一致**。
    /// 官方 frpc 天然满足（同一个进程、同一个出口），零兼容代价；
    /// 而攻击者要伪造源 IP 比"知道 run_id"难得多。
    pub(crate) peer_ip: Mutex<IpAddr>,
    /// NLink 协商结果（`None` = 未协商）。控制连接登录成功后写入，
    /// 工作连接校验身份令牌、桥接层限流都要读它。
    pub(crate) nlink: Mutex<Option<nfrp_common::frp::conn::NLinkState>>,
    /// 批量工作连接条数（0 = 不走批量）。由登录后的协商结果写入。
    pub(crate) nlink_batch: std::sync::atomic::AtomicUsize,
    /// 上次批量请求的时间（Unix 毫秒），用于去抖。
    pub(crate) last_batch_ms: AtomicU64,
    /// 控制连接已断开、正在等续传（`resume_ttl` 窗口内）。
    ///
    /// 暂停期间监听器**仍然持有端口**，但不再向客户端要工作连接 ——
    /// 用户连接会被立刻拒绝，而不是傻等 `userConnTimeout`。
    pub(crate) suspended: AtomicBool,
    /// 本次控制连接是不是由续传恢复出来的。
    ///
    /// 只有它为真时，`NewProxy` 才走"同名同配置直接复用"的幂等路径；
    /// 普通新会话必须重新绑定，不能因为注册表里还残留同名条目就跳过。
    pub(crate) resumed_session: AtomicBool,
    /// 续传代次：每次 `rebind_control` 自增。代理条目记下自己最后一次
    /// 被"本次续传"确认过的代次，用来回收老客户端不认识的 `ResumeCommit`。
    ///
    /// 老客户端（0.7.0 及以前）只重发 `NewProxy`、不发 `ResumeCommit`；
    /// 配置里删掉的代理就永远不会被点名。超过宽限期后把"这一代没被碰过"
    /// 的代理回收掉，等价于用实际注册行为反推最终清单。
    pub(crate) resume_epoch: AtomicU64,
    /// 本次续传的起点；超过宽限期由心跳 tick 触发对账。
    pub(crate) resumed_at: Mutex<Option<Instant>>,
}
