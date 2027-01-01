use super::*;

/// 一个后端：某个客户端 + 它**自己**为这条代理起的名字。
///
/// 代理名必须随后端一起走，不能沿用"创建监听器那个成员"的名字 ——
/// 服务端就是用这个名字在 `StartWorkConn` 里告诉客户端"你该服务哪条代理"，
/// 组内各成员的 `name` 完全可以不一样（`alice.web-a` / `bob.web-b`）。
#[derive(Clone)]
pub struct Backend {
    pub client: Arc<ClientState>,
    pub proxy_name: String,
    /// 这个后端当前扛着几条**在途**连接。
    ///
    /// "在途"指的是从 `pick` 选中它、到这条转发彻底结束（或被拒）为止 ——
    /// 排队等工作连接的时间也算，因为那同样占着这个后端的能力。
    pub(super) load: Arc<Load>,
}

impl Backend {
    /// 当前在途连接数（面板 / 测试用）。
    pub fn inflight(&self) -> usize {
        self.load.inflight.load(Ordering::Relaxed)
    }

    /// 拿一份计数令牌：只要它还活着，本次转发就记在这个后端头上。
    pub fn hold(&self) -> LoadGuard {
        self.load.inflight.fetch_add(1, Ordering::Relaxed);
        LoadGuard(self.load.clone())
    }
}

/// 后端的在途连接计数。组内每个成员各有一份。
#[derive(Default)]
pub(crate) struct Load {
    inflight: AtomicUsize,
}

/// 在途计数的归还令牌。
///
/// 靠 `Drop` 归还而不是让调用方手动减 —— 转发路径上有好几个提前 return /
/// 被拒 / panic 的出口，手动减迟早漏一处，一漏这个后端的计数就永久偏高，
/// 调度器从此再也不把流量分给它。
pub struct LoadGuard(Arc<Load>);

impl Drop for LoadGuard {
    fn drop(&mut self) {
        // 减到 0 就停：saturating 防止异常路径上多减一次把计数打到 usize::MAX
        //
        // 跨版本兼容：`fetch_update` 在更新的 rustc 里被标记为 deprecated
        // （建议改用 `try_update`），但本地工具链仍是 1.98.1，那里没有
        // `try_update`。CI 用的是最新 stable，两边都得能编译 —— 这里的行为
        // 就是"饱和减一"，用 allow 比写两套 cfg 更清楚。
        #[allow(deprecated)]
        self.0
            .inflight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .ok();
    }
}

/// 两个 `ClientState` 是不是**同一个控制会话**。
///
/// 同一个连接上的对象必然 `Arc::ptr_eq`；跨重连时靠 `run_id` 认亲
/// （`run_id` 由服务端在 `LoginResp` 里下发，同一次会话内不变）。
///
/// 注意这是"客户端级"的判据，**不能**用来判断"同一个代理" ——
/// 一个客户端可以注册多个代理，判代理要再加上 `proxy_name`。
pub(crate) fn same_client(a: &Arc<ClientState>, b: &Arc<ClientState>) -> bool {
    Arc::ptr_eq(a, b) || a.run_id() == b.run_id()
}

/// 端口申领的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortClaim {
    /// 这个端口之前没人占：调用方**必须**去 bind 监听器，再交回
    /// [`Registry::attach_listener`]。
    Fresh,
    /// 加入了已存在的 group：监听器已经在跑了，**不要再 bind**。
    ///
    /// 再 bind 一次必然返回 `Address already in use`，于是组里永远只有
    /// 第一个成员能成为后端 —— 那正是"配了 group 却完全不负载均衡"的根因。
    Joined,
}

/// 一个公网端口背后的后端集合。
///
/// `name` 为空表示这个端口被**独占**（普通代理）；非空表示同组共享，
/// 用户连接会在成员之间按 [`LbPolicy`] 分摊 —— 这就是 group 负载均衡。
pub(crate) struct PortGroup {
    pub(super) name: String,
    /// 组密钥（`groupKey`）。官方 frps 在第二个成员加入时用 `tg.groupKey != groupKey`
    /// 拒绝不匹配者（`server/group/tcp.go` 的 `ErrGroupAuthFailed`）。
    ///
    /// 只有 `name` 非空时才有意义：独占端口的 `key` 恒为空串。
    pub(super) key: String,
    /// 建立这个组的**租户**（`ClientState.user`），后续成员必须同租户。
    ///
    ///
    /// # 为什么必须有这个字段
    ///
    /// 原先 `PortGroup` 只有 `name` / `key` / `members` / `cursor` / `handle`，
    /// **没有任何"归属租户"的概念**，加入判定只看 (组名, group_key) ——
    /// 于是"知道组名"就能把自己的工作连接挂到**别人**的公网端口上，
    /// 之后用户流量按轮询分给攻击者（实测 6/12 条连接被劫持）。
    ///
    /// **最危险的形态是双方都不配 `group_key`**（官方 frp 的常见写法，
    /// `groupKey` 在官方是可选的）：此时 `constant_time_eq("", "")` 为真，
    /// **组名就是唯一凭据且不需要任何密钥**。
    ///
    /// 本结构体上方的注释原话就把 `group_key` 称作"认证凭据"，并点名了
    /// 这个攻击 —— 既然已承认它是跨租户安全边界，就不能只在
    /// "双方都配了非空 key"时才成立。
    ///
    /// # 为什么按 `user` 判而不是按 `run_id`
    ///
    /// 同一租户的多个 frpc（重连、多开、一份配置里多条 `[[proxies]]`）
    /// **共用同一个 `user`**，而 `run_id` **每次重连都变** ——
    /// 用 `run_id` 判会把合法的负载均衡打成不通。
    ///
    /// # 诚实说明残留风险
    ///
    /// `user` 是客户端自报字段（D-5），所以**伪造 `user` 仍可混入**。
    /// 本字段挡住的是"用自己真实身份 + 知道组名"这条路径（即审计实测的那条），
    /// 要彻底解决需要**每租户独立凭据**（见 D-5 的修法）。
    pub(super) owner_user: String,
    pub(super) members: Vec<Backend>,
    /// 轮询游标。用 `fetch_add` 取模，天然无锁。
    pub(super) cursor: std::sync::atomic::AtomicUsize,
    /// 该端口的监听器任务。
    ///
    /// 归**端口**所有而不是归某个客户端：组里还有别的成员时，
    /// 创建监听器的那个成员掉线不能把整个端口一起带走。
    pub(super) handle: Option<tokio::task::AbortHandle>,
}

impl PortGroup {
    pub(super) fn new(name: &str, key: &str, client: Arc<ClientState>, proxy_name: &str) -> Self {
        Self {
            name: name.to_string(),
            key: key.to_string(),
            owner_user: client.user.clone(),
            members: vec![Backend {
                client,
                proxy_name: proxy_name.to_string(),
                load: Arc::new(Load::default()),
            }],
            cursor: std::sync::atomic::AtomicUsize::new(0),
            handle: None,
        }
    }

    pub(super) fn push(&mut self, client: Arc<ClientState>, proxy_name: &str) {
        // 同一个代理重复注册（重连 / 重复 NewProxy）不该把成员表撑爆。
        //
        // 去重键必须是 **(客户端, 代理名)**，不能只看客户端。
        // 官方 frp 允许**同一个 frpc** 注册多个同 group 的代理（一份配置里两条
        // `[[proxies]]` 共用一个 remotePort、group 相同），那时两条的 run_id 一样；
        // 早先按 run_id 去重会把兄弟成员一起删掉，于是组里永远只剩最后一个，
        // 表现为"配了 group 却完全不负载均衡"（真机实测：24 次连接全打到同一个后端）。
        self.members
            .retain(|b| !(same_client(&b.client, &client) && b.proxy_name == proxy_name));
        self.members.push(Backend {
            client,
            proxy_name: proxy_name.to_string(),
            load: Arc::new(Load::default()),
        });
    }

    /// 摘掉**某一个**成员（同组其他成员要留着）。
    ///
    /// 与 [`PortGroup::push`] 同理：按 (客户端, 代理名) 精确定位，不能把同一
    /// 客户端的其它 group 成员一起摘掉。
    pub(super) fn remove(&mut self, client: &Arc<ClientState>, proxy_name: &str) {
        self.members
            .retain(|b| !(same_client(&b.client, client) && b.proxy_name == proxy_name));
    }

    /// 客户端整个掉线时，把它在这个端口上的**所有**成员一次摘掉。
    pub(super) fn remove_all_of(&mut self, client: &Arc<ClientState>) {
        self.members.retain(|b| !same_client(&b.client, client));
    }

    pub(super) fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.members.len()
    }

    /// 挑一个后端：**在途连接最少的那个**，一样多时再轮着来。
    ///
    /// 纯轮询（`cursor` 取模）在各后端处理能力不一样时会把慢的那个压死：
    /// 慢后端处理一条要 10 秒、快的只要 10 毫秒，但两者分到的请求数一样多，
    /// 于是慢后端前面永远堆着一截队列。改成看在途数之后，
    /// 快的那个自然会分到更多 —— 它手上的连接消得快，计数就一直低。
    ///
    /// ## 为什么从 cursor 开始扫
    ///
    /// 计数相同时必须有个稳定的打破平局的规则，否则每次都挑中同一个成员
    /// （其余成员永远 0 流量）。从 cursor 往后扫，等价于"平局时轮询"，
    /// 既公平又不需要额外状态。
    /// 挑一个后端。
    ///
    /// 策略由 [`LbPolicy`] 决定，默认按官方 frp 对齐（`group` 用轮询）。
    ///
    /// ## 平局规则
    ///
    /// 无论哪种策略，起点都从 `cursor` 开始每次挪一格。这保证：
    /// - 轮询：严格按 1/N 均分（这就是官方的行为）
    /// - 最少连接：计数相同时轮流坐庄，不会永远压着同一个后端
    pub(super) fn pick(&self, policy: LbPolicy) -> Option<Backend> {
        let n = self.members.len();
        if n == 0 {
            return None;
        }

        // 起点每次挪一格（无锁 fetch_add）
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % n;

        if policy == LbPolicy::RoundRobin {
            return self.members.get(start).cloned();
        }

        // 最少连接：**必须从 start 自身开始比较**。
        //
        // 旧实现先把 best_load 初始化成 members[0]，而循环从 start+1 扫，
        // 于是 start 从没进过循环、members[0] 却在 start≠0 时被多算一次 ——
        // 某些后端被系统性偏袒。现在改成从 start 起扫满一整圈。
        let mut best = start;
        let mut best_load = self.members[start].inflight();
        for k in 1..n {
            let i = (start + k) % n;
            let l = self.members[i].inflight();
            if l < best_load {
                best = i;
                best_load = l;
            }
        }
        self.members.get(best).cloned()
    }

    /// 端口彻底空掉时收掉监听器。
    pub(super) fn abort_listener(&self) {
        if let Some(h) = &self.handle {
            h.abort();
        }
    }
}

/// group 负载均衡策略。
///
/// # 为什么要做成可配置
///
/// 官方 frp 的 `server/group/*.go` 用 **channel fan-out** 实现：
/// 真实监听器的 `Accept()` 把连接丢进共享 `acceptCh`，哪个代理先
/// `Accept()` 谁拿到 —— 效果就是**轮询（RoundRobin）**，无状态且可预测。
///
/// 本项目早期实现的是**最少连接（LeastConn）**：多后端处理能力不均时
/// 会向快的倾斜。两者各有取舍：
///
/// | 策略 | 优点 | 缺点 |
/// |---|---|---|
/// | `RoundRobin` | 无状态、可预测、**与官方行为一致** | 慢后端前面会堆队列 |
/// | `LeastConn` | 能力不均时自动倾斜 | 要维护在途计数，与官方行为不同 |
///
/// 默认 **RoundRobin**，对齐官方优先。需要自适应调度时显式切到
/// `LeastConn` —— 这是**超集**：调度完全发生在服务端内部，不影响与
/// 官方客户端的互通性。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum LbPolicy {
    /// 轮询：严格 1/N 均分。**默认，与官方 frp 行为一致。**
    #[default]
    RoundRobin = 0,
    /// 最少连接：优先给在途连接最少的后端。
    LeastConn = 1,
}

impl LbPolicy {
    /// 从 `AtomicU8` 存的值还原。未知值回落到默认。
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::LeastConn,
            _ => Self::RoundRobin,
        }
    }

    /// 从配置字符串解析，无法识别时回落到默认值并告警。
    ///
    /// 接受 `roundrobin` / `round-robin` / `rr` 与 `leastconn` / `least-conn` / `lc`。
    pub fn parse(s: &str) -> Self {
        let norm: String = s
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .collect();
        match norm.as_str() {
            "" | "roundrobin" | "rr" => Self::RoundRobin,
            "leastconn" | "lc" => Self::LeastConn,
            other => {
                tracing::warn!(
                    value = other,
                    "无法识别的负载均衡策略，回落到 roundrobin（与官方一致）"
                );
                Self::RoundRobin
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "roundrobin",
            Self::LeastConn => "leastconn",
        }
    }
}

/// 客户端在线期间持有的配额令牌；掉要自动归还。
pub struct LimitGuard(#[allow(dead_code)] pub(super) Option<crate::limits::Permit>);

/// 控制连接退出时自动清理该客户端的全部资源。
pub struct ClientGuard {
    pub(super) registry: Arc<Registry>,
    pub(super) run_id: Option<String>,
}

impl ClientGuard {
    pub fn new(registry: Arc<Registry>, run_id: String) -> Self {
        Self {
            registry,
            run_id: Some(run_id),
        }
    }

    /// 续传：会话不结束，别在 drop 时把监听器 / 端口一起带走。
    pub fn disarm(&mut self) {
        self.run_id = None;
    }

    /// 续传命中后换成新 run_id（正常退出时仍要清理新条目）。
    pub fn rekey(&mut self, run_id: String) {
        self.run_id = Some(run_id);
    }
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        let Some(run_id) = self.run_id.take() else {
            return;
        };
        self.registry.remove(&run_id);
        // **会话结束时清掉 OIDC 的 subject 绑定**。
        //
        // `forget_session` 早就写好（`security.rs` / `guard.rs` / `oidc.rs`），
        // 但**除了一处单测，全仓没有任何生产调用点** ⇒
        // `OidcVerifier::subjects` 这张 `run_id -> sub` 表
        // **每个 OIDC 会话泄漏一条，直到进程重启**。
        //
        // 泄漏的量很小（一条 map 条目），但它同时意味着：
        // 已经登出的 run_id 仍能在表里查到绑定关系 —— 而 `run_id` 是会被复用的
        // 语义符号，留着旧绑定没有任何好处。
        //
        // 放在 `Drop` 里是为了**覆盖所有退出路径**（正常断开、被踢、panic 展开），
        // 与上面 `remove` 同一个位置，不会漏。
        self.registry.security().forget_session(&run_id);
    }
}
