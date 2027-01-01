use super::*;

/// 每个客户端的待发队列长度。
///
/// 满了就**丢包**而不是阻塞发送方：一个卡住的下游客户端不能拖垮整台交换机
/// （其余客户端仍然要能互通）。IP 网络本来就是"尽力而为"，丢包由上层重传。
pub(crate) const PEER_QUEUE: usize = 1024;

/// 注册行上限（一行 JSON）。防止对端发一根无限长的"行"把内存吃光。
pub(crate) const MAX_REGISTER_LINE: usize = 8 * 1024;

/// 注册握手的整体超时。
pub(crate) const REGISTER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

// ---------------------------------------------------------------------------
// 转发中枢
// ---------------------------------------------------------------------------

/// **VirtualNet 的会话键**。
///
/// # 为什么不能直接用 `String`
///
/// VNet 里同时存在两种"客户端标识"：
///
/// | 概念 | 取值 | 用途 |
/// |---|---|---|
/// | **显示名** `reg.client` | 客户端**自报**，可重复（两个客户端都能叫 `laptop`） | 日志 / 审计 |
/// | **会话键** `SessionKey` | `"{client}-{run_id}"`，服务端生成，**全局唯一** | 路由 / 地址池 / 收发信箱 |
///
/// 两者都是字符串。C-1 的成因正是**建立时用会话键、转发时传了显示名** ——
/// 因为都是 `String`，编译器一点都拦不住，而运行期表现为
/// "每个包都被判成冒充并丢弃"（`dropped_spoofed` 对合法包也自增）。
///
/// ⇒ 用一个**独立类型**把两者在类型层面分开：`route()` 只接受
/// [`SessionKey`]，想把 `reg.client` 传进去会**直接编译失败**。
/// 这正是本项目方法论里说的"让漏掉变得不可能"。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey(String);

impl SessionKey {
    /// 由显示名生成一个**新的**会话键（服务端生成，不与显示名相等）。
    pub fn new_for(display_name: &str) -> Self {
        Self(format!(
            "{display_name}-{}",
            nfrp_common::util::new_run_id()
        ))
    }

    /// 仅供测试与内部查找使用：由已知字符串构造。
    pub fn from_raw(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// 一台虚拟交换机 + 地址池 + 网关。
pub struct VnetHub {
    pub(crate) inner: Mutex<HubInner>,
}

pub(crate) struct HubInner {
    /// 虚拟网络名（同名互通，异名隔离）。
    pub(crate) network: String,
    pub(crate) subnet: Subnet,
    pub(crate) gateway: Ipv4Addr,
    pub(crate) mtu: u32,
    /// 地址池：客户端登录时申请、断线时归还。
    pub(crate) pool: IpPool,
    /// 路由表：目的 IP → 客户端 id。
    pub(crate) routes: Switch,
    /// 客户端 id → 该连接的发送端。
    ///
    /// 与 `routes` 分开存：`routes` 面向"目的 IP 是什么"，这里面向"id 是谁"。
    /// 注销时要**两边一起清**，只清一边会出现"路由指向一个没人收的信箱"，
    /// 包被悄悄丢掉，比直接报错更难查。
    pub(crate) sinks: HashMap<String, mpsc::Sender<Vec<u8>>>,
    /// 客户端 id → 当前登记的代次。
    ///
    /// `JoinGuard` 只能回收**自己那一次**登记：旧连接如果在同一 id 被新连接
    /// 接手后才 Drop，不能把新连接的路由/租约删掉。官方 v0.71.1 修的正是
    /// 这种"stale cleanup 删 replacement route"的黑洞。
    pub(crate) owners: HashMap<String, u64>,
    pub(crate) next_generation: u64,
    /// 统计：目的地址查不到人的包。
    pub(crate) dropped_unroutable: u64,
    /// 统计：下游队列满了被丢掉的包。
    pub(crate) dropped_full: u64,
    /// 统计：**源地址不属于发送者**而被丢弃的包。
    ///
    /// 这个指标是有人在冒充别人的**唯一可观测信号** —— VNet 本就没有 ACL，
    /// 源地址就是身份；它非零就意味着网络里有人在伪造源地址。
    pub(crate) dropped_spoofed: u64,
}

/// 面板展示用的快照。
#[derive(Debug, Clone, serde::Serialize)]
pub struct VnetStats {
    pub network: String,
    pub subnet: String,
    pub gateway: String,
    pub mtu: u32,
    /// 已加入的客户端数。
    pub peers: usize,
    /// 地址池里已分配的地址数。
    pub leased: usize,
    pub dropped_unroutable: u64,
    pub dropped_full: u64,
    /// 源地址伪造而被丢弃的包数。非零 = 有人在冒充别人。
    pub dropped_spoofed: u64,
}

/// 加入成功后返回给客户端的参数。
#[derive(Debug, Clone)]
pub struct Joined {
    pub ip: Ipv4Addr,
    pub subnet: Subnet,
    pub gateway: Ipv4Addr,
    pub mtu: u32,
    /// 本次登记的代次；`JoinGuard` 用它避免旧连接清掉新连接。
    pub(crate) generation: u64,
}

impl VnetHub {
    /// 从服务端配置构造。**配置写错就在启动时报错**，而不是等第一个客户端连上来。
    pub fn from_config(cfg: &ServerConfig) -> Result<Self> {
        let subnet_s = cfg.vnet.subnet.trim();
        if subnet_s.is_empty() {
            anyhow::bail!(
                "启用了 vnet_port 就必须配 [vnet] subnet（形如 subnet = \"100.64.0.0/24\"）——\
                 地址池没法凭空猜"
            );
        }
        let subnet = Subnet::parse(subnet_s)?;
        if subnet.size() < 4 {
            anyhow::bail!("[vnet] subnet 太小（{subnet_s}），至少要能放下网关和几个客户端");
        }
        let gateway = if cfg.vnet.gateway.trim().is_empty() {
            // 网关默认取网段里第一个可用地址
            subnet
                .nth(1)
                .ok_or_else(|| anyhow::anyhow!("网段 {subnet_s} 里取不出网关地址"))?
        } else {
            let bare = cfg.vnet.gateway.split('/').next().unwrap_or("").trim();
            let gw: Ipv4Addr = bare
                .parse()
                .with_context(|| format!("[vnet] gateway 非法：{}", cfg.vnet.gateway))?;
            if !subnet.contains(gw) {
                anyhow::bail!("[vnet] gateway {gw} 不在网段 {subnet_s} 里");
            }
            gw
        };

        info!(
            network = %cfg.vnet.network,
            subnet = %subnet_s,
            %gateway,
            mtu = cfg.vnet.mtu,
            "VirtualNet 已启用"
        );

        Ok(Self {
            inner: Mutex::new(HubInner {
                network: cfg.vnet.network.clone(),
                subnet,
                gateway,
                mtu: cfg.vnet.mtu,
                pool: IpPool::new(subnet),
                routes: Switch::new(),
                sinks: HashMap::new(),
                owners: HashMap::new(),
                next_generation: 0,
                dropped_unroutable: 0,
                dropped_full: 0,
                dropped_spoofed: 0,
            }),
        })
    }

    /// 客户端加入。`want` 为 `None` 表示由服务端分配。
    ///
    /// `client` 参数是 [`SessionKey`] 而不是 `&str` ——
    ///   加入、路由、离开三处**必须用同一个键**，用类型把它锁住。
    pub fn join(
        &self,
        client: &SessionKey,
        want: Option<Ipv4Addr>,
        sink: mpsc::Sender<Vec<u8>>,
    ) -> Result<Joined> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let client = client.as_str();

        // 同一个 client_id 重连（上一次的连接可能还没死透）：先把旧的清掉。
        // 不清的话 `routes` 里会留着指向旧连接的条目，包全打进黑洞。
        if g.sinks.contains_key(client) {
            debug!(%client, "同一个客户端重复加入，先清掉旧登记");
            Self::leave_locked(&mut g, client);
        }

        let ip = match want {
            Some(w) => {
                if !g.subnet.contains(w) {
                    anyhow::bail!("请求的地址 {w} 不在虚拟网段 {} 内", g.subnet);
                }
                if w == g.gateway {
                    anyhow::bail!("{w} 是网关地址，不能分配给客户端");
                }
                if !g.pool.claim(client, w) {
                    anyhow::bail!("地址 {w} 已被占用");
                }
                w
            }
            None => g
                .pool
                .acquire(client)
                .ok_or_else(|| anyhow::anyhow!("虚拟网段 {} 的地址已用完", g.subnet))?,
        };

        let net = g.network.clone();
        if let Some(old) = g.routes.register(&net, ip, client) {
            if old != client {
                warn!(%ip, old = %old, new = %client, "两个客户端抢同一个虚拟 IP，旧路由被顶掉");
            }
        }
        g.sinks.insert(client.to_string(), sink);
        let generation = g.next_generation.wrapping_add(1);
        g.next_generation = generation;
        g.owners.insert(client.to_string(), generation);

        Ok(Joined {
            ip,
            subnet: g.subnet,
            gateway: g.gateway,
            mtu: g.mtu,
            generation,
        })
    }

    /// 客户端离开：路由与地址**一起**回收。
    ///
    /// 这是无条件清理，主要给测试和显式管理用。连接生命周期请用
    /// [`JoinGuard`]：它只会清理**自己那一代**登记。
    pub fn leave(&self, client: &SessionKey) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::leave_locked(&mut g, client.as_str());
    }

    /// 只有当前登记仍然是 `generation` 时才清理。
    ///
    /// 旧连接的 `JoinGuard` 可能在新连接完成登记之后才 Drop；如果按 id
    /// 无条件删，就会把新连接的路由、租约和 sink 一起删掉。官方 frp
    /// v0.71.1 的 VNet 修复就是要求"清理必须属于当前 owner"。
    pub(crate) fn leave_if_current(&self, client: &SessionKey, generation: u64) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.owners.get(client.as_str()).copied() != Some(generation) {
            debug!(%client, generation, "旧 VNet 会话的清理晚到，跳过（当前登记已属于新连接）");
            return;
        }
        Self::leave_locked(&mut g, client.as_str());
    }

    pub(crate) fn leave_locked(g: &mut HubInner, client: &str) {
        g.routes.unregister(&g.network, client);
        g.pool.release(client);
        g.sinks.remove(client);
        g.owners.remove(client);
    }

    /// 处理一个从 `from` 客户端收到的 IP 报文：按目的地址转发。
    ///
    /// 返回 `true` 表示包被投出去了（发给了别人或由网关应答），
    /// `false` 表示丢弃（查不到人 / 解析失败）。
    ///
    /// **必须校验源地址**。
    ///
    /// 原先本函数**只读 `h.dst`，从不读 `h.src`**（全文件 `src` 只出现在
    /// 一处测试断言里）。注册层抢地址是拦住的，但转发层不校验 ⇒
    /// 成员 A 可以发出 `src = 其他成员` 甚至 `src = 网关` 的包，而 B 照收。
    ///
    /// 影响：VNet 里**没有任何可信的源身份** —— 可以冒充别人发起连接，
    /// 也可以让受害者以为流量来自网关。VNet 本来就没有 ACL，
    /// 源地址就是唯一的"身份"，不校验等于身份可以自由伪造。
    ///
    /// 实弹：`tmp/f4_vnet_spoof.py`（对照组：注册层抢地址是拦住的）。
    ///
    /// 参数改成 [`SessionKey`]，
    /// **从类型上杜绝**"把显示名传进来"。
    ///
    /// # 为什么需要类型而不只是改对实参
    ///
    /// C-1 的成因是：身份建立用 `session_key`（`"{client}-{run_id}"`），
    /// 而转发时传了 `reg.client`（**显示名**）。
    /// 两者都是 `String`，**传错了编译器不会拦** —— 实测每一个包都被判成
    /// "冒充"并丢弃（连客户端自己的地址都判冒充），
    /// 且 `dropped_spoofed` 这个"有人在冒充"的唯一信号被彻底污染。
    ///
    /// 本项目连续多轮的模式是"**防线写对了，但没铺满**"，
    /// 治本方向一直是"把同一判定收敛成唯一来源，并让漏掉变得**不可能**
    /// （类型层面的约束，而不是靠调用方记得）"。
    /// 这里就照这个思路做：**显示名与会话键是两种不同的类型**，
    /// 想把 `reg.client` 传进来会直接编译失败。
    ///
    /// 成员 A 可以发出 `src = 其他成员` 甚至 `src = 网关` 的包，而 B 照收。
    ///
    /// 影响：VNet 里**没有任何可信的源身份** —— 可以冒充别人发起连接，
    /// 也可以让受害者以为流量来自网关。VNet 本来就没有 ACL，
    /// 源地址就是唯一的"身份"，不校验等于身份可以自由伪造。
    ///
    /// 实弹：`tmp/f4_vnet_spoof.py`（对照组：注册层抢地址是拦住的）。
    pub(crate) fn route(&self, from: &SessionKey, pkt: &[u8]) -> bool {
        let from = from.as_str();
        let Some(h) = vnet::parse_ipv4(pkt) else {
            // IPv6 或畸形包。**静默丢弃**而不是回 ICMP unreachable：
            // 我们不是路由器，装作会发 ICMP 只会让人以为链路有问题。
            return false;
        };
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // ⓪ 源地址校验（F4）：`h.src` 必须是 `from` **自己**的地址之一。
        //
        // 为什么是"属于自己"而不是"等于某个固定值"：一个客户端可以注册
        // 多个 IP（`Switch::register` 按 ip → client 存，`ips_of` 返回
        // 一个人的全部地址），多网卡场景下源地址可以是其中任意一个。
        //
        // 不需要给网关开例外：网关自己回的 ICMP 回复走 `deliver`，
        // 不经过这条路径。
        if !g.routes.ips_of(&g.network, from).contains(&h.src) {
            g.dropped_spoofed += 1;
            debug!(
                from = %from,
                src = %h.src,
                "虚拟网络源地址不属于发送者，丢弃（防冒充）"
            );
            return false;
        }

        // ① 网关自己（服务端）：只应答 ICMP echo，TCP/UDP 丢弃
        if h.dst == g.gateway {
            match vnet::icmp_echo_reply(pkt) {
                Some(reply) => {
                    drop(g);
                    return self.deliver(from, &reply);
                }
                None => return false,
            }
        }

        // ② 广播（255.255.255.255 或本网段广播地址）→ 泛洪给同网段的其他人
        if h.dst == Ipv4Addr::BROADCAST || h.dst == g.subnet.broadcast() {
            let targets: Vec<String> = g
                .sinks
                .keys()
                .filter(|k| k.as_str() != from)
                .cloned()
                .collect();
            let mut any = false;
            for t in targets {
                if let Some(tx) = g.sinks.get(&t) {
                    match tx.try_send(pkt.to_vec()) {
                        Ok(()) => any = true,
                        Err(_) => g.dropped_full += 1,
                    }
                }
            }
            return any;
        }

        // ③ 单播：查路由表
        let Some(owner) = g.routes.lookup(&g.network, h.dst) else {
            g.dropped_unroutable += 1;
            debug!(dst = %h.dst, "虚拟网络里没有这个地址，丢弃");
            return false;
        };
        let owner = owner.to_string();
        let Some(tx) = g.sinks.get(&owner) else {
            // 路由表有、但信箱没了 —— 说明注销时清漏了一边。这条日志是那种
            // "出现即代表有 bug"的日志，值得留着。
            g.dropped_unroutable += 1;
            warn!(dst = %h.dst, owner = %owner, "路由指向的客户端已不在线");
            return false;
        };
        match tx.try_send(pkt.to_vec()) {
            Ok(()) => true,
            Err(_) => {
                // 队列满：丢最合理（IP 网络本来就是尽力而为），不能阻塞发送方
                g.dropped_full += 1;
                false
            }
        }
    }

    /// 往某个客户端投一个包（网关应答走这条路）。
    pub(crate) fn deliver(&self, to: &str, pkt: &[u8]) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match g.sinks.get(to) {
            Some(tx) => match tx.try_send(pkt.to_vec()) {
                Ok(()) => true,
                Err(_) => {
                    g.dropped_full += 1;
                    false
                }
            },
            None => false,
        }
    }

    pub fn stats(&self) -> Option<VnetStats> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Some(VnetStats {
            network: g.network.clone(),
            subnet: g.subnet.to_string(),
            gateway: g.gateway.to_string(),
            mtu: g.mtu,
            peers: g.sinks.len(),
            leased: g.pool.leased_count(),
            dropped_unroutable: g.dropped_unroutable,
            dropped_full: g.dropped_full,
            dropped_spoofed: g.dropped_spoofed,
        })
    }

    /// 某个客户端分到的地址（测试与面板用）。
    pub fn address_of(&self, client: &str) -> Option<Ipv4Addr> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.routes.ips_of(&g.network, client).into_iter().next()
    }
}

impl std::fmt::Debug for VnetHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VnetHub{:?}", self.stats())
    }
}

// ---------------------------------------------------------------------------
// 监听循环
// ---------------------------------------------------------------------------
