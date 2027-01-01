use super::*;

impl Registry {
    pub fn new(limits: ServerLimits) -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            ports: Mutex::new(HashMap::new()),
            vhosts: Mutex::new(None),
            visitors: Arc::new(VisitorTable::default()),
            conn_limit: Limit::new(limits.max_total_conns),
            client_limit: Limit::new(limits.max_clients),
            observ: observability::Registry::new(),
            p2p: Mutex::new(None),
            #[cfg(feature = "vnet")]
            vnet: Mutex::new(None),
            limits,
            // 默认上下文 = 不做认证/不限权限/不审计，行为与引入这套东西之前完全一致
            security: Mutex::new(Arc::new(SecurityContext::default())),
            // 默认轮询：与官方 frp 的 group 行为一致
            lb_policy: AtomicU8::new(LbPolicy::RoundRobin as u8),
            plugins: Mutex::new(Arc::new(PluginManager::default())),
            nlink: Mutex::new(Arc::new(crate::nlink::NLinkRuntime::disabled())),
            suspended: Mutex::new(HashMap::new()),
        }
    }

    /// 取当前 NLink 运行期状态（克隆 Arc，零成本）。
    pub fn nlink(&self) -> Arc<crate::nlink::NLinkRuntime> {
        self.nlink.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 整体替换 NLink 运行期状态（启动装载 / 配置热重载）。
    pub fn set_nlink(&self, rt: Arc<crate::nlink::NLinkRuntime>) {
        *self.nlink.lock().unwrap_or_else(|e| e.into_inner()) = rt;
    }

    /// 安装 / 替换 HTTP 插件集合（启动装载与配置热重载共用）。
    pub fn set_plugins(&self, plugins: Arc<PluginManager>) {
        *self.plugins.lock().unwrap_or_else(|e| e.into_inner()) = plugins;
    }

    /// 取当前 HTTP 插件集合。
    pub fn plugins(&self) -> Arc<PluginManager> {
        self.plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 取当前安全上下文（克隆 Arc，几乎零成本）。
    pub fn security(&self) -> Arc<SecurityContext> {
        self.security
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 整体替换安全上下文（启动时装载配置 / 热重载）。
    pub fn set_security(&self, ctx: Arc<SecurityContext>) {
        *self.security.lock().unwrap_or_else(|e| e.into_inner()) = ctx;
    }

    /// 审计日志句柄。
    pub fn audit(&self) -> Arc<crate::audit::AuditLog> {
        self.security().audit.clone()
    }

    /// 不限制任何资源的注册表（测试与默认配置用）。
    pub fn unlimited() -> Self {
        Self::new(ServerLimits::default())
    }

    pub fn limits(&self) -> &ServerLimits {
        &self.limits
    }

    pub fn metrics(&self) -> Arc<Metrics> {
        self.observ.metrics()
    }

    /// 挂上 xtcp 牵线中心（只有配置了 `p2p_port` 时才调）。
    pub fn attach_p2p(&self, hub: Arc<P2PHub>) {
        *self.p2p.lock().unwrap_or_else(|e| e.into_inner()) = Some(hub);
    }

    /// 取牵线中心；None 表示未启用 P2P。
    pub fn p2p(&self) -> Option<Arc<P2PHub>> {
        self.p2p.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 挂上 VirtualNet 转发中枢（只有配置了 `vnet_port` 时才调）。
    #[cfg(feature = "vnet")]
    pub fn attach_vnet(&self, hub: Arc<crate::vnet::VnetHub>) {
        *self.vnet.lock().unwrap_or_else(|e| e.into_inner()) = Some(hub);
    }

    /// 取 VirtualNet 中枢；None 表示未启用虚拟网络。
    #[cfg(feature = "vnet")]
    pub fn vnet(&self) -> Option<Arc<crate::vnet::VnetHub>> {
        self.vnet.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 面板/API 用的布尔视图：`vnet` feature 关掉时恒为 false。
    /// 调用方（api_v2）不该关心 feature 是否存在。
    #[cfg(feature = "vnet")]
    pub fn vnet_enabled(&self) -> bool {
        self.vnet().is_some()
    }

    /// 同 [`Self::vnet_enabled`]，未编译 vnet 时的恒定实现。
    #[cfg(not(feature = "vnet"))]
    pub fn vnet_enabled(&self) -> bool {
        false
    }

    pub fn attach_vhosts(&self, table: Arc<VhostTable>) {
        *self.vhosts.lock().unwrap_or_else(|e| e.into_inner()) = Some(table);
    }

    pub fn vhosts(&self) -> Option<Arc<VhostTable>> {
        self.vhosts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 尝试登记一个客户端；超出 `max_clients` 时返回 `None`。
    /// 尝试占用一个全局转发连接槽（审计 H10：`max_total_conns` 覆盖 vhost 数据面）。
    ///
    /// 返回 `Option<LimitGuard>`，配额耗尽时返回 `None`；守卫随连接任务生命周期持有，
    /// 连接结束自动归还。
    pub fn try_acquire_global_conn(&self) -> Option<crate::limits::Permit> {
        self.conn_limit.try_acquire()
    }

    pub fn insert(&self, client: Arc<ClientState>) -> Option<LimitGuard> {
        let permit = self.client_limit.try_acquire()?;
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(client.run_id(), client);
        self.metrics().clients_total.inc();
        self.metrics().clients_active.inc();
        Some(LimitGuard(Some(permit)))
    }

    pub fn get(&self, run_id: &str) -> Option<Arc<ClientState>> {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(run_id)
            .cloned()
    }

    /// 按 `run_id` 取一个在线客户端（面板管理操作用）。
    pub fn client(&self, run_id: &str) -> Option<Arc<ClientState>> {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(run_id)
            .cloned()
    }

    pub fn remove(&self, run_id: &str) -> Option<Arc<ClientState>> {
        let c = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(run_id);
        if let Some(c) = &c {
            self.metrics().clients_active.dec();
            self.cleanup_client(c);
        }
        c
    }

    /// 回收一个客户端的全部外部资源（代理 / 域名 / visitor / 端口）。
    ///
    /// **不**负责从 `clients` 表里摘除，也**不**动 `clients_active`：
    /// 这两件事由调用方按语义处理 —— 正常下线要在摘表后减一次；
    /// 续传过期回收时它早就不在表里了，不能再减。
    fn cleanup_client(&self, c: &Arc<ClientState>) {
        // 这个客户端被回收时还挂着几个代理，`proxies_active` 就得减几个。
        //
        // 客户端**主动**关代理走的是 `CloseProxy`，那条路径自己已经减过了；
        // 但被 kill / 断网时它根本发不出这条消息，只有这里能兜底 ——
        // 否则面板上的"生效代理"只增不减，跑几天全是水分。
        // 必须趁 `stop()` 清空名册**之前**取数，之后再取永远是 0。
        let outstanding = c.proxy_names().len() as i64;
        c.stop();
        if outstanding > 0 {
            self.metrics().proxies_active.add(-outstanding);
        }
        // 客户端的 http/https 域名要一并回收，否则域名会一直被占着
        if let Some(t) = self.vhosts() {
            t.unregister_client(c);
        }
        // stcp / xtcp 的代理名同理
        self.visitors.unregister_client(c);
        // 它占的公网端口（含 group 成员身份）也要收回
        self.release_ports_of(c);
    }

    /// 控制连接断开、进入续传等待：从在线表摘掉，但**保留全部资源**。
    ///
    /// 返回的 `Arc<ClientState>` 由调用方放进 [`Self::suspend`]；
    /// 监听器仍然持有同一份 Arc，所以公网端口在续传窗口内继续可连接。
    pub fn detach(&self, run_id: &str) -> Option<Arc<ClientState>> {
        let c = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(run_id)?;
        self.metrics().clients_active.dec();
        Some(c)
    }

    /// 把暂停的会话放进等待表。
    ///
    /// 同名 key 已经挂着**另一个** `ClientState` 时拒绝覆盖：否则后登录的
    /// 一条（可能只是复用了同一个 session id 的新会话）会把真正的暂停会话
    /// 顶掉，合法客户端再回来时拿到的是空壳。冲突时新条目就地回收。
    /// 返回 `true` 表示已登记。
    pub fn suspend(&self, id: ConnectionId, entry: SuspendedSession) -> bool {
        self.sweep_suspended();
        let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = g.get(&id) {
            if !Arc::ptr_eq(&old.client, &entry.client) {
                drop(g);
                warn!(
                    session = %id,
                    "同一 session id 已有暂停会话，拒绝覆盖（后到的会话按普通断开回收）"
                );
                self.reclaim_suspended(entry);
                return false;
            }
        }
        g.insert(id, entry);
        true
    }

    /// 取一个仍有效的暂停会话（一次性：续传成功后从表里移除）。
    ///
    /// **先校验身份再摘除**：只认 connection id 的话，任何拿到（或猜到）
    /// 该 id 的登录都能把别人的暂停会话取走并 `reclaim` —— 一条合法的
    /// 重连就会被降级成"新会话"，监听器 / 端口全被回收。身份不匹配时
    /// 原样留在表里，等真正的客户端回来。
    ///
    /// 过期条目会在这里就地回收，不会把端口留给下一位续传者。
    pub fn take_suspended_if(
        &self,
        id: ConnectionId,
        user: &str,
        client_id: &str,
    ) -> Option<SuspendedSession> {
        let now = Instant::now();
        let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.get(&id)?;
        if e.expires_at <= now {
            let expired = g.remove(&id)?;
            drop(g);
            self.reclaim_suspended(expired);
            return None;
        }
        if e.user != user || e.client_id != client_id {
            return None;
        }
        g.remove(&id)
    }

    /// 清掉过期会话并回收其端口 / 监听器，返回清理数量。
    pub fn sweep_suspended(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<SuspendedSession> = {
            let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<ConnectionId> = g
                .iter()
                .filter(|(_, v)| v.expires_at <= now)
                .map(|(k, _)| *k)
                .collect();
            ids.into_iter().filter_map(|k| g.remove(&k)).collect()
        };
        let n = expired.len();
        for e in expired {
            self.reclaim_suspended(e);
        }
        n
    }

    /// 续传过期 / 被拒绝时回收资源。
    pub fn reclaim_suspended(&self, entry: SuspendedSession) {
        let SuspendedSession { client, slot, .. } = entry;
        self.cleanup_client(&client);
        drop(slot);
    }

    /// 续传命中：把同一个 `ClientState` 重新挂回在线表（新 run_id）。
    ///
    /// 名额沿用暂停时保留的 [`LimitGuard`]，不重新申请 —— 否则
    /// `max_clients` 会在续传瞬间被自己占两次。
    pub fn reattach(&self, client: Arc<ClientState>) {
        let run_id = client.run_id();
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(run_id, client);
        self.metrics().clients_total.inc();
        self.metrics().clients_active.inc();
    }

    pub fn client_count(&self) -> usize {
        self.clients.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 占用端口（或加入某个 group 共享它）。
    ///
    /// 规则与官方 frps 一致：
    /// - 端口没人用 -> 占用成功，并记下 group 名（返回 [`PortClaim::Fresh`]）；
    /// - group 名相同**且 group_key 相同** -> 视为同一组，追加一个后端（返回 [`PortClaim::Joined`]）；
    /// - group 名不同（或已有的是独占端口）-> 冲突；
    /// - group 名相同但 group_key 不同 -> 认证失败（对应官方 `ErrGroupAuthFailed`）。
    ///
    /// `group_key` 是**认证凭据**而非标签：只比对组名会让任何知道组名的客户端
    /// 混入他人的负载均衡组、分走该端口的流量份额（跨租户流量劫持）。
    /// 官方的 `TCPGroup.Listen` 在加入分支上做同样的校验。
    ///
    /// 返回值决定调用方要不要 bind 监听器 —— 见 [`PortClaim`]。
    pub fn reserve_port(
        &self,
        port: u16,
        group: &str,
        group_key: &str,
        proxy_name: &str,
        client: Arc<ClientState>,
    ) -> Result<PortClaim, String> {
        let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        match g.entry(port) {
            Entry::Vacant(v) => {
                v.insert(PortGroup::new(group, group_key, client, proxy_name));
                Ok(PortClaim::Fresh)
            }
            Entry::Occupied(mut o) => {
                let pg = o.get_mut();
                // 只有"两边都是非空且同名的组"才能共享端口。
                // 空 group 表示这个代理**不参与**分组，语义上就是独占 ——
                // 早先这里只比 `pg.name != group`，于是两个都没配 group 的代理
                // 反而被当成同组，端口冲突检测直接失效。
                //
                // **错误文案统一，不再区分原因**。
                //
                // 原先这里有**四种**可区分的文案，对未认证 / 低权限的调用方构成
                // 一个**枚举预言机**：
                //
                // | 返回的文案 | 泄露的信息 |
                // |---|---|
                // | "已被占用（另一个代理正在独占使用它）" | 该端口有人独占 |
                // | "已被组 [X] 占用，未指定 group 的代理不能共享它" | **组名 X** |
                // | "已被组 [X] 占用，与组 [Y] 不同" | **组名 X** |
                // | "组 [Y] 的 group_key 校验失败" | 组名存在且**组名猜对了** |
                //
                // ⇒ 攻击者逐个猜组名：只有"组名猜对"才会拿到第 4 条，
                //   于是**组名可枚举** —— 而组名正是官方 group 负载均衡的
                //   唯一共享凭据名。
                //
                // 与下面 `constant_time_eq` 的意图自相矛盾：那行注释写着
                //   "用常量时间比较，避免按字节泄露密钥前缀" —— 定长比较挡住了
                //   逐字节试探，**却用错误文案把整个组名送了出去**。
                //   又是一次"防线写对了、但同一件事的另一半没铺满"。
                //
                // 修法：所有失败原因共用**一条**文案（只承认"端口被占用"，
                //   既不说是谁占的、也不说组名对不对）。
                //   真正需要区分原因的只有服务端日志 —— 那走 `debug!`，不外泄。
                let reason = if pg.name.is_empty() {
                    "被另一个代理独占"
                } else if group.is_empty() {
                    "未指定 group 的代理不能共享"
                } else if pg.owner_user != client.user {
                    // **跨租户一律拒绝**。
                    //
                    // 原先这里没有这一条：判定只看 (组名, group_key)，
                    // 于是"知道组名"就能把工作连接挂到别人的公网端口上，
                    // 用户流量按轮询分给攻击者 —— 实测 6/12 条被劫持，
                    // 攻击者的内网服务收到了用户的请求（凭证收割 + 响应伪造）。
                    //
                    // 放在 `name != group` **之前**：这是更根本的理由
                    // （"这不是你的组"比"组名不同"更准确），
                    // 且与其它分支共用同一条对外文案，不新增可区分信息。
                    "跨租户不能共享端口"
                } else if pg.name != group {
                    "与占用方的 group 不同"
                } else if !nfrp_common::frp::msg::constant_time_eq(&pg.key, group_key) {
                    // 组名对得上但密钥不对 —— 与官方 ErrGroupAuthFailed 同义。
                    // 用常量时间比较，避免按字节泄露密钥前缀。
                    "group_key 校验失败"
                } else {
                    debug!(port, group = %group, "端口共享成功（同组、同租户且密钥正确）");
                    pg.push(client, proxy_name);
                    return Ok(PortClaim::Joined);
                };
                // 细节只进服务端日志（运维排查"为什么端口共享不上"需要它），
                // 回给调用方的文案**不含任何组名 / 占用者信息**。
                debug!(
                    port,
                    requested_group = %group,
                    reason,
                    "端口占用判定失败（细节仅服务端可见）"
                );
                Err(format!(
                    "端口 {port} 已被占用（可能与 group / group_key 配置有关，\
                     详情见服务端日志）"
                ))
            }
        }
    }

    /// 把某个端口的监听器交给注册表托管。
    ///
    /// 调用方（`register_tcp` / `register_udp`）在 `PortClaim::Fresh` 的路径上
    /// bind 成功后调它。之后监听器的存活就只跟"端口还有没有后端"有关，
    /// 与创建它的那个客户端是否掉线无关。
    pub fn attach_listener(&self, port: u16, handle: tokio::task::AbortHandle) {
        if let Some(pg) = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&port)
        {
            pg.handle = Some(handle);
        }
    }

    /// 归还端口；同组还有其他后端时只是把自己摘掉。
    ///
    /// `proxy_name` 是**配置里的原始名**（本地表用的那个），用于在组里精确定位
    /// 要摘掉的那一个成员 —— 同一客户端可能在这个端口上注册了多个组的成员。
    pub fn release_port(&self, port: u16, client: &Arc<ClientState>, proxy_name: &str) {
        let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        let mut empty = false;
        if let Some(pg) = g.get_mut(&port) {
            pg.remove(client, proxy_name);
            empty = pg.is_empty();
        }
        // 最后一个后端走了，端口和它的监听器一起收回
        if empty {
            if let Some(pg) = g.remove(&port) {
                pg.abort_listener();
            }
        }
    }

    /// 客户端掉线时把它占的所有端口一次性收回（不用记住它注册过哪些端口）。
    pub fn release_ports_of(&self, client: &Arc<ClientState>) {
        let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        let mut dead: Vec<u16> = Vec::new();
        for (port, pg) in g.iter_mut() {
            pg.remove_all_of(client);
            if pg.is_empty() {
                dead.push(*port);
            }
        }
        for port in dead {
            if let Some(pg) = g.remove(&port) {
                pg.abort_listener();
            }
        }
    }

    /// 选一个后端（按当前负载均衡策略）。
    ///
    /// 只有一个成员时就是"取它自己"。
    ///
    /// 策略见 [`LbPolicy`]：默认轮询（与官方一致），可切到最少连接。
    ///
    /// 返回的 [`Backend`] 里带着一份 [`LoadGuard`]：`pick` 的调用方必须把它
    /// 存进 `PendingUser::load`，本次转发结束时才会自动减回去。
    pub fn pick(&self, port: u16) -> Option<Backend> {
        let policy = self.lb_policy();
        let g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&port)?.pick(policy)
    }

    /// 当前负载均衡策略。
    pub fn lb_policy(&self) -> LbPolicy {
        LbPolicy::from_u8(self.lb_policy.load(Ordering::Relaxed))
    }

    /// 设置负载均衡策略（启动时装载配置 / 热重载）。
    pub fn set_lb_policy(&self, p: LbPolicy) {
        self.lb_policy.store(p as u8, Ordering::Relaxed);
    }

    /// 取一个后端并**立刻记一条在途连接**。
    ///
    /// 与 [`Registry::pick`] 的差别就是这一步记账：监听器拿到后端之后
    /// 总归要建 PendingUser，不如在这里一次做完，免得漏。
    pub fn pick_and_hold(&self, port: u16) -> Option<(Backend, LoadGuard)> {
        let b = self.pick(port)?;
        let g = b.hold();
        Some((b, g))
    }

    /// 某个端口背后各后端的在途连接数（面板展示 + 调度自测用）。
    pub fn backend_loads(&self, port: u16) -> Vec<(String, usize)> {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&port)
            .map(|pg| {
                pg.members
                    .iter()
                    .map(|b| (b.proxy_name.clone(), b.inflight()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 某个端口背后有几个后端（面板展示用）。
    pub fn backend_count(&self, port: u16) -> usize {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&port)
            .map(|pg| pg.len())
            .unwrap_or(0)
    }

    /// 全部在线客户端的快照（面板 / API 展示用）。
    pub fn clients(&self) -> Vec<ClientInfo> {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|c| ClientInfo {
                run_id: c.run_id(),
                client_id: c.client_id.clone(),
                user: c.user.clone(),
                proxies: c.proxy_names(),
                backlog: c.backlog(),
                idle_work_conns: c.idle_work_conns(),
                managed: c.caps().server_cmd,
            })
            .collect()
    }

    /// 按客户端 `run_id` 直接取出组里某个后端（**仅测试用**）。
    ///
    /// 生产路径永远走 [`Registry::pick`]；测试要"人为把某个后端的在途数压高"，
    /// 而 `pick` 只会挑最闲的那个，拿不到指定的成员，只能开这个口子。
    #[cfg(test)]
    pub(crate) fn backend_of(&self, port: u16, run_id: &str) -> Option<Backend> {
        self.ports
            .lock()
            .unwrap()
            .get(&port)?
            .members
            .iter()
            .find(|b| b.client.run_id() == run_id)
            .cloned()
    }

    /// 当前占用的公网端口列表（dashboard 展示用）。
    pub fn reserved_ports(&self) -> Vec<u16> {
        let mut v: Vec<u16> = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        v.sort_unstable();
        v
    }
}
