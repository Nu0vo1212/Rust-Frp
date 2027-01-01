use super::*;

impl ClientState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: String,
        client_id: String,
        user: String,
        req_tx: mpsc::UnboundedSender<CtrlCmd>,
        idle_timeout: Duration,
        user_conn_timeout: Duration,
        caps: NfrpCaps,
        udp_binary: bool,
        wire_version: WireVersion,
        conn_limit: Limit,
        backlog_limit: Limit,
        max_pool_count: usize,
        proxy_limit: Limit,
        peer_ip: IpAddr,
    ) -> Self {
        // 空闲工作连接池与排队用户是同一枚硬币的两面（都在等配对），
        //   所以复用 `backlog_limit` 的**上限值**（而不是再引一个配置项）。
        //   注意要取 `max()` 而不是 clone —— `Limit` 内部是共享信号量，
        //   两处共用一个信号量会把"排队"与"空闲池"互相挤占，
        //   而它们是**两种不同的资源**，各自独立计数才对。
        //
        // 再叠加官方 `maxPoolCount` —— 两个上限**取更小**；
        //   任一为 0（该侧不设限）就取另一个；都为 0 = 不限制。
        let backlog_max = backlog_limit.max();
        let idle_cap = match (backlog_max, max_pool_count) {
            (0, 0) => 0,
            (0, m) => m,
            (b, 0) => b,
            (b, m) => b.min(m),
        };
        let idle_work_limit = Limit::new(idle_cap);
        Self {
            run_id: RwLock::new(run_id),
            client_id,
            user,
            req_tx: Mutex::new(req_tx),
            pool: Mutex::new(PoolState::default()),
            proxies: Mutex::new(HashMap::new()),
            caps,
            udp_binary,
            wire_version,
            work_notify: tokio::sync::Notify::new(),
            stopped: AtomicBool::new(false),
            idle_timeout,
            user_conn_timeout,
            conn_limit,
            backlog_limit,
            idle_work_limit,
            proxy_limit,
            // 默认**允许**：未启用 RBAC 时行为必须与老版本完全一致。
            // 启用 RBAC 后由控制连接按角色覆盖。
            allow_manage: AtomicBool::new(true),
            peer_ip: Mutex::new(peer_ip),
            nlink: Mutex::new(None),
            nlink_batch: std::sync::atomic::AtomicUsize::new(0),
            last_batch_ms: AtomicU64::new(0),
            suspended: AtomicBool::new(false),
            resumed_session: AtomicBool::new(false),
            resume_epoch: AtomicU64::new(0),
            resumed_at: Mutex::new(None),
        }
    }

    /// 当前会话的 run_id（续传后会被换新）。
    pub fn run_id(&self) -> String {
        self.run_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 续传命中：把同一个 `ClientState` 挂到新的控制连接上。
    ///
    /// 只换"身份 + 通知通道 + 源 IP"三样东西；代理表、监听器、端口、
    /// 配额令牌全部原地保留 —— 这正是续传相对重连的全部价值。
    pub fn rebind_control(
        &self,
        run_id: &str,
        req_tx: mpsc::UnboundedSender<CtrlCmd>,
        peer_ip: IpAddr,
    ) {
        *self.run_id.write().unwrap_or_else(|e| e.into_inner()) = run_id.to_string();
        *self.req_tx.lock().unwrap_or_else(|e| e.into_inner()) = req_tx;
        *self.peer_ip.lock().unwrap_or_else(|e| e.into_inner()) = peer_ip;
        self.suspended.store(false, Ordering::Relaxed);
        self.resumed_session.store(true, Ordering::Relaxed);
        self.resume_epoch.fetch_add(1, Ordering::Relaxed);
        *self.resumed_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    /// 控制连接断开、进入续传等待窗口。
    pub fn set_suspended(&self, suspended: bool) {
        self.suspended.store(suspended, Ordering::Relaxed);
    }

    pub fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::Relaxed)
    }

    /// 本次控制连接是否由续传恢复（决定 `NewProxy` 能否幂等复用）。
    pub fn is_resumed_session(&self) -> bool {
        self.resumed_session.load(Ordering::Relaxed)
    }

    /// 客户端发来 `ResumeCommit` 后调用：本会话只剩普通语义。
    pub fn finish_resume(&self) {
        self.resumed_session.store(false, Ordering::Relaxed);
        *self.resumed_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// 本次续传是否已经超过宽限期（老客户端不会发 `ResumeCommit`）。
    pub fn resume_grace_expired(&self, grace: Duration) -> bool {
        self.resumed_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() >= grace)
    }

    /// 本次续传宽限期内**没有被重新注册 / 复用**的代理名。
    ///
    /// 用代次而不是"是否发过 commit"：老客户端会重发全部 `NewProxy`，
    /// 被重发的条目会刷新代次；配置里删掉的没人碰，代次停留在上一代。
    pub fn stale_proxies(&self) -> Vec<String> {
        let epoch = self.resume_epoch.load(Ordering::Relaxed);
        let mut v: Vec<String> = self
            .proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, e)| e.seen_epoch != epoch)
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }
}
