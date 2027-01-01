use super::*;

impl ClientState {
    /// 通知控制连接："我需要一条工作连接"。
    pub fn request_work_conn(&self) {
        if self.is_suspended() {
            return;
        }
        let _ = self
            .req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(CtrlCmd::RequestWork);
    }

    /// 登录后按协商结果设置批量条数（0 = 关闭）。
    pub fn set_nlink_batch(&self, n: usize) {
        self.nlink_batch
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// 这次"要工作连接"能不能合并成一次批量请求。
    ///
    /// 三条同时成立才批量：
    ///
    /// 1. 会话协商了 `batch-work-conn`（`nlink_batch >= 2`）；
    /// 2. **当前等待工作连接的用户不止一个** —— 只有一条用户连接时，
    ///    多要的连接纯属浪费（它们会占着空闲池直到超时）；
    /// 3. 距上次批量已过 250ms —— 一波突发里的 N 个用户只会触发一次批量，
    ///    否则每个用户都发一条 `BatchReq`，比逐条要还浪费。
    ///
    /// 返回要的条数。`None` 表示"按老办法发一条 `ReqWorkConn`"。
    pub fn take_batch_request(&self) -> Option<u32> {
        let cap = self.nlink_batch.load(std::sync::atomic::Ordering::Relaxed);
        if cap < 2 {
            return None;
        }
        let backlog = self.backlog();
        if backlog < 2 {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let last = self
            .last_batch_ms
            .swap(now, std::sync::atomic::Ordering::Relaxed);
        if now.saturating_sub(last) < 250 {
            return None;
        }
        Some((cap as u32).min(backlog as u32).clamp(2, 256))
    }

    /// 控制连接命令通道的发送端（面板下发管理命令时要用它带上 oneshot 回执）。
    pub fn req_tx(&self) -> mpsc::UnboundedSender<CtrlCmd> {
        self.req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 让控制连接把这条消息原样发给客户端（xtcp 打洞协调用）。
    pub fn forward_to_client(&self, msg: FrpMessage) {
        if self.is_suspended() {
            return;
        }
        let _ = self
            .req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(CtrlCmd::Send(Box::new(msg)));
    }

    /// 主动取一条工作连接：池里没有就向客户端要，并等待 `user_conn_timeout`
    /// （对应官方 `userConnTimeout`，默认 10 秒）。
    ///
    /// UDP 代理和 HTTP 代理都不是"用户连进来才要连接"，必须自己发起。
    /// 访问方（vhost / visitor / UDP）一律走这个入口 —— 超时预算由服务端
    /// 配置决定，而不是各处硬编码。
    pub async fn acquire_work_conn(self: &Arc<Self>) -> Option<WorkItem> {
        self.acquire_work_conn_within(self.user_conn_timeout).await
    }

    /// 同 [`Self::acquire_work_conn`]，但**显式指定**等待时长（测试 / 特殊路径用）。
    pub async fn acquire_work_conn_within(self: &Arc<Self>, wait: Duration) -> Option<WorkItem> {
        // 控制连接断了、正在等续传：立刻失败。监听器还开着，但此刻
        // 没有任何客户端能接这条连接，排队只会白占 `userConnTimeout`。
        if self.is_suspended() || self.is_stopped() {
            return None;
        }
        if let Some(w) = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .work
            .pop_front()
        {
            return Some(w);
        }
        let deadline = Instant::now() + wait;
        loop {
            if self.is_stopped() {
                return None;
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            self.request_work_conn();
            if tokio::time::timeout(remaining, self.work_notify.notified())
                .await
                .is_err()
            {
                return None;
            }
            if let Some(w) = self
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .work
                .pop_front()
            {
                return Some(w);
            }
        }
    }

    /// 用户连接进来：有空闲工作连接就立即配对，否则入队并请求新工作连接。
    ///
    /// 队列达到上限时返回 [`Submit::Full`]，由调用方给访客回一个失败，
    /// 而不是让它无限排队（那是另一种形式的资源耗尽）。
    pub fn submit_user(&self, mut user: PendingUser) -> Submit {
        if self.is_suspended() || self.is_stopped() {
            return Submit::Full(Box::new(user));
        }
        let mut g = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        g.reap(self.idle_timeout, self.user_conn_timeout);
        if let Some(w) = g.work.pop_front() {
            return Submit::Paired(Box::new(PairedBox { user, work: w }));
        }
        let Some(permit) = self.backlog_limit.try_acquire() else {
            return Submit::Full(Box::new(user));
        };
        user.queue_permit = Some(permit);
        g.users.push_back(user);
        Submit::Queued
    }

    /// 工作连接到来：有排队的用户就立即配对，否则进池备用并唤醒等待者。
    ///
    /// **空闲池必须封顶。**
    ///
    /// # 原先为什么错了
    ///
    /// 入池分支**没有任何闸门**（对照 `submit_user` 有
    /// `backlog_limit.try_acquire()`），而 `reap` 只在下一次 submit 时
    /// 按 `idle_timeout`（默认 60s）回收；`handle_work` 又**不经过**
    /// `max_clients` / `max_total_conns` / `max_conns_per_client`
    /// （那些只在**用户**连接侧的 `ConnSlot::acquire`）。
    ///
    /// ⇒ **工作连接方向完全没有配额闸门。** 实测（C 组 `c13c`）：
    /// 四个用户侧配额全设最小值（4/8/4/4）仍能灌到 **6000 条**空闲工作连接，
    /// 每条约 1.03 个句柄 + 1.6 KB，**线性无拐点**。
    ///
    /// # 修法
    ///
    /// 与 `submit_user` 对称：入池前 `try_acquire`，取不到就**拒绝这条工作连接**
    /// （返回 `None` 时调用方会关闭它）。这样：
    /// * fd / 内存增长有**上界**（= `idle_work_limit`）；
    /// * **不改变正常行为** —— 默认 `0`（不限）时零影响；
    ///   真配了上限的场景下，正常客户端根本不会攒出那么多空闲工作连接
    ///   （每条用户连接配一条工作连接，用完即弃）。
    ///
    /// 为什么"拒绝工作连接"是安全的：它**只影响那条多余的空闲连接**，
    ///   已经在配对中的工作连接不受影响。客户端需要时会再申请
    ///   （`request_work_conn`），不影响任何已建立的转发。
    pub fn submit_work(&self, w: WorkItem) -> Option<PairedBox> {
        let paired = {
            let mut g = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            g.reap(self.idle_timeout, self.user_conn_timeout);
            match g.users.pop_front() {
                Some(u) => Some(PairedBox { user: u, work: w }),
                None => {
                    // 入池前先取配额。取不到 ⇒ 拒绝入池（返回 None，
                    //   调用方关闭这条工作连接），而不是无条件 push_back。
                    match self.idle_work_limit.try_acquire() {
                        Some(permit) => {
                            g.work.push_back(w.with_idle_permit(permit));
                            None
                        }
                        None => {
                            debug!(
                                idle = g.work.len(),
                                limit = self.idle_work_limit.max(),
                                "空闲工作连接池已满，拒绝这条工作连接"
                            );
                            return None;
                        }
                    }
                }
            }
        };
        if paired.is_none() {
            // `notify_one` 而不是 `notify_waiters`：一条工作连接只该唤醒
            // 一个 `acquire_work_conn` 等待者。更关键的是，Tokio 的
            // `notify_waiters` **不保存许可**：如果工作连接在
            // `acquire_work_conn_within` 刚发出 `RequestWork`、但还没
            // `await notified()` 的窗口里到达，通知会直接丢掉，工作连接
            // 却已躺在池里，等待者只能空等超时。官方 frpc 的 xtcp
            // 工作连接正是这么快，真实 e2e 每次都命中这个窗口。
            // `notify_one` 会把许可存下来，之后 `notified()` 立即返回。
            self.work_notify.notify_one();
        }
        paired
    }

    /// 当前空闲池里的工作连接数（测试用）。
    pub fn idle_work_conns(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .work
            .len()
    }

    /// 注销一个代理并释放它占的名额（客户端主动 `CloseProxy`）。
    ///
    /// 返回它占用的公网端口（如果有）。**调用方必须拿这个端口去
    /// `Registry::release_port`** —— 端口是注册表管的，客户端这边只是记账；
    /// 不还的话端口会一直被占着，重连同一端口会一直报"已被占用"。
    pub fn stop_proxy(&self, name: &str) -> Option<u16> {
        let e = self
            .proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name)?;
        // `slot` 在这里被 drop，名额随之归还
        e.port
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        // 名额随 ProxyEntry 一起 drop；端口由 `Registry::release_ports_of` 统一收回
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .work
            .clear();
        self.work_notify.notify_waiters();
    }
}
