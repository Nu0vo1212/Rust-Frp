use super::*;

impl ClientState {
    /// 控制连接的源 IP（工作连接的空凭证回退校验要用，见字段注释）。
    pub fn peer_ip(&self) -> IpAddr {
        *self.peer_ip.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// NLink 协商结果（`None` = 本次会话没有启用扩展层）。
    pub fn nlink(&self) -> Option<nfrp_common::frp::conn::NLinkState> {
        self.nlink.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 由控制连接在登录成功后写入。
    pub fn set_nlink(&self, state: nfrp_common::frp::conn::NLinkState) {
        *self.nlink.lock().unwrap_or_else(|e| e.into_inner()) = Some(state);
    }

    /// 本次会话是否协商了某一项 NLink 能力。
    pub fn nlink_has(&self, bit: u64) -> bool {
        self.nlink()
            .map(|st| st.caps.contains(bit))
            .unwrap_or(false)
    }

    /// 按角色写入"面板能不能管理这个客户端"。握手期解析出角色后立刻调用。
    pub fn set_allow_manage(&self, allow: bool) {
        self.allow_manage.store(allow, Ordering::Relaxed);
    }

    /// 面板能不能管理这个客户端（RBAC 关闭时恒为 true）。
    pub fn allow_manage(&self) -> bool {
        self.allow_manage.load(Ordering::Relaxed)
    }

    pub fn udp_codec_is_binary(&self) -> bool {
        self.udp_binary
    }

    /// 这个客户端能不能收私有管理命令（面板增删代理）。
    pub fn caps(&self) -> NfrpCaps {
        self.caps.clone()
    }

    pub fn wire_version(&self) -> WireVersion {
        self.wire_version
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    /// 取一个转发配额；返回 `None` 表示本客户端已达连接上限。
    pub fn try_acquire_conn(&self) -> Option<crate::limits::Permit> {
        self.conn_limit.try_acquire()
    }

    /// 是否已达到连接上限。
    pub fn conns_full(&self) -> bool {
        self.conn_limit.available() == 0
    }

    /// 取一个排队配额；返回 `None` 表示待处理队列已满。
    ///
    /// 调用方拿到后要塞进 [`PendingUser::queue_permit`]，连接被配对或回收时自动归还。
    pub fn try_acquire_backlog(&self) -> Option<crate::limits::Permit> {
        self.backlog_limit.try_acquire()
    }

    /// 占一个代理名额；返回 `None` 表示已达 `max_proxies_per_client`。
    ///
    /// 拿到的凭证要交给 [`ClientState::add_proxy`] 保管 —— 随手丢掉的话
    /// 名额会被立刻归还，上限就等于没配。
    pub fn reserve_proxy(&self) -> Option<Permit> {
        self.proxy_limit.try_acquire()
    }
}
