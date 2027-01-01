use super::*;

impl ClientState {
    /// 登记一个代理，并接管它占住的名额。
    ///
    /// `port` 传这条代理实际占用的公网端口；`http` / `https` / `stcp` / `xtcp`
    /// 不占公网端口，传 `None` 即可。
    pub fn add_proxy(&self, name: String, port: Option<u16>, slot: Permit) {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name,
                ProxyEntry {
                    slot,
                    port,
                    // 由 `set_proxy_flags` 回填（注册时从 NewProxy 消息取）
                    use_encryption: false,
                    use_compression: false,
                    proxy_type: String::new(),
                    remote_addr: String::new(),
                    signature: String::new(),
                    // `set_proxy_registration` 紧接着会刷成本次续传代次。
                    seen_epoch: 0,
                },
            );
    }

    /// 回填代理类型（`tcp` / `http` / `stcp` ...），供 `NewUserConn` 插件使用。
    pub fn set_proxy_type(&self, name: &str, proxy_type: &str) {
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.proxy_type = proxy_type.to_string();
        }
    }

    /// 查代理类型；不存在时返回空串。
    pub fn proxy_type(&self, name: &str) -> String {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .map(|e| e.proxy_type.clone())
            .unwrap_or_default()
    }

    /// 回填某条代理的数据面标志（加密 / 压缩）。
    ///
    /// 从 `NewProxy` 消息里拿到的值，注册时调用一次。
    /// 代理不存在时安静返回 —— 注册失败路径上不该再报错。
    pub fn set_proxy_flags(&self, name: &str, enc: bool, comp: bool) {
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.use_encryption = enc;
            e.use_compression = comp;
        }
    }

    /// 记录注册结果（回给客户端的地址 + `NewProxy` 指纹），续传复用要用。
    pub fn set_proxy_registration(&self, name: &str, remote_addr: String, signature: String) {
        let epoch = self.resume_epoch.load(Ordering::Relaxed);
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.remote_addr = remote_addr;
            e.signature = signature;
            e.seen_epoch = epoch;
        }
    }

    /// 续传复用判据：同名代理仍在册，且本次 `NewProxy` 与上次逐字段一致。
    ///
    /// 返回上次回给客户端的 `remote_addr`。`None` 表示必须重新注册
    /// （新代理，或端口 / 域名 / 密钥被改过）。
    pub fn reusable_proxy(&self, name: &str, signature: &str) -> Option<String> {
        let g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.get(name)?;
        (e.signature == signature).then(|| e.remote_addr.clone())
    }

    pub fn has_proxy(&self, name: &str) -> bool {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(name)
    }

    /// 查某条代理的数据面标志：`(加密, 压缩)`。
    ///
    /// 代理不存在时返回 `(false, false)` —— 与"没配"同义（明文透传），
    /// 不会因为查不到就把数据当成密文去解。
    pub fn proxy_flags(&self, name: &str) -> (bool, bool) {
        let g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        g.get(name)
            .map(|e| (e.use_encryption, e.use_compression))
            .unwrap_or((false, false))
    }

    /// 当前登记的代理数。
    pub fn proxy_count(&self) -> usize {
        self.proxies.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 本客户端已占用的**公网端口数**（对应官方 `Control.portsUsedNum`）。
    ///
    /// 与 [`Self::proxy_count`] 的区别：`http` / `https` / `tcpmux` / `stcp` /
    /// `xtcp` / `sudp` 这些**不绑公网端口**的代理只算代理数、不算端口数
    /// （它们的 `port` 是 `None`）。官方也是这么分的 ——
    /// `Control.RegisterProxy` 累加的是 `pxy.GetUsedPortsNum()`，只有 tcp / udp 非零。
    pub fn ports_used(&self) -> usize {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| e.port.is_some())
            .count()
    }

    /// 已登记的代理名（面板展示用）。
    pub fn proxy_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    }

    /// 是否为 xtcp 打洞提供过会话（面板用；仅统计，不参与路由）。
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// 当前排队等待工作连接的用户连接数。
    pub fn backlog(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .backlog()
    }
}
