use super::*;

/// 等 `NewProxyResp` 的最长时间。
pub(crate) const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);

/// Web 侧等主循环完成一次写操作的最长时间。
///
/// 比 [`REGISTER_TIMEOUT`] 长一点：多出来的时间是留给"请求在主循环里排队"的
/// —— 比如主循环此刻正在处理服务端下发的 `ServerCmd`。
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// 健康检查路径（免鉴权）。
pub const HEALTHZ_PATH: &str = "/api/healthz";

/// 一次写操作的回执。
pub type Reply = oneshot::Sender<Result<String, String>>;

/// 交给会话主循环执行的写操作。
pub enum Request {
    /// 新增代理并注册到服务端。
    AddProxy {
        proxy: Box<ProxyConfig>,
        reply: Reply,
    },
    /// 移除代理并通知服务端。
    RemoveProxy { name: String, reply: Reply },
}

/// 会话守卫：会话一结束就把请求通道摘掉。
///
/// 用 `Drop` 而不是在函数末尾手写一句 `detach` —— 会话里有好几处提前
/// `?` 返回，手写的话迟早漏掉一条，而漏掉的后果是"重连期间界面上的操作
/// 全部卡 20 秒然后超时"，很难联想到是这个原因。
pub struct SessionGuard(Arc<Hub>);

impl SessionGuard {
    pub fn new(hub: Arc<Hub>, tx: mpsc::UnboundedSender<Request>) -> Self {
        hub.attach_session(tx);
        Self(hub)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.detach_session();
    }
}

/// Web 界面的共享状态。
pub struct Hub {
    pub(crate) cfg: Arc<ClientConfig>,
    pub(crate) proxies: ProxyTable,
    pub(crate) store: Arc<Store>,
    pub(crate) health: Arc<health::Monitor>,
    /// 当前会话（重连期间为 None）。
    pub(crate) session: tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
    /// 与**当前**会话之间的写请求通道。会话重建时会被换掉。
    pub(crate) req_tx: Mutex<Option<mpsc::UnboundedSender<Request>>>,
    /// `stop` 的触发点：`POST /api/stop` 置 true，主循环据此退出。
    ///
    /// 用 `watch` 而不是 `Notify`：watch 的**值会留存**，所以 stop 请求即使在
    /// 主循环还没进 `select!` 时到达也不会丢（`Notify` 只在恰好有 waiter 时生效）。
    pub(crate) stop: tokio::sync::watch::Sender<bool>,
    /// 最近一次会话的失败原因（连不上 / 被拒绝 / 注册超时……）。
    ///
    /// 自启动场景（`frpc.vbs` 隐藏窗口）下没有控制台，进程又按
    /// 退避策略**不再退出**，于是失败会完全静默 —— 用户只看到面板里的空列表。
    /// 这里把最后一次错误留在内存里，由 `/api/status` 与页面直接展示。
    pub(crate) last_error: Mutex<String>,
    /// 每条代理在**当前/最近一次**会话里的注册结果（键是配置里的原始 `name`）。
    pub(crate) reg_states: Mutex<HashMap<String, RegState>>,
}

/// 单条代理的注册结果。
#[derive(Clone, Default)]
pub struct RegState {
    pub registered: bool,
    /// 服务端回的错误（注册失败时非空）。
    pub error: String,
}

impl Hub {
    pub fn new(
        cfg: Arc<ClientConfig>,
        proxies: ProxyTable,
        store: Arc<Store>,
        health: Arc<health::Monitor>,
        session: tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
    ) -> Arc<Self> {
        let (stop, _) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            cfg,
            proxies,
            store,
            health,
            session,
            req_tx: Mutex::new(None),
            stop,
            last_error: Mutex::new(String::new()),
            reg_states: Mutex::new(HashMap::new()),
        })
    }

    /// `stop` 的信号接收端（`[webServer]` 启用时由主循环监听）。
    pub fn stop_receiver(&self) -> tokio::sync::watch::Receiver<bool> {
        self.stop.subscribe()
    }

    /// 请求客户端退出 —— `POST /api/stop` 的落点，对应原版 `frpc stop`。
    pub(crate) fn request_stop(&self) {
        let _ = self.stop.send(true);
    }

    /// 会话建好时调用：清掉上一轮的失败原因与注册结果。
    pub fn on_session_started(&self) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// 记录一次会话失败，供面板展示。
    pub fn note_session_error(&self, err: impl Into<String>) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = err.into();
    }

    /// 记录一条代理注册成功（`name` 用配置里的原始名字）。
    pub fn note_proxy_ok(&self, name: &str) {
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.to_string(),
                RegState {
                    registered: true,
                    error: String::new(),
                },
            );
    }

    /// 记录一条代理注册失败（`name` 用配置里的原始名字）。
    pub fn note_proxy_err(&self, name: &str, error: impl Into<String>) {
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.to_string(),
                RegState {
                    registered: false,
                    error: error.into(),
                },
            );
    }

    /// 会话建立时挂上请求通道。
    pub fn attach_session(&self, tx: mpsc::UnboundedSender<Request>) {
        *self.req_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    /// 会话结束时摘掉。
    ///
    /// 不摘的话，重连窗口期的请求会被投进一个**没有人读**的通道，
    /// 用户看到的是"卡 20 秒然后超时"，而不是立刻被告知"客户端没连上"。
    pub fn detach_session(&self) {
        *self.req_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    async fn ask<F>(&self, make: F) -> Result<String, String>
    where
        F: FnOnce(Reply) -> Request,
    {
        let (tx, rx) = oneshot::channel();
        let req = make(tx);
        let sender = self
            .req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(sender) = sender else {
            return Err("客户端当前没有连上服务端（正在重连？），稍后再试".to_string());
        };
        if sender.send(req).is_err() {
            return Err("客户端会话已结束，请稍后再试".to_string());
        }
        match tokio::time::timeout(REQUEST_TIMEOUT, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("会话在处理这条请求前断开了".to_string()),
            Err(_) => Err(format!("{} 秒内没有完成", REQUEST_TIMEOUT.as_secs())),
        }
    }

    pub(crate) async fn add(&self, body: &str) -> Result<String, String> {
        if body.trim().is_empty() {
            return Err("请求体不能为空（要一个 JSON 的代理配置）".to_string());
        }
        let p: ProxyConfig =
            serde_json::from_str(body).map_err(|e| format!("代理配置解析失败：{e}"))?;
        if p.name.trim().is_empty() {
            return Err("缺少 name".to_string());
        }
        if p.proxy_type.trim().is_empty() {
            return Err("缺少 type".to_string());
        }
        // 类型 / 插件 / tcpmux 三道校验：配置文件路径本来就有，这条 API 路径
        // 原先一道都不过（`tls2raw` 之类未实现的插件能从这里溜进去，
        // 一路要到运行期才逐条连接失败）。
        //
        // `is_remote = false`：调用方是**本机用户**（面板就长在本机上），
        // 他本来就有权指定 `pluginLocalPath` 这些本机资源字段。
        nfrp_common::config::validate_remote_proxy(&p, false)
            .map_err(|e| format!("代理配置未通过校验：{e}"))?;
        if self.proxies.get(&p.name).is_some() {
            return Err(format!("已存在同名代理 [{}]", p.name));
        }
        self.ask(|reply| Request::AddProxy {
            proxy: Box::new(p),
            reply,
        })
        .await
    }

    pub(crate) async fn remove(&self, body: &str) -> Result<String, String> {
        let name = proxy_name_of(body)?;
        if self.proxies.get(&name).is_none() {
            return Err(format!("本地没有代理 [{name}]"));
        }
        self.ask(|reply| Request::RemoveProxy { name, reply }).await
    }
}
