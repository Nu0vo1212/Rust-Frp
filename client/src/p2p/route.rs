use super::*;

// ---------------------------------------------------------------------------
// 与控制连接的协作
// ---------------------------------------------------------------------------

/// 打洞消息的收发中枢。
///
/// `NatHoleVisitor` 必须发在**控制连接**上（服务端也只在控制连接上回），
/// 但控制连接被主循环的 `recv_msg` 独占着。于是走一条旁路：
/// 请求方把消息丢进通道由主循环代发，响应按 `transaction_id` 回给等待者。
pub struct PunchBus {
    pub(crate) req_tx: tokio::sync::mpsc::UnboundedSender<NatHoleVisitor>,
    pub(crate) waiters:
        std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<NatHoleResp>>>,
}

impl PunchBus {
    fn new() -> (
        Arc<Self>,
        tokio::sync::mpsc::UnboundedReceiver<NatHoleVisitor>,
    ) {
        let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Self {
                req_tx,
                waiters: std::sync::Mutex::new(HashMap::new()),
            }),
            req_rx,
        )
    }

    /// 发一个打洞请求，并拿到等响应的收端。
    pub fn request(
        &self,
        m: NatHoleVisitor,
    ) -> Result<tokio::sync::oneshot::Receiver<NatHoleResp>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let txn = m.transaction_id.clone();
        self.lock().insert(txn.clone(), tx);
        if let Err(e) = self.req_tx.send(m) {
            // 发送失败必须把刚登记的等待者摘掉。
            //
            // 原先这里是 `.map_err(...)?` 直接返回，waiters 里那条永远留着了：
            // 没人会来 deliver 它（请求根本没发出去），也不会有人 remove。
            // 反复重连/断线会一直累积。`clear()` 只在控制连接断开时兜底，
            // 而这条路正是"控制连接已经坏了"的场景 —— 兜底赶不上。
            self.lock().remove(&txn);
            return Err(anyhow!("控制连接已关闭，无法发起打洞：{e}"));
        }
        Ok(rx)
    }

    /// 主循环收到 `NatHoleResp` 时调用：按 transaction_id 交给等待者。
    pub fn deliver(&self, resp: NatHoleResp) {
        let waiter = self.lock().remove(&resp.transaction_id);
        if let Some(tx) = waiter {
            let _ = tx.send(resp);
        } else {
            debug!(txn = %resp.transaction_id, "收到无人等待的 NatHoleResp，丢弃");
        }
    }

    /// 控制连接断开时清空等待者，否则对端会一直挂到超时。
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// 取等待者表的锁；**锁被 poison 时照用不误**（同 `health.rs` / `store.rs`）。
    ///
    /// 裸 `unwrap()` 在这里的后果：一旦某个持锁者 panic 把锁写脏，之后每次
    /// 打洞（`request` / `deliver` / `clear`）都会 panic —— 而它们分别跑在
    /// 控制连接主循环与工作连接任务里，表现为 P2P 静默失效。
    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, tokio::sync::oneshot::Sender<NatHoleResp>>> {
        self.waiters.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 本次会话里 P2P 需要的全部上下文。
pub struct P2PRoute {
    /// 服务端牵线服务的 UDP 地址。
    pub server_udp: SocketAddr,
    pub bus: Arc<PunchBus>,
    /// 本端偏好的传输（visitor 的选择会通过牵线服务端同步给 provider）。
    pub transport: Transport,
    /// 端口预测窗口；0 表示只用牵线下发的那一个地址（官方行为）。
    pub predict_window: u16,
    /// 打洞前用来探公网映射地址的 STUN 服务器（官方 `natHoleStunServer`）。
    ///
    /// 从 `ClientConfig` 在 [`setup`] 时拷贝过来 —— 这里不持 `&ClientConfig`
    /// 是因为它要跨 task 共享（引用活不了那么久）。
    /// 空字符串 = 不做 STUN 探测。
    pub stun_servers: String,
}

/// 建一套打洞中枢；`None` 表示配置里没开 P2P（xtcp 将只走中继）。
pub async fn setup(
    cfg: &ClientConfig,
) -> Option<(
    Arc<P2PRoute>,
    tokio::sync::mpsc::UnboundedReceiver<NatHoleVisitor>,
)> {
    let port = cfg.p2p_port?;
    if !cfg.p2p_enable {
        return None;
    }
    let addr = nfrp_common::util::resolve_addr(&format!("{}:{}", cfg.server_addr, port))
        .await
        .ok()?;
    let (bus, rx) = PunchBus::new();
    Some((
        Arc::new(P2PRoute {
            server_udp: addr,
            bus,
            stun_servers: cfg.nat_hole_stun_server.clone(),
            transport: parse_transport(&cfg.xtcp_transport),
            predict_window: if cfg.xtcp_port_predict {
                cfg.xtcp_predict_window.max(1)
            } else {
                0
            },
        }),
        rx,
    ))
}

/// 配置里的传输名 → [`Transport`]；认不出来就退回 QUIC。
///
/// 不直接报错是有意的：一个拼错的传输名不该让整条 xtcp 变成"连不上"，
/// 退回默认的 QUIC 最多是没吃到 KCP 的弱网收益。
pub(crate) fn parse_transport(s: &str) -> Transport {
    match s.trim().to_ascii_lowercase().as_str() {
        "kcp" => Transport::Kcp,
        _ => Transport::Quic,
    }
}

/// provider 侧：收到服务端的 `NatHoleClient` 后打洞，成功后把流量转给内网服务。
pub async fn serve_as_provider(
    cfg: Arc<ClientConfig>,
    proxy: ProxyConfig,
    m: NatHoleClient,
) -> Result<()> {
    let Some(port) = cfg.p2p_port else {
        bail!("收到打洞请求但未配置 p2p_port，忽略");
    };
    let server_udp = nfrp_common::util::resolve_addr(&format!("{}:{}", cfg.server_addr, port))
        .await
        .with_context(|| format!("解析牵线地址 {}:{} 失败", cfg.server_addr, port))?;

    let local_addr = nfrp_common::util::resolve_addr(&proxy.local_addr)
        .await
        .with_context(|| format!("解析内网地址 {} 失败", proxy.local_addr))?;

    let window = if cfg.xtcp_port_predict {
        cfg.xtcp_predict_window.max(1)
    } else {
        0
    };
    let stream = accept_as_provider(&server_udp, &m.sid, &proxy.secret_key, window).await?;
    debug!(proxy = %m.proxy_name, local = %local_addr, "P2P 已建立，连接内网服务");
    let mut local = tokio::net::TcpStream::connect(local_addr)
        .await
        .with_context(|| format!("连接内网服务 {local_addr} 失败"))?;
    local.set_nodelay(true).ok();
    let mut stream = stream;
    match nfrp_common::util::relay_between(&mut local, &mut stream).await {
        Ok((up, down)) => debug!(proxy = %m.proxy_name, "P2P 转发结束：上行 {up}B / 下行 {down}B"),
        Err(e) => debug!(proxy = %m.proxy_name, "P2P 转发中断：{e}"),
    }
    Ok(())
}

/// visitor 侧：请服务端牵线并尝试 P2P 直连。
///
/// 返回 `Err` **不代表失败**——调用方应当据此回退到 stcp 中继。
pub async fn try_punch_as_visitor(
    route: &P2PRoute,
    run_id: &str,
    target: &str,
    secret_key: &str,
) -> Result<P2PStream> {
    let txn = nfrp_common::util::new_run_id();
    let ts = nfrp_common::util::now_unix_secs() as i64;
    let req = NatHoleVisitor {
        transaction_id: txn.clone(),
        proxy_name: target.to_string(),
        // 服务端用与 stcp 相同的规则校验：hex(md5(secret_key + timestamp))
        sign_key: nfrp_common::frp::msg::auth_key(secret_key, ts),
        timestamp: ts,
        protocol: match route.transport {
            Transport::Quic => "quic".to_string(),
            Transport::Kcp => "kcp".to_string(),
        },
        // 配了 `natHoleStunServer` 就先探一下自己的公网映射地址。
        //
        // 探不到不是致命错误（锥形 NAT 下靠"服务端看到的源地址"
        // 也能打），所以失败只记一条 debug 日志、继续走原流程。
        mapped_addrs: stun_mapped_addr(route).await,
        ..Default::default()
    };
    let _ = run_id;

    let rx = route.bus.request(req)?;
    let resp = tokio::time::timeout(PUNCH_TIMEOUT, rx)
        .await
        .map_err(|_| anyhow!("等待服务端牵线响应超时"))?
        .map_err(|_| anyhow!("打洞请求被丢弃（控制连接断开了？）"))?;
    if !resp.error.is_empty() {
        bail!("服务端拒绝打洞：{}", resp.error);
    }
    if resp.sid.is_empty() {
        bail!("服务端未下发 sid（可能未启用 P2P）");
    }
    connect_as_visitor(
        &route.server_udp,
        &resp.sid,
        secret_key,
        route.transport,
        route.predict_window,
    )
    .await
}
