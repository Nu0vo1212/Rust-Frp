use super::listener::pump;
use super::*;

/// 驱动循环的 tick 间隔：KCP 默认 10ms 一跳。
pub(crate) const TICK: std::time::Duration = std::time::Duration::from_millis(10);
/// 单个 UDP 数据报的读缓冲。
pub(crate) const READ_BUF: usize = 2048;

/// 一条 KCP 数据流（实现 `AsyncRead` + `AsyncWrite`）。
///
/// 内部起一个驱动任务：定时 `update`、收发数据报、把拼好的消息交给读端。
/// `Drop` 时会 abort 驱动任务，socket 随之归还。
pub struct KcpStream {
    /// 驱动 → 应用：已经拼完整的应用数据。
    pub(crate) rx: Receiver<Bytes>,
    /// 上一次取出来但**没读完**的剩余部分。
    ///
    /// KCP 一次 `recv` 交出的是一整条应用层消息（可能几 KB），而调用方
    /// 完全可能只读 1 个字节（服务端探测 yamux 版本字节就是这么干的）。
    /// 早先这里直接按 `buf.remaining()` 截断、多出来的丢掉 —— 于是 frp 的
    /// 8 字节魔术字被读走 1 个、丢了 7 个，握手永远等不齐，表现是**静默卡死**。
    /// 字节流语义必须跟 TcpStream 一致：读多少算多少，剩下的留着下次给。
    pub(crate) pending: Bytes,
    /// 应用 → 驱动：待发送的应用数据。
    pub(crate) tx: tokio_util::sync::PollSender<Bytes>,
    pub(crate) task: Option<tokio::task::JoinHandle<()>>,
    /// 独占 socket 时的收包任务（服务端共享端口时没有它）。
    pub(crate) reader: Option<tokio::task::JoinHandle<()>>,
    /// 会话结束时回调（服务端用它把对端从会话表里摘掉）。
    pub(crate) on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
        if let Some(t) = self.reader.take() {
            t.abort();
        }
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}

impl KcpStream {
    /// 客户端侧：向 `peer` 发起一条 KCP 会话。
    pub async fn connect(sock: Arc<UdpSocket>, peer: std::net::SocketAddr, conv: u32) -> Self {
        Self::spawn(sock, peer, conv, None)
    }

    /// 服务端侧：已经知道对端地址（比如从第一个数据报的源地址学来）。
    pub fn spawn(
        sock: Arc<UdpSocket>,
        peer: std::net::SocketAddr,
        conv: u32,
        first: Option<Vec<u8>>,
    ) -> Self {
        Self::spawn_candidates(sock, &[peer], conv, first)
    }

    /// 真正的构造入口：单个或多个候选地址。
    ///
    /// 端口预测会给出一串候选端口，而 KCP 是**无连接**的 —— 换目的端口只要
    /// 换 `send_to` 的地址。所以这里不"每个候选开一条会话"，而是让驱动任务
    /// 在锁定对端之前**轮流试**每个候选：谁先回包就锁定谁。
    pub fn spawn_candidates(
        sock: Arc<UdpSocket>,
        candidates: &[std::net::SocketAddr],
        conv: u32,
        first: Option<Vec<u8>>,
    ) -> Self {
        // 独占 socket：起一个收包任务把数据报喂给驱动
        let (pkt_tx, pkt_rx) = mpsc::channel::<(std::net::SocketAddr, Bytes)>(PKT_QUEUE_CAP);
        let reader = spawn_reader(Arc::clone(&sock), pkt_tx);
        Self::drive(sock, candidates, conv, first, pkt_rx, Some(reader), None)
    }

    /// 服务端（**多个会话共享一个 UDP 端口**）用。
    ///
    /// 收包由 [`KcpListener`] 统一做：它按源地址把数据报分派到各会话的
    /// `pkt_rx`。这里不能让每个会话自己去 `recv_from` —— 多个任务同时读
    /// 同一个 UDP socket，属于别的会话的数据报会被某个会话"抢到又丢掉"。
    pub fn spawn_served(
        sock: Arc<UdpSocket>,
        peer: std::net::SocketAddr,
        conv: u32,
        first: Option<Vec<u8>>,
        pkt_rx: Receiver<(std::net::SocketAddr, Bytes)>,
        on_drop: Box<dyn FnOnce() + Send>,
    ) -> Self {
        Self::drive(sock, &[peer], conv, first, pkt_rx, None, Some(on_drop))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn drive(
        sock: Arc<UdpSocket>,
        candidates: &[std::net::SocketAddr],
        conv: u32,
        first: Option<Vec<u8>>,
        mut pkt_rx: Receiver<(std::net::SocketAddr, Bytes)>,
        reader: Option<tokio::task::JoinHandle<()>>,
        on_drop: Option<Box<dyn FnOnce() + Send>>,
    ) -> Self {
        let mut kcp = Kcp::new(conv, IKCP_MTU_DEF);
        kcp.set_nodelay(true, IKCP_INTERVAL, IKCP_FASTACK_LIMIT);
        if let Some(pkt) = first {
            let _ = kcp.input(&pkt);
        }
        let cands: Vec<std::net::SocketAddr> = candidates.to_vec();
        let fallback: std::net::SocketAddr = "127.0.0.1:0".parse().expect("硬编码地址必然合法");
        let mut peer = cands.first().copied().unwrap_or(fallback);
        // 审计 27：三条队列全部有界（常量见 constants.rs）
        let (app_tx, app_rx) = mpsc::channel::<Bytes>(APP_QUEUE_CAP);
        let (net_tx, mut net_rx) = mpsc::channel::<Bytes>(NET_QUEUE_CAP);

        let task = tokio::spawn(async move {
            let mut tick = interval(TICK);
            let start = std::time::Instant::now();
            let mut idx = 0usize;
            let mut locked = false;
            let mut last_switch = std::time::Instant::now();
            loop {
                // 先把 KCP 想发的东西全发出去
                pump(&mut kcp, &sock, &peer).await;
                tokio::select! {
                    // waitsnd 闸门：有界 net_rx 不会把压力继续倒进 KCP 无界的
                    // snd_queue（审计 27）
                    data = net_rx.recv(), if kcp.waitsnd() < KCP_SND_QUEUE_LIMIT => {
                        let Some(data) = data else { continue };
                        if kcp.send(&data) == 0 { continue; }
                    }
                    pkt = pkt_rx.recv() => {
                        // 数据报来源：独占模式下是自己的收包任务，
                        // 服务端共享端口模式下是 `KcpListener` 按源地址分派过来的。
                        let Some((from, data)) = pkt else {
                            return; // 收包侧没了，这条会话也就结束了
                        };
                        // 锁定前：候选列表里谁先回包就认定是谁
                        // （对称 NAT 下源端口未必等于我们发过去的那个目的端口）。
                        // 锁定后：洞是敞开的，陌生源一律丢掉。
                        if locked {
                            if from != peer { continue; }
                        } else if let Some(i) = cands.iter().position(|c| *c == from) {
                            peer = from;
                            idx = i;
                            locked = true;
                        } else {
                            continue;
                        }
                        if kcp.input(&data).is_err() { continue; }
                        if !drain_to_app(&mut kcp, &app_tx) { return; }
                    }
                    _ = tick.tick() => {
                        kcp.update(ms_since(&start));
                        if kcp.dead {
                            debug_dead();
                            return;
                        }
                        // 还没人对答：换下一个候选端口再试一轮
                        if !locked && cands.len() > 1 && last_switch.elapsed() >= CANDIDATE_SWITCH
                        {
                            idx = (idx + 1) % cands.len();
                            peer = cands[idx];
                            last_switch = std::time::Instant::now();
                        }
                    }
                }
                // 应用数据 / ACK 都要尽快落地，不等下一个 tick
                kcp.update(ms_since(&start));
                pump(&mut kcp, &sock, &peer).await;
                if !drain_to_app(&mut kcp, &app_tx) {
                    return;
                }
            }
        });

        Self {
            rx: app_rx,
            pending: Bytes::new(),
            tx: tokio_util::sync::PollSender::new(net_tx),
            task: Some(task),
            reader,
            on_drop,
        }
    }
}

/// 独占 socket 时的收包任务：把收到的每个数据报连同源地址交给驱动。
pub(crate) fn spawn_reader(
    sock: Arc<UdpSocket>,
    tx: Sender<(std::net::SocketAddr, Bytes)>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; READ_BUF];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    // 审计 27：有界分发队列，满了丢包（UDP 语义），不阻塞收包
                    match tx.try_send((from, Bytes::copy_from_slice(&buf[..n]))) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            tracing::debug!("KCP 数据报分发队列已满，丢弃");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return,
                    }
                }
                Err(e) if transient(&e) => continue,
                Err(_) => return,
            }
        }
    })
}

/// 把 KCP 已拼好的应用消息搬进应用读队列（审计 27）。
///
/// 返回 `false` 表示读端已关闭。队列满时**停止调用 `kcp.recv()`**，
/// 让 KCP 的 `rcv_queue` 堆积并通过窗口（`rcv_wnd`）反压到对端 ——
/// 可靠协议上不允许丢已确认的消息。
fn drain_to_app(kcp: &mut Kcp, app_tx: &Sender<Bytes>) -> bool {
    while app_tx.capacity() > 0 {
        let Some(msg) = kcp.recv() else { break };
        if app_tx.try_send(Bytes::from(msg)).is_err() {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// 服务端监听：一个 UDP 端口上接多条 KCP 会话
// ---------------------------------------------------------------------------
