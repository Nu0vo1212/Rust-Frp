use super::*;

/// 服务端侧的 KCP 监听（对应官方 frps 的 `kcpBindPort`）。
///
/// 与 TCP 不同：一个 UDP 端口要同时服务**多个客户端**，所以收包只能有一个
/// 地方做 —— 这里统一 `recv_from`，再按源地址把数据报分派给对应会话。
/// 要是让每条会话各自 `recv_from`，属于别人的数据报会被某条会话"抢到又丢掉"，
/// 症状是客户端随机卡死、极难复现。
/// 一条会话的收包队列：`KcpListener` 往这里投递属于该会话的数据报。
pub(crate) type SessionTx = Sender<(std::net::SocketAddr, Bytes)>;
/// 源地址 → 会话收包队列。
pub(crate) type SessionTable = Arc<std::sync::Mutex<HashMap<std::net::SocketAddr, SessionTx>>>;

/// **KCP 会话表的条数上限**。
///
/// # 为什么必须有
///
/// `KcpListener::accept` 对**任意 UDP 源地址/端口**无条件建会话
/// （会话表的键是 `from`，**含源端口**），而且**没有任何条数上限**。
/// 每个会话要占：HashMap 条目 + 一条 tokio task + 一个 unbounded channel + 缓冲区。
///
/// # 实测（`tmp/audit9/c/c9_1b_kcp_cost.py` / `c9_1c_decisive.py`）
///
/// 单会话成本 ≈ **15.3 KB**，成本曲线**严格线性、无拐点**：
///
/// | 会话数 | 峰值内存 | 每会话 |
/// |---|---|---|
/// | 1000 | 23.4 MB | 16.6 KB |
/// | 5000 | 82.7 MB | 15.5 KB |
/// | 15080 | **233.2 MB** | 15.3 KB |
///
/// 持续灌 20 秒（每包 **25 字节**）：
///
/// ```text
/// 上行 757 KB（31000 个包）⇒ 内存峰值 238.0 MB（增量 +230.7 MB）
/// 放大比 = 312×（1 字节上行 → 312 字节内存）
/// ```
///
/// ⇒ **一个 25 字节的 UDP 包换来 15 KB 内存，放大 312 倍。**
///   服务端不会崩溃（`alive=True`），危害是**内存耗尽**。
///
/// # 代码注释原先的定级依据是错的
///
/// 上面 `rcv_queue` 那段注释写着「**1:1 占用，非放大** —— 攻击者要占用 8MB
/// 就得真的发 8MB」。那个算法只算了"会话里堆的数据"（确实是 1:1），
/// **漏掉了会话本身的开销**。实测放大比是 312×，不是 1:1。
///
/// 真正让它是"中危而非高危"的理由是**另一条**：**KCP 默认不启用**
/// （需显式配 `kcpBindPort`）。这一条注释写对了，但第一条论据必须更正。
///
/// # 取值
///
/// 1024。理由：
/// * 正常部署里 "同时有 1024 条 KCP 控制连接" 已经远超任何真实规模
///   （KCP 只是控制连接的传输层，一条客户端一条连接）；
/// * 1024 × 15.3 KB ≈ **15 MB** 峰值，可接受；
/// * 超限时**丢弃新会话**（不回包）—— 让发起方按 KCP 自己的重传超时放弃，
///   不引入新的协议语义。
///
/// 为什么**不**按源 IP 限：同一 NAT 后面可能有多个合法客户端，
///   按 IP 限会误伤。按**总量**限才只影响"超出容量的那部分"。
pub const MAX_KCP_SESSIONS: usize = 1024;

/// 会话表上限的**安全下限**。
///
/// 这个值直接决定内存上界（`max × 15.3 KB`），配得过低会让 KCP 立刻不可用：
/// 第 N+1 条连接会被静默丢弃，表现为"配了 KCP 但客户端连不上"。
/// 64 条 ≈ 1 MB 峰值，是任何真实部署都够用的最小值。
pub const MIN_KCP_SESSIONS: usize = 64;

/// 会话表打满后"丢弃新会话"日志的折叠器。
///
/// 该分支**按被丢弃的数据报数触发**、与 `max_sessions` **无关** —— 不折叠
/// 就能被未认证对手以灌包速率无限刷 debug 日志。与 A-1 的连接失败日志
/// 同一套工具：每窗口配额 + 压制计数汇总。
pub(crate) static KCP_DROP_LOG: RateLimited =
    RateLimited::with_reporting(5, Duration::from_secs(10));

/// 新会话建立的令牌桶参数（审计 28）。
///
/// 会话表上限只约束**同时存活**的会话数：攻击者可以高速"建一个丢一个"
/// 反复触发会话创建（每次都分配 HashMap 条目 + task + channel + 缓冲区，
/// ≈15 KB），把 CPU 与分配器打满。这里再加一道**全局新建速率**闸：
/// 每秒补 64 个令牌、最多攒 256 个。
/// 正常部署里 KCP 是控制连接的传输层，连接建立频率远低于此。
const NEW_SESSION_RATE_PER_SEC: f64 = 64.0;
const NEW_SESSION_BURST: f64 = 256.0;

pub(crate) struct NewSessionBudget {
    tokens: f64,
    last: std::time::Instant,
}

impl NewSessionBudget {
    fn new() -> Self {
        Self {
            tokens: NEW_SESSION_BURST,
            last: std::time::Instant::now(),
        }
    }

    /// 取一个令牌；桶空返回 `false`（调用方丢弃这个数据报）。
    fn try_take(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * NEW_SESSION_RATE_PER_SEC).min(NEW_SESSION_BURST);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct KcpListener {
    pub(crate) sock: Arc<UdpSocket>,
    /// 源地址 → 该会话的收包队列。
    pub(crate) sessions: SessionTable,
    /// 会话表条数上限（见 [`MAX_KCP_SESSIONS`]）。
    pub(crate) max_sessions: usize,
    /// 新会话建立速率的全局令牌桶（见 [`NEW_SESSION_RATE_PER_SEC`]）。
    pub(crate) new_session_budget: Arc<std::sync::Mutex<NewSessionBudget>>,
}

impl KcpListener {
    pub async fn bind(addr: std::net::SocketAddr) -> std::io::Result<Self> {
        let sock = UdpSocket::bind(addr).await?;
        Ok(Self {
            sock: Arc::new(sock),
            sessions: Arc::new(std::sync::Mutex::new(HashMap::new())),
            max_sessions: MAX_KCP_SESSIONS,
            new_session_budget: Arc::new(std::sync::Mutex::new(NewSessionBudget::new())),
        })
    }

    /// 覆盖会话数上限（测试与特殊部署用）。
    ///
    /// 加**安全下限**。这个值直接决定内存上界
    /// （`max × 15.3 KB`），配成 0 或极小值会让 KCP 完全不可用 ——
    /// 那是"服务静默失效"，比拒绝启动更危险。
    /// 低于 [`MIN_KCP_SESSIONS`] 时抬到下限并告警，而不是照用。
    pub fn with_max_sessions(mut self, max: usize) -> Self {
        if max < MIN_KCP_SESSIONS {
            tracing::warn!(
                requested = max,
                floor = MIN_KCP_SESSIONS,
                "KCP 会话上限配置过低，已抬到安全下限（0 会让 KCP 完全不可用）"
            );
            self.max_sessions = MIN_KCP_SESSIONS;
        } else {
            self.max_sessions = max;
        }
        self
    }

    /// 当前会话数上限（面板 / 日志用）。
    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// 测试专用：**绕过安全下限**直接设上限。
    ///
    /// 为什么需要它：测"上限真的会丢弃超额会话"必须用一个很小的值
    /// （否则要造几百个源端口），而 `with_max_sessions` 会把小值抬到
    /// 下限 64 —— 那时这条测试就测不到"超额被拒"这个行为了。
    ///
    /// 生产路径只用 `with_max_sessions`，下限对配置始终生效。
    #[cfg(test)]
    pub fn force_max_sessions_for_test(mut self, max: usize) -> Self {
        self.max_sessions = max;
        self
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.sock.local_addr()
    }

    /// 接一条新会话：等到某个**新的**源地址发来它的第一个 KCP 数据报。
    ///
    /// 老会话的数据报在这里直接转发，不会返回。
    pub async fn accept(&self) -> std::io::Result<(KcpStream, std::net::SocketAddr)> {
        let mut buf = vec![0u8; READ_BUF];
        loop {
            let (n, from) = self.sock.recv_from(&mut buf).await?;
            // 连 KCP 头（24 字节）都不够，肯定不是 KCP 数据报，丢掉
            if n < HEADER {
                continue;
            }
            let existing = {
                let g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                g.get(&from).cloned()
            };
            if let Some(tx) = existing {
                // 审计 27：分发队列有界；满了丢包（UDP 语义），不阻塞其他会话
                match tx.try_send((from, Bytes::copy_from_slice(&buf[..n]))) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::debug!(%from, "KCP 会话分发队列已满，丢弃数据报");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        // 驱动已经退出但还没来得及摘掉：顺手清理，下一轮重新认作新会话
                        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                        g.remove(&from);
                    }
                }
                continue;
            }
            // 新会话：先做最小合法性校验（审计 28）。
            //
            // KCP 头 24 字节：conv(4) cmd(1) frg(1) wnd(2) ts(4) sn(4) una(4) len(4)。
            // 合法 KCP 只有 4 种 cmd；`len` 不能超过本包剩余字节。
            // 随机垃圾包 / 伪造包在这里就被丢掉，不会为它分配会话。
            let cmd = buf[4];
            if !matches!(
                cmd,
                IKCP_CMD_PUSH | IKCP_CMD_ACK | IKCP_CMD_WASK | IKCP_CMD_WINS
            ) {
                continue;
            }
            let payload_len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
            if HEADER + payload_len > n {
                continue;
            }
            // conv 由发起方定，从报文头读出来照抄即可
            let conv = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let (tx, rx) = mpsc::channel(PKT_QUEUE_CAP);
            {
                let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                // **会话表必须封顶**。
                //
                // 超过上限时**丢弃这个数据报**（不回包、不建会话）：
                // * 让发起方按 KCP 自己的重传超时放弃，不引入新的协议语义；
                // * **不动已有会话** —— 上限满了不影响正在服务的那些连接；
                // * 不按源 IP 限（同一 NAT 后可能有多个合法客户端，按 IP 会误伤）。
                //
                // 实测依据见 [`MAX_KCP_SESSIONS`] 的文档注释：
                // 单会话 ≈ 15.3 KB，25 字节的包换 15 KB 内存，**放大 312×**。
                if g.len() >= self.max_sessions {
                    // 与"非 KCP 数据报"同一处理：静默丢弃（不回包）。
                    //
                    // 这条路径**按被丢弃的数据报数触发**、与
                    // `max_sessions` 无关 —— 原先自注"日志量受 max_sessions
                    // 约束"不成立，未认证对手保持灌包就能无限刷 debug 日志。
                    // 已改用 `RateLimited` 折叠（配额 + 压制计数汇总）。
                    let (ok, suppressed) = KCP_DROP_LOG.allow_with_metadata();
                    if ok {
                        tracing::debug!(
                            sessions = g.len(),
                            limit = self.max_sessions,
                            suppressed,
                            %from,
                            "KCP 会话数已达上限，丢弃新会话的建连请求"
                        );
                    }
                    continue;
                }
                // 新建速率闸（全局令牌桶）：会话表没满时也不允许无限建会话。
                if !self
                    .new_session_budget
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .try_take()
                {
                    continue;
                }
                g.insert(from, tx);
            }
            let sessions = Arc::clone(&self.sessions);
            let stream = KcpStream::spawn_served(
                Arc::clone(&self.sock),
                from,
                conv,
                Some(buf[..n].to_vec()),
                rx,
                Box::new(move || {
                    let mut g = sessions.lock().unwrap_or_else(|e| e.into_inner());
                    g.remove(&from);
                }),
            );
            return Ok((stream, from));
        }
    }
}

/// 还没锁定对端时，多久换一个候选端口试。
pub(crate) const CANDIDATE_SWITCH: std::time::Duration = std::time::Duration::from_millis(400);

/// 这个收包错误是"可以当没发生"的吗？
///
/// Windows 上**必须**做这个判断：往一个没开端口发 UDP（打洞时再正常不过 ——
/// 预测出来的候选端口大部分就是空的），对端回一个 ICMP 不可达，
/// 系统会在**下一次** `recv_from` 上报 `WSAECONNRESET`。
/// 早先这里不分青红皂白 `return`，于是打洞过程中的一发空包
/// 就把整条 KCP 通道干掉了。
pub(crate) fn transient(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
}

pub(crate) fn debug_dead() {
    tracing::debug!("KCP 判定对端为死链，关闭通道");
}

pub(crate) fn ms_since(start: &std::time::Instant) -> u32 {
    start.elapsed().as_millis() as u32
}

pub(crate) async fn pump(kcp: &mut Kcp, sock: &UdpSocket, peer: &std::net::SocketAddr) {
    while let Some(pkt) = kcp.out.pop_front() {
        if sock.send_to(&pkt, peer).await.is_err() {
            break;
        }
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        // 上次没读完的先给（字节流语义：不丢、不重排）
        if !self.pending.is_empty() {
            let n = self.pending.len().min(buf.remaining());
            buf.put_slice(&self.pending[..n]);
            self.pending = self.pending.slice(n..);
            return std::task::Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(bytes)) => {
                let n = bytes.len().min(buf.remaining());
                buf.put_slice(&bytes[..n]);
                // 剩下的留到下次，绝不能丢
                self.pending = bytes.slice(n..);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())), // EOF
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        // 审计 27：应用 → KCP 的队列有界（NET_QUEUE_CAP）。
        // 先 poll_reserve 再 send_item —— 一次 write 要么整条原子入队，
        // 要么完全没入队（Pending），绝不会"写了一半重试又从头写"。
        match this.tx.poll_reserve(cx) {
            std::task::Poll::Ready(Ok(())) => {
                match this.tx.send_item(Bytes::copy_from_slice(buf)) {
                    Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
                    Err(_) => std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "KCP 通道已关闭",
                    ))),
                }
            }
            std::task::Poll::Ready(Err(_)) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "KCP 通道已关闭",
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// 由 sid 派生一个会话号（两端各自算，结果必须一致）。
pub fn conv_from_sid(sid: &str) -> u32 {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(sid.as_bytes());
    u32::from_be_bytes([h[0], h[1], h[2], h[3]])
}
