use super::*;

/// 一条 KCP 会话（纯状态机，不碰 IO）。
///
/// 调用方负责三件事：定时 [`Kcp::update`]、把收到的 UDP 数据报喂给
/// [`Kcp::input`]、把 [`Kcp::out`] 里攒下的数据报发出去。
pub struct Kcp {
    pub(crate) conv: u32,
    pub(crate) mss: usize,

    pub(crate) snd_una: u32,
    pub(crate) snd_nxt: u32,
    pub(crate) rcv_nxt: u32,

    pub(crate) ssthresh: u32,
    pub(crate) rx_rttval: u32,
    pub(crate) rx_srtt: u32,
    pub(crate) rx_rto: u32,
    pub(crate) rx_minrto: u32,

    pub(crate) snd_wnd: u32,
    pub(crate) rcv_wnd: u32,
    pub(crate) rmt_wnd: u32,
    pub(crate) cwnd: u32,
    pub(crate) probe: u32,
    pub(crate) interval: u32,
    pub(crate) ts_flush: u32,
    pub(crate) nodelay: bool,
    pub(crate) updated: bool,
    pub(crate) ts_probe: u32,
    pub(crate) probe_wait: u32,
    pub(crate) incr: u32,
    pub(crate) current: u32,
    /// 被跳过 ACK 多少次就触发快速重传（0 = 关闭）。
    pub(crate) fastresend: u32,

    pub(crate) snd_queue: VecDeque<Seg>,
    pub(crate) rcv_queue: VecDeque<Seg>,
    pub(crate) snd_buf: VecDeque<Seg>,
    pub(crate) rcv_buf: VecDeque<Seg>,
    /// 待回的 ACK：`(sn, ts)`。
    pub(crate) acklist: Vec<(u32, u32)>,

    /// 待发出的 UDP 数据报。调用方取走并发送。
    pub out: VecDeque<Vec<u8>>,
    /// 对端被判定为"死链"（重传次数超限）。
    pub dead: bool,
}

impl Kcp {
    pub fn new(conv: u32, mtu: usize) -> Self {
        let mtu = if mtu == 0 { IKCP_MTU_DEF } else { mtu };
        Self {
            conv,
            mss: mtu - HEADER,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            ssthresh: IKCP_THRESH_INIT,
            rx_rttval: 0,
            rx_srtt: 0,
            rx_rto: IKCP_RTO_DEF,
            rx_minrto: IKCP_RTO_MIN,
            snd_wnd: IKCP_WND_SND,
            rcv_wnd: IKCP_WND_RCV,
            rmt_wnd: IKCP_WND_RCV,
            cwnd: 0,
            probe: 0,
            interval: IKCP_INTERVAL,
            ts_flush: IKCP_INTERVAL,
            nodelay: false,
            updated: false,
            ts_probe: 0,
            probe_wait: 0,
            incr: 0,
            current: 0,
            fastresend: 0,
            snd_queue: VecDeque::new(),
            rcv_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: VecDeque::new(),
            acklist: Vec::new(),
            out: VecDeque::new(),
            dead: false,
        }
    }

    /// 弱网模式：关掉延迟 ACK / 拥塞退让，让重传尽可能激进。
    ///
    /// P2P 通道上只有一条业务流，也不需要和别人共享带宽，
    /// 所以这里默认就把 `nodelay` 打开 —— 这正是选 KCP 而不是 QUIC 的理由。
    pub fn set_nodelay(&mut self, nodelay: bool, interval: u32, fastresend: u32) {
        self.nodelay = nodelay;
        if nodelay {
            self.rx_minrto = IKCP_RTO_NDL;
        } else {
            self.rx_minrto = IKCP_RTO_MIN;
        }
        if interval > 0 {
            self.interval = interval.clamp(1, 5000);
            self.ts_flush = self.interval;
        }
        // 0 表示关闭快速重传
        self.fastresend = fastresend;
        self.incr = 0;
    }

    /// 单段最大载荷。
    pub fn mss(&self) -> usize {
        self.mss
    }

    /// 还有多少字节没被对端确认（写侧积压）。
    pub fn waitsnd(&self) -> usize {
        self.snd_buf.len() + self.snd_queue.len()
    }

    /// 接收队列里已经攒好的字节数。
    pub fn queued_bytes(&self) -> usize {
        self.rcv_queue.iter().map(|s| s.data.len()).sum()
    }

    /// 发送：把一段数据按 `mss` 分片后压入发送队列。
    ///
    /// 返回写入的字节数（当前实现要么全写入要么 0）。
    pub fn send(&mut self, buf: &[u8]) -> usize {
        if buf.is_empty() {
            return 0;
        }
        let mss = self.mss;
        // 一条消息被切成 n 片，frg 从 n-1 递减到 0（接收端据此判断消息边界）
        let count = buf.len().div_ceil(mss);
        if count > 255 {
            // 超过 frg 能表达的上限，KCP 无法承载，直接拒绝
            return 0;
        }
        let count = count as u8;
        for (i, chunk) in buf.chunks(mss).enumerate() {
            let mut seg = Seg::new(chunk.to_vec());
            seg.frg = count - 1 - i as u8;
            self.snd_queue.push_back(seg);
        }
        buf.len()
    }

    /// 定时驱动：推进时间、刷 ACK、必要时重传。
    pub fn update(&mut self, current: u32) {
        self.current = current;
        if !self.updated {
            self.updated = true;
            self.ts_flush = current;
        }
        // 用 wrapping 差，兼容 u32 回绕；`slap` 很大说明中间隔了很久
        // （比如任务被暂停过），也要立刻刷一次
        let mut slap = current.wrapping_sub(self.ts_flush);
        // 时间倒着走（有人用了墙钟又回拨）时 slap 会是个巨大的数，
        // 直接按 ikcp 的做法把基准拉回当前时刻，避免误判成"隔了很久"
        if slap >= 0x8000_0000 {
            self.ts_flush = current;
            slap = 0;
        }
        if slap >= self.interval || slap >= 10_000 {
            self.ts_flush = current;
            self.flush();
        }
    }

    /// 立即刷一次（不等定时器），用于刚写完想马上发出去的场景。
    pub fn flush_now(&mut self, current: u32) {
        self.current = current;
        self.flush();
    }

    /// 收到一个 UDP 数据报。
    pub fn input(&mut self, pkt: &[u8]) -> Result<(), KcpError> {
        let segs = decode_segs(pkt)?;
        for seg in segs {
            if seg.conv != self.conv {
                return Err(KcpError::WrongConv);
            }
            self.handle_seg(&seg);
        }
        Ok(())
    }

    /// 取出一条完整的应用消息；没有拼完整的就返回 `None`。
    ///
    /// **接收侧补上消息大小上限**。
    ///
    /// # 问题
    ///
    /// **发送侧有上限、接收侧没有** —— 又一处"同一语义只加固了一半"：
    ///
    /// | 侧 | 代码 | 行为 |
    /// |---|---|---|
    /// | 发送 | `encode_segs` 的 `if count > 255 { return 0; }` | 有上限 |
    /// | 接收 | 本函数 | **无上限** |
    ///
    /// 真实上界（审计报告自算，我核对一致）：
    /// * 队列段数受 `rcv_wnd` 约束，标准值 **128**；
    /// * 单段 `data` 只受**实际 UDP 数据报**长度约束（≈ 65507 字节）；
    /// * ⇒ 单会话累计 ≈ **128 × 65507 ≈ 8 MB**，且下面 `Vec::with_capacity`
    ///   会**再复制一份** ⇒ 峰值约 2×。
    ///
    /// 而 `KcpListener::accept` 对**任意源地址**无条件建会话、无鉴权
    /// （`conv` 由发起方自定）⇒ 攻击者从多个源 IP 各发一个数据报即可
    /// 建立大量会话，每个都吃掉这些内存。
    ///
    /// # 为什么是 Medium 而不是 High（审计报告主动下调，我同意）
    ///
    /// 1. **1:1 占用，非放大** —— `rcv_queue` 装的是实际收到的数据，
    ///    攻击者要占用 8MB 就得真的发 8MB；
    /// 2. **KCP 默认不启用**（需显式配 `kcpBindPort`）。
    ///
    /// # 上限取值
    ///
    /// 取 64 KiB，与 `http_relay::MAX_HEAD` 同量级，且**远大于** frp 实际
    /// 会用 KCP 承载的单条消息（KCP 在这里只是控制连接的传输层，
    /// 消息都是小 JSON；真正的数据面走工作连接）。
    /// 超限时**清空接收队列**并返回 `None`：这条流已经不可信，
    /// 继续拼下去只会让攻击者拿到更多内存。
    pub fn recv(&mut self) -> Option<Vec<u8>> {
        // 先确认有一条**完整**的消息（最后一片的 frg == 0）
        let complete = {
            let mut total = 0usize;
            let mut found = false;
            for s in &self.rcv_queue {
                // `saturating_add`：段数受 rcv_wnd 约束（不会真的溢出），
                // 但用饱和加法可以免掉"这里要不要担心溢出"的反复思考。
                total = total.saturating_add(s.data.len());
                if s.frg == 0 {
                    found = true;
                    break;
                }
            }
            if found {
                Some(total)
            } else {
                None
            }
        }?;

        // 超限即丢弃整条流，绝不为它分配内存。
        if complete > MAX_RECV_MSG {
            tracing::debug!(
                size = complete,
                limit = MAX_RECV_MSG,
                "KCP 消息超过接收上限，清空接收队列（可能的资源耗尽尝试）"
            );
            self.rcv_queue.clear();
            self.rcv_buf.clear();
            return None;
        }

        let mut out = Vec::with_capacity(complete);
        while let Some(s) = self.rcv_queue.pop_front() {
            let last = s.frg == 0;
            out.extend_from_slice(&s.data);
            if last {
                break;
            }
        }
        Some(out)
    }

    // -----------------------------------------------------------------------

    pub(crate) fn handle_seg(&mut self, seg: &Seg) {
        self.rmt_wnd = seg.wnd as u32;

        // 1) UNA：对端说"这些我都收到了"
        // UNA 的语义是"我已经收到了 una 之前的**所有**段"，
        // 所以 sn == una 的那一段**还没被确认**，绝不能一起删掉 ——
        // 早先这里写成 `> 0`（保留 sn > una），正好把对端最缺的那一段
        // 当已确认丢出 snd_buf，于是它永远不会被重传，整条流就此卡死。
        self.snd_buf
            .retain(|s| i32_from(s.sn.wrapping_sub(seg.una)) >= 0);
        // snd_una 只能前进（u32 会回绕，不能直接用 max 比大小）
        if i32_from(seg.una.wrapping_sub(self.snd_una)) > 0 {
            self.snd_una = seg.una;
        }

        match seg.cmd {
            IKCP_CMD_ACK => {
                // 2) RTT 采样
                let rtt = self.current.wrapping_sub(seg.ts);
                if rtt < 0x8000_0000 {
                    self.update_rtt(rtt);
                }
                // 3) 摘掉被确认的那一段，并给它之后的所有段记一次 fastack
                if let Some(pos) = self.snd_buf.iter().position(|s| s.sn == seg.sn) {
                    self.snd_buf.remove(pos);
                }
                let sn = seg.sn;
                for s in self.snd_buf.iter_mut() {
                    if i32_from(s.sn.wrapping_sub(sn)) > 0 {
                        s.fastack += 1;
                    } else {
                        break;
                    }
                }
            }
            IKCP_CMD_PUSH => {
                // 4) 落在接收窗口内且是新的 → 收下，排 ACK
                let sn = seg.sn;
                if i32_from(sn.wrapping_sub(self.rcv_nxt.wrapping_add(self.rcv_wnd))) < 0
                    && i32_from(sn.wrapping_sub(self.rcv_nxt)) >= 0
                {
                    self.acklist.push((sn, seg.ts));
                    if i32_from(sn.wrapping_sub(self.rcv_nxt)) >= 0 {
                        // 按 sn 升序插入 rcv_buf（去重）
                        if !self.rcv_buf.iter().any(|s| s.sn == sn) {
                            let mut new = seg.clone();
                            new.resendts = 0;
                            let pos = self
                                .rcv_buf
                                .iter()
                                .position(|s| i32_from(s.sn.wrapping_sub(sn)) > 0)
                                .unwrap_or(self.rcv_buf.len());
                            self.rcv_buf.insert(pos, new);
                        }
                        // 把连续的部分搬到 rcv_queue
                        while let Some(front) = self.rcv_buf.front() {
                            if front.sn != self.rcv_nxt
                                || self.rcv_queue.len() >= self.rcv_wnd as usize
                            {
                                break;
                            }
                            let s = self.rcv_buf.pop_front().unwrap();
                            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                            self.rcv_queue.push_back(s);
                        }
                    }
                }
            }
            IKCP_CMD_WASK => self.probe |= IKCP_ASK_TELL,
            IKCP_CMD_WINS => {}
            _ => {}
        }
    }

    pub(crate) fn update_rtt(&mut self, rtt: u32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttval = rtt / 2;
        } else {
            let delta = (rtt as i32) - (self.rx_srtt as i32);
            self.rx_srtt = (self.rx_srtt as i32 + delta / 8) as u32;
            let d = if delta < 0 { -delta } else { delta } as u32;
            self.rx_rttval =
                (self.rx_rttval as i32 + (d as i32 - self.rx_rttval as i32) / 4) as u32;
        }
        let rto = self.rx_srtt + (self.rx_rttval * 4).max(self.interval);
        self.rx_rto = rto.max(self.rx_minrto).min(IKCP_RTO_MAX);
    }

    pub(crate) fn wnd_unused(&self) -> u32 {
        let queued = self.rcv_queue.len() as u32;
        self.rcv_wnd.saturating_sub(queued)
    }

    pub(crate) fn flush(&mut self) {
        let current = self.current;

        // ---- 1) ACK ----
        for (sn, ts) in std::mem::take(&mut self.acklist) {
            let seg = Seg {
                conv: self.conv,
                cmd: IKCP_CMD_ACK,
                frg: 0,
                wnd: self.wnd_unused() as u16,
                ts,
                sn,
                una: self.rcv_nxt,
                data: Vec::new(),
                resendts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            };
            self.emit(&seg);
        }

        // ---- 2) 对端窗口为 0 时定期探测 ----
        if self.rmt_wnd == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = IKCP_PROBE_INIT;
                self.ts_probe = current + self.probe_wait;
            } else if i32_from(current.wrapping_sub(self.ts_probe)) >= 0 {
                self.probe_wait = (self.probe_wait + self.probe_wait / 2).min(IKCP_PROBE_LIMIT);
                self.ts_probe = current + self.probe_wait;
                self.probe |= IKCP_ASK_SEND;
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }
        if self.probe & IKCP_ASK_SEND != 0 {
            self.emit(&Seg {
                conv: self.conv,
                cmd: IKCP_CMD_WASK,
                frg: 0,
                wnd: self.wnd_unused() as u16,
                ts: 0,
                sn: 0,
                una: self.rcv_nxt,
                data: Vec::new(),
                resendts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            });
        }
        if self.probe & IKCP_ASK_TELL != 0 {
            self.emit(&Seg {
                conv: self.conv,
                cmd: IKCP_CMD_WINS,
                frg: 0,
                wnd: self.wnd_unused() as u16,
                ts: 0,
                sn: 0,
                una: self.rcv_nxt,
                data: Vec::new(),
                resendts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            });
        }
        self.probe = 0;

        // ---- 3) 拥塞窗口（nodelay 下不生效，P2P 单流不需要退让）----
        if !self.nodelay {
            if self.cwnd < self.ssthresh {
                self.cwnd += 1;
                self.incr += self.mss as u32;
            } else {
                let incr = (self.mss * self.mss) as u32 / self.incr.max(1) + self.mss as u32 / 16;
                self.incr = 0;
                self.cwnd = (self.cwnd + incr.max(1)).min(self.rmt_wnd.max(1) * 2);
            }
        }

        // 下面的循环要同时改 `snd_buf` 又读其它字段，先把这些值取出来，
        // 否则借不开（Rust 不允许多次借 `self` 的可变/不可变部分重叠）
        let wnd = self.wnd_unused() as u16;
        let rx_rto = self.rx_rto;
        let nodelay = self.nodelay;
        let rcv_nxt = self.rcv_nxt;
        let window = self.snd_wnd.min(self.rmt_wnd);
        let max_sn = self.snd_una.wrapping_add(window);

        // ---- 4) 把发送队列里的段推进发送缓冲 ----
        while i32_from(self.snd_nxt.wrapping_sub(max_sn)) < 0 {
            let Some(mut seg) = self.snd_queue.pop_front() else {
                break;
            };
            seg.conv = self.conv;
            seg.cmd = IKCP_CMD_PUSH;
            seg.wnd = wnd;
            seg.ts = current;
            seg.sn = self.snd_nxt;
            seg.una = rcv_nxt;
            seg.resendts = current;
            seg.rto = rx_rto;
            seg.fastack = 0;
            seg.xmit = 0;
            self.snd_buf.push_back(seg);
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
        }

        // ---- 5) 重传判定 ----
        // 快速重传阈值；0 表示关闭，此时取 u32::MAX 让比较永不成立。
        let fast_limit = if self.fastresend > 0 {
            self.fastresend
        } else {
            u32::MAX
        };
        // 参与窗口运算时必须是个有限值，否则 `cwnd * mss` 会溢出
        let resent = self.fastresend.max(1);
        let rtomin = if nodelay { 0 } else { rx_rto >> 3 };
        let mut lost = false;
        let mut change = 0u32;
        let mut to_emit: Vec<Seg> = Vec::new();

        for seg in self.snd_buf.iter_mut() {
            let mut needsend = false;
            if seg.xmit == 0 {
                needsend = true;
                seg.xmit += 1;
                seg.rto = rx_rto;
                seg.resendts = current + seg.rto + rtomin;
            } else if i32_from(current.wrapping_sub(seg.resendts)) >= 0 {
                // 超时重传：RTO 退避（nodelay 下退避得更慢，避免越丢越慢）
                needsend = true;
                seg.rto += if nodelay {
                    seg.rto / 2
                } else {
                    seg.rto.max(rx_rto)
                };
                seg.xmit += 1;
                seg.resendts = current + seg.rto;
                if seg.xmit >= IKCP_DEADLINK_DEFAULT {
                    lost = true;
                }
                change += 1;
            } else if seg.fastack >= fast_limit {
                // 快速重传：后面的段都到了就说明这段大概率丢了，不等 RTO
                needsend = true;
                seg.fastack = 0;
                seg.rto = rx_rto;
                seg.resendts = current + seg.rto;
                seg.xmit += 1;
                change += 1;
            }
            if needsend {
                seg.ts = current;
                seg.wnd = wnd;
                seg.una = rcv_nxt;
                to_emit.push(seg.clone());
            }
        }
        for s in &to_emit {
            self.emit(s);
        }

        // ---- 6) 收缩窗口 / 判死链 ----
        if change > 0 && !nodelay {
            let inflight = self.snd_nxt.wrapping_sub(self.snd_una);
            self.ssthresh = (inflight / 2).max(IKCP_THRESH_MIN);
            self.cwnd = self.ssthresh + resent;
            self.incr = self.cwnd * self.mss as u32;
        }
        if lost {
            self.ssthresh = IKCP_THRESH_MIN;
            self.cwnd = 1;
            self.incr = self.mss as u32;
            self.dead = true;
        }
    }

    pub(crate) fn emit(&mut self, seg: &Seg) {
        let mut buf = Vec::with_capacity(HEADER + seg.data.len());
        seg.encode(&mut buf);
        self.out.push_back(buf);
    }
}

/// 重传多少次就判定对端已死（ikcp 的 `dead_link`）。
pub(crate) const IKCP_DEADLINK_DEFAULT: u32 = 20;

/// 把"环绕差"当**有符号**理解（KCP 的 `_itimediff`）。
pub(crate) fn i32_from(v: u32) -> i32 {
    v as i32
}

// ---------------------------------------------------------------------------
// 异步流封装
// ---------------------------------------------------------------------------
