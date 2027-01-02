// ---------------------------------------------------------------------------
// 常量（ikcp.go）
// ---------------------------------------------------------------------------

pub(crate) const IKCP_RTO_NDL: u32 = 30; // no delay min rto
pub(crate) const IKCP_RTO_MIN: u32 = 100; // normal min rto
pub(crate) const IKCP_RTO_DEF: u32 = 200;
pub(crate) const IKCP_RTO_MAX: u32 = 60_000;

pub(crate) const IKCP_CMD_PUSH: u8 = 81; // cmd: push data
pub(crate) const IKCP_CMD_ACK: u8 = 82; // cmd: ack
pub(crate) const IKCP_CMD_WASK: u8 = 83; // cmd: window probe (ask)
pub(crate) const IKCP_CMD_WINS: u8 = 84; // cmd: window size (tell)
pub(crate) const IKCP_ASK_SEND: u32 = 1; // need to send IKCP_CMD_WASK
pub(crate) const IKCP_ASK_TELL: u32 = 2; // need to send IKCP_CMD_WINS

pub(crate) const IKCP_WND_SND: u32 = 32;
pub(crate) const IKCP_WND_RCV: u32 = 128;
pub(crate) const IKCP_MTU_DEF: usize = 1400;
pub(crate) const IKCP_INTERVAL: u32 = 10;
pub(crate) const IKCP_OVERHEAD: usize = 24;
pub(crate) const IKCP_FASTACK_LIMIT: u32 = 5;
pub(crate) const IKCP_THRESH_INIT: u32 = 2;
pub(crate) const IKCP_THRESH_MIN: u32 = 2;
pub(crate) const IKCP_PROBE_INIT: u32 = 7000;
pub(crate) const IKCP_PROBE_LIMIT: u32 = 120_000;

/// KCP **接收侧**单条消息的大小上限。
///
/// 发送侧本来就有上限（`encode_segs` 的 `count > 255` 拒绝），接收侧原先
/// **没有** —— 于是单会话在途内存可达 `IKCP_WND_RCV(128) × 65507 ≈ 8 MB`，
/// `recv()` 的 `Vec::with_capacity` 还要再复制一份。
///
/// 取 64 KiB：与 `http_relay::MAX_HEAD` 同量级，且**远大于** frp 实际会用
/// KCP 承载的单条消息（KCP 在这里只是控制连接的传输层，消息都是小 JSON）。
pub(crate) const MAX_RECV_MSG: usize = 64 * 1024;

// 审计 27：KCP 的三条队列一律有界。
//
// 内存上界估算（含 KCP 自身缓冲）：
// * `NET_QUEUE_CAP` × 单条应用写（最大 IKCP_MTU_DEF ≈ 1.4 KiB）≈ 175 KiB
// * `APP_QUEUE_CAP` × 单条 KCP 消息（最大 MAX_RECV_MSG = 64 KiB，实际通常 ≤ 1.4 KiB）
//   ≈ 8 MiB 最坏 / 175 KiB 典型
// * KCP 自身：`snd_wnd`(32) × mss + `rcv_wnd`(128) × mss ≈ 220 KiB
// * `PKT_QUEUE_CAP` × READ_BUF(2048) = 2 MiB（listener 级，所有会话共享）
//
// 其中 `snd_queue` 原本是无界 VecDeque：驱动循环会用 `waitsnd()` 闸门
// 限制它，避免把有界队列的压力继续倒进 KCP 内部。
pub(crate) const NET_QUEUE_CAP: usize = 128;
pub(crate) const APP_QUEUE_CAP: usize = 128;
pub(crate) const PKT_QUEUE_CAP: usize = 1024;
pub(crate) const KCP_SND_QUEUE_LIMIT: usize = 64;

/// 报文头长度：conv(4) cmd(1) frg(1) wnd(2) ts(4) sn(4) una(4) len(4)。
pub(crate) const HEADER: usize = IKCP_OVERHEAD;

// ---------------------------------------------------------------------------
// 段（ikcp_seg）
// ---------------------------------------------------------------------------
