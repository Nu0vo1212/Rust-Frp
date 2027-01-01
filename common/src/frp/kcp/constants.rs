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

/// 报文头长度：conv(4) cmd(1) frg(1) wnd(2) ts(4) sn(4) una(4) len(4)。
pub(crate) const HEADER: usize = IKCP_OVERHEAD;

// ---------------------------------------------------------------------------
// 段（ikcp_seg）
// ---------------------------------------------------------------------------
