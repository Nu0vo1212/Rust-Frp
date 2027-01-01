use super::*;

#[derive(Clone, Debug)]
pub(crate) struct Seg {
    pub(crate) conv: u32,
    pub(crate) cmd: u8,
    pub(crate) frg: u8,
    pub(crate) wnd: u16,
    pub(crate) ts: u32,
    pub(crate) sn: u32,
    pub(crate) una: u32,
    pub(crate) data: Vec<u8>,
    /// 下次重传的时间戳。
    pub(crate) resendts: u32,
    /// 该段的重传超时。
    pub(crate) rto: u32,
    /// 被"跳过的 ACK"计数：达到上限就触发快速重传。
    pub(crate) fastack: u32,
    /// 已发送次数。
    pub(crate) xmit: u32,
}

impl Seg {
    pub(crate) fn new(data: Vec<u8>) -> Self {
        Self {
            conv: 0,
            cmd: 0,
            frg: 0,
            wnd: 0,
            ts: 0,
            sn: 0,
            una: 0,
            data,
            resendts: 0,
            rto: 0,
            fastack: 0,
            xmit: 0,
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_le_bytes());
        out.push(self.cmd);
        out.push(self.frg);
        out.extend_from_slice(&self.wnd.to_le_bytes());
        out.extend_from_slice(&self.ts.to_le_bytes());
        out.extend_from_slice(&self.sn.to_le_bytes());
        out.extend_from_slice(&self.una.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
    }
}

/// 从一个数据报里切出所有段（KCP 允许一个 UDP 包里装多个段）。
pub(crate) fn decode_segs(pkt: &[u8]) -> Result<Vec<Seg>, KcpError> {
    let mut segs = Vec::new();
    let mut i = 0usize;
    while i + HEADER <= pkt.len() {
        let conv = u32::from_le_bytes(pkt[i..i + 4].try_into().unwrap());
        let cmd = pkt[i + 4];
        let frg = pkt[i + 5];
        let wnd = u16::from_le_bytes(pkt[i + 6..i + 8].try_into().unwrap());
        let ts = u32::from_le_bytes(pkt[i + 8..i + 12].try_into().unwrap());
        let sn = u32::from_le_bytes(pkt[i + 12..i + 16].try_into().unwrap());
        let una = u32::from_le_bytes(pkt[i + 16..i + 20].try_into().unwrap());
        let len = u32::from_le_bytes(pkt[i + 20..i + 24].try_into().unwrap()) as usize;
        i += HEADER;
        if pkt.len() - i < len {
            return Err(KcpError::Truncated);
        }
        // **单段数据长度不得超过 MTU**。
        //
        // `len` 是 u32 字段，原先只受"实际数据报长度"约束 ——
        // 一个 65507 字节的 UDP 数据报就能塞进一个 65507 字节的段。
        // 正常的 KCP 实现里单段 data 绝不会超过 MTU（默认 1400），
        // 这里按 MTU 收紧，把"用巨段撑爆接收队列"这条路一并堵掉。
        //
        // 与 `recv()` 里的总长上限是**两层**：这一层挡住巨段，
        // 那一层挡住"很多正常段拼成巨消息"。
        if len > IKCP_MTU_DEF {
            return Err(KcpError::SegTooLarge {
                len,
                mtu: IKCP_MTU_DEF,
            });
        }
        segs.push(Seg {
            conv,
            cmd,
            frg,
            wnd,
            ts,
            sn,
            una,
            data: pkt[i..i + len].to_vec(),
            resendts: 0,
            rto: 0,
            fastack: 0,
            xmit: 0,
        });
        i += len;
    }
    if segs.is_empty() {
        return Err(KcpError::TooShort);
    }
    Ok(segs)
}

#[derive(Debug, thiserror::Error)]
pub enum KcpError {
    #[error("KCP 数据报过短")]
    TooShort,
    #[error("KCP 数据报被截断")]
    Truncated,
    /// 单段数据长度超过 MTU 上限。
    #[error("KCP 单段数据 {len} 字节超过 MTU 上限 {mtu}")]
    SegTooLarge { len: usize, mtu: usize },
    #[error("KCP 会话号不匹配")]
    WrongConv,
    #[error("KCP 连接已断开")]
    Dead,
}

// ---------------------------------------------------------------------------
// KCP 状态机
// ---------------------------------------------------------------------------
