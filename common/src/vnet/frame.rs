#[allow(unused_imports)]
use super::*;

// ---------------------------------------------------------------------------
// 帧编解码（与官方 frp pkg/vnet/message.go 一致）
// ---------------------------------------------------------------------------

/// 单帧上限，与官方一致（1 MiB）。防止对端用一个巨大的长度前缀把内存打爆。
pub const MAX_FRAME: usize = 1024 * 1024;

/// 一个 IP 报文的字节数上限（IPv4 头 20 + 载荷 65535，取整 65536）。
pub const MAX_IP_PACKET: usize = 65536;

/// 把一帧组好（4 字节小端长度 + 载荷）。
pub fn encode_frame(payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    if payload.is_empty() {
        anyhow::bail!("vnet 帧长度不能为 0");
    }
    if payload.len() > MAX_FRAME {
        anyhow::bail!("vnet 帧过大：{} > {MAX_FRAME}", payload.len());
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// 从缓冲区里取出一帧。返回 `Ok(None)` 表示"还不够一帧，继续读"。
///
/// 消费掉的那部分会从 `buf` 头部移除，所以循环调用即可。
pub fn take_frame(buf: &mut Vec<u8>) -> anyhow::Result<Option<Vec<u8>>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let n = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if n == 0 {
        anyhow::bail!("vnet 帧长度为 0");
    }
    if n > MAX_FRAME {
        anyhow::bail!("vnet 帧过大：{n} > {MAX_FRAME}");
    }
    if buf.len() < 4 + n {
        return Ok(None);
    }
    let payload = buf[4..4 + n].to_vec();
    buf.drain(..4 + n);
    Ok(Some(payload))
}
