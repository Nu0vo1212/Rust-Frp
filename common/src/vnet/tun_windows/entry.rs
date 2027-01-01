use super::*;

/// `/24` → `255.255.255.0`。返回 `None` 表示前缀非法。
pub(crate) fn prefix_to_mask(prefix: &str) -> Option<String> {
    let n: u32 = prefix.trim().parse().ok()?;
    if n > 32 {
        return None;
    }
    // 前缀 0 是合法的（0.0.0.0），要用 u64 移位避免 u32 左移 32 位溢出
    let mask: u32 = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    Some(format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xFF,
        (mask >> 16) & 0xFF,
        (mask >> 8) & 0xFF,
        mask & 0xFF
    ))
}

#[link(name = "kernel32")]
extern "system" {
    pub(crate) fn WaitForMultipleObjectsEx(
        count: Dword,
        handles: *const Handle,
        wait_all: Bool,
        ms: Dword,
        alertable: Bool,
    ) -> Dword;
}

/// 打开一个 Wintun 设备。签名与 Linux 版一致，便于上层平台无关。
pub fn open_tun(
    name: &str,
    mtu: u32,
    addr: Option<&str>,
    _peer: Option<&str>,
) -> anyhow::Result<Tun> {
    let tun = Tun::create(name, mtu)?;
    if let Some(a) = addr {
        // 失败就把设备还回去 —— 留一个没地址的网卡只会误导人
        if let Err(e) = tun.set_address(a) {
            drop(tun);
            return Err(e);
        }
    }
    Ok(tun)
}
