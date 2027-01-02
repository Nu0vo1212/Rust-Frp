//! VirtualNet 公共层：帧编解码、IPv4/ICMP 处理、地址池与注册消息。
//!
//! 主职责：
//! 1. VirtualNetConfig 校验（config）
//! 2. 帧编解码（frame）
//! 3. IPv4 / ICMP 处理（ip）
//! 4. Subnet / IpPool / Switch（net）
//! 5. 注册消息（register）
//! 6. TUN 平台分派（本文件）
//! 7. 单元测试（tests）

mod config;
mod frame;
mod ip;
mod net;
mod register;

/// Wintun 读线程状态机（仅 Windows 生产代码使用；`cfg(test)` 下全平台编译以便单测）。
#[cfg(any(target_os = "windows", test))]
mod wintun_read_loop;

use crate::config::default_vnet_network as default_network;

#[cfg(test)]
mod tests;

pub(crate) use std::collections::HashMap;
pub(crate) use std::net::Ipv4Addr;

pub(crate) use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// TUN 设备
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod tun_linux;

#[cfg(target_os = "linux")]
pub use tun_linux::{open_tun, Tun};

// Windows 用 Wintun（WireGuard 项目的开源 TUN 驱动）。
//
// 与 Linux 版走**同一套上层逻辑**（地址分配 / 路由 / 帧编解码都是平台无关的），
// 只有"打开设备 + 读写 IP 包"这一段是平台特定的。
//
// 运行时需要 `wintun.dll`（架构必须匹配），没装时报错信息会写清下载地址与
// 放置位置；创建适配器需要管理员权限，被拒时会明确提示。
#[cfg(target_os = "windows")]
mod tun_windows;

#[cfg(target_os = "windows")]
pub use tun_windows::{open_tun, Tun};

/// 其余平台（macOS 等）：把话说清楚，而不是假装支持。
///
/// macOS 的 `utun` 每个包还多一层 4 字节地址族头，且无法在当前环境里真跑一遍
/// —— 而**没跑过的平台代码比明确的报错更危险**。
///
/// 好在平台无关的部分（地址分配、路由表、帧编解码）都已实现并单测覆盖，
/// 补上 TUN 只需要实现这一个函数。
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn open_tun(
    _name: &str,
    _mtu: u32,
    _addr: Option<&str>,
    _peer: Option<&str>,
) -> anyhow::Result<Tun> {
    anyhow::bail!(
        "VirtualNet 的 TUN 设备在本平台尚未实现（已支持 Linux 的 /dev/net/tun 与 \
         Windows 的 Wintun）。macOS 的 utun 每个包多一层 4 字节地址族头，\
         且无法在本项目的验证环境里真跑一遍 —— 没跑过的平台代码比明确的报错更危险，\
         所以这里宁可拒绝。\
         服务端转发逻辑本身是跨平台的，可用 Linux 或 Windows 客户端与服务端验证整条链路。"
    )
}

/// 其余平台（macOS 等）的占位类型：**永远构造不出来**，但要和 Linux/Windows 版有同样的
/// 外形（方法名、trait 实现），否则上层那份平台无关的转发循环在 Windows 上
/// 连编译都过不了 —— 那就等于把"不支持"变成了"整个客户端编不出来"。
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub struct Tun {
    /// 不可能被构造出来，所以这些方法体在运行时永远不会执行。
    _never: std::convert::Infallible,
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl Tun {
    pub fn name(&self) -> &str {
        match self._never {}
    }

    pub fn mtu(&self) -> u32 {
        match self._never {}
    }

    pub fn set_address(&self, _addr_spec: &str) -> anyhow::Result<()> {
        match self._never {}
    }

    pub fn replace_address(&self, _old_spec: &str, _new_spec: &str) -> anyhow::Result<()> {
        match self._never {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl tokio::io::AsyncRead for Tun {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self._never {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl tokio::io::AsyncWrite for Tun {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self._never {}
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self._never {}
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self._never {}
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

pub use config::VirtualNetConfig;
#[allow(unused_imports)]
pub(crate) use config::*;
#[allow(unused_imports)]
pub(crate) use frame::*;
#[allow(unused_imports)]
pub(crate) use ip::*;
#[allow(unused_imports)]
pub(crate) use net::*;
#[allow(unused_imports)]
pub(crate) use register::*;

#[allow(unused_imports)]
pub use frame::{encode_frame, take_frame, MAX_FRAME, MAX_IP_PACKET};
#[allow(unused_imports)]
pub use ip::{checksum, icmp_echo_reply, is_icmp_echo_request, parse_ipv4, IpHeader};
#[allow(unused_imports)]
pub use net::{IpPool, Subnet, Switch};
#[allow(unused_imports)]
pub use register::{read_json_line, VnetRegister, VnetRegisterResp};
