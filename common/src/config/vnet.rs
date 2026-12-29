//! VirtualNet 配置结构（`[virtualNet]` / `[vnet]`）。
//!
//! 独立放在 `config` 下（不受 `vnet` feature 门控），这样即便在
//! `--no-default-features` 裁剪构建中，客户端与服务端依然能正常解析配置，
//! 并在用户显式配置了 `[virtualNet]` / `[vnet]` 时给出明确拒绝提示，
//! 而不是在编译期报错或静默忽略。

use serde::{Deserialize, Serialize};

/// 虚拟网络配置（客户端 `[virtualNet]` / 服务端 `[vnet]`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VirtualNetConfig {
    /// 本机在虚拟网络里的地址，形如 `100.64.0.2`（或带前缀 `100.64.0.2/24`）。
    /// 留空且 `autoAssign = true` 时由服务端分配。
    pub address: String,
    /// 服务端在虚拟网络里的地址（客户端把非本网段流量发给它）。
    pub gateway: String,
    /// 由服务端自动分配地址。
    ///
    /// 官方 frp 的 vnet 走 DHCP 式的自动分配；这里用服务端地址池，
    /// 客户端登录时申请、断线时归还。
    #[serde(rename = "autoAssign")]
    pub auto_assign: bool,
    /// 虚拟网络名。同名客户端互通，不同名互相隔离 ——
    /// 一台服务端可以同时承载多个互不相干的虚拟网络。
    #[serde(default = "default_network")]
    pub network: String,
    /// 虚拟网段（服务端用它分配地址），形如 `100.64.0.0/24`。
    pub subnet: String,
    /// MTU。默认 1400：隧道本身有开销，取小了比被分片强。
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    /// **服务端** VirtualNet 的监听端口（客户端填这一项指路）。
    ///
    /// 服务端自己用顶层 `vnet_port`（两者等价，写哪个都认）。
    /// 单独一个端口而不是复用控制端口：虚拟网络是长时间高速的纯数据流，
    /// 混在控制通道里会拖慢心跳与面板命令，出故障时也不好隔离。
    #[serde(default, rename = "serverPort", alias = "port")]
    pub server_port: u16,
}

pub(crate) fn default_network() -> String {
    "default".into()
}

fn default_mtu() -> u32 {
    1400
}

impl Default for VirtualNetConfig {
    fn default() -> Self {
        Self {
            address: String::new(),
            gateway: String::new(),
            auto_assign: false,
            network: default_network(),
            subnet: String::new(),
            mtu: default_mtu(),
            server_port: 0,
        }
    }
}

impl VirtualNetConfig {
    /// 是否要用虚拟网络：写了地址、或者要求自动分配。
    pub fn is_enabled(&self) -> bool {
        !self.address.trim().is_empty() || self.auto_assign
    }
}
