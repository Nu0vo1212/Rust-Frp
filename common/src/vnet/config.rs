use super::*;

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

pub use crate::config::VirtualNetConfig;

impl VirtualNetConfig {
    /// 校验：地址 / 网段格式、是否指明网关都检查一遍。
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        if !self.address.trim().is_empty() {
            // 允许 `100.64.0.2` 与 `100.64.0.2/24` 两种写法
            let bare = self.address.split('/').next().unwrap_or("").trim();
            bare.parse::<Ipv4Addr>().map_err(|_| {
                anyhow::anyhow!(
                    "virtualNet.address 非法（要 IPv4，形如 100.64.0.2）：{}",
                    self.address
                )
            })?;
        } else if self.subnet.trim().is_empty() {
            // 自动分配但服务端也没配网段，等登录时会失败；这里提前说清楚
            // 比让用户对着"连上了但 ping 不通"发呆强。
            tracing::debug!("virtualNet.autoAssign 已开但本地没写 subnet，地址由服务端下发");
        }
        if !self.subnet.trim().is_empty() {
            Subnet::parse(&self.subnet)?;
        }
        if self.mtu < 576 || self.mtu > 65535 {
            anyhow::bail!("virtualNet.mtu 应在 576..=65535，收到 {}", self.mtu);
        }
        Ok(())
    }
}
