use super::*;

/// 确保客户端离开时一定被注销。
///
/// 持有的必须是 [`SessionKey`]（而不是裸 `String`）——
///   这样 `hub.leave()` 才能编译通过，同时保证**离开用的键与加入用的键同源**。
pub(crate) struct JoinGuard {
    pub(crate) hub: Arc<VnetHub>,
    pub(crate) client: SessionKey,
    pub(crate) generation: u64,
}

impl Drop for JoinGuard {
    fn drop(&mut self) {
        self.hub.leave_if_current(&self.client, self.generation);
        debug!(client = %self.client, "VirtualNet 客户端已离开，地址与路由已回收");
    }
}

pub(crate) async fn write_resp(stream: &mut TcpStream, resp: &VnetRegisterResp) -> Result<()> {
    stream.write_all(&resp.to_line()?).await?;
    stream.flush().await?;
    Ok(())
}

/// 服务端自己的 IP（在虚拟网络里）—— 面板展示用。
pub fn gateway_ip(cfg: &ServerConfig) -> Option<Ipv4Addr> {
    let s = cfg.vnet.subnet.trim();
    if s.is_empty() {
        return None;
    }
    let sub = Subnet::parse(s).ok()?;
    if cfg.vnet.gateway.trim().is_empty() {
        return sub.nth(1);
    }
    cfg.vnet.gateway.split('/').next()?.trim().parse().ok()
}

/// 客户端用的：`[virtualNet] serverPort` 与 `vnet_port` 哪个都没写就没法连。
pub fn client_server_port(cfg: &nfrp_common::config::ClientConfig) -> Option<u16> {
    let p = cfg.virtual_net.server_port;
    (p != 0).then_some(p)
}
