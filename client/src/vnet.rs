//! 客户端 VirtualNet：把本机 TUN 网卡上的 IP 包灌进服务端的虚拟交换机。
//!
//! # 一句话
//!
//! 给客户端加一块"虚拟网卡"，同网段里其他客户端 ping 得到你、你也 ping 得到它们，
//! 走的全是已有的那条穿透隧道外的独立连接（`vnet_port`）。
//!
//! # 三段式
//!
//! ```text
//!   ① 注册：连 vnet_port，发一行 JSON（带 privilege_key），拿回分配到的地址
//!   ② 建卡：open_tun(name, mtu, "<ip>/<prefix>")  ← 需要 root / CAP_NET_ADMIN
//!   ③ 转发：tun 读 → 封帧 → 写 socket ；socket 读 → 拆帧 → 写 tun
//! ```
//!
//! # 为什么"建卡"只做一次
//!
//! 断线重连要无限重试，但**建设备失败重试一万次也没用** —— 那是权限问题，
//! 得有人去改。所以 TUN 在第一次注册成功后建好并复用；之后每次重连只更新
//! 地址（服务端重启、地址池换网段时地址会变）。
//!
//! # 不碰默认路由
//!
//! 只加一条"本虚拟网段走 TUN"的直连路由（靠 `ip addr add` 的网段地址天然带来）。
//! **绝不**设默认路由 —— 一个默默把你全部流量劫走的内网穿透工具是灾难。
//! 想让整机流量走虚拟网络，请用户自己 `ip route add default via <网关>`。

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use nfrp_common::auth::oidc::TokenSource;
use nfrp_common::config::ClientConfig;
use nfrp_common::vnet::{
    encode_frame, open_tun, read_json_line, take_frame, Subnet, Tun, VnetRegister,
    VnetRegisterResp, MAX_IP_PACKET,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, error, info, warn};

use crate::current_credential;

/// 虚拟网卡名模板。`%d` 交给内核挑号（`nfrp0`、`nfrp1`…），
/// 免得与用户自己建的 `tun0` 撞名。
const TUN_NAME: &str = "nfrp%d";

/// 注册响应的行上限。
const MAX_RESP_LINE: usize = 8 * 1024;

/// 连续失败时的最大重连间隔。
///
/// 与官方 frp v0.71.1 的 `virtualNetReconnectMaxDelay` 对齐（300 秒）。
/// 没有上限的话，指数退避最终会把间隔推到小时级；反过来，如果直接在
/// `1 << n` 上算而不封顶，n 变大后还会溢出成 0，变成疯狂重试 ——
/// 官方这次修的正是后一种。
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(300);

/// 计算第 `consecutive_failures` 次连续失败后的重连间隔。
///
/// 1 次失败用配置的 `reconnect_interval`，之后翻倍，最多 300 秒。
/// `shift` 在 16 处封顶只是为了让 `1u32 << shift` 永远安全；真正的
/// 300 秒上限由最后的 `min` 保证。
fn reconnect_delay(base: Duration, consecutive_failures: u32) -> Duration {
    if consecutive_failures <= 1 {
        return base.min(MAX_RECONNECT_DELAY);
    }
    let shift = (consecutive_failures - 1).min(16);
    base.saturating_mul(1u32 << shift).min(MAX_RECONNECT_DELAY)
}

/// 常驻任务：断线就一直重连，直到进程退出。
pub async fn run(cfg: Arc<ClientConfig>, token_source: Option<Arc<TokenSource>>) -> Result<()> {
    let base = Duration::from_secs(cfg.reconnect_interval.max(1));
    let mut consecutive_failures: u32 = 0;
    let mut tun: Option<Tun> = None;
    // 上一次配到网卡上的地址。重连后地址变了就必须 replace，否则包会以
    // 一个服务端不认识的源地址发出去（查无此人 → 对端回包无处可去）。
    let mut current_spec: Option<String> = None;

    loop {
        match session(&cfg, &token_source, &mut tun, &mut current_spec).await {
            Ok(()) => {
                if consecutive_failures > 0 {
                    info!(
                        failures = consecutive_failures,
                        "VirtualNet 已恢复正常，重置连续失败计数"
                    );
                    consecutive_failures = 0;
                }
                info!("VirtualNet 会话正常结束，{base:?} 后重连");
                tokio::time::sleep(base).await;
            }
            Err(e) => {
                error!("VirtualNet 会话中断：{e:#}");
                // 建设备失败是**不可重试**的：重试一万次还是没权限，
                // 只会把日志刷满。第一种错误直接退出任务，把原因留在日志里。
                if e.to_string().contains("TUN") && tun.is_none() {
                    return Err(e);
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = reconnect_delay(base, consecutive_failures);
                warn!(
                    failures = consecutive_failures,
                    delay = ?delay,
                    "VirtualNet 连续失败，按退避间隔重试"
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// 一次完整的会话：注册 → （首次）建卡 → 转发，直到连接断开。
async fn session(
    cfg: &ClientConfig,
    token_source: &Option<Arc<TokenSource>>,
    tun: &mut Option<Tun>,
    current_spec: &mut Option<String>,
) -> Result<()> {
    let port = cfg.virtual_net.server_port;
    if port == 0 {
        anyhow::bail!(
            "开了 [virtualNet] 但没写 serverPort —— 不知道服务端的 VirtualNet 端口是哪个。\
             请在客户端配置里补上 `serverPort = <服务端 vnet_port>`。"
        );
    }
    let server = format!("{}:{}", cfg.server_addr, port);
    let addr = nfrp_common::util::resolve_addr(&server)
        .await
        .with_context(|| format!("解析 VirtualNet 服务端地址 {server} 失败"))?;
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("连接 VirtualNet 服务端 {addr} 失败"))?;
    stream.set_nodelay(true).ok();

    // ① 注册。token 字段放的是**privilege_key**（不是原始密钥）——
    //    与普通控制连接的 `Login.privilege_key` 完全同一套语义。
    let ts = nfrp_common::util::now_unix_secs() as i64;
    let cred = current_credential(cfg, token_source).await?;
    let reg = VnetRegister {
        client: cfg.client_id.clone(),
        network: cfg.virtual_net.network.clone(),
        address: cfg.virtual_net.address.clone(),
        token: cred.wire_value(ts),
        timestamp: ts,
    };
    stream.write_all(&reg.to_line()?).await?;
    stream.flush().await?;

    let mut resp_buf: Vec<u8> = Vec::with_capacity(256);
    let resp_line = read_json_line(&mut stream, &mut resp_buf, MAX_RESP_LINE)
        .await
        .context("读 VirtualNet 注册应答失败（多半是认证失败或端口不对）")?;
    let resp = VnetRegisterResp::from_line(&resp_line)?;
    if !resp.ok {
        anyhow::bail!("VirtualNet 注册被拒绝：{}", resp.error);
    }
    let ip: std::net::Ipv4Addr = resp
        .address
        .parse()
        .with_context(|| format!("服务端返回的地址无法解析：{:?}", resp.address))?;
    let sub = Subnet::parse(&resp.subnet)
        .with_context(|| format!("服务端返回的网段无法解析：{:?}", resp.subnet))?;
    check_assigned_subnet(&sub)?;
    let mtu = if resp.mtu == 0 { 1400 } else { resp.mtu };
    let spec = format!("{ip}/{}", sub.prefix());

    // ② 建卡（只在第一次）
    match tun {
        None => {
            let gw = resp.gateway.clone();
            let dev = open_tun(TUN_NAME, mtu, Some(&spec), None).with_context(|| {
                format!(
                    "创建虚拟网卡失败（需要 root 或 CAP_NET_ADMIN）。\
                     服务端分配的地址是 {spec}，网关 {gw}"
                )
            })?;
            info!(
                dev = dev.name(),
                %ip,
                subnet = %sub,
                %gw,
                mtu,
                "VirtualNet 网卡已就绪"
            );
            *current_spec = Some(spec);
            *tun = Some(dev);
        }
        Some(dev) => {
            // ③ 重连：地址可能与上次不同，换掉
            if current_spec.as_deref() != Some(spec.as_str()) {
                warn!(
                    old = ?current_spec,
                    new = %spec,
                    "重连后虚拟地址变了，正在更新网卡"
                );
                // 必须把旧地址一起删掉，而不是只 `ip addr replace` 新地址：
                // Linux 的 replace 只匹配同一个 local 地址，换 IP 时会留下
                // 第二个地址；Windows 的 New-NetIPAddress 同理。旧地址的
                // 直连路由会继续把旧网段送进 TUN，表现为重连后一部分流量
                // 黑洞。`replace_address` 负责"先加新、再删旧"。
                let old = current_spec.clone().unwrap_or_default();
                dev.replace_address(&old, &spec)?;
                *current_spec = Some(spec);
            }
            debug!(dev = dev.name(), %ip, "VirtualNet 重连成功");
        }
    }

    relay(stream, tun.as_mut().expect("上面刚保证过")).await
}

/// 双向转发主循环。
///
/// 一个任务同时管两个方向（而不是各开一个）：TUN 的读写共用同一个 fd 与同一个
/// `AsyncFd`，分成两个任务就得拿锁，而"持锁等待可读"会把另一个方向的写
/// 一起卡住 —— 那正是最难查的一类问题。
async fn relay(stream: TcpStream, tun: &mut Tun) -> Result<()> {
    let (mut sock_rd, mut sock_wr) = stream.into_split();
    let mut tun_buf = vec![0u8; MAX_IP_PACKET];
    let mut sock_buf = vec![0u8; MAX_IP_PACKET];
    let mut pending: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            // 本机 → 虚拟网络
            n = tun.read(&mut tun_buf) => {
                let n = n.context("读 TUN 失败")?;
                if n == 0 {
                    anyhow::bail!("TUN 返回 0 字节（设备被删除？）");
                }
                let frame = encode_frame(&tun_buf[..n])?;
                sock_wr.write_all(&frame).await.context("写 VirtualNet socket 失败")?;
                sock_wr.flush().await.ok();
            }
            // 虚拟网络 → 本机
            n = sock_rd.read(&mut sock_buf) => {
                let n = n.context("读 VirtualNet socket 失败")?;
                if n == 0 {
                    // 正常 EOF（服务端重启 / 运维关闭）不是"连接失败"，不应
                    // 触发指数退避；回到 run 的 Ok 分支，按基础间隔重连。
                    info!("服务端关闭了 VirtualNet 连接");
                    return Ok(());
                }
                pending.extend_from_slice(&sock_buf[..n]);
                while let Some(pkt) = take_frame(&mut pending)? {
                    // 写进 TUN 就等于把包交给内核协议栈 —— 内核自己会做去重、
                    // 校验和检查、以及"这不是给我的包"的判断，我们不用管。
                    tun.write_all(&pkt).await.context("写 TUN 失败")?;
                }
            }
        }
    }
}

/// 审计 57：服务端下发的网段前缀必须足够窄。
///
/// `prefix = 0` 时 `Subnet::parse` 会得到 `0.0.0.0/0`，客户端据此给网卡配
/// `{ip}/0` —— 等于装进一条默认路由，全部流量被导进隧道（服务端或中间人
/// 可借此劫持 / 黑洞客户端网络）。这里要求至少 /8。
fn check_assigned_subnet(sub: &Subnet) -> anyhow::Result<()> {
    if sub.prefix() < 8 {
        anyhow::bail!(
            "服务端返回的网段前缀过小（/{}，至少 /8），拒绝建卡",
            sub.prefix()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归测试（对应官方 v0.71.1 的 VNet 重连退避）：
    /// 连续失败要指数增长，但必须有 300 秒硬上限。
    #[test]
    fn 连续失败按指数退避且有上限() {
        let base = Duration::from_secs(5);
        assert_eq!(reconnect_delay(base, 0), base);
        assert_eq!(reconnect_delay(base, 1), base);
        assert_eq!(reconnect_delay(base, 2), Duration::from_secs(10));
        assert_eq!(reconnect_delay(base, 3), Duration::from_secs(20));
        assert_eq!(reconnect_delay(base, 4), Duration::from_secs(40));
        assert_eq!(reconnect_delay(base, 5), Duration::from_secs(80));
        assert_eq!(reconnect_delay(base, 6), Duration::from_secs(160));
        assert_eq!(reconnect_delay(base, 7), MAX_RECONNECT_DELAY);
    }

    /// 错误计数很大时不能因为移位溢出而变成 0（官方这次修的"疯狂重试"）。
    #[test]
    fn 超大失败计数不会溢出成零() {
        let base = Duration::from_secs(5);
        for n in [8, 31, 32, 63, 64, 1000, u32::MAX] {
            assert_eq!(
                reconnect_delay(base, n),
                MAX_RECONNECT_DELAY,
                "consecutive_failures={n} 必须仍然封顶在 300s"
            );
        }
        // 配置的基础间隔本身超过上限时也要收敛到 300s
        assert_eq!(
            reconnect_delay(Duration::from_secs(3600), 1),
            MAX_RECONNECT_DELAY
        );
    }

    /// 审计 57：prefix 过小（尤其 /0）会被装成默认路由，必须拒绝建卡。
    #[test]
    fn 服务端下发的过宽网段必须拒绝() {
        for bad in ["10.0.0.0/0", "0.0.0.0/0", "10.0.0.0/7"] {
            let sub = Subnet::parse(bad).unwrap();
            assert!(check_assigned_subnet(&sub).is_err(), "{bad} 必须被拒");
        }
        for good in ["100.64.0.0/24", "10.0.0.0/8", "172.16.0.0/12"] {
            let sub = Subnet::parse(good).unwrap();
            assert!(check_assigned_subnet(&sub).is_ok(), "{good} 应放行");
        }
    }
}
