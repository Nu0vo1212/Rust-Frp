//! 客户端 P2P 打洞：牵线、QUIC/KCP 直连与流封装。
//!
//! 主职责：
//! 1. 访客/provider 入口（entry）
//! 2. 打洞总线与路由（route）
//! 3. 牵线与 UDP 打洞循环（rendezvous）
//! 4. QUIC / KCP 直连（transports）
//! 5. 握手问候（handshake）
//! 6. QUIC 配置（quic_config）
//! 7. 流封装与 STUN 探测（stream）
//! 8. 单元测试（tests）

mod entry;
mod handshake;
mod quic_config;
mod rendezvous;
mod route;
mod stream;
mod transports;

#[cfg(test)]
mod tests;

pub(crate) use anyhow::{anyhow, bail, Context as _, Result};
#[cfg(feature = "kcp")]
pub(crate) use nfrp_common::frp::kcp::{self, KcpStream};
pub(crate) use nfrp_common::{
    config::{ClientConfig, ProxyConfig},
    frp::msg::{constant_time_eq, NatHoleClient, NatHoleResp, NatHoleVisitor},
    p2p::{self, Packet, Role, Transport, SERVER_NAME},
};
pub(crate) use quinn::{
    Connection, Endpoint, EndpointConfig, RecvStream, SendStream, TokioRuntime,
};
pub(crate) use std::{
    collections::HashMap,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};
pub(crate) use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    time::Instant,
};
pub(crate) use tracing::{debug, info, warn};

/// 一次 P2P 尝试的总时限：超过就认定打洞失败，回退中继。
// 单元测试里放宽：CI 的 windows-latest 在高负载下 8 秒会偶发超时
// （full_p2p_over_rendezvous_with_kcp 在 2026-11-19 的首轮 CI 上就是这样红的，
//  本机同一测试 0.45 秒通过）。生产行为一个字都没改。
#[cfg(test)]
const PUNCH_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(not(test))]
const PUNCH_TIMEOUT: Duration = Duration::from_secs(8);
/// 打洞包的发送间隔：比 QUIC 的重传间隔密一些，保证洞一直是热的。
const PUNCH_INTERVAL: Duration = Duration::from_millis(50);
/// 牵线阶段 HELLO 的重发间隔（UDP 会丢包，且要等慢一拍的对端）。
const HELLO_INTERVAL: Duration = Duration::from_millis(200);
/// 口令长度（`handshake_token` 是 32 字节的十六进制）。
const TOKEN_LEN: usize = 64;
/// QUIC 心跳间隔：必须**小于** NAT 的 UDP 映射老化时间（常见 30s），
/// 否则洞会在空闲期间悄悄关掉，数据再也过不去。
const KEEP_ALIVE: Duration = Duration::from_secs(5);
/// 空闲超时：心跳断了这么久就认为对端没了。
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// 端口预测时额外开的采样 socket 数（含主 socket）。
///
/// 3 个样本足够判出步长（两个差值），再多只会让 NAT 表变胖、也拖慢牵线。
const PREDICT_SAMPLES: usize = 3;
/// 多个候选端口之间发起握手的错峰间隔。
const CANDIDATE_STAGGER: Duration = Duration::from_millis(60);
/// KCP 模式下先发几轮裸打洞包再开始握手（等价于 QUIC 的持续打洞）。
#[cfg(feature = "kcp")]
const KCP_PUNCH_ROUNDS: u32 = 6;

#[allow(unused_imports)]
pub(crate) use entry::*;
#[allow(unused_imports)]
pub(crate) use handshake::*;
#[allow(unused_imports)]
pub(crate) use quic_config::*;
#[allow(unused_imports)]
pub(crate) use rendezvous::*;
#[allow(unused_imports)]
pub(crate) use route::*;
#[allow(unused_imports)]
pub(crate) use stream::*;
#[allow(unused_imports)]
pub(crate) use transports::*;

#[allow(unused_imports)]
pub use entry::{accept_as_provider, connect_as_visitor};
#[allow(unused_imports)]
pub use route::{serve_as_provider, setup, try_punch_as_visitor, P2PRoute, PunchBus};
#[allow(unused_imports)]
pub use stream::P2PStream;
