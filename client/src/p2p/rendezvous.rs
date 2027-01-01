use super::*;

// ---------------------------------------------------------------------------
// 牵线
// ---------------------------------------------------------------------------

/// 牵线的结果：对端的公网地址（可能多个）+ 双方共用的传输。
pub(crate) struct Rendezvous {
    /// 服务端观察到的对端地址（第一个是它连服务端时用的那个）。
    pub(crate) addrs: Vec<SocketAddr>,
    /// 展开后的候选地址（含端口预测结果）。
    pub(crate) candidates: Vec<SocketAddr>,
    pub(crate) transport: Transport,
}

/// 与服务端交换公网地址：反复发 HELLO，直到收到属于自己的 PEER/PEERS。
///
/// 除了主 socket，还会临时多开 [`PREDICT_SAMPLES`] - 1 个 socket 各发一份
/// HELLO —— 服务端由此观察到一段**端口序列**，peer 拿它做端口预测。
/// 这些采样 socket 用完即弃，真正承载数据的始终是主 socket。
pub(crate) async fn rendezvous(
    sock: &UdpSocket,
    server: &SocketAddr,
    role: Role,
    sid: &str,
    transport: Transport,
    window: u16,
) -> Result<Rendezvous> {
    let hello =
        p2p::encode_hello(role, sid, transport).context("sid 长度不是 32，无法编码 HELLO")?;

    // 采样 socket：连续 bind，端口相邻，NAT 分配出来的公网端口也倾向于相邻
    let mut probes: Vec<UdpSocket> = Vec::new();
    if window > 0 {
        for _ in 1..PREDICT_SAMPLES {
            match UdpSocket::bind(any_addr(server)).await {
                Ok(s) => probes.push(s),
                Err(e) => {
                    debug!("开采样 socket 失败，端口预测样本会少一个：{e}");
                    break;
                }
            }
        }
    }

    let deadline = Instant::now() + PUNCH_TIMEOUT;
    let mut buf = [0u8; 512];
    let mut ticker = tokio::time::interval(HELLO_INTERVAL);
    ticker.tick().await; // 丢掉立即触发的那一次，先发再等更合理

    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            bail!("等待服务端牵线下发对端地址超时（{PUNCH_TIMEOUT:?}）");
        }
        // 主 socket 先发：服务端回包只会回到主 socket
        sock.send_to(&hello, server)
            .await
            .context("发送 HELLO 失败")?;
        for p in &probes {
            let _ = p.send_to(&hello, server).await;
        }
        let got = tokio::time::timeout(remain, sock.recv_from(&mut buf)).await;
        match got {
            Ok(Ok((n, _from))) => {
                // sid 是 128 位随机值，对得上就足以证明这是本次会话的回包，
                // 所以不校验源地址（服务端多网卡时它未必是解析出来的那个 IP）
                match p2p::decode(&buf[..n]) {
                    Some(Packet::Peers {
                        role: r,
                        sid: s,
                        transport: t,
                        addrs,
                    }) if s == sid && r == role.peer() => {
                        return Ok(build_rendezvous(addrs, t, window));
                    }
                    Some(Packet::Peer {
                        role: r,
                        sid: s,
                        transport: t,
                        addr,
                    }) if s == sid && r == role.peer() => {
                        return Ok(build_rendezvous(vec![addr], t, window));
                    }
                    other => debug!(?other, "忽略非预期的牵线报文"),
                }
            }
            Ok(Err(e)) => return Err(e).context("读取牵线响应失败"),
            Err(_) => bail!("等待服务端牵线下发对端地址超时（{PUNCH_TIMEOUT:?}）"),
        }
        tokio::time::sleep(HELLO_INTERVAL).await;
    }
}

pub(crate) fn build_rendezvous(
    addrs: Vec<SocketAddr>,
    transport: Transport,
    window: u16,
) -> Rendezvous {
    let candidates = if window > 0 {
        p2p::expand_candidates(&addrs, window)
    } else {
        addrs.clone()
    };
    Rendezvous {
        addrs,
        candidates,
        transport,
    }
}

/// 按对端地址族挑一个"任意地址"用于绑定本地端口。
pub(crate) fn any_addr(remote: &SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .expect("硬编码的任意地址必然合法")
}

// ---------------------------------------------------------------------------
// 打洞
// ---------------------------------------------------------------------------

/// 持续向**所有**候选地址发裸 UDP 包，直到 deadline。
///
/// 打一批而不是打一个，正是端口预测的关键：对称 NAT 下我们只能给出一组
/// 猜测，把它们全打一遍，命中任何一个，NAT 上就留下了对应的洞。
pub(crate) async fn punch_loop(sock: UdpSocket, candidates: Vec<SocketAddr>, deadline: Instant) {
    while Instant::now() < deadline {
        for c in &candidates {
            if sock.send_to(p2p::PUNCH_MAGIC, c).await.is_err() {
                return;
            }
        }
        tokio::time::sleep(PUNCH_INTERVAL).await;
    }
}
