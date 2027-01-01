use super::*;

// ---------------------------------------------------------------------------
// QUIC 直连
// ---------------------------------------------------------------------------

/// 依次（错峰）尝试每个候选端口，任何一个握手成功就返回。
pub(crate) async fn quic_connect_any(
    endpoint: &Endpoint,
    candidates: &[SocketAddr],
    sid: &str,
) -> Result<Connection> {
    if candidates.is_empty() {
        bail!("牵线没有给出任何候选地址");
    }
    let deadline = Instant::now() + PUNCH_TIMEOUT;
    let cfg = client_config()?;

    // 只有一个候选时不必兴师动众
    if candidates.len() == 1 {
        let connecting = endpoint
            .connect_with(cfg, candidates[0], SERVER_NAME)
            .map_err(|e| anyhow!("发起 QUIC 连接失败：{e}"))?;
        return tokio::time::timeout_at(deadline, connecting)
            .await
            .map_err(|_| anyhow!("QUIC 握手超时（打洞未成功）"))?
            .map_err(|e| anyhow!("QUIC 握手失败：{e}"));
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    for (i, addr) in candidates.iter().enumerate() {
        let ep = endpoint.clone();
        let cfg = cfg.clone();
        let addr = *addr;
        let tx = tx.clone();
        tokio::spawn(async move {
            // 错峰：一窝蜂发 Initial 容易把 NAT 表打爆，也浪费带宽
            tokio::time::sleep(CANDIDATE_STAGGER * i as u32).await;
            let r = match ep.connect_with(cfg, addr, SERVER_NAME) {
                Ok(c) => c.await.map_err(|e| anyhow!("QUIC 握手失败（{addr}）：{e}")),
                Err(e) => Err(anyhow!("发起 QUIC 连接失败（{addr}）：{e}")),
            };
            let _ = tx.send((addr, r));
        });
    }
    drop(tx);

    let mut last_err = None;
    let mut pending = candidates.len();
    while pending > 0 {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some((addr, Ok(conn)))) => {
                debug!(%addr, %sid, "候选端口握手成功");
                return Ok(conn);
            }
            Ok(Some((_addr, Err(e)))) => {
                last_err = Some(e);
                pending -= 1;
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("QUIC 握手超时（打洞未成功）")))
}

/// 等一个入站 QUIC 连接；只认牵线下发过的那个 **IP**。
///
/// 端口不再要求完全一致：端口预测场景下 visitor 的实际源端口本来就是
/// 猜出来的，要求逐字节相等等于把预测功能废掉。真正的身份校验在
/// [`greet_server`] 那一步（一次一变的会话口令）。
pub(crate) async fn quic_accept(
    endpoint: &Endpoint,
    expect_ip: Option<std::net::IpAddr>,
    deadline: Instant,
) -> Result<Connection> {
    let incoming = tokio::time::timeout_at(deadline, endpoint.accept())
        .await
        .map_err(|_| anyhow!("等待入站 P2P 连接超时（打洞未成功）"))?
        .ok_or_else(|| anyhow!("QUIC endpoint 已关闭"))?;
    let conn = incoming
        .accept()
        .map_err(|e| anyhow!("接受 QUIC 连接失败：{e}"))?
        .await
        .map_err(|e| anyhow!("QUIC 握手失败：{e}"))?;
    let remote = conn.remote_address();
    if let Some(ip) = expect_ip {
        if remote.ip() != ip {
            conn.close(0u32.into(), b"unexpected peer");
            bail!("拒绝来自 {remote} 的 P2P 连接（牵线下发的 IP 是 {ip}）");
        }
    }
    Ok(conn)
}

// ---------------------------------------------------------------------------
// KCP 直连
// ---------------------------------------------------------------------------

/// KCP 侧 visitor：先打几轮洞，再向每个候选端口建 KCP 会话，口令对上就算成功。
#[cfg(feature = "kcp")]
pub(crate) async fn kcp_connect_any(
    sock: UdpSocket,
    candidates: &[SocketAddr],
    sid: &str,
) -> Result<KcpStream> {
    let conv = kcp::conv_from_sid(sid);
    if candidates.is_empty() {
        bail!("牵线没有给出任何候选地址");
    }
    // 先发裸包开洞：KCP 的第一个包如果打在没开的洞上，会直接被 NAT 丢掉
    for _ in 0..KCP_PUNCH_ROUNDS {
        for c in candidates {
            let _ = sock.send_to(p2p::PUNCH_MAGIC, c).await;
        }
        tokio::time::sleep(PUNCH_INTERVAL).await;
    }
    debug!(first = %candidates[0], total = candidates.len(), %sid, "KCP 开始建链（未锁定前会轮流试候选）");
    Ok(KcpStream::spawn_candidates(
        std::sync::Arc::new(sock),
        candidates,
        conv,
        None,
    ))
}

/// KCP 侧 provider：边打洞边等第一个数据报，从中认出 visitor。
#[cfg(feature = "kcp")]
pub(crate) async fn kcp_accept(
    sock: UdpSocket,
    candidates: &[SocketAddr],
    expect_ip: Option<std::net::IpAddr>,
    sid: &str,
    timeout: Duration,
) -> Result<KcpStream> {
    let conv = kcp::conv_from_sid(sid);
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 2048];
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            bail!("等待入站 P2P 连接超时（打洞未成功）");
        }
        // 打洞与收包交替进行：只在开头打一轮是不够的，
        // NAT 上的洞要靠持续的出站包维持
        for c in candidates {
            let _ = sock.send_to(p2p::PUNCH_MAGIC, c).await;
        }
        match tokio::time::timeout(remain.min(PUNCH_INTERVAL * 4), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if let Some(ip) = expect_ip {
                    if from.ip() != ip {
                        debug!(%from, "忽略陌生来源的 P2P 报文");
                        continue;
                    }
                }
                debug!(%from, %sid, "KCP 收到首个数据报，开始建链");
                return Ok(KcpStream::spawn(
                    std::sync::Arc::new(sock),
                    from,
                    conv,
                    Some(buf[..n].to_vec()),
                ));
            }
            Ok(Err(e)) => return Err(e).context("读取 P2P 数据报失败"),
            Err(_) => continue,
        }
    }
}
