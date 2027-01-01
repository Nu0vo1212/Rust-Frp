use super::*;

// ---------------------------------------------------------------------------
// 应用握手
// ---------------------------------------------------------------------------

/// visitor：先写口令，再等对方回**由同一 `secret_key` 派生的应答口令**；
/// 之后这条流就是数据通道。
///
/// 旧协议只校验"对方回没回固定的
/// `RTNL-OK`"。牵线 HELLO 无鉴权且 sid 明文，攻击者冒充 provider 时事
/// 实上不需要任何秘密就能被接受 —— visitor 会把用户流量交给它。
/// 现在校验的应答由 `handshake_ack(secret_key, sid)` 派生，攻击者不知道
/// `secret_key` 就答不上来；答不上来时这里直接失败，调用方按既有逻辑
/// 回退 stcp 中继。
pub(crate) async fn greet_client<S>(s: &mut S, sid: &str, secret_key: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 注意：这里**不能**关掉写方向 —— 这条流握手完还要继续当数据通道用
    s.write_all(p2p::handshake_token(secret_key, sid).as_bytes())
        .await?;
    let expect = p2p::handshake_ack(secret_key, sid);
    let mut got = vec![0u8; expect.len()];
    tokio::time::timeout(PUNCH_TIMEOUT, s.read_exact(&mut got))
        .await
        .map_err(|_| anyhow!("等待 P2P 握手响应超时"))??;
    let got = String::from_utf8(got).map_err(|_| anyhow!("P2P 握手响应不是 UTF-8"))?;
    if !constant_time_eq(&got, &expect) {
        bail!("对端未能证明持有 secret_key（P2P 握手应答不匹配）");
    }
    Ok(())
}

/// provider：读口令并校验，校验通过才回**由 `secret_key` 派生的应答口令**。
pub(crate) async fn greet_server<S>(s: &mut S, sid: &str, secret_key: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut got = vec![0u8; TOKEN_LEN];
    tokio::time::timeout(PUNCH_TIMEOUT, s.read_exact(&mut got))
        .await
        .map_err(|_| anyhow!("等待 P2P 口令超时"))??;
    let got = String::from_utf8(got).map_err(|_| anyhow!("P2P 口令不是 UTF-8"))?;
    let expect = p2p::handshake_token(secret_key, sid);
    if !constant_time_eq(&got, &expect) {
        warn!(%sid, "P2P 握手口令不匹配，拒绝该连接");
        let _ = s.write_all(b"BAD").await;
        let _ = s.shutdown().await;
        bail!("P2P 握手口令不匹配（对方不是本次 xtcp 会话的 peer）");
    }
    // 应答同样派生自 secret_key，
    //   让 visitor 能反向确认"对面真的持有 secret_key"。
    s.write_all(p2p::handshake_ack(secret_key, sid).as_bytes())
        .await?;
    Ok(())
}
