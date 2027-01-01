use super::*;

// ---------------------------------------------------------------------------
// 数据通道
// ---------------------------------------------------------------------------

/// 一条 QUIC 双向流：收发两个方向合成一个既能读又能写的对象。
pub(crate) struct QuicStream {
    pub(crate) send: SendStream,
    pub(crate) recv: RecvStream,
    /// 把 endpoint 的句柄**留住**。
    ///
    /// 建链用的 `Endpoint` 是 `connect_as_visitor` / `accept_as_provider` 里的
    /// 局部变量，函数一返回它就被 drop 了。quinn 的 endpoint 一撤，
    /// 它名下的连接也跟着没 —— 表现为 P2P 刚握完手就
    /// `closed by peer: 0`，上层拿到的是一条死流。
    pub(crate) _endpoint: Endpoint,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // quinn 的写错误不是 std::io::Error，这里统一翻译成 io::Error，
        // 这样上层（relay_between）只需要处理一种错误类型
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(std::io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(std::io::Error::from)
    }
}

/// 一条 P2P 数据通道：对外就是一个既能读又能写的流，
/// 这样上层可以直接把它丢给 `relay_between`，不必关心底下跑的是什么。
pub enum P2PStream {
    Quic(QuicStream),
    /// KCP 通道（`kcp` feature 关掉时该变体不存在）
    #[cfg(feature = "kcp")]
    Kcp(KcpStream),
}

impl AsyncRead for P2PStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for P2PStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 用 `natHoleStunServer` 探测本机的公网映射地址。
///
/// 返回空 `Vec` 表示"没配"或"探测失败" —— 两种情况对上层等价：
/// 服务端会退回用"它看到的源地址"做撮合。
pub(crate) async fn stun_mapped_addr(route: &P2PRoute) -> Vec<String> {
    let servers = route.stun_servers.trim();
    if servers.is_empty() {
        return Vec::new();
    }
    match nfrp_common::stun::probe(servers).await {
        Ok(addr) => {
            tracing::debug!(%addr, "STUN 探测到公网映射地址");
            vec![addr.to_string()]
        }
        Err(e) => {
            // 不致命：锥形 NAT 下没有它也能打洞
            tracing::debug!("STUN 探测失败（不影响继续尝试打洞）：{e:#}");
            Vec::new()
        }
    }
}
