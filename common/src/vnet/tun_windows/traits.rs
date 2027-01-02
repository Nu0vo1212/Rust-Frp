use super::*;

impl Drop for Tun {
    fn drop(&mut self) {
        // 先叫停读线程，再结束会话 —— 顺序反了会让读线程在已释放的
        // session 上调用 WintunReceivePacket。
        unsafe {
            SetEvent(self.stop_event);
        }
        // 必须 join 读线程，确保它已经退出，而不是靠 sleep 赌时间；
        // 否则读线程可能仍在 drain 中，释放 session/adapter/stop_event 会 use-after-free。
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        // 读线程已退出，关掉接收端，释放内核句柄。
        self.rx.close();
        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close_adapter)(self.adapter);
            CloseHandle(self.stop_event);
        }
    }
}

impl AsyncRead for Tun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 已有拆出来的包就用它，否则从通道取
        let pkt = match this.pending.take() {
            Some(p) => p,
            None => match this.rx.poll_recv(cx) {
                Poll::Ready(Some(p)) => p,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "Wintun 读线程已退出",
                    )))
                }
                Poll::Pending => return Poll::Pending,
            },
        };

        let n = pkt.len().min(buf.remaining());
        if n < pkt.len() {
            // 目标缓冲装不下整个 IP 包 —— 截断会导致对端收到损坏的包，
            // 不如明确报错（调用方给的缓冲应当 >= MAX_IP_PACKET）。
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "读缓冲太小：包 {} 字节，缓冲还剩 {}",
                    pkt.len(),
                    buf.remaining()
                ),
            )));
        }
        buf.put_slice(&pkt[..n]);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tun {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if buf.len() > MAX_IP_PACKET {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("IP 包 {} 字节，超过上限 {MAX_IP_PACKET}", buf.len()),
            )));
        }

        let api = self.api.clone();
        let session = self.session;
        let pkt = unsafe { (api.allocate_send_packet)(session, buf.len() as Dword) };
        if pkt.is_null() {
            let e = unsafe { GetLastError() };
            // 发送环形缓冲暂时满了：按 WouldBlock 处理，让 async 侧稍后再试
            if e == ERROR_BUFFER_OVERFLOW {
                _cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            return Poll::Ready(Err(io::Error::from_raw_os_error(e as i32)));
        }
        // SAFETY：Wintun 保证 AllocateSendPacket 返回的缓冲至少有 buf.len() 字节可写
        unsafe {
            std::ptr::copy_nonoverlapping(buf.as_ptr(), pkt, buf.len());
            (api.send_packet)(session, pkt);
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // WintunSendPacket 是"交给驱动就算发出去了"，没有用户态缓冲要刷
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
