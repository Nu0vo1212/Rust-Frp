// 原内联测试模块（原样迁移）
use super::*;
use tokio::io::AsyncReadExt;

/// RFC 6455 的官方向量：key 固定时 Accept 必须等于这个值。
///
/// 这一条是所有浏览器/网关的硬校验，算错就是"连不上且没有可读的错误"。
#[test]
fn accept_key_matches_rfc_vector() {
    assert_eq!(
        accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[tokio::test]
async fn handshake_and_roundtrip() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let mut ws = accept(b).await.expect("服务端升级");
        let mut buf = vec![0u8; 64];
        let n = ws.read(&mut buf).await.unwrap();
        buf.truncate(n);
        ws.write_all(&buf).await.unwrap();
        ws.flush().await.unwrap();
        buf
    });
    let mut ws = connect(a, "example.com", FRP_WS_PATH, &[])
        .await
        .expect("客户端升级");
    ws.write_all(b"hello-ws").await.unwrap();
    ws.flush().await.unwrap();
    let mut back = [0u8; 64];
    let n = ws.read(&mut back).await.unwrap();
    assert_eq!(&back[..n], b"hello-ws");
    assert_eq!(server.await.unwrap(), b"hello-ws");
}

/// 掩码规则：客户端发的帧必须带掩码，服务端发的必须不带。
#[test]
fn masking_follows_rfc() {
    let c = build_frame(OP_BINARY, b"abc", true);
    assert_eq!(c[1] & 0x80, 0x80, "客户端帧必须置掩码位");
    let s = build_frame(OP_BINARY, b"abc", false);
    assert_eq!(s[1] & 0x80, 0x00, "服务端帧不能置掩码位");
    // 掩码后载荷必须与原文不同（掩码键是随机的，全零概率可忽略）
    assert_ne!(&c[6..9], b"abc");
}

/// 长度编码的三档（7 位 / 16 位 / 64 位）都要对。
#[test]
fn frame_length_encoding_has_three_forms() {
    assert_eq!(build_frame(OP_BINARY, &[0u8; 100], false)[1], 100);
    let mid = build_frame(OP_BINARY, &[0u8; 300], false);
    assert_eq!(mid[1], 126);
    assert_eq!(u16::from_be_bytes([mid[2], mid[3]]), 300);
    let big = build_frame(OP_BINARY, &vec![0u8; 70000], false);
    assert_eq!(big[1], 127);
    assert_eq!(u64::from_be_bytes(big[2..10].try_into().unwrap()), 70000);
}

#[test]
fn frame_roundtrip_is_lossless() {
    for payload in [vec![], b"x".to_vec(), (0..=255u8).collect::<Vec<u8>>()] {
        let raw = build_frame(OP_BINARY, &payload, true);
        let mut buf = raw.clone();
        let (op, fin, got) = take_frame(&mut buf, false).unwrap().expect("应解出一帧");
        assert_eq!(op, OP_BINARY);
        assert!(fin);
        assert_eq!(got, payload);
        assert!(buf.is_empty(), "解完不该剩字节");
    }
}

/// 帧被拆成两半时要等第二半，不能把半个载荷当数据交出去。
///
/// 构造的帧要带**客户端掩码** —— 现在服务端视角会
/// 按 RFC 校验掩码位，未掩码的帧已经不合规了。
#[test]
fn partial_frame_waits_for_the_rest() {
    let raw = build_frame(OP_BINARY, b"0123456789", true);
    let mut buf = raw[..6].to_vec();
    assert!(
        take_frame(&mut buf, false).unwrap().is_none(),
        "半帧不该解出来"
    );

    // 拼上剩余部分才能解
    buf.extend_from_slice(&raw[6..]);
    let (_, _, got) = take_frame(&mut buf, false).unwrap().unwrap();
    assert_eq!(got, b"0123456789");
}

/// 一段字节里连着多个帧时必须逐个取出 —— 对端可能把好几个 Write 攒在一个 TCP 段里。
///
/// 同上，用带掩码的客户端帧。
#[test]
fn multiple_frames_in_one_buffer() {
    let mut buf = build_frame(OP_BINARY, b"aa", true);
    buf.extend_from_slice(&build_frame(OP_BINARY, b"bb", true));
    let (_, _, a) = take_frame(&mut buf, false).unwrap().unwrap();
    let (_, _, b) = take_frame(&mut buf, false).unwrap().unwrap();
    assert_eq!(
        (a.as_slice(), b.as_slice()),
        (b"aa".as_slice(), b"bb".as_slice())
    );
    assert!(buf.is_empty());
}

/// Ping 必须被自动回 Pong，且不能把 ping 的载荷交给上层。
///
/// 关键不是"队列里有没有 Pong"，而是**对端到底收没收到** ——
/// 只排队不写出去的话，上层如果正阻塞在读上就永远是死锁。
#[tokio::test]
async fn ping_is_answered_automatically() {
    let (a, b) = tokio::io::duplex(8192);
    let mut server = WsStream::new(b, false, Vec::new());
    let mut client = WsStream::new(a, true, Vec::new());

    // 客户端发一个 ping（走正常写路径，会带上客户端掩码）
    let ping = build_frame(OP_PING, b"hi", true);
    client.tx = ping;
    use tokio::io::AsyncWriteExt;
    client.flush().await.unwrap();

    // 服务端读：ping 不该被当成数据交上来。这一轮没有任何业务数据，
    // 所以读会一直挂起 —— 用 timeout 断言"确实没数据"，**不能**用
    // `Ok(0)` 来表达"这轮没数据"：`Ok(0)` 在 AsyncRead 里是 EOF，
    // 会让上层把隧道当成已关闭。
    let mut buf = [0u8; 16];
    let r =
        tokio::time::timeout(std::time::Duration::from_millis(300), server.read(&mut buf)).await;
    assert!(r.is_err(), "ping 被当成业务数据交上来了：{r:?}");

    // 直接从底层连接看服务端到底发出去了什么
    let mut raw = [0u8; 64];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.inner.read(&mut raw),
    )
    .await
    .expect("Pong 必须及时发出，不能只排在自己队列里")
    .unwrap();
    assert!(n >= 4, "至少要有帧头 + 2 字节载荷，收到 {n} 字节");
    assert_eq!(raw[0] & 0x0f, OP_PONG, "opcode 必须是 Pong");
    assert_eq!(raw[0] & 0x80, 0x80, "服务端的 Pong 必须置 FIN");
    assert_eq!(&raw[2..4], b"hi", "Pong 必须原样带回 ping 的载荷");
}

/// 路径里的字节必须原样穿过（含非 UTF-8 与 0x00）——
/// frp 的载荷是 yamux 的裸字节流，任何"按文本处理"的实现都会坏在这里。
#[tokio::test]
async fn binary_payload_survives_including_invalid_utf8() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        let mut ws = accept(b).await.unwrap();
        let mut out = Vec::new();
        ws.read_to_end(&mut out).await.unwrap();
        out
    });
    let mut ws = connect(a, "h", FRP_WS_PATH, &[]).await.unwrap();
    use tokio::io::AsyncWriteExt;
    let payload: Vec<u8> = (0..=255u8).collect();
    ws.write_all(&payload).await.unwrap();
    ws.shutdown().await.unwrap();
    drop(ws);
    let got = tokio::time::timeout(std::time::Duration::from_secs(3), srv)
        .await
        .expect("不能卡住")
        .unwrap();
    assert_eq!(got, payload, "256 个字节（含非法 UTF-8 序列）必须原样到达");
}

/// 非 WebSocket 请求要被明确拒绝（回 400/405），而不是挂在那儿等。
#[tokio::test]
async fn plain_http_request_is_rejected() {
    let (a, b) = tokio::io::duplex(8192);
    let client = tokio::spawn(async move {
        let mut c = a;
        use tokio::io::AsyncWriteExt;
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = c.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).to_string()
    });
    let e = accept(b)
        .await
        .expect_err("普通 HTTP 请求不该被当作 WebSocket");
    assert!(matches!(e, WsError::Handshake(_)), "应报握手失败：{e}");
    let resp = client.await.unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "要回一个正经的 400：{resp}"
    );
}

/// 响应不是 101 时客户端要报错并带上状态码 —— 不然排查时只有 "connection closed"。
#[tokio::test]
async fn client_rejects_non_101_response() {
    let (a, b) = tokio::io::duplex(8192);
    tokio::spawn(async move {
        let mut s = b;
        use tokio::io::AsyncWriteExt;
        s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });
    let e = connect(a, "h", FRP_WS_PATH, &[])
        .await
        .expect_err("应当失败");
    match e {
        WsError::Handshake(m) => assert!(m.contains("404"), "错误里要带状态码：{m}"),
        other => panic!("应当是握手错误，实际 {other}"),
    }
}

/// 服务端回错 Accept 时客户端必须拒绝 —— 否则可能把明文网站当成隧道。
#[tokio::test]
async fn client_rejects_wrong_accept_key() {
    let (a, b) = tokio::io::duplex(8192);
    tokio::spawn(async move {
        let mut s = b;
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;
        let mut buf = vec![0u8; 512];
        let _ = s.read(&mut buf).await.unwrap();
        s.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\n\
                  Upgrade: websocket\r\nConnection: Upgrade\r\n\
                  Sec-WebSocket-Accept: wrongwrongwrong=\r\n\r\n",
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    });
    assert!(connect(a, "h", FRP_WS_PATH, &[]).await.is_err());
}

/// 大负载（超过 16 位长度）也要能来回，这条覆盖 yamux 分片尺寸。
#[tokio::test]
async fn large_payload_over_64k_roundtrip() {
    let (a, b) = tokio::io::duplex(1024 * 1024);
    let srv = tokio::spawn(async move {
        let mut ws = accept(b).await.unwrap();
        let mut out = vec![0u8; 200_000];
        ws.read_exact(&mut out).await.unwrap();
        out
    });
    let mut ws = connect(a, "h", FRP_WS_PATH, &[]).await.unwrap();
    use tokio::io::AsyncWriteExt;
    let payload: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
    ws.write_all(&payload).await.unwrap();
    ws.flush().await.unwrap();
    let got = tokio::time::timeout(std::time::Duration::from_secs(5), srv)
        .await
        .expect("不能卡住")
        .unwrap();
    assert_eq!(got, payload);
}

/// （L9）：控制帧载荷必须 ≤125 字节（RFC 6455 §5.5）。
///
/// 不检查的后果：对端发一个 16 MiB 的 Ping，我们会**原样回一个 16 MiB 的
/// Pong** —— 而 `tx` 队列没有独立上限，属廉价的放大型 DoS。
#[test]
fn 控制帧载荷不得超过_125() {
    assert_eq!(MAX_CONTROL_PAYLOAD, 125);

    // 造一个带掩码的 PING 帧，载荷长度可控
    let make = |op: u8, len: usize| -> Vec<u8> {
        let mut v = vec![0x80 | op];
        if len < 126 {
            v.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            v.push(0x80 | 126);
            v.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            v.push(0x80 | 127);
            v.extend_from_slice(&(len as u64).to_be_bytes());
        }
        v.extend_from_slice(&[0, 0, 0, 0]); // 掩码键
        v.extend(std::iter::repeat_n(0u8, len));
        v
    };

    // 125 字节：合法
    let mut ok = make(OP_PING, 125);
    assert!(
        take_frame(&mut ok, false).is_ok(),
        "125 字节的控制帧应当允许"
    );

    // 126 字节：必须拒绝
    let mut bad = make(OP_PING, 126);
    let e = take_frame(&mut bad, false).unwrap_err();
    assert!(
        format!("{e:?}").contains("125"),
        "错误信息应点明 125 上限：{e:?}"
    );

    // PONG / CLOSE 同理
    assert!(
        take_frame(&mut make(OP_PONG, 126), false).is_err(),
        "PONG 也要限"
    );
    assert!(
        take_frame(&mut make(OP_CLOSE, 126), false).is_err(),
        "CLOSE 也要限"
    );

    // 数据帧不受这条限制（只受 MAX_FRAME）
    let mut data = make(OP_BINARY, 126);
    assert!(
        take_frame(&mut data, false).is_ok(),
        "数据帧不该被 125 限制误伤"
    );
}

// ------------------------------------------------------------------
// 掩码位的方向性校验（RFC 6455 §5.1 两个 MUST）
// ------------------------------------------------------------------

/// 造一个可控掩码位的帧。
fn frame_with_mask(op: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut v = vec![0x80 | op];
    let n = payload.len();
    let mask_bit = if masked { 0x80 } else { 0 };
    if n < 126 {
        v.push(mask_bit | n as u8);
    } else {
        v.push(mask_bit | 126);
        v.extend_from_slice(&(n as u16).to_be_bytes());
    }
    if masked {
        v.extend_from_slice(&[0, 0, 0, 0]);
        v.extend_from_slice(payload);
    } else {
        v.extend_from_slice(payload);
    }
    v
}

/// **服务端视角**收到未掩码的客户端帧必须报错。
///
/// 修复前它被照常处理（实弹：未掩码的 Login 帧收到了 LoginResp）。
#[test]
fn 服务端必须拒绝未掩码的客户端帧() {
    let mut unmasked = frame_with_mask(OP_BINARY, b"hello", false);
    let e = take_frame(&mut unmasked, false)
        .expect_err("未掩码的客户端帧必须被拒（RFC 6455 §5.1 MUST）");
    assert!(
        format!("{e:?}").contains("掩码"),
        "错误要说清是掩码问题：{e:?}"
    );

    // 对照：带掩码的照常解出来
    let mut masked = frame_with_mask(OP_BINARY, b"hello", true);
    let (op, _fin, got) = take_frame(&mut masked, false)
        .expect("带掩码应当能解")
        .expect("应当解出一帧");
    assert_eq!(op, OP_BINARY);
    assert_eq!(got, b"hello", "掩码要正确异或回来");
}

/// 反向：**客户端视角**收到带掩码的服务端帧也必须报错。
#[test]
fn 客户端必须拒绝带掩码的服务端帧() {
    let mut masked = frame_with_mask(OP_BINARY, b"hi", true);
    let e =
        take_frame(&mut masked, true).expect_err("服务端发来的帧不该带掩码（RFC 6455 §5.1 MUST）");
    assert!(format!("{e:?}").contains("掩码"), "{e:?}");

    // 对照：不带掩码的照常解出来
    let mut clean = frame_with_mask(OP_BINARY, b"hi", false);
    let (_, _, got) = take_frame(&mut clean, true)
        .expect("不带掩码应当能解")
        .expect("应当解出一帧");
    assert_eq!(got, b"hi");
}

/// 底层部分写导致 `poll_write` 返回 Pending 时，重试必须报「已接受长度」
/// 而不是重建帧 —— 否则 `write_all` 会把同一份 buf 发两遍，yamux 字节流错位。
///
/// 回归：审计 H4（nu0vo-audit `aud_muy82h3t`）。
#[tokio::test]
async fn 部分写后重试不得重复发送载荷() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    /// 每次 poll_write 最多接受 `cap` 字节的底层流，用来稳定制造部分写。
    struct Throttled {
        data: Vec<u8>,
        cap: usize,
    }
    impl AsyncRead for Throttled {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Throttled {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = buf.len().min(self.cap);
            self.data.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let sink = Arc::new(Mutex::new(Throttled {
        data: Vec::new(),
        cap: 7,
    }));
    struct Shared(Arc<Mutex<Throttled>>);
    impl AsyncRead for Shared {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Shared {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut *self.0.lock().unwrap()).poll_write(cx, buf)
        }
        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *self.0.lock().unwrap()).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut *self.0.lock().unwrap()).poll_shutdown(cx)
        }
    }

    let mut ws = WsStream::new(Shared(sink.clone()), true, Vec::new());
    let payload: Vec<u8> = (0..200usize).map(|i| (i % 251) as u8).collect();
    ws.write_all(&payload).await.unwrap();
    ws.flush().await.unwrap();

    // 解出所有二进制帧并拼回载荷，必须恰好等于原 payload 一次。
    let wire = sink.lock().unwrap().data.clone();
    let mut cursor = 0usize;
    let mut assembled = Vec::new();
    let mut frames = 0usize;
    while cursor < wire.len() {
        let (op, _fin, data) = take_frame(&mut wire[cursor..].to_vec(), false)
            .expect("帧格式必须合法")
            .expect("应当有完整帧");
        assert_eq!(op, OP_BINARY);
        assembled.extend_from_slice(&data);
        frames += 1;
        // 2 字节头 + 2 字节扩展长度 + 4 字节掩码 + 载荷
        cursor += 2 + 2 + 4 + data.len();
    }
    assert_eq!(frames, 1, "部分写重试绝不能把载荷拆成两个二进制帧");
    assert_eq!(assembled, payload);
    assert_eq!(wire.len(), 2 + 2 + 4 + payload.len());
}

/// 审计 48：升级头只读到一半就停住，总超时后必须报错并关闭连接。
#[tokio::test]
async fn 升级半截头超时必须关闭() {
    let (mut cli, mut srv) = tokio::io::duplex(4096);
    let (tx, rx) = tokio::sync::oneshot::channel();
    let writer = tokio::spawn(async move {
        cli.write_all(b"GET /~!frp HTTP/1.1\r\nUpgrade: websocket\r\n")
            .await
            .unwrap();
        // 故意不发结尾空行，保持连接打开；等待服务端超时后关闭（对端读到 EOF）
        let mut b = [0u8; 16];
        let after =
            tokio::time::timeout(std::time::Duration::from_millis(500), cli.read(&mut b)).await;
        let _ = tx.send(matches!(after, Ok(Ok(0)) | Ok(Err(_))));
    });

    let mut buf = Vec::new();
    let r = super::read_upgrade_head(
        &mut srv,
        &mut buf,
        std::time::Duration::from_millis(80),
        "请求头",
    )
    .await;
    assert!(r.is_err(), "半截头必须超时");
    assert!(r.unwrap_err().to_string().contains("超时"));

    assert!(
        rx.await.unwrap_or(false),
        "超时后服务端必须关闭连接（对端应读到 EOF）"
    );
    writer.abort();
}
