// 原内联测试模块（原样迁移）
use super::*;

/// 一段可控的"虚拟链路"：两端各有一组待发数据报，可按比例丢包。
struct Wire {
    loss: u32, // 千分之几
    rng: u64,
}

impl Wire {
    fn new(loss_permille: u32) -> Self {
        Self {
            loss: loss_permille,
            rng: 0x1234_5678,
        }
    }
    /// 简易 xorshift，避免引入 rand 依赖。
    fn next(&mut self) -> u32 {
        let mut x = self.rng as u32;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng = x as u64;
        x
    }
    fn drop_it(&mut self) -> bool {
        self.next() % 1000 < self.loss
    }
}

/// 在一条会丢包的链路两端跑 KCP，直到 `data` 全部送达。
fn transfer(loss_permille: u32, data: &[u8]) -> Vec<u8> {
    let mut a = Kcp::new(1, IKCP_MTU_DEF);
    let mut b = Kcp::new(1, IKCP_MTU_DEF);
    a.set_nodelay(true, IKCP_INTERVAL, IKCP_FASTACK_LIMIT);
    b.set_nodelay(true, IKCP_INTERVAL, IKCP_FASTACK_LIMIT);

    let mut wire = Wire::new(loss_permille);
    let mut got = Vec::new();
    let mut to_b: Vec<Vec<u8>> = Vec::new();
    let mut to_a: Vec<Vec<u8>> = Vec::new();

    assert_eq!(a.send(data), data.len(), "发送应当整段收下");

    for step in 0..200_000u32 {
        let now = step * 10;
        a.update(now);
        b.update(now);
        // 搬运（带丢包）
        for p in a.out.drain(..) {
            if !wire.drop_it() {
                to_b.push(p);
            }
        }
        for p in b.out.drain(..) {
            if !wire.drop_it() {
                to_a.push(p);
            }
        }
        for p in to_b.drain(..) {
            let _ = b.input(&p);
        }
        for p in to_a.drain(..) {
            let _ = a.input(&p);
        }
        while let Some(m) = b.recv() {
            got.extend_from_slice(&m);
        }
        if got.len() >= data.len() {
            break;
        }
    }
    got
}

#[test]
fn segment_header_roundtrip() {
    let seg = Seg {
        conv: 0xdead_beef,
        cmd: IKCP_CMD_PUSH,
        frg: 3,
        wnd: 32,
        ts: 12345,
        sn: 7,
        una: 6,
        data: b"hello".to_vec(),
        resendts: 0,
        rto: 0,
        fastack: 0,
        xmit: 0,
    };
    let mut buf = Vec::new();
    seg.encode(&mut buf);
    assert_eq!(buf.len(), HEADER + 5);
    let back = decode_segs(&buf).unwrap();
    assert_eq!(back.len(), 1);
    let s = &back[0];
    assert_eq!(s.conv, seg.conv);
    assert_eq!(s.cmd, seg.cmd);
    assert_eq!(s.frg, seg.frg);
    assert_eq!(s.sn, seg.sn);
    assert_eq!(s.una, seg.una);
    assert_eq!(&s.data, b"hello");
}

#[test]
fn multiple_segments_in_one_datagram() {
    let mut buf = Vec::new();
    for i in 0..3u8 {
        let mut s = Seg::new(vec![i; 4]);
        s.sn = i as u32;
        s.encode(&mut buf);
    }
    let segs = decode_segs(&buf).unwrap();
    assert_eq!(segs.len(), 3);
    assert_eq!(segs[2].sn, 2);
}

#[test]
fn truncated_datagram_is_rejected() {
    let mut s = Seg::new(vec![1, 2, 3, 4]);
    s.cmd = IKCP_CMD_PUSH;
    let mut buf = Vec::new();
    s.encode(&mut buf);
    buf.pop();
    assert!(matches!(decode_segs(&buf), Err(KcpError::Truncated)));
}

#[test]
fn reliable_over_perfect_link() {
    let data = vec![0xab_u8; 5000];
    assert_eq!(transfer(0, &data).len(), data.len());
}

/// 核心卖点：30% 丢包下仍然能把数据送完，且内容一致。
#[test]
fn reliable_over_very_lossy_link() {
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let got = transfer(300, &data);
    assert_eq!(
        got.len(),
        data.len(),
        "30% 丢包下必须仍然可靠送达（实际 {} / {}）",
        got.len(),
        data.len()
    );
    assert_eq!(got, data, "内容必须逐字节一致");
}

/// 5% 丢包（典型弱网）下要能扛住。
#[test]
fn reliable_over_mildly_lossy_link() {
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 97) as u8).collect();
    let got = transfer(50, &data);
    assert_eq!(got, data);
}

#[test]
fn small_messages_are_framed() {
    // 三条短消息必须各自独立成帧，不能被粘成一条
    let mut a = Kcp::new(9, IKCP_MTU_DEF);
    let mut b = Kcp::new(9, IKCP_MTU_DEF);
    a.send(b"aaa");
    a.send(b"bbbb");
    a.send(b"c");
    let mut to_b = Vec::new();
    for step in 0..100u32 {
        let now = step * 10;
        a.update(now);
        b.update(now);
        to_b.extend(a.out.drain(..));
        let batch: Vec<_> = std::mem::take(&mut to_b);
        for p in batch {
            let _ = b.input(&p);
        }
    }
    assert_eq!(b.recv().as_deref(), Some(&b"aaa"[..]));
    assert_eq!(b.recv().as_deref(), Some(&b"bbbb"[..]));
    assert_eq!(b.recv().as_deref(), Some(&b"c"[..]));
    assert!(b.recv().is_none(), "没有更多消息了");
}

#[test]
fn wrong_conv_is_rejected() {
    let mut a = Kcp::new(1, IKCP_MTU_DEF);
    let mut b = Kcp::new(2, IKCP_MTU_DEF);
    a.send(b"x");
    // 第一次 update 只是把时间基准对齐（ikcp 的行为），要立刻刷一帧得用
    // flush_now —— 否则这里拿到的是空队列
    a.flush_now(0);
    let pkt = a.out.pop_front().unwrap();
    assert!(matches!(b.input(&pkt), Err(KcpError::WrongConv)));
}

#[test]
fn conv_from_sid_is_stable_and_shared() {
    assert_eq!(conv_from_sid("sid-1"), conv_from_sid("sid-1"));
    assert_ne!(conv_from_sid("sid-1"), conv_from_sid("sid-2"));
}

/// **KCP 会话表必须封顶。**
///
/// # 原先的洞
///
/// `accept()` 对**任意 UDP 源地址/端口**无条件 `sessions.insert(from, tx)`，
/// **没有条数上限**。而单会话成本 ≈ 15.3 KB。
///
/// 实测（`tmp/audit9/c/c9_1c_decisive.py`）：
/// * 上行 **757 KB**（31000 个 25 字节的包）⇒ 内存峰值 **238.0 MB**
/// * **放大比 312×**
///
/// `rcv_queue` 那段注释说「**1:1 占用，非放大**」，那个算法只算了
///   "会话里堆的数据"，**漏掉了会话本身的开销**（HashMap 条目 + task + channel）。
///
/// # 这条测试的做法（**踩过两次坑才写对**）
///
/// 坑 1：第一版把 `accept()` 包在 `tokio::spawn` + `timeout` 里等 500ms，
///       结果会话数是 0 —— 是**测试没跑通**，不是上限有效。
/// 坑 2：第二版逐轮驱动 `accept()` 并计数，但**丢掉了返回的 `KcpStream`**
///       ⇒ 它的 `Drop` 立刻把会话从表里移除（诊断输出 `established=24
///       sessions_len=0`）⇒ 永远观察不到会话表，退回上限也「测试仍绿」。
///
/// ⇒ 第三版：**持有所有 `KcpStream`**，会话才会留在表里。
///   这是"退回验证抓到测试测错了对象"的第三次出现。
#[tokio::test]
async fn kcp_会话表必须有上限() {
    // 用小上限便于测（真实默认是 MAX_KCP_SESSIONS = 1024）
    const LIMIT: usize = 8;
    // 只多送 4 个：超出的那几个会让 `accept()` 超时，
    //   每超时一次要等 1 秒 ⇒ 不能送太多（送 3× 会让测试跑 16 秒）。
    const SENDS: usize = LIMIT + 4;

    let listener = Arc::new(
        KcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap()
            // 用 force_* 绕开安全下限。
            //   with_max_sessions 会把 8 抬到 MIN_KCP_SESSIONS=64，
            //   那样这条测试永远造不满会话表，也就测不到
            //   "超额会被丢弃"这个核心行为。
            .force_max_sessions_for_test(LIMIT),
    );
    let listen_addr = listener.local_addr().unwrap();

    // 预先造好 SENDS 个"客户端"（每个一个独立源端口）
    let mut clients = Vec::new();
    for i in 0..SENDS {
        let sk = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pkt = {
            let mut h = Kcp::new(0x4000_0000 + i as u32, IKCP_MTU_DEF);
            h.send(b"X");
            h.flush_now(0);
            h.out.pop_front().unwrap()
        };
        clients.push((sk, pkt));
    }

    // 逐个发，每发一个就跑一轮 accept。
    // 必须**持有**返回的 KcpStream —— 它一 Drop 会话就被摘掉。
    //
    // 时序容错：`accept()` 的超时不能太紧。
    //   实测 200ms 在机器繁忙时不够（同一份代码 4.0s 过、0.75s 挂 —— 时序抖动），
    //   所以给到 1 秒。一个包**只对应一次** accept 机会：
    //   能建就建（拿流并持有），被上限挡住就超时（那正是我们要观察的）。
    let mut held: Vec<KcpStream> = Vec::new();
    for (sk, pkt) in &clients {
        let _ = sk.send_to(pkt, listen_addr).await;
        if let Ok(Ok((stream, _addr))) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            Arc::clone(&listener).accept(),
        )
        .await
        {
            held.push(stream);
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let n = {
        let g = listener.sessions.lock().unwrap_or_else(|e| e.into_inner());
        g.len()
    };

    // ---- ① 上限内确实建成了会话（防止假绿）----
    assert!(
        held.len() >= LIMIT,
        "★ 上限内应当能建成至少 {LIMIT} 条会话（实际 {}）—— \
             若这里是 0/极少，说明测试没跑通，不是上限生效",
        held.len()
    );

    // ---- ② 核心：会话数不得超过上限 ----
    assert!(
        n <= LIMIT,
        "★ KCP 会话数**不得超过**上限 {LIMIT} —— 实际 {n}（持有 {} 条流）。\
             原先无上限：实测 31000 个 25 字节的包即可把内存推到 238 MB（放大 312×）",
        held.len()
    );

    // ---- ③ 默认值合理 ----
    assert!(
        (64..=65536).contains(&MAX_KCP_SESSIONS),
        "默认上限应当是个合理值（当前 {MAX_KCP_SESSIONS}）"
    );
    drop(held);
}

/// 会话上限有**安全下限**，配成 0 不会把 KCP 关掉。
///
/// 这个值直接决定内存上界（`max × 15.3 KB`）。如果允许配 0 并照用，
/// 表现就是"第 1 条连接就被丢弃" —— KCP 完全不可用，而进程不报错。
/// 那种"静默失效"比拒绝启动更难排查。
#[tokio::test]
async fn kcp_session_cap_has_a_floor() {
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();

    // ① 配 0：抬到下限，而不是关掉 KCP
    let l = KcpListener::bind(addr)
        .await
        .expect("绑定应当成功")
        .with_max_sessions(0);
    assert_eq!(
        l.max_sessions(),
        MIN_KCP_SESSIONS,
        "配 0 必须抬到安全下限 {MIN_KCP_SESSIONS}，否则 KCP 会静默不可用"
    );

    // ② 配得比下限还小：同样抬上去
    let l2 = KcpListener::bind(addr)
        .await
        .expect("绑定应当成功")
        .with_max_sessions(1);
    assert_eq!(l2.max_sessions(), MIN_KCP_SESSIONS, "低于下限也要抬上去");

    // ③ 正常值原样保留
    let l3 = KcpListener::bind(addr)
        .await
        .expect("绑定应当成功")
        .with_max_sessions(4096);
    assert_eq!(l3.max_sessions(), 4096, "正常配置不该被改动");

    // ④ 下限本身要合理：内存上界 = 值 × 15.3 KB，64 条约 1 MB
    assert!(
        (32..=4096).contains(&MIN_KCP_SESSIONS),
        "下限本身要是个合理值（当前 {MIN_KCP_SESSIONS}），\
             太小 KCP 不可用，太大会让「配错」变成内存风险"
    );
}

#[test]
fn oversized_message_is_refused() {
    let mut k = Kcp::new(1, IKCP_MTU_DEF);
    // mss = 1400-24 = 1376，1376*256 片超过 frg 上限
    let big = vec![0u8; k.mss() * 256];
    assert_eq!(k.send(&big), 0, "分片数超过 255 时必须拒绝而不是静默截断");
}

#[tokio::test]
async fn kcp_stream_roundtrip_over_loopback() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let conv = conv_from_sid("unit-test");
    let server = tokio::spawn(async move {
        let mut buf = vec![0u8; READ_BUF];
        let (n, from) = srv.recv_from(&mut buf).await.unwrap();
        let mut s = KcpStream::spawn(Arc::new(srv), from, conv, Some(buf[..n].to_vec()));
        let mut got = vec![0u8; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        s.write_all(b"pong").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        got
    });

    // 客户端要先说一句话，服务端才能从数据报里学到地址
    let mut c = KcpStream::connect(Arc::new(cli), srv_addr, conv).await;
    c.write_all(b"ping").await.unwrap();
    let mut reply = vec![0u8; 4];
    tokio::time::timeout(std::time::Duration::from_secs(5), c.read_exact(&mut reply))
        .await
        .expect("KCP 往返超时")
        .unwrap();
    assert_eq!(&reply, b"pong");
    server.await.unwrap();
}

/// 一个 UDP 端口上要能同时接多条会话 —— 这是 `kcpBindPort` 的前提。
///
/// 收包只能在 `KcpListener` 一处做：让每条会话各自 `recv_from` 同一个
/// socket，属于别的会话的数据报会被"抢到又丢掉"，症状是随机卡死。
#[tokio::test]
async fn kcp_listener_serves_two_sessions_on_one_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let ln = KcpListener::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = ln.local_addr().unwrap();

    // 服务端：接两条会话，各自回一个 pong
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut s, _peer) = ln.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(b"pong").await;
                    // 会话必须活到对端收完回包
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            });
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    });

    for conv in [0x1122u32, 0x3344u32] {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let mut c = KcpStream::connect(sock, addr, conv).await;
        c.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tokio::time::timeout(std::time::Duration::from_secs(5), c.read_exact(&mut reply))
            .await
            .expect("KCP 往返超时：两条会话共用一个 UDP 端口时数据被错领了？")
            .unwrap();
        assert_eq!(&reply, b"pong");
    }
    server.await.unwrap();
}

// ------------------------------------------------------------------
// 接收侧消息大小上限
// ------------------------------------------------------------------

/// 造一个指定 `len` 字段的数据报（data 按需填充，用于测解码层）。
fn raw_seg(len: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&1u32.to_le_bytes()); // conv
    p.push(IKCP_CMD_PUSH); // cmd
    p.push(0); // frg
    p.extend_from_slice(&128u16.to_le_bytes()); // wnd
    p.extend_from_slice(&0u32.to_le_bytes()); // ts
    p.extend_from_slice(&0u32.to_le_bytes()); // sn
    p.extend_from_slice(&0u32.to_le_bytes()); // una
    p.extend_from_slice(&len.to_le_bytes()); // len
    p.resize(HEADER + len as usize, 0xAA);
    p
}

/// **解码层拒绝超过 MTU 的单段**。
///
/// 原先 `len` 只受"实际数据报长度"约束 ⇒ 一个 65507 字节的 UDP 数据报
/// 就能塞进一个 65507 字节的段（正常 KCP 单段绝不会超过 MTU）。
#[test]
fn 解码必须拒绝超过_mtu_的段() {
    // 正常大小照常通过
    assert!(decode_segs(&raw_seg(1400)).is_ok(), "MTU 大小应通过");
    assert!(decode_segs(&raw_seg(1)).is_ok());

    // 超过 MTU ⇒ 拒绝
    let e = decode_segs(&raw_seg(IKCP_MTU_DEF as u32 + 1)).unwrap_err();
    assert!(
        matches!(e, KcpError::SegTooLarge { .. }),
        "应报 SegTooLarge，实际：{e:?}"
    );
    // 审计报告里那个"一个 UDP 数据报塞满"的极端值
    assert!(
        decode_segs(&raw_seg(65507)).is_err(),
        "65507 字节的单段必须拒"
    );
}

/// **接收队列拼接超过上限时清空并丢弃**。
///
/// 与上一条是两层：那条挡巨段，这条挡"很多正常段拼成巨消息"
/// （`rcv_wnd(128) × 65507 ≈ 8 MB`，`with_capacity` 还要再复制一份）。
#[test]
fn 接收拼接超限必须丢弃整条流() {
    let mut s = Kcp::new(1, 0);

    // 塞进若干"正常大小"的段，累计超过 MAX_RECV_MSG
    let chunk = vec![0xAAu8; 1400];
    let need = MAX_RECV_MSG / chunk.len() + 2;
    for i in 0..need {
        s.rcv_queue.push_back(Seg {
            conv: 1,
            cmd: IKCP_CMD_PUSH,
            // 除最后一片外都置 frg=1（还有后续片）
            frg: if i + 1 == need { 0 } else { 1 },
            wnd: 128,
            ts: 0,
            sn: i as u32,
            una: 0,
            data: chunk.clone(),
            resendts: 0,
            rto: 0,
            fastack: 0,
            xmit: 0,
        });
    }
    let pushed = s.rcv_queue.len();
    assert!(pushed * chunk.len() > MAX_RECV_MSG, "前置：累计确实超限");

    assert!(
        s.recv().is_none(),
        "超限的消息必须被丢弃（返回 None），不能真的分配那么多内存"
    );
    assert!(s.rcv_queue.is_empty(), "超限后接收队列必须清空");
    assert!(s.rcv_buf.is_empty(), "乱序缓冲也要清空");
}

/// 反向：正常大小的消息照常收得到（别修得过头）。
#[test]
fn 正常大小消息仍然收得到() {
    let mut s = Kcp::new(1, 0);
    for (i, part) in [&b"hello "[..], &b"world"[..]].iter().enumerate() {
        s.rcv_queue.push_back(Seg {
            conv: 1,
            cmd: IKCP_CMD_PUSH,
            frg: if i == 1 { 0 } else { 1 },
            wnd: 128,
            ts: 0,
            sn: i as u32,
            una: 0,
            data: part.to_vec(),
            resendts: 0,
            rto: 0,
            fastack: 0,
            xmit: 0,
        });
    }
    assert_eq!(s.recv().as_deref(), Some(&b"hello world"[..]));
}

/// 审计 28：非法 KCP 头（cmd 不在 4 种合法值里 / len 越界）不得建立会话。
#[tokio::test]
async fn 非法_kcp_头不得建立会话() {
    let listener = Arc::new(
        KcpListener::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap(),
    );
    let addr = listener.local_addr().unwrap();
    let sk = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // ① cmd 非法（0）
    let mut bad_cmd = vec![0u8; HEADER];
    bad_cmd[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad_cmd[4] = 0;
    let _ = sk.send_to(&bad_cmd, addr).await;

    // ② cmd 合法但 len 越界（声明 100 字节负载，实际只有头）
    let mut bad_len = vec![0u8; HEADER];
    bad_len[0..4].copy_from_slice(&2u32.to_le_bytes());
    bad_len[4] = IKCP_CMD_PUSH;
    bad_len[20..24].copy_from_slice(&100u32.to_le_bytes());
    let _ = sk.send_to(&bad_len, addr).await;

    let r = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        Arc::clone(&listener).accept(),
    )
    .await;
    assert!(r.is_err(), "非法 KCP 头不得建立会话");
    let g = listener.sessions.lock().unwrap_or_else(|e| e.into_inner());
    assert!(g.is_empty(), "会话表应保持为空");
}

// ------------------------------------------------------------------
// 审计 27：KCP 三条队列有界 + 原子入队 + 双端反压
// ------------------------------------------------------------------

/// 审计 27：应用 → KCP 的队列满时 `poll_write` 必须整条 Pending
/// （不能写一半后重试从头写）；消费恢复后字节流完整、顺序不乱。
#[tokio::test]
async fn 写队列满再恢复后字节流完整() {
    use tokio::io::AsyncWriteExt;

    let (net_tx, mut net_rx) = mpsc::channel::<Bytes>(2);
    let (_app_tx, app_rx) = mpsc::channel::<Bytes>(APP_QUEUE_CAP);
    let mut stream = KcpStream {
        rx: app_rx,
        pending: Bytes::new(),
        tx: tokio_util::sync::PollSender::new(net_tx),
        task: None,
        reader: None,
        on_drop: None,
    };

    // 填满 2 个槽
    stream.write_all(b"msg-1").await.unwrap();
    stream.write_all(b"msg-2").await.unwrap();

    // 第三条必须整条挂起（Poll::Pending）
    let mut writer = tokio::spawn(async move {
        stream.write_all(b"msg-3-longer").await.unwrap();
        stream
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut writer)
            .await
            .is_err(),
        "队列满时 poll_write 必须 Pending，不能写一半"
    );

    // 消费一条 → 第三条立即原子入队
    assert_eq!(net_rx.recv().await.unwrap(), Bytes::from_static(b"msg-1"));
    let stream = tokio::time::timeout(Duration::from_secs(1), writer)
        .await
        .expect("恢复后第三条写必须完成")
        .unwrap();
    drop(stream);

    let mut got = Vec::new();
    while let Some(b) = net_rx.recv().await {
        got.push(String::from_utf8(b.to_vec()).unwrap());
    }
    assert_eq!(got, vec!["msg-2", "msg-3-longer"], "字节流必须完整无截断");
}

/// 审计 27：双端压测 —— 读端暂停消费时，写端必须被反压（KCP 的
/// `rcv_wnd` 回压到对端，而不是靠无界 `snd_queue` / 无限重传续命）；
/// 恢复消费后 1 MiB 字节流完整、顺序不乱。
#[tokio::test]
async fn 双端压测反压生效且字节流完整() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 128 × 8 KiB 的 net_rx + 双端 KCP 窗口 ≈ 1.5 MiB，
    // 所以总量要明显大于它才能把反压顶出来
    const TOTAL: usize = 4 * 1024 * 1024;
    let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let conv = conv_from_sid("kcp-backpressure");

    let server = tokio::spawn(async move {
        let mut buf = vec![0u8; READ_BUF];
        let (n, from) = srv.recv_from(&mut buf).await.unwrap();
        let mut s = KcpStream::spawn(Arc::new(srv), from, conv, Some(buf[..n].to_vec()));
        let mut ping = [0u8; 4];
        s.read_exact(&mut ping).await.unwrap();
        // 故意停读 800ms，让应用队列和 KCP 接收窗口都打满
        tokio::time::sleep(Duration::from_millis(800)).await;
        let mut got = vec![0u8; TOTAL];
        s.read_exact(&mut got).await.unwrap();
        got
    });

    let mut c = KcpStream::connect(Arc::new(cli), srv_addr, conv).await;
    c.write_all(b"ping").await.unwrap();
    let payload: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();

    let mut writer = tokio::spawn(async move {
        // 按 8 KiB 分块写（KCP 单条消息最多 255 个分片 ≈ 350 KiB）
        for chunk in payload.chunks(8 * 1024) {
            c.write_all(chunk).await.unwrap();
        }
        c
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut writer)
            .await
            .is_err(),
        "读端不消费时写端必须被反压（对端窗口应已收缩）"
    );

    let got = tokio::time::timeout(Duration::from_secs(20), server)
        .await
        .expect("恢复消费后服务端应收完")
        .unwrap();
    let _c = tokio::time::timeout(Duration::from_secs(20), writer)
        .await
        .expect("写端应完成")
        .unwrap();
    assert_eq!(got, expected, "反压恢复后字节流必须完整、顺序不乱");
}
