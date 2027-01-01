// 原内联测试模块（原样迁移）
use super::*;
use std::collections::HashMap;

#[test]
pub(crate) fn any_addr_follows_remote_family() {
    let v4: SocketAddr = "1.2.3.4:7000".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::1]:7000".parse().unwrap();
    assert!(any_addr(&v4).is_ipv4());
    assert!(any_addr(&v6).is_ipv6());
    assert_eq!(any_addr(&v4).port(), 0, "端口交给内核分配");
}

#[test]
pub(crate) fn transport_names_are_lenient() {
    assert_eq!(parse_transport("kcp"), Transport::Kcp);
    assert_eq!(parse_transport("KCP"), Transport::Kcp);
    assert_eq!(parse_transport("quic"), Transport::Quic);
    // 拼错不该让 xtcp 挂掉，退回默认的 QUIC
    assert_eq!(parse_transport("kcpp"), Transport::Quic);
    assert_eq!(parse_transport(""), Transport::Quic);
}

#[test]
pub(crate) fn server_and_client_config_both_build() {
    // 只要能构造出来就说明 rcgen + danger 配置这条链路是通的。
    // 生成自签证书有几十毫秒开销，所以服务端配置走 OnceLock —— 这里顺带
    // 确认第二次调用不会因为已被缓存而出错。
    let _ = server_config().expect("服务端配置");
    let _ = server_config().expect("服务端配置（缓存命中）");
    let _ = client_config().expect("客户端配置");
}

/// `TransportConfig` 没有 getter 读不回来，所以退一步断言**常量关系**：
/// 心跳必须比空闲超时短，且都比常见的 NAT 老化时间（30s）短。
#[test]
pub(crate) fn keepalive_is_shorter_than_idle_timeout() {
    assert!(
        KEEP_ALIVE < IDLE_TIMEOUT,
        "心跳必须比空闲超时短，否则永远等不到心跳"
    );
    assert!(
        KEEP_ALIVE <= Duration::from_secs(30),
        "心跳间隔必须小于常见 NAT 的 UDP 老化时间，否则洞会关掉"
    );
    // 顺带确认 transport_config 能构造成功（溢出会 panic）
    let _ = transport_config();
}

/// 候选地址必须**包含**牵线下发的原始地址 ——
/// 否则锥型 NAT（原本能直连的场景）反而连不上了。
#[test]
pub(crate) fn candidates_always_include_the_observed_address() {
    let rd = build_rendezvous(
        vec!["203.0.113.9:45001".parse().unwrap()],
        Transport::Quic,
        8,
    );
    assert!(rd
        .candidates
        .contains(&"203.0.113.9:45001".parse().unwrap()));
    assert!(rd.candidates.len() > 1, "开了预测就该多出候选端口");
}

/// 关掉预测（window = 0）时行为必须退回官方：只打那一个地址。
#[test]
pub(crate) fn zero_window_falls_back_to_single_address() {
    let rd = build_rendezvous(
        vec!["203.0.113.9:45001".parse().unwrap()],
        Transport::Quic,
        0,
    );
    assert_eq!(rd.candidates.len(), 1);
}

/// 端到端：同一台机器上两个 endpoint 互相打，验证握手序列本身是对的。
///
/// 这不是真的 NAT 打洞（回环上没有 NAT），但能验证
/// "口令 -> OK -> 数据" 这条序列以及地址校验逻辑。
#[tokio::test]
pub(crate) async fn handshake_over_real_quic() {
    let scfg = server_config().unwrap();

    let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();
    let server = Endpoint::new(
        EndpointConfig::default(),
        Some(scfg),
        srv_sock,
        Arc::new(TokioRuntime),
    )
    .unwrap();

    let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = Endpoint::new(
        EndpointConfig::default(),
        None,
        cli_sock,
        Arc::new(TokioRuntime),
    )
    .unwrap();
    // endpoint 是 Clone 的：多留一份句柄给 QuicStream，验证"留住 endpoint"
    // 这件事确实能把连接撑住
    let server2 = server.clone();

    let sid = "0123456789abcdef0123456789abcdef";
    let sk = "top-secret";

    // 服务端必须**活到客户端读完**为止：endpoint 一撤，连接立刻没，
    // 客户端那边只会看到一句没有信息量的 `closed by peer: 0`。
    // 用 oneshot 把生命周期显式钉住，而不是靠 sleep 赌时序。
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("accept");
        let conn = incoming.accept().unwrap().await.expect("handshake");
        let (send, recv) = conn.accept_bi().await.expect("accept_bi");
        let mut s = P2PStream::Quic(QuicStream {
            send,
            recv,
            _endpoint: server2,
        });
        let r = greet_server(&mut s, sid, sk).await;
        let _ = done_rx.await;
        r
    });

    let conn = client
        .connect_with(client_config().unwrap(), srv_addr, SERVER_NAME)
        .unwrap()
        .await
        .expect("连接成功");
    let (send, recv) = conn.open_bi().await.expect("open_bi");
    let mut s = P2PStream::Quic(QuicStream {
        send,
        recv,
        _endpoint: client,
    });
    greet_client(&mut s, sid, sk).await.expect("握手成功");

    s.write_all(b"ping").await.unwrap();
    drop(done_tx);
    srv_task.await.unwrap().expect("服务端握手");
}

/// 迷你牵线服务：把两个 peer 的地址互换（逻辑与服务端 `P2PHub` 一致）。
///
/// 与服务端的差别只有"没有超时回收"，行为上必须一一对应：
/// **按角色分别攒地址**，凑齐两个角色后把对方的全部采样地址下发出去，
/// 端口预测才有输入。
///
/// **按角色分别攒地址**，凑齐两个角色后把对方的全部采样地址下发出去，
/// 端口预测才有输入。
///
/// 注：这个替身**只服务一轮**就 `return`。
/// 本轮曾试着改成常驻循环，A/B 对照（各 5 次全组）
/// 显示**无实质改善**（0/5 → 1/5，属噪声），已回滚。
/// 真正的偶发失败原因（云端 Linux 上 p2p 全组 0/5）**尚未定位**，
/// 见 `tmp/TRIAGE-2026-10-18.md`。
pub(crate) async fn mini_rendezvous(sock: UdpSocket) {
    let mut buf = [0u8; 512];
    // role -> (观测到的地址列表, 该角色声明的传输)
    let mut seen: HashMap<Role, (Vec<SocketAddr>, Transport)> = HashMap::new();
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
            break;
        };
        let Some(Packet::Hello {
            role,
            sid,
            transport,
        }) = p2p::decode(&buf[..n])
        else {
            continue;
        };
        let (addrs, t) = seen.entry(role).or_insert((Vec::new(), transport));
        if !addrs.contains(&peer) {
            addrs.push(peer);
        }
        *t = transport;

        let Some((other_addrs, _)) = seen.get(&role.peer()) else {
            continue;
        };
        // 传输由 visitor 说了算（与服务端 P2PHub::register 一致）
        let chosen = seen
            .get(&Role::Visitor)
            .map(|(_, t)| *t)
            .unwrap_or(transport);
        let mine = seen[&role].0.clone();
        let other = other_addrs.clone();
        // 给当前发送方回"对方的地址"，给对方回"当前发送方的全部采样地址"
        if let Some(pkt) = p2p::encode_peers(role.peer(), &sid, chosen, &other) {
            let _ = sock.send_to(&pkt, peer).await;
        }
        if let Some(pkt) = p2p::encode_peers(role, &sid, chosen, &mine) {
            for a in &other {
                let _ = sock.send_to(&pkt, a).await;
            }
        }
        return;
    }
}

/// 完整链路（QUIC）：牵线 -> 打洞 -> 握手 -> 口令 -> 双向数据。
#[tokio::test]
pub(crate) async fn full_p2p_over_rendezvous() {
    let rd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rd_addr = rd.local_addr().unwrap();
    tokio::spawn(mini_rendezvous(rd));

    let sid = "aaaabbbbccccddddeeeeffff00001111";
    let sk = "p2p-secret";

    let provider = tokio::spawn({
        let server = rd_addr;
        async move { accept_as_provider(&server, sid, sk, 4).await }
    });
    let mut visitor = connect_as_visitor(&rd_addr, sid, sk, Transport::Quic, 4)
        .await
        .expect("visitor 侧 P2P 建立失败");

    let mut provider_stream = provider.await.unwrap().expect("provider 侧 P2P 建立失败");

    visitor.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    provider_stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    provider_stream.write_all(b"pong").await.unwrap();
    visitor.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong", "P2P 链路必须双向可通");
}

/// 同一条链路换成 KCP：验证"弱网备选通道"这条路径也是通的。
#[cfg(feature = "kcp")]
#[tokio::test]
pub(crate) async fn full_p2p_over_rendezvous_with_kcp() {
    let rd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let rd_addr = rd.local_addr().unwrap();
    tokio::spawn(mini_rendezvous(rd));

    let sid = "11112222333344445555666677778888";
    let sk = "kcp-secret";

    let provider = tokio::spawn({
        let server = rd_addr;
        async move { accept_as_provider(&server, sid, sk, 4).await }
    });
    let mut visitor = connect_as_visitor(&rd_addr, sid, sk, Transport::Kcp, 4)
        .await
        .expect("visitor 侧 KCP P2P 建立失败");

    let mut provider_stream = provider
        .await
        .unwrap()
        .expect("provider 侧 KCP P2P 建立失败");
    assert!(
        matches!(provider_stream, P2PStream::Kcp(_)),
        "provider 也必须走 KCP"
    );

    visitor.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    provider_stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    provider_stream.write_all(b"pong").await.unwrap();
    visitor.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong", "KCP P2P 链路必须双向可通");
}

/// 口令不对时必须失败，而不是"能连上就算过"。
#[tokio::test]
pub(crate) async fn wrong_token_is_rejected() {
    let scfg = server_config().unwrap();

    let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv_sock.local_addr().unwrap();
    let server = Endpoint::new(
        EndpointConfig::default(),
        Some(scfg),
        srv_sock,
        Arc::new(TokioRuntime),
    )
    .unwrap();

    let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = Endpoint::new(
        EndpointConfig::default(),
        None,
        cli_sock,
        Arc::new(TokioRuntime),
    )
    .unwrap();

    let sid = "0123456789abcdef0123456789abcdef";
    let server2 = server.clone();
    let srv_task = tokio::spawn(async move {
        let incoming = server.accept().await.expect("accept");
        let conn = incoming.accept().unwrap().await.expect("handshake");
        let (send, recv) = conn.accept_bi().await.expect("accept_bi");
        let mut s = P2PStream::Quic(QuicStream {
            send,
            recv,
            _endpoint: server2,
        });
        greet_server(&mut s, sid, "right-key").await
    });

    let conn = client
        .connect_with(client_config().unwrap(), srv_addr, SERVER_NAME)
        .unwrap()
        .await
        .expect("连接成功");
    let (send, recv) = conn.open_bi().await.expect("open_bi");
    let mut s = P2PStream::Quic(QuicStream {
        send,
        recv,
        _endpoint: client,
    });
    // 用错密钥握手：客户端读回来的不是派生应答，必须报错
    let r = greet_client(&mut s, sid, "wrong-key").await;
    assert!(r.is_err(), "口令不对却成功了：等于 NAT 外谁都能进来");
    // 服务端侧也必须失败
    let srv = srv_task.await.unwrap();
    assert!(srv.is_err());
}

/// 假 provider **不知道 secret_key**，
/// 它能读到 visitor 递出的口令（口令是 visitor 先发的），然后模仿旧协议
/// 回固定 `RTNL-OK`，或回一个内容错误 / 密钥猜错的应答。
///
/// 修复前第一种应答会被直接接受 —— 这就是 B-1 的劫持链（攻击者靠
/// 未鉴权的牵线 HELLO 拿到 sid，再靠固定应答骗过 visitor）；
/// 修复后三种都必须被拒，调用方按既有逻辑回退 stcp 中继。
#[tokio::test]
pub(crate) async fn fake_provider_without_secret_is_rejected() {
    let sid = "deadbeefdeadbeefdeadbeefdeadbeef";
    let sk = "real-secret";

    let fake_replies: Vec<Vec<u8>> = vec![
        // 旧协议的固定应答（B-1 原始劫持用的就是这个）
        b"RTNL-OK".to_vec(),
        // 长度对但内容全错
        vec![b'A'; 64],
        // 猜错了 secret_key 的应答
        nfrp_common::p2p::handshake_ack("wrong-key", sid).into_bytes(),
    ];

    for reply in fake_replies {
        let reply_desc = String::from_utf8_lossy(&reply).to_string();
        let scfg = server_config().unwrap();

        let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let server = Endpoint::new(
            EndpointConfig::default(),
            Some(scfg),
            srv_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = Endpoint::new(
            EndpointConfig::default(),
            None,
            cli_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        // 连接要活到 visitor 判定完成为止，否则"失败"可能只是 EOF 的假象
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server2 = server.clone();
        let fake = tokio::spawn(async move {
            let incoming = server.accept().await.expect("accept");
            let conn = incoming.accept().unwrap().await.expect("handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
            // 攻击者确实拿得到 visitor 的口令（这正是要防的）
            let mut tok = [0u8; 64];
            recv.read_exact(&mut tok)
                .await
                .expect("假 provider 收到口令");
            send.write_all(&reply).await.expect("假 provider 回应答");
            let _ = send.finish();
            let _ = done_rx.await;
            drop(server2);
        });

        let conn = client
            .connect_with(client_config().unwrap(), srv_addr, SERVER_NAME)
            .unwrap()
            .await
            .expect("连接成功");
        let (send, recv) = conn.open_bi().await.expect("open_bi");
        let mut s = P2PStream::Quic(QuicStream {
            send,
            recv,
            _endpoint: client,
        });
        let r = greet_client(&mut s, sid, sk).await;
        assert!(
            r.is_err(),
            "假 provider 用 {reply_desc:?} 应答却被接受了：B-1 劫持链没堵住"
        );
        let _ = done_tx.send(());
        fake.await.unwrap();
    }
}
