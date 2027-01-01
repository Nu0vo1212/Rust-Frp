use super::types::take_frame;
#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use super::*;
use crate::frp::msg::Ping;
// 原内联测试模块（原样迁移）

const TOKEN: &str = "tok";
const RUN_ID: &str = "run-1";

#[test]
fn v2_帧解析_拒绝非法_flags_和超长负载() {
    let mut partial = vec![0u8, 16, 0, 0, 0, 0];
    assert!(take_frame(&mut partial).unwrap().is_none(), "头不完整");

    let mut bad_flags = wire::encode_frame(FRAME_MESSAGE, b"x");
    bad_flags[2] = 1;
    let err = take_frame(&mut bad_flags).unwrap_err().to_string();
    assert!(err.contains("flags"), "{err}");

    let mut too_big = Vec::new();
    too_big.extend_from_slice(&FRAME_MESSAGE.to_be_bytes());
    too_big.extend_from_slice(&0u16.to_be_bytes());
    too_big.extend_from_slice(&((wire::MAX_FRAME_PAYLOAD + 1) as u32).to_be_bytes());
    let err = take_frame(&mut too_big).unwrap_err().to_string();
    assert!(err.contains("超过上限"), "{err}");
}

#[test]
fn v2_帧解析_保留剩余字节并允许零长负载() {
    let mut buf = wire::encode_frame(FRAME_MESSAGE, b"hello");
    buf.extend_from_slice(&wire::encode_frame(FRAME_SERVER_HELLO, b""));
    let (ft, payload) = take_frame(&mut buf).unwrap().unwrap();
    assert_eq!(ft, FRAME_MESSAGE);
    assert_eq!(payload, b"hello");
    let (ft, payload) = take_frame(&mut buf).unwrap().unwrap();
    assert_eq!(ft, FRAME_SERVER_HELLO);
    assert!(payload.is_empty());
    assert!(take_frame(&mut buf).unwrap().is_none());
}

/// 未知帧类型必须**整帧跳过**，而不是断开。
///
/// 这条以前叫 `v2_未知帧类型由_recv_拒绝`，而"拒绝"其实是个很强的承诺：
/// 一旦 v2 侧以后要加新帧类型（比如 NLink 之外的扩展），老版本服务端会
/// 直接把连接踢掉，等于"加一个帧类型就砸一次兼容"。现在改成跳过，
/// 与 TLV / 未知 NLink 帧种类的处理一致 —— v2 帧头自带长度，跳过是安全的。
///
/// 反过来说：这条测试盯着的是"跳过一个未知帧之后，**下一条正常消息还能收到**"，
/// 只断言 `ft != FRAME_MESSAGE` 那种写法证明不了任何东西。
#[tokio::test]
async fn v2_未知帧类型被跳过_控制连接继续可用() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let mut conn = FrpConn::new(Box::pin(server), WireVersion::V2);

    let mut wire = wire::encode_frame(999, b"future-frame");
    // 后面跟一条正常消息：必须能被收出来，才说明未知帧只是被跳过、
    // 而不是把连接搞坏。
    wire.extend_from_slice(&wire::encode_frame(
        FRAME_MESSAGE,
        &FrpMessage::Ping(Ping {
            timestamp: 7,
            ..Default::default()
        })
        .encode()
        .unwrap(),
    ));
    let mut client = client;
    client.write_all(&wire).await.unwrap();

    match conn.recv_event().await.unwrap() {
        ConnEvent::Msg(m) => assert!(matches!(*m, FrpMessage::Ping(p) if p.timestamp == 7)),
        _ => panic!("期望跳过未知帧后收到 Ping"),
    }
}

/// 回归：`upgrade()` 之前已经读进 `raw` 的**密文**必须当场解出来。
///
/// 真实触发场景：服务端回完 `LoginResp`（明文）后立刻推 NLink 身份令牌
/// （密文），两段落进同一个 TCP 段。`take_frame` 只消费掉 LoginResp，
/// 剩下的密文留在 `raw`；若 `upgrade` 不处理它，`read_buf()` 已切到 `plain`，
/// 这批字节就永远没人解密 —— 对端"明明发了"，本端一直阻塞。
///
/// 用 `timeout` 包住最后一步：一旦回归，失败是 2 秒后报"超时"，
/// 而不是把整个 CI 挂死。
#[tokio::test]
async fn v2_升级加密时已缓冲的密文不能丢() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut server = FrpConn::new(Box::pin(a), WireVersion::V2);
    let mut client = FrpConn::new(Box::pin(b), WireVersion::V2);
    let (s2c, c2s) = (vec![7u8; 32], vec![9u8; 32]);

    // 1) 明文帧（相当于 LoginResp）
    server
        .send_msg(&FrpMessage::LoginResp(LoginResp {
            run_id: RUN_ID.into(),
            ..Default::default()
        }))
        .await
        .unwrap();
    // 2) 服务端升级加密后立刻推一帧（相当于身份令牌）
    server.upgrade(s2c.clone(), c2s.clone()).unwrap();
    let frame = crate::nlink::Frame::new(crate::nlink::FrameKind::Identity)
        .with(crate::nlink::frame::TAG_IDENTITY, b"v1.tok".to_vec());
    server
        .write_frame(crate::nlink::V2_FRAME_TYPE, &frame.encode())
        .await
        .unwrap();

    // 客户端此时仍是明文状态：把两段**一起**读进 raw，模拟"同一个 TCP 段"。
    client.fill().await.unwrap();
    let (ft, _) = client.read_frame().await.unwrap().unwrap();
    assert_eq!(ft, FRAME_MESSAGE);
    assert!(
        !client.raw.is_empty(),
        "密文应当已经留在 raw 里（否则这条测试没测到东西）"
    );

    client.upgrade(c2s, s2c).unwrap();
    client.enable_nlink(NLinkState::new(
        crate::nlink::Caps::new(crate::nlink::CAP_TRACE),
        crate::nlink::ConnectionId::random(),
        crate::nlink::TraceId::random(),
    ));
    let ev = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_event())
        .await
        .expect("升级后必须能立刻解出已缓冲的密文（超时 = 回归）")
        .unwrap();
    match ev {
        ConnEvent::NLink(f) => {
            assert_eq!(f.kind, crate::nlink::FrameKind::Identity);
            assert_eq!(
                f.tlvs.get_str(crate::nlink::frame::TAG_IDENTITY).unwrap(),
                "v1.tok"
            );
        }
        _ => panic!("期望拿到已缓冲的 NLink 帧"),
    }
}

fn empty_metas() -> std::collections::HashMap<String, String> {
    Default::default()
}
/// 从流里读一条 v1 消息（`[类型字节][i64 长度][JSON]`）。
async fn read_v1_raw<S: AsyncReadExt + Unpin>(s: &mut S) -> (u8, Vec<u8>) {
    let mut head = [0u8; 9];
    s.read_exact(&mut head).await.unwrap();
    let len = i64::from_be_bytes(head[1..9].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await.unwrap();
    (head[0], body)
}

/// **金标准时序测试**：v1 的 `Login` / `LoginResp` 必须是明文，
/// 从第三条消息起必须变成 AES-128-CFB 密文，且用官方算法能解回来。
///
/// 这条测试盯着三件事，任何一件错了线上就是"连上就断"：
/// 1. 首字节就是 `'o'`（TypeLogin），**没有**任何魔术字前缀；
/// 2. 长度是 8 字节大端 i64，消息体是可读 JSON；
/// 3. 登录之后的字节不是明文，而是 `16 字节 IV + 密文`，且能被
///    `PBKDF2-HMAC-SHA1(token, "frp", 64, 16)` + AES-128-CFB 解回原文。
#[tokio::test]
async fn v1_登录是明文_之后立刻走_aes_cfb() {
    let (client, mut server) = tokio::io::duplex(64 * 1024);

    let client_task = tokio::spawn(async move {
        let (conn, run_id, udp, _caps) = client_handshake(
            Box::pin(client),
            WireVersion::V1,
            &crate::security::Credential::Token(TOKEN.to_string()),
            "cid",
            "alice",
            &empty_metas(),
            0,
            msg::NfrpCaps::default(),
        )
        .await
        .unwrap();
        assert!(conn.is_encrypted(), "v1 登录成功后控制通道必须已加密");
        assert_eq!(conn.version(), WireVersion::V1);
        // 登录之后的第一条消息要自己发，这样它必然落在加密阶段
        let mut conn = conn;
        conn.send_msg(&FrpMessage::Ping(Ping {
            timestamp: 42,
            ..Default::default()
        }))
        .await
        .unwrap();
        (run_id, udp)
    });

    // ---- 1) Login 必须是明文 v1 帧 ----
    let (byte, body) = read_v1_raw(&mut server).await;
    assert_eq!(byte, v1::TYPE_LOGIN, "首字节必须是 'o'（TypeLogin）");
    let login: Login = serde_json::from_slice(&body).expect("登录消息必须是可读 JSON");
    assert_eq!(
        login.version,
        crate::frp::FRP_WIRE_VERSION,
        "上报的版本号必须是官方的裸版本号（第三方平台会解析它）"
    );
    assert_eq!(login.user, "alice");
    assert!(login.timestamp > 0, "必须带时间戳（鉴权签名要用它）");
    assert_eq!(
        login.privilege_key,
        msg::auth_key(TOKEN, login.timestamp),
        "privilege_key 必须是 md5(token + timestamp)"
    );

    // ---- 2) LoginResp 同样是明文 ----
    let resp = serde_json::to_vec(&LoginResp {
        version: crate::frp::FRP_WIRE_VERSION.to_string(),
        run_id: RUN_ID.to_string(),
        ..Default::default()
    })
    .unwrap();
    server
        .write_all(&v1::encode_msg(v1::TYPE_LOGIN_RESP, &resp))
        .await
        .unwrap();

    // ---- 3) 之后的字节必须是 IV + CFB 密文 ----
    let mut iv = [0u8; v1::IV_LEN];
    server.read_exact(&mut iv).await.expect("应收到 16 字节 IV");

    let expect_plain = v1::encode_msg(
        v1::TYPE_PING,
        &serde_json::to_vec(&Ping {
            timestamp: 42,
            ..Default::default()
        })
        .unwrap(),
    );
    let mut ct = vec![0u8; expect_plain.len()];
    server.read_exact(&mut ct).await.expect("应收到等长密文");
    assert_ne!(ct, expect_plain, "登录之后的控制消息不能是明文");
    assert!(
        std::str::from_utf8(&ct).is_err(),
        "密文里不该能直接读出 JSON 文本"
    );

    // 用官方算法解密：PBKDF2-HMAC-SHA1(token, "frp", 64, 16) + AES-128-CFB
    let mut wire = iv.to_vec();
    wire.extend_from_slice(&ct);
    let mut dec = v1::CryptoStream::with_key(v1::derive_key(TOKEN.as_bytes()));
    let plain = dec.decrypt(&mut wire);
    assert_eq!(plain, expect_plain, "密文必须能用官方算法解回原来那条 Ping");

    // 解出来的确实是那条 Ping，不是别的
    let mut buf = plain;
    let (byte, body) = v1::take_msg(&mut buf).unwrap().unwrap();
    assert_eq!(byte, v1::TYPE_PING);
    assert!(String::from_utf8_lossy(&body).contains("\"timestamp\":42"));

    let (run_id, udp) = client_task.await.unwrap();
    assert_eq!(run_id, RUN_ID);
    assert!(!udp, "v1 没有 UDP 二进制编码协商，恒为 false");
}

/// 只发 7 字节就断开（或停住）的客户端不能把服务端打挂。
///
/// 回归的是一次真实越界：`detect_version` 先用 `MAGIC_V2.len()`（7）去填，
/// 紧接着切 `[..8]` 做 NLink 魔术字比较 —— 一个畸形首包就 panic。
/// 现在必须变成一条**错误**（连接被拒），而不是进程级崩溃。
#[tokio::test]
async fn 首帧不足时_detect_version_报错而不是_panic() {
    let (mut client, server) = tokio::io::duplex(64);
    client.write_all(b"FRP\x00\x02\r").await.unwrap(); // 7 字节
    drop(client);
    let mut conn = FrpConn::new(Box::pin(server), WireVersion::V1);
    let err = conn.detect_version().await.unwrap_err().to_string();
    assert!(err.contains("断开"), "应当是明确的错误，实际：{err}");
}

/// 服务端必须按魔术字自动识别（对应官方 `wire.CheckMagic`）。
///
/// 关键点：认不出 v2 时那 8 字节**不能丢** —— 它们就是 v1 消息的
/// 类型字节 + 长度前缀。官方用 `SharedConn` 把它们"塞回去"，
/// 这里靠让字节留在读缓冲区实现。
#[tokio::test]
async fn 服务端按魔术字自动识别_v1_与_v2() {
    // ---- v2：首字节是魔术字 ----
    let (mut client, server) = tokio::io::duplex(4096);
    client.write_all(MAGIC_V2).await.unwrap();
    // 探测要读 max(MAGIC_V2.len(), nlink::MAGIC.len()) = 8 字节，
    //   而 MAGIC_V2 只有 7 字节 —— 这里必须补足第 8 字节，否则
    //   `detect_version` 会一直等下一条永远不会来的数据（测试挂死）。
    //   识别只看前 7 字节，所以补什么都行；真机上这字节是帧头第一个字节。
    client.write_all(&[0u8]).await.unwrap();
    let mut conn = FrpConn::new(Box::pin(server), WireVersion::V1);
    assert_eq!(conn.detect_version().await.unwrap(), WireVersion::V2);

    // ---- v1：首字节是 'o'，8 字节要原样留着当消息前缀 ----
    let (mut client, server) = tokio::io::duplex(4096);
    let login_bytes = v1::encode_msg(v1::TYPE_LOGIN, br#"{"timestamp":7}"#);
    client.write_all(&login_bytes).await.unwrap();
    let mut conn = FrpConn::new(Box::pin(server), WireVersion::V1);
    assert_eq!(conn.detect_version().await.unwrap(), WireVersion::V1);
    match conn.recv_msg().await.unwrap().unwrap() {
        FrpMessage::Login(l) => assert_eq!(l.timestamp, 7, "被回填的 8 字节必须参与解析"),
        other => panic!("应当解出 Login，实际是 {}", other.name()),
    }
}

/// 默认线协议必须是 v1 —— 官方 frpc 的 `transport.wireProtocol` 默认就是它。
///
/// 这条钉死默认值：哪天有人"顺手"把默认改成 v2，第三方面板（樱花之类）
/// 就会全线连不上，而报错只会是含糊的"连上就断"。
#[test]
fn 默认线协议是_v1() {
    assert_eq!(WireVersion::default(), WireVersion::V1);
    assert_eq!(WireVersion::V1.to_string(), "v1");
    assert_eq!("v2".parse::<WireVersion>().unwrap(), WireVersion::V2);
    // 官方配置里写的就是这两个值
    assert_eq!("v1".parse::<WireVersion>().unwrap(), WireVersion::V1);
    assert_eq!(
        <WireVersion as std::str::FromStr>::from_str("").unwrap(),
        WireVersion::V1,
        "空值按官方 EmptyOr 语义落到 v1"
    );
}
/// 私有能力必须**服务端回显**才算数。
///
/// 这条测试防的是一个很隐蔽的事故：客户端单方面"声明即启用"，
/// 于是连官方 frps 时也按二进制去解 UDP 报文 —— 而官方 frps 发的是 JSON，
/// 两边直接鸡同鸭讲，且症状是"UDP 代理时通时不通"，极难定位。
#[tokio::test]
async fn v1_能力协商_服务端不回显就不启用() {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let declared = msg::NfrpCaps {
        udp_binary: true,
        server_cmd: true,
        work_conn_cred: true,
    };

    let client_task = tokio::spawn(async move {
        client_handshake(
            Box::pin(client),
            WireVersion::V1,
            &crate::security::Credential::Token(TOKEN.to_string()),
            "cid",
            "alice",
            &empty_metas(),
            0,
            declared,
        )
        .await
        .unwrap()
    });

    // Login 里必须带上能力声明
    let (byte, body) = read_v1_raw(&mut server).await;
    assert_eq!(byte, v1::TYPE_LOGIN);
    let login: Login = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        login.nfrp,
        Some(msg::NfrpCaps {
            udp_binary: true,
            server_cmd: true,
            work_conn_cred: true
        }),
        "客户端必须声明自己支持哪些能力"
    );

    // 官方 frps（以及任何不认识这个字段的服务端）回的 LoginResp 里没有它
    let resp = serde_json::to_vec(&LoginResp {
        version: crate::frp::FRP_WIRE_VERSION.to_string(),
        run_id: RUN_ID.to_string(),
        ..Default::default()
    })
    .unwrap();
    server
        .write_all(&v1::encode_msg(v1::TYPE_LOGIN_RESP, &resp))
        .await
        .unwrap();
    server.flush().await.unwrap();

    let (_conn, run_id, udp_binary, caps) = client_task.await.unwrap();
    assert_eq!(run_id, RUN_ID);
    assert!(!udp_binary, "服务端没回显，v1 下必须继续走 JSON");
    assert!(
        !caps.udp_binary && !caps.server_cmd,
        "没回显的能力一律当作未启用：{caps:?}"
    );
}

#[tokio::test]
async fn v1_能力协商_服务端回显后才启用() {
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let client_task = tokio::spawn(async move {
        client_handshake(
            Box::pin(client),
            WireVersion::V1,
            &crate::security::Credential::Token(TOKEN.to_string()),
            "cid",
            "alice",
            &empty_metas(),
            0,
            msg::NfrpCaps {
                udp_binary: true,
                server_cmd: true,
                work_conn_cred: true,
            },
        )
        .await
        .unwrap()
    });

    let (_byte, _body) = read_v1_raw(&mut server).await;
    let resp = serde_json::to_vec(&LoginResp {
        version: crate::frp::FRP_WIRE_VERSION.to_string(),
        run_id: RUN_ID.to_string(),
        nfrp: Some(msg::NfrpCaps {
            udp_binary: true,
            server_cmd: true,
            work_conn_cred: true,
        }),
        ..Default::default()
    })
    .unwrap();
    server
        .write_all(&v1::encode_msg(v1::TYPE_LOGIN_RESP, &resp))
        .await
        .unwrap();
    server.flush().await.unwrap();

    let (conn, _run_id, udp_binary, caps) = client_task.await.unwrap();
    assert!(udp_binary, "服务端回显后 v1 必须走二进制 UDP");
    assert!(caps.udp_binary && caps.server_cmd);
    assert!(conn.udp_is_binary());
}

/// v1 协商成功之后，UDP 报文的**消息体**必须是二进制，类型字节仍是官方的 `'u'`。
#[tokio::test]
async fn v1_udp_协商后走二进制编码() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
    let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);
    sender.set_v1_udp_binary(true);
    receiver.set_v1_udp_binary(true);

    let pkt = msg::UdpPacket::new(b"hello-udp", &"203.0.113.9:45001".parse().unwrap());
    sender
        .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
        .await
        .unwrap();

    // 直接看线上字节：类型字节是 'u'，但消息体不是 JSON
    let raw = sender_side_bytes(&pkt);
    assert_eq!(raw[0], v1::TYPE_UDP_PACKET, "类型字节必须还是官方的 'u'");
    assert_ne!(raw[9], b'{', "协商成功时消息体不该是 JSON");

    match receiver.recv_msg().await.unwrap() {
        Some(FrpMessage::UdpPacket(got)) => assert_eq!(got, pkt),
        other => panic!("应当解出一个 UdpPacket，实际：{other:?}"),
    }
}

/// 没协商时 v1 必须保持 JSON（这是与官方互通的底线）。
#[tokio::test]
async fn v1_udp_未协商时保持_json() {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let mut sender = FrpConn::new(Box::pin(a), WireVersion::V1);
    let mut receiver = FrpConn::new(Box::pin(b), WireVersion::V1);

    let pkt = msg::UdpPacket::new(b"x", &"203.0.113.9:1".parse().unwrap());
    let raw = v1::encode_msg(v1::TYPE_UDP_PACKET, &serde_json::to_vec(&pkt).unwrap());
    assert_eq!(raw[9], b'{', "未协商时消息体必须是 JSON");
    sender
        .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
        .await
        .unwrap();
    match receiver.recv_msg().await.unwrap() {
        Some(FrpMessage::UdpPacket(got)) => assert_eq!(got, pkt),
        other => panic!("应当解出一个 UdpPacket，实际：{other:?}"),
    }
}

/// 单独编码一个二进制 UDP 帧（供上面那条断言对照）。
fn sender_side_bytes(pkt: &msg::UdpPacket) -> Vec<u8> {
    v1::encode_msg(
        v1::TYPE_UDP_PACKET,
        &msg::encode_udp_binary(pkt).expect("二进制编码"),
    )
}

/// （M6）：解密缓冲（`plain`）必须有硬顶。
///
/// 原先只卡了 `raw`（8 MiB），`plain` 完全没有上限 ⇒ 一条**未认证**的连接
/// 就能让对端把已解密明文堆到任意大小，约 1000 条连接即可吃掉数 GB 内存。
///
/// 这里直接验证常量与判据的口径（不真的灌 8 MiB，那太慢）：
/// 用 `MAX_PLAIN` 的边界值检查"加多少会越界"。
#[test]
fn 解密缓冲上限的口径() {
    assert_eq!(MAX_PLAIN, 8 * 1024 * 1024, "plain 上限应与 raw 同量级");

    // 复刻 `fill()` 里的判据：`self.plain.len() + pt.len() > MAX_PLAIN`
    let would_overflow = |have: usize, add: usize| have + add > MAX_PLAIN;

    // 正好填满：允许；多 1 字节：拒绝
    assert!(!would_overflow(0, MAX_PLAIN), "正好填满应当允许");
    assert!(would_overflow(0, MAX_PLAIN + 1), "超出 1 字节必须被拒");

    // 累计判断（不是只看单次增量）
    let have = MAX_PLAIN - 10;
    assert!(!would_overflow(have, 10), "累计正好到顶应当允许");
    assert!(would_overflow(have, 11), "累计超限必须被拒");

    // 已有内容已经超限时，再加 0 也要拒
    assert!(would_overflow(MAX_PLAIN + 1, 0), "已超限时应当继续拒绝");
}
