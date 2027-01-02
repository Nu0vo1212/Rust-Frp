// 原内联测试模块（原样迁移）
use super::*;

/// 审计项：`NewWorkConn` / `Ping` 的 Debug 不得把 `privilege_key` 写进日志，
/// 且 serde 序列化必须保留真值（线上协议不变）。
#[test]
fn 凭证字段的_debug_必须脱敏但不影响序列化() {
    let w = NewWorkConn {
        run_id: "rid".into(),
        privilege_key: "LIVE-SECRET-KEY-123".into(),
        timestamp: 42,
        #[cfg(feature = "nlink")]
        nlink: Some("v1.token".into()),
    };
    let s = format!("{w:?}");
    assert!(!s.contains("LIVE-SECRET-KEY-123"), "{s}");
    assert!(s.contains("redacted"), "{s}");
    #[cfg(feature = "nlink")]
    assert!(!s.contains("v1.token"), "{s}");
    let wire = serde_json::to_string(&w).unwrap();
    assert!(wire.contains("LIVE-SECRET-KEY-123"), "{wire}");

    let p = Ping {
        privilege_key: "PING-SECRET".into(),
        timestamp: 7,
    };
    let s = format!("{p:?}");
    assert!(!s.contains("PING-SECRET"), "{s}");
    assert!(serde_json::to_string(&p).unwrap().contains("PING-SECRET"));
}

#[test]
fn auth_key_matches_go() {
    // Go: util.GetAuthKey("your_secret_token", 1700000000)
    //   = hex(md5("your_secret_token" + "1700000000"))
    assert_eq!(
        auth_key("your_secret_token", 1_700_000_000),
        "196ac62ac046b172fdd69d748a3583d0"
    );
}

#[test]
fn udp_binary_roundtrip() {
    let pkt = UdpPacket {
        content: Some(b"hello-udp".to_vec()),
        local_addr: None,
        remote_addr: Some(UdpAddr {
            ip: "1.2.3.4".into(),
            port: 5353,
            zone: String::new(),
        }),
    };
    let body = encode_udp_binary(&pkt).unwrap();
    assert_eq!(body[0], 0b10, "只应有远端地址标志位");
    assert_eq!(decode_udp_binary(&body).unwrap(), pkt);
}

#[test]
fn udp_binary_ipv6_with_local() {
    let pkt = UdpPacket {
        content: Some(vec![0xde, 0xad]),
        local_addr: Some(UdpAddr {
            ip: "::1".into(),
            port: 1,
            zone: String::new(),
        }),
        remote_addr: Some(UdpAddr {
            ip: "2001:db8::1".into(),
            port: 65535,
            zone: "eth0".into(),
        }),
    };
    let body = encode_udp_binary(&pkt).unwrap();
    assert_eq!(decode_udp_binary(&body).unwrap(), pkt);
}

#[test]
fn udp_json_shape_matches_go() {
    let pkt = UdpPacket {
        content: Some(b"hi".to_vec()),
        local_addr: None,
        remote_addr: Some(UdpAddr {
            ip: "1.2.3.4".into(),
            port: 53,
            zone: String::new(),
        }),
    };
    let json = serde_json::to_string(&pkt).unwrap();
    assert!(
        json.contains("\"c\":\"aGk=\""),
        "content 应是 base64：{json}"
    );
    assert!(json.contains("\"IP\":\"1.2.3.4\""), "地址字段名：{json}");
    assert!(json.contains("\"Port\":53"), "端口字段名：{json}");
    let back: UdpPacket = serde_json::from_str(&json).unwrap();
    assert_eq!(back, pkt);
}

#[test]
fn message_roundtrip() {
    let m = FrpMessage::NewProxy(NewProxy {
        proxy_name: "ssh".into(),
        proxy_type: "tcp".into(),
        remote_port: 6000,
        ..Default::default()
    });
    let bytes = m.encode().unwrap();
    assert_eq!(&bytes[..2], &TYPE_NEW_PROXY.to_be_bytes());
    let json = String::from_utf8(bytes[2..].to_vec()).unwrap();
    assert!(json.contains("\"proxy_name\":\"ssh\""));
    assert!(!json.contains("use_encryption"), "omitempty 应省略 false");
}

/// stcp 代理注册：`sk` / `allow_users` 的 JSON 字段名必须与 Go 一致。
#[test]
fn stcp_newproxy_shape_matches_go() {
    let m = FrpMessage::NewProxy(NewProxy {
        proxy_name: "secret-ssh".into(),
        proxy_type: "stcp".into(),
        sk: "abc123".into(),
        ..Default::default()
    });
    let bytes = m.encode().unwrap();
    let json = String::from_utf8(bytes[2..].to_vec()).unwrap();
    assert!(json.contains("\"sk\":\"abc123\""), "sk 字段名：{json}");
    assert!(!json.contains("allow_users"), "omitempty 应省略空数组");
    assert!(!json.contains("remote_port"), "stcp 没有公网端口");
}

/// visitor 连接请求的字段名与 type_id。
#[test]
fn new_visitor_conn_shape_matches_go() {
    let m = FrpMessage::NewVisitorConn(NewVisitorConn {
        run_id: "run-1".into(),
        proxy_name: "secret-ssh".into(),
        sign_key: auth_key("abc123", 1_700_000_000),
        timestamp: 1_700_000_000,
        ..Default::default()
    });
    let bytes = m.encode().unwrap();
    assert_eq!(&bytes[..2], &9u16.to_be_bytes(), "v2 里 NewVisitorConn = 9");
    let json = String::from_utf8(bytes[2..].to_vec()).unwrap();
    assert!(json.contains("\"sign_key\""), "字段名：{json}");
    assert!(json.contains("\"run_id\":\"run-1\""), "字段名：{json}");
    // 官方 frpc 用 hex(md5(sk + ts)) 做签名，这里对死一个外部算出来的值
    assert_eq!(
        auth_key("abc123", 1_700_000_000),
        "c7f13d9712607facf2852c93b90a15b5"
    );
}

/// nat hole 消息的编号：官方 v2 里是 14~18，UDP 二进制是 19。
#[test]
fn nat_hole_type_ids_match_go() {
    assert_eq!(
        FrpMessage::NatHoleVisitor(NatHoleVisitor::default()).type_id(),
        14
    );
    assert_eq!(
        FrpMessage::NatHoleClient(NatHoleClient::default()).type_id(),
        15
    );
    assert_eq!(
        FrpMessage::NatHoleResp(NatHoleResp::default()).type_id(),
        16
    );
    assert_eq!(FrpMessage::NatHoleSid(NatHoleSid::default()).type_id(), 17);
    assert_eq!(
        FrpMessage::NatHoleReport(NatHoleReport::default()).type_id(),
        18
    );
    assert_eq!(TYPE_UDP_PACKET_BINARY, 19);
}

/// 服务端回给 visitor 的错误响应能被解出来。
#[test]
fn visitor_conn_resp_roundtrip() {
    let m = FrpMessage::NewVisitorConnResp(NewVisitorConnResp {
        proxy_name: "secret-ssh".into(),
        error: "proxy not found".into(),
    });
    let bytes = m.encode().unwrap();
    assert_eq!(&bytes[..2], &10u16.to_be_bytes());
    match FrpMessage::decode(10, &bytes[2..]).unwrap() {
        FrpMessage::NewVisitorConnResp(r) => {
            assert_eq!(r.proxy_name, "secret-ssh");
            assert_eq!(r.error, "proxy not found");
        }
        other => panic!("解出的类型不对：{other:?}"),
    }
}

/// nat hole 消息整体 roundtrip（含 detect_behavior 嵌套结构）。
#[test]
fn nat_hole_resp_roundtrip() {
    let m = FrpMessage::NatHoleResp(NatHoleResp {
        transaction_id: "tx-1".into(),
        sid: "sid-1".into(),
        protocol: "quic".into(),
        candidate_addrs: vec!["1.2.3.4:5000".into()],
        assisted_addrs: vec![],
        detect_behavior: NatHoleDetectBehavior {
            role: "sender".into(),
            mode: 1,
            ttl: 5,
            send_delay_ms: 20,
            read_timeout_ms: 500,
            candidate_ports: vec![PortsRange {
                from: 5000,
                to: 5010,
            }],
            send_random_ports: 0,
            listen_random_ports: 0,
        },
        error: String::new(),
    });
    let bytes = m.encode().unwrap();
    let back = FrpMessage::decode(16, &bytes[2..]).unwrap();
    match back {
        FrpMessage::NatHoleResp(r) => {
            assert_eq!(r.sid, "sid-1");
            assert_eq!(r.detect_behavior.role, "sender");
            assert_eq!(r.detect_behavior.candidate_ports[0].from, 5000);
            assert_eq!(r.detect_behavior.candidate_ports[0].to, 5010);
        }
        other => panic!("解出的类型不对：{other:?}"),
    }
}

// ------------------------------------------------------------------
// UdpAddr:key() 的 IPv6 歧义
// ------------------------------------------------------------------

/// IPv6 的 key 必须带方括号，否则不同地址会撞成同一个 key。
///
/// 碰撞的后果是**会话串访客**（UDP 响应写回错误的对端）
/// 与**会话爆炸**（同一对端多个 key，每个建独立 socket，
/// 绕过 `max_conns` 计数）。
#[test]
fn udp_addr_key_不得有_ipv6_歧义() {
    let mk = |ip: &str, port: u16| UdpAddr {
        ip: ip.into(),
        port,
        zone: String::new(),
    };

    // 原先这两组会拼出**同一个串** `::1:8080`
    let a = mk("::1", 8080);
    let b = mk("::1:8080", 0);
    assert_ne!(
        a.key(),
        b.key(),
        "不同的 (ip,port) 绝不能得到同一个 key：{}",
        a.key()
    );
    assert_eq!(a.key(), "[::1]:8080");

    // 带 zone 的也要唯一
    let z1 = UdpAddr {
        ip: "fe80::1".into(),
        port: 80,
        zone: "eth0".into(),
    };
    let z2 = UdpAddr {
        ip: "fe80::1%eth0".into(),
        port: 80,
        zone: String::new(),
    };
    assert_ne!(z1.key(), z2.key(), "zone 的两种表示不能撞");

    // 反向：IPv4 保持原样（不能改，否则与既有 map 语义 / 官方行为分叉）
    assert_eq!(mk("1.2.3.4", 80).key(), "1.2.3.4:80");
    assert_eq!(mk("0.0.0.0", 0).key(), "0.0.0.0:0");
}

/// `key()` 与 `to_socket()` 对 IPv6 的往返要一致。
#[test]
fn udp_addr_ipv6_往返一致() {
    let a = UdpAddr {
        ip: "2001:db8::1".into(),
        port: 443,
        zone: String::new(),
    };
    assert_eq!(a.key(), "[2001:db8::1]:443");
    // to_socket 走的是裸 ip 解析，不受 key 的括号影响
    let s = a.to_socket().expect("应能解析");
    assert_eq!(s.port(), 443);
    assert!(s.is_ipv6());
}
