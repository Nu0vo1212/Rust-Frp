// 原内联测试模块（原样迁移）
use super::*;

// ---- 帧编解码 ----

#[test]
fn 帧往返() {
    let pkt = vec![0x45u8; 40];
    let f = encode_frame(&pkt).unwrap();
    assert_eq!(&f[..4], &40u32.to_le_bytes(), "长度必须是小端 u32");
    let mut buf = f;
    let got = take_frame(&mut buf).unwrap().unwrap();
    assert_eq!(got, pkt);
    assert!(buf.is_empty(), "取完一帧后缓冲区应当空掉");
}

#[test]
fn 半帧返回未就绪() {
    let f = encode_frame(&[1, 2, 3, 4, 5]).unwrap();
    let mut buf = f[..6].to_vec(); // 只有头 + 2 字节
    assert!(take_frame(&mut buf).unwrap().is_none());
    assert_eq!(buf.len(), 6, "没收全时不能消费任何字节");
    // 补齐后就能取出来
    buf.extend_from_slice(&f[6..]);
    assert_eq!(take_frame(&mut buf).unwrap().unwrap(), vec![1, 2, 3, 4, 5]);
}

#[test]
fn 零长度与超大帧被拒绝() {
    assert!(encode_frame(&[]).is_err());
    assert!(encode_frame(&vec![0u8; MAX_FRAME + 1]).is_err());
    // 对端声称一个巨大的长度：必须当场拒，不能先分配 1GB 再说
    let mut buf = vec![0xff, 0xff, 0xff, 0xff];
    assert!(take_frame(&mut buf).is_err());
    let mut buf = vec![0, 0, 0, 0];
    assert!(take_frame(&mut buf).is_err());
}

/// 一次投喂多帧要能全部取出（TCP 会把它们粘在一起）。
#[test]
fn 粘包能逐帧取出() {
    let mut buf = Vec::new();
    for i in 0..5u8 {
        buf.extend_from_slice(&encode_frame(&[i; 3]).unwrap());
    }
    let mut out = Vec::new();
    while let Some(f) = take_frame(&mut buf).unwrap() {
        out.push(f[0]);
    }
    assert_eq!(out, vec![0, 1, 2, 3, 4]);
    assert!(buf.is_empty());
}

// ---- IP 头解析 ----

fn ipv4_packet(src: &str, dst: &str, proto: u8) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45; // 版本 4，头长 5 字
    p[9] = proto;
    p[12..16].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
    p[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
    p
}

#[test]
fn 解析_ipv4_头() {
    let p = ipv4_packet("100.64.0.2", "100.64.0.3", 6);
    let h = parse_ipv4(&p).unwrap();
    assert_eq!(h.src, "100.64.0.2".parse::<Ipv4Addr>().unwrap());
    assert_eq!(h.dst, "100.64.0.3".parse::<Ipv4Addr>().unwrap());
    assert_eq!(h.protocol, 6);
    assert_eq!(h.header_len, 20);
}

#[test]
fn ipv6_与短包不被误解析() {
    let mut p = vec![0u8; 40];
    p[0] = 0x60; // 版本 6
    assert!(parse_ipv4(&p).is_none(), "IPv6 不能按 IPv4 解出垃圾地址");
    assert!(parse_ipv4(&[0x45, 0, 0]).is_none(), "不足 20 字节");
    // 声称头长 24 但只有 20 字节，属于坏包
    let mut bad = ipv4_packet("1.1.1.1", "2.2.2.2", 6);
    bad[0] = 0x46;
    assert!(parse_ipv4(&bad).is_none());
}

#[test]
fn 识别_ping_请求() {
    let mut p = ipv4_packet("100.64.0.2", "100.64.0.3", 1);
    p.push(8); // ICMP Echo Request
    assert!(is_icmp_echo_request(&p));
    // 换成 Echo Reply 就不是请求
    let mut q = ipv4_packet("100.64.0.2", "100.64.0.3", 1);
    q.push(0);
    assert!(!is_icmp_echo_request(&q));
    // TCP 也不是
    assert!(!is_icmp_echo_request(&ipv4_packet("1.1.1.1", "2.2.2.2", 6)));
}

// ---- 网段与地址池 ----

#[test]
fn 网段解析与包含() {
    let s = Subnet::parse("100.64.0.0/24").unwrap();
    assert_eq!(s.prefix(), 24);
    assert_eq!(s.size(), 256);
    assert!(s.contains("100.64.0.5".parse().unwrap()));
    assert!(!s.contains("100.64.1.5".parse().unwrap()));
    assert_eq!(s.network(), "100.64.0.0".parse::<Ipv4Addr>().unwrap());
    assert_eq!(s.broadcast(), "100.64.0.255".parse::<Ipv4Addr>().unwrap());
    // 不写前缀默认 /24
    assert_eq!(Subnet::parse("10.1.2.3").unwrap().prefix(), 24);
}

#[test]
fn 网段非法输入报错() {
    assert!(Subnet::parse("999.1.1.1/24").is_err());
    assert!(Subnet::parse("10.0.0.0/33").is_err());
    assert!(Subnet::parse("10.0.0.0/xx").is_err());
}

/// 分配必须**避开网络号与广播地址**，否则内网会出现诡异的不通。
#[test]
fn 地址池避开网络号与广播() {
    let subnet = Subnet::parse("100.64.0.0/29").unwrap(); // 8 个地址
    let mut pool = IpPool::new(subnet);
    let mut got = Vec::new();
    for i in 0..6 {
        got.push(pool.acquire(&format!("c{i}")).expect("还有地址"));
    }
    let net: Ipv4Addr = "100.64.0.0".parse().unwrap();
    let bc: Ipv4Addr = "100.64.0.7".parse().unwrap();
    assert!(!got.contains(&net), "不能把网络号分出去");
    assert!(!got.contains(&bc), "不能把广播地址分出去");
    // 8 个地址 - 网络号 - 广播 = 6 个可用，正好发完
    assert!(pool.acquire("c99").is_none(), "地址池应当已满");
}

#[test]
fn 地址池幂等与回收() {
    let mut pool = IpPool::new(Subnet::parse("100.64.0.0/24").unwrap());
    let a = pool.acquire("alice").unwrap();
    assert_eq!(
        pool.acquire("alice").unwrap(),
        a,
        "重复申请必须拿到同一个地址"
    );
    assert_eq!(pool.leased_count(), 1);

    pool.release("alice");
    assert!(pool.get("alice").is_none());
    assert_eq!(pool.leased_count(), 0);
    // 回收后应该能被别人拿到
    let b = pool.acquire("bob").unwrap();
    assert_eq!(b, a);
}

#[test]
fn 静态占用冲突时拒绝() {
    let mut pool = IpPool::new(Subnet::parse("100.64.0.0/24").unwrap());
    let ip: Ipv4Addr = "100.64.0.9".parse().unwrap();
    assert!(pool.claim("alice", ip));
    assert!(!pool.claim("bob", ip), "同一个地址不能被两个人占用");
    // 自动分配也不能撞上已占用的
    for i in 0..20 {
        let got = pool.acquire(&format!("u{i}")).unwrap();
        assert_ne!(got, ip, "自动分配撞上了静态占用");
    }
}

// ---- 交换机 ----

#[test]
fn 交换机路由与注销() {
    let mut sw = Switch::new();
    let a: Ipv4Addr = "100.64.0.2".parse().unwrap();
    let b: Ipv4Addr = "100.64.0.3".parse().unwrap();
    assert!(sw.register("default", a, "alice").is_none());
    assert!(sw.register("default", b, "bob").is_none());

    assert_eq!(sw.lookup("default", a), Some("alice"));
    assert_eq!(sw.lookup("default", b), Some("bob"));
    assert_eq!(sw.len("default"), 2);

    sw.unregister("default", "alice");
    assert_eq!(sw.lookup("default", a), None);
    assert_eq!(sw.lookup("default", b), Some("bob"), "不该误删别人的路由");
    assert_eq!(sw.len("default"), 1);
}

/// 不同虚拟网络必须完全隔离 —— 否则两家公司的机器会互相看得见。
#[test]
fn 虚拟网络之间隔离() {
    let mut sw = Switch::new();
    let a: Ipv4Addr = "100.64.0.2".parse().unwrap();
    sw.register("net-a", a, "alice");
    // 同一个 IP 在另一个网络里属于别人，互不影响
    sw.register("net-b", a, "bob");
    assert_eq!(sw.lookup("net-a", a), Some("alice"));
    assert_eq!(sw.lookup("net-b", a), Some("bob"));
    assert_eq!(sw.lookup("net-c", a), None, "没登记的网络查不到");
    sw.unregister("net-a", "alice");
    assert_eq!(sw.lookup("net-b", a), Some("bob"));
}

/// 回归测试（对应官方 v0.71.1 的 VNet 路由清理）：
/// 旧会话的延迟清理**不得**删掉新会话已经登记的路由。
///
/// 官方 frpc 的 route 以 visitor 名字为键，重连时新 visitor 可能先注册，
/// 旧插件随后按名字注销，把新路由一起删掉 —— 表现为 TUN 还在、流量全黑洞。
/// NFrp 的服务端路由以**服务端生成的唯一会话键**为 owner，天然不会被
/// 同名旧会话误删；这条测试把这个不变量锁在 `Switch` 层。
#[test]
fn 旧会话清理不得删掉新会话的路由() {
    let mut sw = Switch::new();
    let ip: Ipv4Addr = "100.64.0.2".parse().unwrap();
    sw.register("default", ip, "laptop-old");
    // 新会话接手同一个 IP（模拟路由替换）
    assert_eq!(
        sw.register("default", ip, "laptop-new").as_deref(),
        Some("laptop-old")
    );
    // 旧会话的清理晚到：只能按自己的 owner 删，不能误伤 replacement
    sw.unregister("default", "laptop-old");
    assert_eq!(
        sw.lookup("default", ip),
        Some("laptop-new"),
        "旧会话清理把新会话的路由删掉了 —— 这正是官方 VNet 重连黑洞的形态"
    );
    assert!(sw.ips_of("default", "laptop-old").is_empty());
    assert_eq!(sw.ips_of("default", "laptop-new"), vec![ip]);
}

#[test]
fn 抢同一个_ip_时能报出被顶掉的人() {
    let mut sw = Switch::new();
    let ip: Ipv4Addr = "100.64.0.2".parse().unwrap();
    assert!(sw.register("default", ip, "alice").is_none());
    assert_eq!(
        sw.register("default", ip, "bob").as_deref(),
        Some("alice"),
        "必须把冲突暴露出来，否则是静默劫持"
    );
    assert_eq!(sw.lookup("default", ip), Some("bob"));
    assert_eq!(sw.ips_of("default", "bob"), vec![ip]);
    assert!(sw.ips_of("default", "alice").is_empty());
}

// ---- 配置 ----

#[test]
fn 配置默认关闭() {
    let c = VirtualNetConfig::default();
    assert!(!c.is_enabled(), "默认不能启用虚拟网络");
    assert_eq!(c.mtu, 1400);
    assert_eq!(c.network, "default");
    assert!(c.validate().is_ok());
}

#[test]
fn 配置校验() {
    let c = VirtualNetConfig {
        address: "100.64.0.2/24".into(),
        ..Default::default()
    };
    assert!(c.is_enabled() && c.validate().is_ok());

    let bad = VirtualNetConfig {
        address: "不是IP".into(),
        ..Default::default()
    };
    assert!(bad.validate().is_err());

    let bad_mtu = VirtualNetConfig {
        auto_assign: true,
        mtu: 100,
        ..Default::default()
    };
    assert!(bad_mtu.validate().is_err());
}

/// 注册消息要能过 JSON 往返 —— 它是跨进程的，字段名写错会静默丢字段。
#[test]
fn 注册消息往返() {
    let r = VnetRegister {
        client: "c1".into(),
        network: "default".into(),
        address: "100.64.0.2".into(),
        token: "t".into(),
        timestamp: 123,
    };
    let s = serde_json::to_string(&r).unwrap();
    let back: VnetRegister = serde_json::from_str(&s).unwrap();
    assert_eq!(back.client, "c1");
    assert_eq!(back.address, "100.64.0.2");

    // 省略可选字段也要能解（老客户端 / 手写配置）
    let minimal: VnetRegister = serde_json::from_str(r#"{"client":"c1"}"#).unwrap();
    assert_eq!(minimal.network, "default");
    assert!(minimal.address.is_empty());
}

#[test]
fn 应答消息只带必要字段() {
    let r = VnetRegisterResp {
        ok: false,
        error: "网段满了".into(),
        address: String::new(),
        subnet: String::new(),
        gateway: String::new(),
        mtu: 0,
    };
    let s = serde_json::to_string(&r).unwrap();
    assert!(s.contains("error"), "{s}");
    assert!(!s.contains("address"), "空字段不该出现在报文里：{s}");
}

/// 造一个真的 ICMP Echo Request（`ping` 发出来的就是长这样）。
fn echo_request(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![8, 0, 0, 0, 0, 1, 0, 1];
    icmp.extend_from_slice(payload);
    let sum = checksum(&icmp);
    icmp[2..4].copy_from_slice(&sum.to_be_bytes());

    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_sum = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt.extend_from_slice(&icmp);
    pkt
}

/// 网关应答必须是**一个能被内核接受的合法包**：
/// 地址对调、类型 8→0，两个校验和都要重新算对。
/// 校验和算错的表现是 `ping` 一直超时且毫无提示 —— 这里由构造出来的
/// 请求包自己验证：把应答再"反转"一次应当又能通过校验。
#[test]
fn 网关能正确回_ping() {
    let me = Ipv4Addr::new(100, 64, 0, 2);
    let gw = Ipv4Addr::new(100, 64, 0, 1);
    let req = echo_request(me, gw, b"hello-nfrp!"); // 载荷为奇数长

    assert!(is_icmp_echo_request(&req));
    let rep = icmp_echo_reply(&req).expect("网关应当应答发往自己的 echo request");

    let h = parse_ipv4(&rep).unwrap();
    assert_eq!(h.src, gw, "应答的源地址必须是网关");
    assert_eq!(h.dst, me, "应答的目的地址必须是发起方");
    assert_eq!(h.protocol, 1);
    assert_eq!(rep[20], 0, "ICMP 类型必须是 Echo Reply(0)");
    assert_eq!(rep[24..26], req[24..26], "identifier 要原样带回");
    assert_eq!(rep[26..28], req[26..28], "sequence 要原样带回");
    assert_eq!(&rep[28..], &req[28..], "载荷必须原样带回");

    // 两个校验和都得是自洽的：重算一遍结果必须为 0
    assert_eq!(checksum(&rep[..20]), 0, "IP 头校验和不对");
    assert_eq!(checksum(&rep[20..]), 0, "ICMP 校验和不对");
}

#[test]
fn 校验和覆盖奇数长度() {
    // RFC 1071 的经典样例
    assert_eq!(
        checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
    // 奇数长度末尾要补 0 参与计算
    assert_eq!(
        checksum(&[0x01, 0x02, 0x03]),
        checksum(&[0x01, 0x02, 0x03, 0x00])
    );
}

#[test]
fn 不该由网关应答的包要拒绝() {
    let me = Ipv4Addr::new(100, 64, 0, 2);
    let gw = Ipv4Addr::new(100, 64, 0, 1);
    // 已经是 Echo Reply（类型 0）—— 别再回一次，否则就是 ping-pong 死循环
    let mut rep = echo_request(me, gw, b"x");
    rep[20] = 0;
    assert!(!is_icmp_echo_request(&rep));
    assert!(icmp_echo_reply(&rep).is_none());

    // 非 ICMP
    let mut tcp = echo_request(me, gw, b"x");
    tcp[9] = 6;
    assert!(icmp_echo_reply(&tcp).is_none());

    // 截断的包不能 panic
    assert!(icmp_echo_reply(&[]).is_none());
    assert!(icmp_echo_reply(&echo_request(me, gw, b"x")[..24]).is_none());
}
