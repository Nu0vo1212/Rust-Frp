// 原内联测试模块（原样迁移）
use super::*;

fn hub() -> VnetHub {
    let cfg = ServerConfig {
        vnet_port: Some(17020),
        vnet: nfrp_common::vnet::VirtualNetConfig {
            subnet: "100.64.0.0/24".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    VnetHub::from_config(&cfg).unwrap()
}

fn sink() -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
    mpsc::channel(16)
}

/// 测试里构造会话键。
///
/// 用 `from_raw` 而不是 `new_for` —— 测试需要**可预测**的键
/// （比如同一个名字要拿到同一个键来验证"重连清旧登记"）。
/// 生产代码走 `new_for`（带随机后缀、保证唯一）。
fn sk(name: &str) -> SessionKey {
    SessionKey::from_raw(name)
}

#[test]
fn 默认配置不启用() {
    let cfg = ServerConfig::default();
    assert!(!cfg.vnet_enabled());
    assert!(cfg.vnet_listen_port().is_none());
}

#[test]
fn 没配网段就报错而不是瞎猜() {
    let cfg = ServerConfig {
        vnet_port: Some(17020),
        ..Default::default()
    };
    let e = VnetHub::from_config(&cfg).unwrap_err().to_string();
    assert!(e.contains("subnet"), "{e}");
}

#[test]
fn 网关默认取网段第一个可用地址() {
    let cfg = ServerConfig {
        vnet_port: Some(17020),
        vnet: nfrp_common::vnet::VirtualNetConfig {
            subnet: "10.10.0.0/24".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(gateway_ip(&cfg).unwrap(), Ipv4Addr::new(10, 10, 0, 1));
}

#[test]
fn 加入后再离开_地址与路由都要回收() {
    let h = hub();
    let (tx, _rx) = sink();
    let j = h.join(&sk("a"), None, tx).unwrap();
    assert_eq!(h.address_of("a"), Some(j.ip));

    h.leave(&sk("a"));
    assert_eq!(h.address_of("a"), None, "路由必须清掉");
    // 释放之后同一个地址必须能被别人拿到，否则地址池会越用越少
    let (tx2, _rx2) = sink();
    let j2 = h.join(&sk("b"), Some(j.ip), tx2).unwrap();
    assert_eq!(j2.ip, j.ip, "释放过的地址应当可复用");
}

#[test]
fn 同一客户端重连不会漏掉旧登记() {
    let h = hub();
    let (tx1, _rx1) = sink();
    let j1 = h.join(&sk("a"), None, tx1).unwrap();
    let (tx2, mut rx2) = sink();
    let j2 = h.join(&sk("a"), None, tx2).unwrap();
    assert_eq!(h.stats().unwrap().peers, 1, "同一个人不该占两个名额");
    assert_eq!(h.address_of("a"), Some(j2.ip));

    // 无论地址是否复用，**地址池不能漏**：这是这条用例真正要盯的东西。
    // （高→低分配 + 释放游标回退，所以这里通常确实会复用同一个地址。）
    assert_eq!(
        h.stats().unwrap().leased,
        1,
        "旧租约必须被回收，否则地址池越用越少（j1={}）",
        j1.ip
    );

    // 旧连接的信箱必须被清掉：往这个地址发包不能再进旧队列
    //
    // 发送者必须是一个**真的注册过、且拥有该源地址**
    //   的客户端 —— 源地址校验上线后，原来那个虚构的 `"someone"` 会被
    //   正确地拒掉（它不拥有 `100.64.0.200`）。这里改成让 s 真加入。
    let (txs, _rxs) = sink();
    let js = h.join(&sk("s"), None, txs).unwrap();
    let pkt = fake_udp(js.ip, j2.ip, b"x");
    assert!(h.route(&sk("s"), &pkt));
    assert_eq!(rx2.try_recv().unwrap(), pkt, "新连接必须能收到");
}

#[test]
fn 点对点转发() {
    let h = hub();
    let (txa, mut rxa) = sink();
    let (txb, mut rxb) = sink();
    let ja = h.join(&sk("a"), None, txa).unwrap();
    let jb = h.join(&sk("b"), None, txb).unwrap();

    // a → b
    let pkt = fake_udp(ja.ip, jb.ip, b"hi");
    assert!(h.route(&sk("a"), &pkt));
    let got = rxb.try_recv().expect("b 应当收到包");
    assert_eq!(got, pkt);
    assert!(rxa.try_recv().is_err(), "不该回给自己");

    // b → a
    let pkt2 = fake_udp(jb.ip, ja.ip, b"yo");
    assert!(h.route(&sk("b"), &pkt2));
    assert_eq!(rxa.try_recv().unwrap(), pkt2);
}

#[test]
fn 发往网关的_ping_由服务端自己回() {
    let h = hub();
    let (tx, mut rx) = sink();
    let j = h.join(&sk("a"), None, tx).unwrap();
    let gw = h.stats().unwrap().gateway.parse::<Ipv4Addr>().unwrap();

    let mut pkt = fake_udp(j.ip, gw, b"");
    pkt[9] = 1; // ICMP
    pkt[20] = 8; // echo request
    pkt.resize(28, 0);
    assert!(h.route(&sk("a"), &pkt), "网关应当把这个包收下并回包");

    let reply = rx.try_recv().expect("应当收到网关的应答");
    let hdr = vnet::parse_ipv4(&reply).unwrap();
    assert_eq!(hdr.src, gw);
    assert_eq!(hdr.dst, j.ip);
    assert_eq!(reply[20], 0, "必须是 Echo Reply");
}

#[test]
fn 查不到目的地址就丢弃并计数() {
    let h = hub();
    let (tx, _rx) = sink();
    let j = h.join(&sk("a"), None, tx).unwrap();
    let pkt = fake_udp(j.ip, Ipv4Addr::new(100, 64, 0, 99), b"x");
    assert!(!h.route(&sk("a"), &pkt));
    assert_eq!(h.stats().unwrap().dropped_unroutable, 1);
}

#[test]
fn 广播泛洪给其他所有人但不回自己() {
    let h = hub();
    let (txa, mut rxa) = sink();
    let (txb, mut rxb) = sink();
    let (txc, mut rxc) = sink();
    let ja = h.join(&sk("a"), None, txa).unwrap();
    h.join(&sk("b"), None, txb).unwrap();
    h.join(&sk("c"), None, txc).unwrap();

    let pkt = fake_udp(ja.ip, Ipv4Addr::BROADCAST, b"who");
    assert!(h.route(&sk("a"), &pkt));
    assert_eq!(rxb.try_recv().unwrap(), pkt);
    assert_eq!(rxc.try_recv().unwrap(), pkt);
    assert!(rxa.try_recv().is_err(), "广播不该回到发送者");
}

#[test]
fn 畸形包被安全丢弃() {
    let h = hub();
    let (tx, _rx) = sink();
    h.join(&sk("a"), None, tx).unwrap();
    for bad in [&b""[..], &b"\x60"[..], &b"\x45"[..]] {
        assert!(!h.route(&sk("a"), bad), "畸形包必须被安全丢弃");
    }
}

// ------------------------------------------------------------------
// 源地址伪造必须被拦
// ------------------------------------------------------------------

/// F4 核心回归：**冒充别人的源地址必须被丢弃**。
///
/// 修复前 `route()` 只读 `h.dst`，A 可以发出 `src = B 的地址` 的包，
/// 而 B 照收 —— VNet 里身份可以自由伪造。
#[test]
fn 冒充他人源地址必须被丢弃() {
    let h = hub();
    let (txa, mut rxa) = sink();
    let (txb, mut rxb) = sink();
    let ja = h.join(&sk("a"), None, txa).unwrap();
    let jb = h.join(&sk("b"), None, txb).unwrap();

    // A 伪造"源地址 = B"，发给 B
    let spoof = fake_udp(jb.ip, jb.ip, b"i-am-not-b");
    assert!(!h.route(&sk("a"), &spoof), "伪造成 B 的源地址必须被丢弃");
    assert!(
        rxb.try_recv().is_err(),
        "B 不该收到那条伪造包（这正是修复前会发生的事）"
    );
    assert_eq!(
        h.stats().unwrap().dropped_spoofed,
        1,
        "必须计入 dropped_spoofed（这是唯一的可观测信号）"
    );

    // 对照：A 用自己的地址发，必须正常送达
    let ok = fake_udp(ja.ip, jb.ip, b"from-a");
    assert!(h.route(&sk("a"), &ok), "用自己的源地址发应当正常转发");
    assert_eq!(rxb.try_recv().unwrap(), ok);

    // 确认没有误伤：合法那次不该增加 spoofed 计数
    assert_eq!(h.stats().unwrap().dropped_spoofed, 1);
    assert!(rxa.try_recv().is_err(), "不该回给自己");
}

/// 冒充**网关**的源地址同样必须被拒。
#[test]
fn 冒充网关源地址必须被丢弃() {
    let h = hub();
    let (txa, _rxa) = sink();
    let (txb, mut rxb) = sink();
    h.join(&sk("a"), None, txa).unwrap();
    let jb = h.join(&sk("b"), None, txb).unwrap();
    let gw = h.stats().unwrap().gateway.parse::<Ipv4Addr>().unwrap();

    let spoof = fake_udp(gw, jb.ip, b"i-am-gateway");
    assert!(!h.route(&sk("a"), &spoof), "冒称网关必须被丢弃");
    assert!(rxb.try_recv().is_err(), "B 不该以为这来自网关");
    assert_eq!(h.stats().unwrap().dropped_spoofed, 1);
}

/// 广播：源地址校验要照常生效（伪造的广播也要丢）。
#[test]
fn 伪造源地址的广播也要丢弃() {
    let h = hub();
    let (txa, _rxa) = sink();
    let (txb, mut rxb) = sink();
    let ja = h.join(&sk("a"), None, txa).unwrap();
    let jb = h.join(&sk("b"), None, txb).unwrap();

    // 伪造 B 的源地址去广播
    let spoof = fake_udp(jb.ip, Ipv4Addr::BROADCAST, b"spoofed-bcast");
    assert!(!h.route(&sk("a"), &spoof));
    assert!(rxb.try_recv().is_err(), "B 不该收到伪造来源的广播");
    assert_eq!(h.stats().unwrap().dropped_spoofed, 1);

    // 合法广播照常
    let ok = fake_udp(ja.ip, Ipv4Addr::BROADCAST, b"ok-bcast");
    assert!(h.route(&sk("a"), &ok));
    assert_eq!(rxb.try_recv().unwrap(), ok);
}

/// 造一个最小的合法 IPv4/UDP 报文（只要能解析出地址就够）。
fn fake_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    let total = (20 + 8 + payload.len()) as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.extend_from_slice(payload);
    pkt
}

// ------------------------------------------------------------------
// 身份键不得用客户端自报字符串
// ------------------------------------------------------------------

/// **同名会话必须是两个独立身份**，不能互相踢。
///
/// 修复前 `reg.client` 直接当 `Hub` 的身份键，而 `Hub::join` 第一件事
/// 就是"这个键已存在 ⇒ 先把旧的踢掉"（那段逻辑本意是处理重连）。
/// ⇒ 攻击者用别人的 client 名注册即可把对方**踢下线并顶替其虚拟 IP**。
///
/// 这里在 `Hub` 层面锁住不变量：**不同的 key 就是不同的成员**。
/// 调用方（`handle_vnet`）负责把 `reg.client` 换成一个服务端生成的
/// `session_key`（`reg.client` 只留作显示名）。
#[test]
fn 同名会话必须是独立身份() {
    let h = hub();
    let (tx1, _rx1) = sink();
    let (tx2, _rx2) = sink();

    // 模拟两个客户端都自报 "laptop"，但会话键不同（服务端生成）
    let key1 = SessionKey::new_for("laptop");
    let key2 = SessionKey::new_for("laptop");
    assert_ne!(key1, key2, "前置：两个会话键必须不同");

    let j1 = h.join(&key1, None, tx1).expect("第一个加入");
    let j2 = h.join(&key2, None, tx2).expect("第二个加入");

    assert_ne!(j1.ip, j2.ip, "同名但不同会话 ⇒ 必须拿到不同的 IP");
    // 关键：第二个加入**不能**把第一个挤掉 —— 两个会话都还在
    assert_eq!(
        h.address_of(key1.as_str()),
        Some(j1.ip),
        "后加入的同名会话不得踢掉先加入者（L12）"
    );
    assert_eq!(h.address_of(key2.as_str()), Some(j2.ip));
}

// ------------------------------------------------------------------
// 转发路径必须用**会话键**，不能用显示名
// ------------------------------------------------------------------

/// **转发路径传的身份键必须与建立时一致（会话键），否则一切包都被判成冒充。**
///
/// # 这个 bug 的形态（一行实参传错）
///
/// `vnet.rs` 里建立身份用 `session_key = "{client}-{run_id}"`，
/// 而转发时传的是 `reg.client`（**显示名**，没有 `-{run_id}` 后缀）。
/// `route()` 第一步的源地址校验是**精确匹配**owner ⇒ 恒不匹配
/// ⇒ 每个包都计入 `dropped_spoofed` 并丢弃。
///
/// 实测（C 组 `c03_vnet_key.py`）：连客户端**自己**的地址都被判成冒充，
/// 日志 `虚拟网络源地址不属于发送者，丢弃（防冒充） from=laptop src=100.64.0.254`。
///
/// # 这条测试测什么（**两个层面，缺一不可**）
///
/// 1. **功能**：用会话键路由时，A→B 的单播必须送达；
/// 2. **指标**：**没有冒充流量时 `dropped_spoofed` 必须保持 0** ——
///    这一条才是 C-1 真正的判据。因为"转发通了"可以在指标依然失真的
///    情况下成立，而 `dropped_spoofed` 是"有人在冒充"的唯一信号，
///    它对合法包误增就等于告警失效。
///
/// 另外**刻意用显示名反测一次**：证明"用错键确实会导致全部丢弃"，
///   这样如果将来有人把实参改回 `reg.client`，第 2 条断言会立刻变红。
#[test]
fn 转发必须用会话键而不是显示名() {
    let h = hub();
    let (tx_a, mut rx_a) = sink();
    let (tx_b, mut rx_b) = sink();

    // 两个客户端都自称 "laptop"（显示名相同），会话键不同
    let key_a = SessionKey::new_for("laptop");
    let key_b = SessionKey::new_for("laptop");
    let ja = h.join(&key_a, None, tx_a).expect("A 加入");
    let jb = h.join(&key_b, None, tx_b).expect("B 加入");

    let before = h.stats().unwrap().dropped_spoofed;

    // ---- ① 用**会话键**路由：A→B 单播必须送达，且不增加防冒充计数 ----
    let pkt = fake_udp(ja.ip, jb.ip, b"hello-b");
    let ok = h.route(&key_a, &pkt);
    assert!(
        ok,
        "用会话键路由合法包必须成功 —— 若这里失败，说明身份键又错配了（C-1）"
    );
    let got = rx_b.try_recv().ok();
    assert_eq!(
        got.as_deref(),
        Some(pkt.as_slice()),
        "B 必须收到 A 发来的单播（VNet 转发的核心功能）"
    );

    assert_eq!(
        h.stats().unwrap().dropped_spoofed,
        before,
        "★ 合法流量**不得**增加 dropped_spoofed —— 这个指标是'有人在冒充'的\
             唯一信号；对合法包误增会让真实告警淹没在噪音里（C-1 的第二重危害）"
    );

    // ---- ② 用**显示名**路由：必须失败并计入防冒充（证明判据有区分力）----
    //
    // 这一条是"把实参改回 reg.client"时的报警器：
    // 显示名不是任何 owner ⇒ 精确匹配失败 ⇒ 丢弃 + 计数。
    let pkt2 = fake_udp(ja.ip, jb.ip, b"hello-b2");
    let ok2 = h.route(&sk("laptop"), &pkt2);
    assert!(!ok2, "用**显示名**路由必须被拒 —— 这正是 C-1 修复前的情形");
    assert!(
        h.stats().unwrap().dropped_spoofed > before,
        "用错身份键时应当计入 dropped_spoofed（这正是线上观察到的现象）"
    );
    let _ = rx_a.try_recv();
}

/// 回归测试（对应官方 v0.71.1 的 VNet 路由清理）：
/// **旧会话的 `JoinGuard` 晚于新会话触发时，只能回收自己的路由/租约。**
///
/// 官方修复的形态是"replacement route 已注册，stale cleanup 按名字把它删了"。
/// NFrp 的 owner 是 `"{client}-{run_id}"`，旧连接不可能删掉新连接的 key；
/// 这条用例在 Hub 层锁住这个不变量，并确认旧租约不会把新租约一起释放。
#[test]
fn 旧会话清理不得回收新会话的路由() {
    let h = hub();
    let old = SessionKey::new_for("laptop");
    let new = SessionKey::new_for("laptop");
    let (tx_old, _rx_old) = sink();
    let (tx_new, _rx_new) = sink();

    let j_old = h.join(&old, None, tx_old).expect("旧会话加入");
    let j_new = h.join(&new, None, tx_new).expect("新会话加入");
    assert_ne!(j_old.ip, j_new.ip, "不同会话应当拿到不同地址");

    // 模拟旧连接晚到的 Drop：只清理旧 key
    h.leave(&old);

    assert_eq!(
        h.address_of(new.as_str()),
        Some(j_new.ip),
        "旧会话清理把新会话的路由删掉了"
    );
    assert_eq!(h.stats().unwrap().peers, 1);
    assert_eq!(h.stats().unwrap().leased, 1, "新会话的租约不能被旧清理释放");

    // 新会话仍然可用：自己发广播能被其他成员收到（这里先加一个成员）
    let (tx_peer, mut rx_peer) = sink();
    h.join(&SessionKey::new_for("peer"), None, tx_peer)
        .expect("peer 加入");
    let pkt = fake_udp(j_new.ip, Ipv4Addr::BROADCAST, b"still-alive");
    assert!(h.route(&new, &pkt), "新会话必须仍能转发");
    assert_eq!(rx_peer.try_recv().unwrap(), pkt);
}

/// 回归测试：即使**同一个会话键**发生了重连，旧 `JoinGuard` 晚到的
/// Drop 也只能按代次跳过，不能把新登记一起删掉。
///
/// 这比"服务端总是生成唯一 key"更硬一层：将来如果有人改成复用 key，
/// 也不会退回官方那个"stale cleanup 删 replacement route"的黑洞。
#[test]
fn 同一会话键的旧_guard_不得删掉新登记() {
    let h = Arc::new(hub());
    let key = sk("laptop-same-key");
    let (tx1, _rx1) = sink();
    let (tx2, _rx2) = sink();

    let j1 = h.join(&key, None, tx1).expect("旧连接加入");
    let old_guard = JoinGuard {
        hub: h.clone(),
        client: key.clone(),
        generation: j1.generation,
    };

    let j2 = h.join(&key, None, tx2).expect("新连接接手");
    // 旧连接此刻才 Drop（网络延迟/调度都可能导致这种顺序）
    drop(old_guard);

    assert_eq!(
        h.address_of(key.as_str()),
        Some(j2.ip),
        "旧 Guard 把新连接的路由删掉了"
    );
    assert_eq!(h.stats().unwrap().peers, 1);
    assert_eq!(h.stats().unwrap().leased, 1, "新连接的租约不能丢");
}

/// 反向：**同一个会话键**重连时，仍然要清掉旧登记（原有行为，防回归）。
///
/// 这条保证修 L12 时没把"重连自愈"一起弄坏。
#[test]
fn 同一会话键重连仍然清掉旧登记() {
    let h = hub();
    let key = SessionKey::from_raw("laptop-same-session");
    let (tx1, _rx1) = sink();
    let (tx2, _rx2) = sink();

    let j1 = h.join(&key, None, tx1).expect("首次加入");
    let j2 = h.join(&key, None, tx2).expect("重连");

    assert_eq!(j1.ip, j2.ip, "同一会话重连应拿回同一个 IP");
    assert_eq!(h.address_of(key.as_str()), Some(j2.ip));
    // 旧登记必须被清掉：只有一个成员
    assert_eq!(
        h.stats().map(|s| s.peers).unwrap_or(0),
        1,
        "旧登记必须被清掉，不能留两份"
    );
}
