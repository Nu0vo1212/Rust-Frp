// 原内联测试模块（原样迁移）
use super::*;
use crate::{
    pool::{CtrlCmd, WorkItem},
    registry::ServerLimits,
};
use nfrp_common::frp::{conn::FrpConn, WireVersion};
use tokio::sync::mpsc;

fn client(user: &str, ip: &str) -> (Arc<ClientState>, mpsc::UnboundedReceiver<CtrlCmd>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let (conn, backlog, proxy) = ServerLimits::default().per_client();
    let c = Arc::new(ClientState::new(
        "run".into(),
        "id".into(),
        user.to_string(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        WireVersion::V1,
        conn,
        backlog,
        0,
        proxy,
        ip.parse().unwrap(),
    ));
    (c, rx)
}

fn test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[test]
fn 分析记录受保留期与_0_小时开关控制() {
    let _l = test_lock().blocking_lock();
    clear_analysis();
    configure_analysis_reserve(1);
    record_analysis("a|b|p", false);
    record_analysis("a|b|p", true);
    let snap = analysis_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].1, 2);
    assert_eq!(snap[0].2, 1);

    // 0 小时 = 不保留历史（与官方“保留 0 小时”一致），不能装作默认 168。
    configure_analysis_reserve(0);
    assert!(analysis_snapshot().is_empty());
    configure_analysis_reserve(168);
}

#[test]
fn classify_官方三种_nat_行为() {
    let easy = classify_nat_feature(&["1.2.3.4:1000".into(), "1.2.3.4:1000".into()], &[]).unwrap();
    assert_eq!(easy.nat_type, "EasyNAT");
    assert_eq!(easy.behavior, "BehaviorNoChange");

    let regular =
        classify_nat_feature(&["1.2.3.4:1000".into(), "1.2.3.4:1002".into()], &[]).unwrap();
    assert_eq!(regular.nat_type, "HardNAT");
    assert_eq!(regular.behavior, "BehaviorPortChanged");
    assert_eq!(regular.ports_difference, 2);
    assert!(regular.regular_ports_change);

    let both = classify_nat_feature(&["1.2.3.4:1000".into(), "5.6.7.8:1200".into()], &[]).unwrap();
    assert_eq!(both.nat_type, "HardNAT");
    assert_eq!(both.behavior, "BehaviorBothChanged");
    assert!(!both.regular_ports_change);

    let public = classify_nat_feature(
        &["127.0.0.1:1000".into(), "127.0.0.1:1000".into()],
        &["127.0.0.1".into()],
    )
    .unwrap();
    assert!(public.public_network);
    assert_eq!(public.nat_type, "EasyNAT");
    assert!(classify_nat_feature(&["1.2.3.4:1".into()], &[]).is_err());
}

#[test]
fn mode_选择与端口预测范围() {
    // 审计 51 复核：`hole_records()` 是全局表，本测试会 clear()，
    // 必须与其它读写该表的测试串行（此前并发跑会偶发清掉 nat_report 刚写入的条目）。
    let _l = test_lock().blocking_lock();
    hole_records()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
    let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
    let (mode, index, cb, vb) = get_recommand_behaviors("t-hard-easy", &c, &v);
    assert_eq!((mode, index), (1, 0), "HardNAT + 规律端口应先试 mode1");
    assert_eq!(cb.role, SENDER, "HardNAT 一侧必须是 sender");
    assert_eq!(vb.role, RECEIVER);

    let ports = get_range_ports(&["2.2.2.2:2000".into()], 2, 10);
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].from, 1993);
    assert_eq!(ports[0].to, 2007);

    let behavior = detect_behavior(1, vb, 5_000, 2, &["2.2.2.2:2000".into()]);
    assert_eq!(behavior.mode, 1);
    assert_eq!(behavior.candidate_ports[0].from, 1993);
    assert_eq!(behavior.read_timeout_ms, 5_000);
}

/// 六个 mode 选择分支必须与官方 `analysis.go` 一一对应。
///
/// # 为什么需要这条
///
/// 官方 `newMakeHoleRecordsWithClock` 按 `(easyCount, hardCount,
/// portsChangedRegularCount)` 选不同的 mode 组合，共 6 个分支。
/// 只测其中一个（比如只测 easy==2 的 mode0）时，剩下的分支哪怕写错
/// 也不会被发现 —— 而这几个分支正好决定**对称 NAT / 双防火墙**下
/// 能不能打洞成功。
///
/// 这里把 6 个分支的**首个 mode**都钉死，任何一条被改坏都会红。
#[test]
fn mode_选择的六个分支与官方一致() {
    // 会写全局指纹表，与 clear() 该表的测试串行（见 mode_选择与端口预测范围）。
    let _l = test_lock().blocking_lock();
    // 不用 clear()：全局表被别的测试共用，清了会让它们拿不到自己的条目
    // （`nat_report_成功会回写分数` 就是这么被搞挂的）。
    // 这里每个用例都用唯一的 session 名，天然隔离。
    // 构造 NAT 特征：ports 决定 easy/hard 与"规律端口变化"
    //   easy：两个端口相同（NoChange / 映射稳定）
    //   hard + regular：端口差 1~5（可预测）
    //   easy2：端口差 >5 且不规律（不可预测）
    let easy = |name: &str| {
        classify_nat_feature(&[format!("{name}:2000"), format!("{name}:2000")], &[]).unwrap()
    };
    let hard_regular = |name: &str| {
        classify_nat_feature(&[format!("{name}:2000"), format!("{name}:2002")], &[]).unwrap()
    };
    let hard_random = |name: &str| {
        classify_nat_feature(&[format!("{name}:2000"), format!("{name}:9000")], &[]).unwrap()
    };

    // 前置确认：三个构造器真的造出了预期的类别
    assert_eq!(easy("11.0.0.1").nat_type, "EasyNAT");
    assert!(hard_regular("12.0.0.1").nat_type != "EasyNAT");
    assert!(hard_regular("12.0.0.1").regular_ports_change);
    assert!(hard_random("13.0.0.1").nat_type != "EasyNAT");
    assert!(!hard_random("13.0.0.1").regular_ports_change);

    // ---- 官方 6 个分支 ----
    // 1) easy==2                    → mode0
    // 2) hard==1 && regular==1      → mode1 打头
    // 3) hard==1 && regular==0      → mode2 打头
    // 4) hard==2 && regular==2      → mode3 打头
    // 5) hard==2 && regular==1      → mode4 打头
    // 6) default（hard==2 && regular==0）→ mode0 打头（分数 1，"硬试"）
    let cases: [(&str, NatFeature, NatFeature, i64); 6] = [
        ("easy-easy", easy("21.0.0.1"), easy("21.0.0.2"), 0),
        ("hard1-reg1", hard_regular("22.0.0.1"), easy("22.0.0.2"), 1),
        ("hard1-reg0", hard_random("23.0.0.1"), easy("23.0.0.2"), 2),
        (
            "hard2-reg2",
            hard_regular("24.0.0.1"),
            hard_regular("24.0.0.2"),
            3,
        ),
        (
            "hard2-reg1",
            hard_regular("25.0.0.1"),
            hard_random("25.0.0.2"),
            4,
        ),
        (
            "hard2-reg0",
            hard_random("26.0.0.1"),
            hard_random("26.0.0.2"),
            0,
        ),
    ];

    for (label, c, v, want_mode) in cases {
        let (mode, _index, cb, vb) = get_recommand_behaviors(label, &c, &v);
        assert_eq!(
            mode, want_mode,
            "分支 {label} 的首选 mode 应为 {want_mode}，实际 {mode}"
        );
        // 角色必须**一 sender 一 receiver**，否则双方都在等对方发包。
        // 具体谁做 sender 由 mode 行为表决定（不同 mode 不同），
        // 所以这里只钉"不重合"，不钉具体方向。
        assert_ne!(
            cb.role,
            vb.role,
            "分支 {label}: 两侧角色不能相同（{cb_role} vs {vb_role}）",
            cb_role = cb.role,
            vb_role = vb.role
        );
    }
}

#[test]
fn 公网一侧永远做_receiver() {
    let _l = test_lock().blocking_lock();
    hole_records()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    let c = classify_nat_feature(
        &["127.0.0.1:1000".into(), "127.0.0.1:1000".into()],
        &["127.0.0.1".into()],
    )
    .unwrap();
    let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
    let (mode, index, cb, vb) = get_recommand_behaviors("t-public", &c, &v);
    assert_eq!(mode, 0);
    assert_eq!(index, 1, "公网一侧的 receiver 行为应优先");
    assert_eq!(cb.role, RECEIVER);
    assert_eq!(vb.role, SENDER);
}

#[test]
fn nat_report_成功会回写分数() {
    // 与会 clear() 全局表的测试串行，否则刚写入的条目可能被并发清掉。
    let _l = test_lock().blocking_lock();
    // 这张表是**全局共享**的，多个测试并发跑时会互相 `clear()`。
    //   原先的写法是「clear → 写入 → 之后再去表里读」，中间被别的测试
    //   清一次就 `unwrap()` 到 None（实测确实偶发失败）。
    //   现在改用唯一的 session 名避免撞车，且不再 clear 别人的数据。
    let sid = format!("t-report-{}", std::process::id());
    let c = classify_nat_feature(&["1.1.1.1:1000".into(), "1.1.1.1:1002".into()], &[]).unwrap();
    let v = classify_nat_feature(&["2.2.2.2:2000".into(), "2.2.2.2:2000".into()], &[]).unwrap();
    let (mode, index, _, _) = get_recommand_behaviors(&sid, &c, &v);
    let score = |m, i| {
        hole_records()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&sid)
            .expect("刚写入的 session 必须还在表里")
            .scores
            .iter()
            .find(|s| s.mode == m && s.index == i)
            .expect("该 mode/index 必须有分数条目")
            .score
    };
    let before = score(mode, index);
    report_success(&sid, mode, index);
    assert_eq!(score(mode, index), (before + 2).min(10));
    // 用完即清，别给后面的测试留垃圾
    hole_records()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&sid);
}

fn take_nat_hole_resp(rx: &mut mpsc::UnboundedReceiver<CtrlCmd>) -> NatHoleResp {
    match rx.try_recv().expect("expected queued message") {
        CtrlCmd::Send(msg) => match *msg {
            FrpMessage::NatHoleResp(resp) => resp,
            other => panic!("unexpected message: {}", other.name()),
        },
        _ => panic!("unexpected command"),
    }
}

#[test]
fn precheck_uses_provider_user_and_allowlist() {
    let (provider, _prx) = client("provider", "5.6.7.8");
    let entry = VisitorEntry {
        proxy_name: "xtcp-test".into(),
        secret_key: "sk".into(),
        allow_users: vec![],
        provider_user: "provider".into(),
        client: provider,
        proxy_type: "xtcp".into(),
    };
    assert!(precheck(&entry, "provider").is_ok());
    assert!(precheck(&entry, "visitor").is_err());

    let entry2 = VisitorEntry {
        allow_users: vec!["*".into()],
        ..entry
    };
    assert!(precheck(&entry2, "visitor").is_ok());
    assert!(precheck(&entry2, "").is_err());
}

#[tokio::test]
async fn mode0_swaps_candidate_addresses_and_roles() {
    let _guard = test_lock().lock().await;
    clear_sessions();
    let (visitor, mut vrx) = client("visitor", "1.2.3.4");
    let (provider, mut prx) = client("provider", "5.6.7.8");
    let entry = Arc::new(VisitorEntry {
        proxy_name: "xtcp-test".into(),
        secret_key: "sk".into(),
        allow_users: vec![],
        provider_user: "provider".into(),
        client: provider.clone(),
        proxy_type: "xtcp".into(),
    });
    let m = NatHoleVisitor {
        transaction_id: "v-txn".into(),
        proxy_name: "xtcp-test".into(),
        protocol: "quic".into(),
        mapped_addrs: vec!["1.2.3.4:1000".into(), "1.2.3.4:1000".into()],
        assisted_addrs: vec!["192.168.1.10:1001".into()],
        ..Default::default()
    };
    start_session(&visitor, &entry, &m).unwrap();

    let sid = {
        let g = lock_sessions();
        g.keys().next().cloned().unwrap()
    };
    // 官方流程：先向 provider 要一条工作连接，在它上面写 NatHoleSid。
    let req = tokio::time::timeout(Duration::from_secs(2), prx.recv())
        .await
        .expect("provider 未及时收到 RequestWork")
        .expect("provider 通道关闭");
    assert!(
        matches!(req, CtrlCmd::RequestWork),
        "provider 必须先收到 RequestWork"
    );
    let (server_side, provider_side) = tokio::io::duplex(64 * 1024);
    let mut provider_frp = FrpConn::new(Box::pin(provider_side), WireVersion::V1);
    assert!(provider
        .submit_work(WorkItem::new(FrpConn::new(
            Box::pin(server_side),
            WireVersion::V1
        )))
        .is_none());
    let first = tokio::time::timeout(Duration::from_secs(2), provider_frp.recv_msg())
        .await
        .expect("provider 应收到 StartWorkConn")
        .expect("读取 StartWorkConn 失败")
        .expect("连接提前关闭");
    match first {
        FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "xtcp-test"),
        other => panic!("unexpected provider message: {}", other.name()),
    }
    let second = tokio::time::timeout(Duration::from_secs(2), provider_frp.recv_msg())
        .await
        .expect("provider 应收到 NatHoleSid")
        .expect("读取 NatHoleSid 失败")
        .expect("连接提前关闭");
    match second {
        FrpMessage::NatHoleSid(m) => assert_eq!(m.sid, sid),
        other => panic!("unexpected provider message: {}", other.name()),
    }
    drop(provider_frp);

    let cm = NatHoleClient {
        transaction_id: "c-txn".into(),
        proxy_name: "xtcp-test".into(),
        sid,
        mapped_addrs: vec!["5.6.7.8:2000".into(), "5.6.7.8:2000".into()],
        assisted_addrs: vec!["192.168.1.11:2001".into()],
    };
    assert!(handle_client(&provider, &cm));

    let vresp = take_nat_hole_resp(&mut vrx);
    assert_eq!(vresp.transaction_id, "v-txn");
    assert_eq!(vresp.protocol, "quic");
    assert_eq!(vresp.candidate_addrs, vec!["5.6.7.8:2000"]);
    assert_eq!(vresp.assisted_addrs, vec!["192.168.1.11:2001"]);
    assert_eq!(vresp.detect_behavior.role, "receiver");
    assert_eq!(vresp.detect_behavior.mode, 0);
    assert_eq!(vresp.detect_behavior.ttl, 7);

    let presp = take_nat_hole_resp(&mut prx);
    assert_eq!(presp.transaction_id, "c-txn");
    assert_eq!(presp.candidate_addrs, vec!["1.2.3.4:1000"]);
    assert_eq!(presp.assisted_addrs, vec!["192.168.1.10:1001"]);
    assert_eq!(presp.detect_behavior.role, "sender");

    assert!(lock_sessions().is_empty());
}

#[tokio::test]
async fn wrong_provider_cannot_steal_session() {
    let _guard = test_lock().lock().await;
    clear_sessions();
    let (visitor, _vrx) = client("visitor", "1.2.3.4");
    let (provider, _prx) = client("provider", "5.6.7.8");
    let (attacker, _arx) = client("attacker", "9.9.9.9");
    let entry = Arc::new(VisitorEntry {
        proxy_name: "xtcp-test".into(),
        secret_key: "sk".into(),
        allow_users: vec![],
        provider_user: "provider".into(),
        client: provider,
        proxy_type: "xtcp".into(),
    });
    let m = NatHoleVisitor {
        transaction_id: "v-txn".into(),
        proxy_name: "xtcp-test".into(),
        mapped_addrs: vec!["1.2.3.4:1000".into()],
        ..Default::default()
    };
    start_session(&visitor, &entry, &m).unwrap();
    let sid = lock_sessions().keys().next().cloned().unwrap();
    let cm = NatHoleClient {
        transaction_id: "a-txn".into(),
        proxy_name: "xtcp-test".into(),
        sid: sid.clone(),
        mapped_addrs: vec!["9.9.9.9:3000".into()],
        ..Default::default()
    };
    assert!(!handle_client(&attacker, &cm));
    assert!(lock_sessions().contains_key(&sid));
}
