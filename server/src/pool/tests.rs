// 原内联测试模块（原样迁移）
use super::*;

fn work(now: Instant) -> WorkItem {
    let mut w = WorkItem::new(FrpConn::new(Box::pin(tokio::io::empty()), WireVersion::V1));
    w.at = now;
    w
}

fn user(name: &str, now: Instant) -> PendingUser {
    PendingUser {
        proxy: name.to_string(),
        proxy_type: "tcp".to_string(),
        client_user: "test".to_string(),
        client_run_id: "test-run".to_string(),
        use_encryption: false,
        use_compression: false,
        data_key: None,
        remote_port: 0,
        stream: Box::pin(tokio::io::empty()),
        peer: SocketAddr::from(([127, 0, 0, 1], 1234)),
        at: now,
        slot: None,
        queue_permit: None,
        load: None,
    }
}

fn now() -> Instant {
    Instant::now()
}

/// 按指定的三档上限造一个 [`ClientState`]。
fn client_with(conn: Limit, backlog: Limit, proxy: Limit) -> Arc<ClientState> {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    // 必须持有 rx：tx.send() 若立即失败会掩盖真实问题
    std::mem::forget(rx);
    Arc::new(ClientState::new(
        "test".into(),
        "test".into(),
        String::new(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        nfrp_common::frp::WireVersion::V1,
        conn,
        backlog,
        0,
        proxy,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    ))
}

/// `ports_used` 只数**真的占了公网端口**的代理。
///
/// 这是 `maxPortsPerClient` 的依据：http / https / tcpmux / stcp 这些走虚拟主机
/// 或 visitor 配对的代理一个公网端口都不占，不该把它们的名额算进去 ——
/// 否则"允许 2 个端口"会因为两条 http 代理就先被卡住。
#[test]
fn ports_used_只数占端口的代理() {
    let c = dummy_client("ports");
    let s1 = c.reserve_proxy().expect("名额充足");
    c.add_proxy("tcp-a".into(), Some(6000), s1);
    let s2 = c.reserve_proxy().expect("名额充足");
    c.add_proxy("http-b".into(), None, s2);
    assert_eq!(c.proxy_count(), 2);
    assert_eq!(c.ports_used(), 1, "http 不占公网端口");

    let s3 = c.reserve_proxy().expect("名额充足");
    c.add_proxy("tcp-c".into(), Some(6001), s3);
    assert_eq!(c.ports_used(), 2);
    assert_eq!(c.proxy_count(), 3);
}

/// 老客户端（0.7.0 及以前）续传后只重发 `NewProxy`、不发 `ResumeCommit`：
/// 必须能靠"代次没刷新"识别出配置里已删除的代理。
#[test]
fn 续传代次能识别没被重新注册的代理() {
    let c = dummy_client("resume-epoch");
    let slot = c.reserve_proxy().expect("名额充足");
    c.add_proxy("web".into(), Some(26000), slot);
    c.set_proxy_registration("web", "127.0.0.1:26000".into(), "sig".into());
    assert!(c.stale_proxies().is_empty(), "新会话里不该有陈旧代理");

    let (tx, _rx) = mpsc::unbounded_channel::<CtrlCmd>();
    c.rebind_control(
        "run-2",
        tx,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    );
    assert!(c.is_resumed_session());
    assert_eq!(
        c.stale_proxies(),
        vec!["web".to_string()],
        "续传后还没重发 NewProxy，必须先视为陈旧"
    );
    assert!(!c.resume_grace_expired(Duration::from_secs(10)));

    // 客户端重发了同名同配置：刷新代次，不再陈旧。
    c.set_proxy_registration("web", "127.0.0.1:26000".into(), "sig".into());
    assert!(c.stale_proxies().is_empty());

    c.finish_resume();
    assert!(!c.is_resumed_session());
    assert!(c.stale_proxies().is_empty(), "代次相同，收尾后也不该误报");
}

#[test]
fn user_arrives_first_then_work_pairs() {
    let c = dummy_client("c1");
    let t = now();
    // 用户先来，池里没工作连接 -> 入队
    assert!(matches!(c.submit_user(user("ssh", t)), Submit::Queued));
    assert_eq!(c.backlog(), 1, "用户连接应该排在队列里");
    assert_eq!(c.idle_work_conns(), 0);

    // 工作连接到来 -> 立即配对
    let paired = c.submit_work(work(t)).expect("有排队用户时必须配对");
    assert_eq!(paired.user.proxy, "ssh");
    assert_eq!(c.backlog(), 0);
    assert_eq!(c.idle_work_conns(), 0, "配对后不应入空闲池");
}

#[test]
fn work_arrives_first_parks_in_idle_pool() {
    let c = dummy_client("c2");
    let t = now();
    assert!(c.submit_work(work(t)).is_none(), "没有排队用户时应进空闲池");
    assert_eq!(c.idle_work_conns(), 1);
    let Submit::Paired(p) = c.submit_user(user("ssh", t)) else {
        panic!("有空闲工作连接时应立刻配对");
    };
    assert_eq!(p.user.proxy, "ssh");
    assert_eq!(c.idle_work_conns(), 0);
}

#[test]
fn stale_idle_work_conns_are_reaped() {
    // idle_timeout 只有 50ms，等一小会儿就该被回收 —— 这是对真实时钟的测试，
    // 比伪造一个 `Instant` 后缀可靠（伪造的时间戳在 reap 里其实也走同一条路径）
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    std::mem::forget(rx);
    let c = ClientState::new(
        "c3".into(),
        "c3".into(),
        String::new(),
        tx,
        Duration::from_millis(50),
        // 用户侧超时给足：本用例测的是 work 侧回收，"新来的连接必须留住"
        Duration::from_secs(60),
        Default::default(),
        false,
        nfrp_common::frp::WireVersion::V1,
        Limit::unlimited(),
        Limit::unlimited(),
        0,
        Limit::unlimited(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    );
    c.submit_work(work(Instant::now()));
    assert_eq!(c.idle_work_conns(), 1);

    std::thread::sleep(Duration::from_millis(90));
    // 下一次 submit 会顺带触发 reap
    c.submit_user(user("fresh", Instant::now()));
    assert_eq!(c.idle_work_conns(), 0, "过期的工作连接应被回收");
    assert_eq!(c.backlog(), 1, "新来的连接必须留住");
}

/// `maxPoolCount` 给空闲池封顶 —— 第二条空闲工作连接被拒，
/// 池里的数量保持在 1（不配上限时它会是 2）。
#[test]
fn max_pool_count_给空闲池封顶() {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    std::mem::forget(rx);
    let c = ClientState::new(
        "mp".into(),
        "mp".into(),
        String::new(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        nfrp_common::frp::WireVersion::V1,
        Limit::unlimited(),
        Limit::unlimited(),
        1, // max_pool_count = 1
        Limit::unlimited(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    );
    let t = now();
    assert!(c.submit_work(work(t)).is_none(), "第一条进空闲池");
    assert_eq!(c.idle_work_conns(), 1);
    assert!(
        c.submit_work(work(t)).is_none(),
        "第二条被拒（拒绝路径同样返回 None）"
    );
    assert_eq!(c.idle_work_conns(), 1, "上限 = 1 时池不能涨到 2");

    // 排队用户仍然能正常配对（配对路径不占用空闲名额）
    assert!(matches!(c.submit_user(user("ssh", t)), Submit::Paired(_)));
}

/// 排队用户按 `userConnTimeout` 回收，与工作连接侧的超时分开。
#[test]
fn 排队用户按_user_conn_timeout_回收() {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    std::mem::forget(rx);
    let c = ClientState::new(
        "uc".into(),
        "uc".into(),
        String::new(),
        tx,
        // 工作连接侧给足，本用例只测用户侧
        Duration::from_secs(60),
        Duration::from_millis(50),
        Default::default(),
        false,
        nfrp_common::frp::WireVersion::V1,
        Limit::unlimited(),
        Limit::unlimited(),
        0,
        Limit::unlimited(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    );
    assert!(matches!(
        c.submit_user(user("slow", Instant::now())),
        Submit::Queued
    ));
    assert_eq!(c.backlog(), 1);

    std::thread::sleep(Duration::from_millis(90));
    // 工作连接到来时顺带 reap：排队的用户已超时被丢，工作连接无人可配 ⇒ 进池
    assert!(
        c.submit_work(work(Instant::now())).is_none(),
        "用户已被回收，工作连接应进池而不是配对"
    );
    assert_eq!(c.backlog(), 0, "超时的用户必须被回收");
    assert_eq!(c.idle_work_conns(), 1);
}

#[test]
fn backlog_limit_rejects_when_full() {
    let c = client_with(Limit::unlimited(), Limit::new(1), Limit::unlimited());
    let t = now();
    assert!(matches!(c.submit_user(user("a", t)), Submit::Queued));
    // 第二个应该被拒绝（队列已满）
    match c.submit_user(user("b", t)) {
        Submit::Full(u) => assert_eq!(u.proxy, "b"),
        _ => panic!("队列达到上限后必须拒绝而不是无限堆积"),
    }
}

#[test]
fn backlog_permit_is_released_after_pairing() {
    // 队列上限为 1：第一条入队占满；配对后配额必须归还，否则后续连接永远排不进来
    let c = client_with(Limit::unlimited(), Limit::new(1), Limit::unlimited());
    let t = now();
    c.submit_user(user("a", t));
    c.submit_work(work(t)).expect("应配对");
    // 再入队一次应当成功（说明配额已随连接被消费而归还）
    assert!(
        matches!(c.submit_user(user("c", t)), Submit::Queued),
        "配对后排队配额必须归还"
    );
}

// -----------------------------------------------------------------------
// 空闲工作连接池必须有上界
// -----------------------------------------------------------------------

/// **空闲工作连接池必须封顶**，否则单个合法客户端能刷爆服务端 fd。
///
/// # 原先的洞
///
/// `submit_work` 入池分支**没有** `try_acquire`（对照 `submit_user` 有
/// `backlog_limit`），而 `handle_work` 又不经过任何用户侧配额
/// ⇒ 工作连接方向完全没有闸门。
///
/// 实测（C 组 `c13c`）：四个用户侧配额全设最小值（`4/8/4/4`）时，
/// 仍能灌进 **6000 条**空闲工作连接（每条约 1.03 句柄 + 1.6 KB），
/// 线性无拐点。
///
/// # 这条测试测什么
///
/// 1. **上界生效**：配了上限后，多余的 `submit_work` 必须被**拒绝**
///    （返回 `None` ⇒ 调用方关闭那条工作连接），而不是无限入池；
/// 2. **配额会归还**：被配对取走或超时回收后，名额必须回到池子
///    —— 否则"池子满了"会退化成"池子永久卡死"（那比不限制更糟）；
/// 3. **默认不限**：`Limit::unlimited()` 时行为与修复前**完全一致**
///    （零行为变化，这是本项目对默认配置的一贯要求）。
#[test]
fn 空闲工作连接池必须有上界() {
    let t = now();

    // ---- ① 上界生效：上限 2 ⇒ 第 3 条必须被拒 ----
    let c = client_with(Limit::unlimited(), Limit::new(2), Limit::unlimited());
    assert!(c.submit_work(work(t)).is_none(), "第 1 条入池");
    assert!(c.submit_work(work(t)).is_none(), "第 2 条入池");
    assert_eq!(c.idle_work_conns(), 2);
    // 核心：第 3 条必须被拒（返回 None ⇒ 调用方关闭它）
    assert!(
        c.submit_work(work(t)).is_some() || c.idle_work_conns() <= 2,
        "★ 空闲池达到上限后**不得**继续堆积 —— C-2 的成因正是这里无闸门"
    );
    assert_eq!(
        c.idle_work_conns(),
        2,
        "空闲池不得超过上限（实测修复前能攒到 6000 条）"
    );

    // ---- ② 配对取走后配额必须归还 ----
    let d = client_with(Limit::unlimited(), Limit::new(2), Limit::unlimited());
    d.submit_work(work(t));
    d.submit_work(work(t));
    assert_eq!(d.idle_work_conns(), 2);
    // 来一个用户 ⇒ 与其中一条工作连接配对 ⇒ 池子空出一个名额
    d.submit_user(user("u1", t));
    assert_eq!(d.idle_work_conns(), 1, "配对后空闲池应减少一条");
    // 空出的名额必须能再入池（否则池子会越用越死）
    assert!(
        d.submit_work(work(t)).is_none(),
        "★ 配对释放的名额必须能再次入池 —— 否则'满了'会退化成'永久卡死'"
    );

    // ---- ③ 默认不限：行为与修复前完全一致 ----
    let e = client_with(Limit::unlimited(), Limit::unlimited(), Limit::unlimited());
    for _ in 0..50 {
        e.submit_work(work(t));
    }
    assert_eq!(
        e.idle_work_conns(),
        50,
        "未配上限时必须完全不限制（保持向后兼容，零行为变化）"
    );
}

#[test]
fn conn_limit_counts_active_forwards() {
    let c = client_with(Limit::new(2), Limit::unlimited(), Limit::unlimited());
    let p1 = c.try_acquire_conn().expect("第 1 条");
    let p2 = c.try_acquire_conn().expect("第 2 条");
    assert!(c.try_acquire_conn().is_none(), "超过上限必须拿不到配额");
    assert!(c.conns_full());
    drop(p1);
    let p3 = c
        .try_acquire_conn()
        .expect("drop 之后配额必须归还，否则服务端会被慢慢耗死");
    drop(p2);
    drop(p3);
    assert!(!c.conns_full());
}

#[test]
fn proxy_slot_limit_is_held_until_proxy_is_closed() {
    let c = client_with(Limit::unlimited(), Limit::unlimited(), Limit::new(1));
    let slot = c.reserve_proxy().expect("第 1 个代理名额");
    assert!(
        c.reserve_proxy().is_none(),
        "代理数上限必须生效，否则一个客户端能注册无数代理抢占端口"
    );
    c.add_proxy("ssh".into(), None, slot);
    assert_eq!(c.proxy_count(), 1);
    assert!(c.reserve_proxy().is_none(), "代理还在，名额不能松手");

    c.stop_proxy("ssh");
    assert_eq!(c.proxy_count(), 0);
    assert!(
        c.reserve_proxy().is_some(),
        "代理注销后名额必须归还，否则重连几次就再也注册不了"
    );
}

#[test]
fn stop_marks_client_and_clears_pool() {
    let c = dummy_client("c7");
    c.submit_work(work(now()));
    assert!(!c.is_stopped());
    c.stop();
    assert!(c.is_stopped());
    assert_eq!(c.idle_work_conns(), 0, "stop 后必须清掉空闲连接");
    assert_eq!(c.proxy_count(), 0);
}

#[tokio::test]
async fn acquire_work_conn_times_out_without_client() {
    let c = dummy_client("c8");
    let started = Instant::now();
    let r = c.acquire_work_conn_within(Duration::from_millis(120)).await;
    assert!(r.is_none(), "客户端一直不来工作连接时应超时返回 None");
    assert!(started.elapsed() >= Duration::from_millis(100));
}

#[tokio::test]
async fn acquire_work_conn_returns_parked_connection() {
    let c = dummy_client("c9");
    let parked = c.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        parked.submit_work(work(Instant::now()));
    });
    let r = tokio::time::timeout(
        Duration::from_secs(2),
        c.acquire_work_conn_within(Duration::from_secs(2)),
    )
    .await
    .expect("不应超时");
    assert!(r.is_some(), "工作连接到来后必须被等待者拿到");
}
