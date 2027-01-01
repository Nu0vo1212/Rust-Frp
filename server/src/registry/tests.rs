// 原内联测试模块（原样迁移）
use super::*;
use crate::pool::{self, CtrlCmd};
use std::time::Duration;
use tokio::sync::mpsc;

/// **控制连接退出时必须清掉 OIDC 的 subject 绑定。**
///
/// # 原先的问题
///
/// `forget_session` 早就写好（`security.rs` / `guard.rs` / `oidc.rs` 三层都有），
/// 但**除了一处单测，全仓没有任何生产调用点** ——
/// `OidcVerifier::subjects` 这张 `run_id -> sub` 表
/// **每个会话泄漏一条，直到进程重启**。
///
/// # 这条测试测什么
///
/// 造一个**真的 OIDC 上下文**（`AuthProvider::Oidc`），手工塞一条绑定，
/// 然后 drop 一个 `ClientGuard` —— 绑定必须消失。
///
/// 不用 `SecurityContext::from_config`：那条路径在 JWKS 未拉取时会把
///   认证换成 `OidcUnavailable`，`forget_session` 变成空操作，测不到修复点。
#[test]
fn 控制连接退出必须清掉_oidc_subject_绑定() {
    use nfrp_common::security::AuthProvider;
    use std::sync::Arc;

    let r = Arc::new(Registry::unlimited());

    let verifier =
        nfrp_common::auth::oidc::OidcVerifier::new(nfrp_common::auth::oidc::ServerOidcConfig {
            issuer: "https://idp.example".into(),
            ..Default::default()
        })
        .expect("构造 OidcVerifier");
    {
        let sec = r.security();
        let mut slot = sec.auth.write().unwrap_or_else(|e| e.into_inner());
        *slot = AuthProvider::Oidc(verifier.clone());
    }

    verifier.bind_subject_for_test("run-guard", "alice");
    assert_eq!(
        verifier.subject_count(),
        1,
        "前置：绑定表里应当有 1 条（否则是测试没跑通，不是修复生效）"
    );

    {
        let _guard = ClientGuard::new(r.clone(), "run-guard".to_string());
    }
    assert_eq!(
        verifier.subject_count(),
        0,
        "控制连接退出后必须清掉 OIDC subject 绑定\
             （原先漏了这一步，每个会话泄漏一条直到重启）"
    );
}

fn client(run_id: &str) -> Arc<ClientState> {
    client_with_user("", run_id)
}

/// 指定 `user`（租户）的客户端。
///
/// `PortGroup` 现在带 `owner_user`，
/// 跨租户共享端口会被拒 —— 测这条边界需要一个能设 `user` 的构造器。
/// 注意上面的 [`client`] 传的是**空 user**，所以既有的组测试
/// （都视为同一租户）行为不变。
fn client_with_user(user: &str, run_id: &str) -> Arc<ClientState> {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    std::mem::forget(rx);
    let (conn, backlog, proxy) = ServerLimits::default().per_client();
    Arc::new(ClientState::new(
        run_id.into(),
        run_id.into(),
        user.into(),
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

#[test]
fn insert_get_remove_lifecycle() {
    let r = Registry::unlimited();
    assert_eq!(r.client_count(), 0);
    let c = client("r1");
    let _guard = r.insert(c.clone()).expect("不限时应能登记");
    assert_eq!(r.client_count(), 1);
    assert!(Arc::ptr_eq(&r.get("r1").unwrap(), &c));
    assert_eq!(r.metrics().clients_active.get(), 1);

    r.remove("r1");
    assert_eq!(r.client_count(), 0);
    assert!(r.get("r1").is_none());
    assert_eq!(r.metrics().clients_active.get(), 0);
    // 未注册的 run_id 删除应当是安全的空操作
    assert!(r.remove("nope").is_none());
}

/// 客户端被强杀（没机会发 `CloseProxy`）时，它挂着的代理必须由
/// `remove` 兜底回收，否则面板上的"生效代理"只增不减。
///
/// 这个 bug 是在云端真机上看出来的：客户端 kill 后重连，
/// `proxies_active` 停在 3 不回落，而面板明细里只剩 1 个代理。
#[test]
fn remove_reclaims_proxies_active_when_client_is_killed() {
    let r = Registry::unlimited();
    let m = r.metrics();
    let c = client("r1");
    let _guard = r.insert(c.clone()).expect("不限时应能登记");

    // 模拟客户端注册了两个代理（只走登记 + 指标，不真起监听）
    for name in ["web", "ssh"] {
        let slot = c.reserve_proxy().expect("默认不限名额");
        c.add_proxy(name.into(), None, slot);
        m.proxies_active.inc();
    }
    assert_eq!(m.proxies_active.get(), 2);

    r.remove("r1");
    assert_eq!(
        m.proxies_active.get(),
        0,
        "客户端断开后 proxies_active 必须回落，否则指标只增不减"
    );
}

/// 主动 `CloseProxy` 已经减过一次，`remove` 不能再减一次。
#[test]
fn remove_does_not_double_count_closed_proxies() {
    let r = Registry::unlimited();
    let m = r.metrics();
    let c = client("r1");
    let _guard = r.insert(c.clone()).expect("不限时应能登记");

    // 两个代理，其中一个被客户端主动关掉（走 CloseProxy 那条路径）
    for name in ["web", "ssh"] {
        let slot = c.reserve_proxy().expect("默认不限名额");
        c.add_proxy(name.into(), None, slot);
        m.proxies_active.inc();
    }
    c.stop_proxy("ssh");
    m.proxies_active.dec();
    assert_eq!(m.proxies_active.get(), 1);

    r.remove("r1");
    assert_eq!(
        m.proxies_active.get(),
        0,
        "只在册的 1 个代理该被回收，已关掉的那个不能重复扣"
    );
}

#[test]
fn max_clients_is_enforced() {
    let limits = ServerLimits {
        max_clients: 1,
        ..Default::default()
    };
    let r = Registry::new(limits);
    let keep = r.insert(client("a")).expect("第 1 个客户端");
    assert!(
        r.insert(client("b")).is_none(),
        "超过 max_clients 必须拒绝：否则一个脚本能把服务端连满"
    );
    assert_eq!(r.client_count(), 1);
    drop(keep);
    // 令牌归还后又能登记
    assert!(r.insert(client("c")).is_some());
}

#[test]
fn ports_cannot_be_double_reserved() {
    let r = Registry::unlimited();
    let a = client("a");
    let b = client("b");
    assert_eq!(
        r.reserve_port(6000, "", "", "a", a.clone()).unwrap(),
        PortClaim::Fresh,
        "端口没人占时必须告诉调用方去 bind"
    );
    assert!(
        r.reserve_port(6000, "", "", "b", b.clone()).is_err(),
        "同一个端口不能被两个代理同时占"
    );
    assert!(r.reserve_port(6001, "", "", "a", a.clone()).is_ok());
    assert_eq!(r.reserved_ports(), vec![6000, 6001]);
    r.release_port(6000, &a, "a");
    assert!(
        r.reserve_port(6000, "", "", "b", b.clone()).is_ok(),
        "release 之后应可再次申领"
    );
    // release 一个没占过的端口不应 panic
    r.release_port(65535, &a, "a");
}

/// 同一个客户端注册的**多个 group 成员**必须都留在组里。
///
/// 这是真机上抓到的 bug：`PortGroup::push` 早先按 `run_id` 去重，同一次会话的
/// 第二个成员会把第一个成员删掉，于是组里永远只剩最后一个 —— 表现为
/// "配了 group 却完全不负载均衡"（实测 24 次连接全打到同一个后端）。
#[test]
fn 同一客户端的多个组成员都要留在组里() {
    let r = Registry::unlimited();
    let one = client("same-session");
    assert_eq!(
        r.reserve_port(6000, "web", "", "a", one.clone()).unwrap(),
        PortClaim::Fresh
    );
    assert_eq!(
        r.reserve_port(6000, "web", "", "b", one.clone()).unwrap(),
        PortClaim::Joined
    );
    assert_eq!(r.backend_count(6000), 2, "同一客户端的两个成员都要在组里");

    // 摘掉其中一个，另一个必须留着（端口不能跟着收回）
    r.release_port(6000, &one, "a");
    assert_eq!(r.backend_count(6000), 1, "只摘掉指名的那一个成员");

    // 重复注册同一个代理名才应该去重
    r.reserve_port(6000, "web", "", "b", one.clone()).unwrap();
    assert_eq!(r.backend_count(6000), 1, "同名代理重复注册不该撑大成员表");

    // 整个客户端掉线才清空
    r.release_ports_of(&one);
    assert_eq!(r.backend_count(6000), 0);
}

/// group 的全部意义：同名组的多个代理共享一个端口，实现负载均衡。
#[test]
fn same_group_shares_one_port() {
    let r = Registry::unlimited();
    // 第一个成员负责 bind
    assert_eq!(
        r.reserve_port(6000, "web", "", "alice.web-a", client("a"))
            .unwrap(),
        PortClaim::Fresh,
        "组里第一个成员要负责创建监听器"
    );
    // 后续成员**必须**拿到 Joined —— 否则它们会再去 bind 同一端口，
    // 得到 `Address already in use`，组里就永远只剩一个后端。
    assert_eq!(
        r.reserve_port(6000, "web", "", "bob.web-b", client("b"))
            .unwrap(),
        PortClaim::Joined,
        "同组后续成员不该重复 bind 端口"
    );
    assert_eq!(
        r.reserve_port(6000, "web", "", "carol.web-c", client("c"))
            .unwrap(),
        PortClaim::Joined
    );
    assert_eq!(r.backend_count(6000), 3, "三个后端都挂在同一个端口上");
}

/// 回归测试（H5）：组名相同但 `group_key` 不同**必须被拒绝**。
///
/// `group_key` 是认证凭据，不是标签。早先 `reserve_port` 只比对组名，
/// 于是任何知道组名的客户端（多租户 frps 上就是任意一个持合法 token 的用户）
/// 都能混进他人的负载均衡组、分走该端口的流量份额。
/// 官方 frps 在 `TCPGroup.Listen` 的加入分支上返回 `ErrGroupAuthFailed`。
#[test]
fn same_group_with_wrong_key_is_rejected() {
    let r = Registry::unlimited();
    // 受害者建组，密钥是 "s3cret"
    assert_eq!(
        r.reserve_port(6001, "web", "s3cret", "alice.web-a", client("a"))
            .unwrap(),
        PortClaim::Fresh
    );

    // 攻击者知道组名 "web" 与端口 6001，但不知道密钥 —— 必须被拒。
    let err = r
        .reserve_port(6001, "web", "guess", "mallory.web-x", client("m"))
        .expect_err("组名对但 group_key 不对，绝不能加入");
    assert!(
        err.contains("group_key"),
        "错误信息应点明是 group_key 校验失败，实际：{err}"
    );
    assert_eq!(
        r.backend_count(6001),
        1,
        "被拒绝的攻击者不得进入成员表（否则就会分走流量）"
    );

    // 连"密钥为空"也不能蹭进有密钥的组。
    assert!(
        r.reserve_port(6001, "web", "", "mallory.web-y", client("m"))
            .is_err(),
        "空密钥不能加入已设密钥的组"
    );

    // 密钥正确才放行。
    assert_eq!(
        r.reserve_port(6001, "web", "s3cret", "bob.web-b", client("b"))
            .unwrap(),
        PortClaim::Joined,
        "密钥正确应当正常加入"
    );
    assert_eq!(r.backend_count(6001), 2);
}

/// 组密钥可用（双方都留空）时，行为与老版本一致 —— 不能因为加了校验
/// 就把"没配 group_key 的普通负载均衡组"一起打死。
///
/// 这是兼容性回归：官方 frp 里 `groupKey` 是可选字段，两个成员都不写
/// 就都是空串，空 == 空，照常成组。
///
/// **这条兼容性仍然保留，但多了"同租户"前提**。
///   两个成员都不写 `group_key` 时**照常成组**（本测试锁定这一点），
///   但它们必须属于**同一租户**（同 `user`）—— 跨租户见
///   [`跨租户不能靠组名寄生到别人的公网端口`]。
///
///   理由：`group_key` 为空时它是**唯一**凭据，而"空密钥"本身
///   不构成任何凭据；把同租户作为额外的必要条件，既不破坏
///   "一个运维的多个冗余后端做负载均衡"这个真实用法，
///   又堵掉了"知道组名就能寄生"。
#[test]
fn same_group_with_both_keys_empty_still_joins() {
    let r = Registry::unlimited();
    assert_eq!(
        r.reserve_port(6002, "web", "", "a", client("a")).unwrap(),
        PortClaim::Fresh
    );
    assert_eq!(
        r.reserve_port(6002, "web", "", "b", client("b")).unwrap(),
        PortClaim::Joined,
        "双方都未配 group_key 时应照常成组（不能破坏既有部署）"
    );
    assert_eq!(r.backend_count(6002), 2);
}

/// **跨租户不得靠组名寄生**。
///
/// # 锁的是什么
///
/// 原先 `PortGroup` 没有归属租户的概念，加入只看 (组名, group_key) ⇒
/// 攻击者知道组名就能成为**别人公网端口**的后端，用户流量按轮询分给他
/// （实测 6/12 条连接落到攻击者的内网服务上）。
///
/// **最危险的形态是双方都不配 `group_key`**（官方常见写法）：
/// 此时组名是唯一凭据、**不需要任何密钥**。
///
/// # 三条断言各自的作用
///
/// 1. 跨租户 + **空密钥** ⇒ 拒（这是实测打出来的那条攻击）
/// 2. 跨租户 + **密钥正确** ⇒ 也拒（知道密钥也不行，租户边界先于密钥）
/// 3. **同租户** + 空密钥 ⇒ 放行（对照，证明不是把负载均衡一起打死了）
#[test]
fn 跨租户不能靠组名寄生到别人的公网端口() {
    let r = Registry::unlimited();

    // 受害者 bob 起了一个负载均衡组（**不配 group_key**，官方常见写法）
    assert_eq!(
        r.reserve_port(
            6500,
            "web-lb",
            "",
            "bob.victim",
            client_with_user("bob", "run-b")
        )
        .unwrap(),
        PortClaim::Fresh
    );

    // ① 攻击者用**自己的真实身份** + 猜到的组名 ⇒ 必须被拒
    let e = r
        .reserve_port(
            6500,
            "web-lb",
            "",
            "alice.parasite",
            client_with_user("alice", "run-a"),
        )
        .expect_err("跨租户 + 空 group_key 必须被拒（组名不是凭据）");
    // 文案必须与其它占用失败**完全一致**，不泄露"组名猜对了"这个信息
    assert!(
        !e.contains("web-lb") && !e.contains("bob"),
        "错误文案不得泄露组名或占用者：{e}"
    );
    assert_eq!(r.backend_count(6500), 1, "被拒后不能多出后端");

    // ② 就算攻击者**知道 group_key**，跨租户一样拒 ——
    //    租户边界先于密钥，否则"密钥泄露 = 可寄生"
    assert!(
        r.reserve_port(
            6500,
            "web-lb",
            "",
            "alice.guess",
            client_with_user("alice", "run-a2"),
        )
        .is_err(),
        "跨租户即使密钥正确也必须被拒"
    );

    // ③ 对照：**同租户**的第二个后端照常加入（合法的负载均衡拓扑）
    assert_eq!(
        r.reserve_port(
            6500,
            "web-lb",
            "",
            "bob.victim-2",
            client_with_user("bob", "run-b2")
        )
        .unwrap(),
        PortClaim::Joined,
        "同租户的多个后端必须照常成组（否则就把负载均衡打死了）"
    );
    assert_eq!(r.backend_count(6500), 2);
}

/// 同一租户的多个 frpc **重连之后**仍要能加入 —— 用 `run_id` 判会打成不通。
///
/// `run_id` 每次重连都变，而 `user` 不变；负载均衡组的合法性
/// 必须按租户判。这条锁住"别改成用 run_id"。
#[test]
fn 同租户重连后仍能加入负载均衡组() {
    let r = Registry::unlimited();
    assert_eq!(
        r.reserve_port(6600, "lb", "k", "bob.a", client_with_user("bob", "run-1"))
            .unwrap(),
        PortClaim::Fresh
    );
    // 重连：run_id 变了、user 没变 ⇒ 必须仍能加入
    assert_eq!(
        r.reserve_port(6600, "lb", "k", "bob.b", client_with_user("bob", "run-2"))
            .unwrap(),
        PortClaim::Joined,
        "同一租户重连后 run_id 会变，不能因此拒绝它加入自己的组"
    );
}

#[test]
fn different_groups_still_conflict() {
    let r = Registry::unlimited();
    assert!(r.reserve_port(6000, "web", "", "a", client("a")).is_ok());
    let e = r
        .reserve_port(6000, "api", "", "b", client("b"))
        .expect_err("不同组不能抢同一个端口");

    // **错误文案不得泄露任何组名**。
    //
    // 原先这条测试断言 `e.contains("api") && e.contains("web")`
    // —— 那正是在**固化枚举预言机**：调用方（未认证 / 低权限）
    // 能从文案里读出任一方的组名。
    //
    // 现在反过来断言：文案里**不能出现**任何组名。
    assert!(
        !e.contains("api") && !e.contains("web"),
        "错误文案不得泄露组名（L14 枚举预言机）：{e}"
    );
    assert!(e.contains("6000"), "但仍要说是哪个端口：{e}");
    assert!(e.contains("已被占用"), "{e}");

    // 独占端口同样不能被组抢走
    let r2 = Registry::unlimited();
    assert!(r2.reserve_port(7000, "", "", "a", client("a")).is_ok());
    assert!(r2.reserve_port(7000, "web", "", "b", client("b")).is_err());
}

/// 空闲时轮询：连续取 N 次必须把 N 个后端都轮到一遍。
///
/// 注意这里**不能**持有 `pick` 出来的在途计数（用 `pick` 而不是
/// `pick_and_hold`），否则第二次取的时候三个后端计数各不相同，
/// 调度器会一直挑那个最闲的 —— 那是下面那条测试要验的行为。
#[test]
fn pick_round_robins_over_group_members() {
    let r = Registry::unlimited();
    for n in ["a", "b", "c"] {
        assert!(r.reserve_port(6000, "web", "", n, client(n)).is_ok());
    }
    // 一轮 3 次，每个后端各一次
    let mut seen = std::collections::HashSet::new();
    for _ in 0..3 {
        seen.insert(r.pick(6000).expect("应有后端").client.run_id());
    }
    assert_eq!(seen.len(), 3, "三轮必须轮到三个不同的后端：{seen:?}");

    // 再走一轮，同样要覆盖全部后端
    let second: Vec<String> = (0..3)
        .map(|_| r.pick(6000).unwrap().client.run_id())
        .collect();
    assert_eq!(
        second
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        3,
        "第二轮同样要覆盖全部后端：{second:?}"
    );
    assert!(r.pick(9999).is_none(), "没占过的端口不该有后端");
}

/// 负载不均时必须往空闲的后端倾斜 —— 这是最小连接数调度的全部意义。
///
/// 场景：a 手上还压着 5 条没结束的转发，b 一条都没有。
/// 纯轮询会把第 6 条照样分给 a（各 50%），最小连接数则应当全给 b。
///
/// 这条测试现在**显式把策略设成 LeastConn**。
///   默认策略已改为 RoundRobin（对齐官方 frp），不再默认倾斜。
#[test]
fn pick_prefers_the_least_loaded_backend() {
    let r = Registry::unlimited();
    r.set_lb_policy(LbPolicy::LeastConn);
    for n in ["a", "b"] {
        assert!(r.reserve_port(6100, "web", "", n, client(n)).is_ok());
    }
    // 直接给 a 挂 5 条在途连接（令牌**留着**不 drop，计数才一直在）
    let a = r.backend_of(6100, "a").expect("组里应当有 a");
    let held: Vec<_> = (0..5).map(|_| a.hold()).collect();
    assert_eq!(a.inflight(), 5, "a 的在途数必须是 5");

    // 之后的每一次挑选都应当落在 b 上
    for _ in 0..6 {
        let b = r.pick(6100).expect("应有后端");
        assert_eq!(b.client.run_id(), "b", "a 压着 5 条，新流量必须全给 b");
        drop(b.hold()); // 立刻还回去，b 的计数始终是 0
    }
    drop(held);
    assert_eq!(
        r.backend_loads(6100).iter().map(|(_, v)| *v).sum::<usize>(),
        0,
        "令牌全部 drop 之后计数必须归零，否则调度器会永久歧视这个后端"
    );
}

/// **默认策略必须是轮询**，与官方 frp 的 group 行为一致。
///
/// 官方 `server/group/base.go` 的 `worker` 把连接丢进共享 `acceptCh`，
/// 哪个代理先 `Accept()` 谁拿到 —— 等价于无状态的轮询。
///
/// 这条测试锁住两件事：
/// 1. 未配置时就是 `RoundRobin`
/// 2. 负载不均时**照样均分**（不因为 a 压着 5 条就让 b 独占）
#[test]
fn default_policy_is_round_robin_like_official() {
    let r = Registry::unlimited();
    assert_eq!(
        r.lb_policy(),
        LbPolicy::RoundRobin,
        "默认必须是 roundrobin（对齐官方 frp）"
    );

    for n in ["a", "b"] {
        assert!(r.reserve_port(6200, "web", "", n, client(n)).is_ok());
    }
    // 给 a 压 5 条在途 —— 轮询策略下这**不应该**影响分配
    let a = r.backend_of(6200, "a").expect("组里应当有 a");
    let held: Vec<_> = (0..5).map(|_| a.hold()).collect();

    let mut counts = std::collections::HashMap::new();
    for _ in 0..10 {
        let b = r.pick(6200).expect("应有后端");
        *counts.entry(b.client.run_id()).or_insert(0) += 1;
        drop(b.hold());
    }
    drop(held);

    assert_eq!(
        counts.get("a").copied().unwrap_or(0),
        5,
        "轮询下 a 应分到一半，实际分配：{counts:?}"
    );
    assert_eq!(
        counts.get("b").copied().unwrap_or(0),
        5,
        "轮询下 b 应分到一半，实际分配：{counts:?}"
    );
}

/// 策略字符串解析：认得常见写法，认不出时回落到默认并告警。
#[test]
fn lb_policy_parsing() {
    assert_eq!(LbPolicy::parse(""), LbPolicy::RoundRobin);
    assert_eq!(LbPolicy::parse("roundrobin"), LbPolicy::RoundRobin);
    assert_eq!(LbPolicy::parse("Round-Robin"), LbPolicy::RoundRobin);
    assert_eq!(LbPolicy::parse("rr"), LbPolicy::RoundRobin);
    assert_eq!(LbPolicy::parse("leastconn"), LbPolicy::LeastConn);
    assert_eq!(LbPolicy::parse("Least_Conn"), LbPolicy::LeastConn);
    assert_eq!(LbPolicy::parse("lc"), LbPolicy::LeastConn);
    // 认不出的值回落到官方行为，而不是随机挑一个
    assert_eq!(LbPolicy::parse("random"), LbPolicy::RoundRobin);
    assert_eq!(LbPolicy::parse("  "), LbPolicy::RoundRobin);
}

/// 令牌必须**自动**归还：`pick_and_hold` 出来的计数不能泄漏。
///
/// 这是最容易写错的地方 —— 转发路径上有好几个提前 return / 被拒的出口，
/// 手动减迟早漏一处。靠 Drop 归还就是为了根治这件事。
#[test]
fn load_guard_returns_the_count_on_drop() {
    let r = Registry::unlimited();
    assert!(r.reserve_port(6200, "web", "", "a", client("a")).is_ok());
    let (b, g) = r.pick_and_hold(6200).expect("应有后端");
    assert_eq!(b.inflight(), 1, "hold 之后立刻是 1");
    drop(g);
    assert_eq!(r.backend_loads(6200)[0].1, 0, "drop 之后必须归零");

    // 多减一次不该把计数打到 usize::MAX（异常路径上可能发生）
    let (b2, g2) = r.pick_and_hold(6200).expect("应有后端");
    drop(g2);
    drop(b2);
    assert_eq!(r.backend_loads(6200)[0].1, 0);
}

/// 平局时不能永远挑同一个 —— 要给每个成员机会。
#[test]
fn ties_are_broken_round_robin() {
    let r = Registry::unlimited();
    for n in ["a", "b", "c"] {
        assert!(r.reserve_port(6300, "web", "", n, client(n)).is_ok());
    }
    // 每次取完立刻还回去，三个后端的计数始终都是 0（永远平局）
    let mut seen = std::collections::HashSet::new();
    for _ in 0..6 {
        let (b, g) = r.pick_and_hold(6300).expect("应有后端");
        seen.insert(b.client.run_id());
        drop(g);
    }
    assert_eq!(seen.len(), 3, "一直平局时必须轮流坐庄，实际只轮到 {seen:?}");
}

/// **回归**：每个后端要带上**自己**的代理名。
///
/// 服务端是用这个名字在 `StartWorkConn` 里告诉客户端"你该服务哪条代理"，
/// 组内各成员的 `name` 完全可以不一样。早先 accept 循环用的是
/// "创建监听器那个成员"的名字，于是轮询到其他成员时，对方根本找不到这条代理。
#[test]
fn picked_backend_carries_its_own_proxy_name() {
    let r = Registry::unlimited();
    assert!(r
        .reserve_port(6000, "web", "", "alice.web-a", client("a"))
        .is_ok());
    assert!(r
        .reserve_port(6000, "web", "", "bob.web-b", client("b"))
        .is_ok());

    // 每个 run_id 对应哪条代理名，是我们注册时指定的，一一对上才算对
    let expect = |run_id: &str| match run_id {
        "a" => "alice.web-a",
        "b" => "bob.web-b",
        other => panic!("出现了没注册过的客户端：{other}"),
    };
    let mut seen = std::collections::HashSet::new();
    for _ in 0..2 {
        let b = r.pick(6000).expect("应有后端");
        assert_eq!(
            b.proxy_name,
            expect(&b.client.run_id()),
            "轮询到的后端必须带着它**自己**的代理名"
        );
        seen.insert(b.proxy_name);
    }
    assert_eq!(seen.len(), 2, "两条连接应落到两个不同的代理名上：{seen:?}");
}

#[tokio::test]
async fn releasing_one_member_keeps_the_port_alive() {
    let r = Registry::unlimited();
    let a = client("a");
    let b = client("b");
    assert!(r.reserve_port(6000, "web", "", "a", a.clone()).is_ok());
    assert!(r.reserve_port(6000, "web", "", "b", b.clone()).is_ok());
    // 第一个成员（也就是创建监听器的那个）先挂着监听器
    let (_tx, rx) = tokio::sync::oneshot::channel::<()>();
    let h = tokio::spawn(async move {
        let _ = rx.await;
    });
    r.attach_listener(6000, h.abort_handle());

    r.release_port(6000, &a, "a");
    assert_eq!(r.backend_count(6000), 1, "只摘掉一个，端口还得继续服务");
    assert!(r.reserved_ports().contains(&6000));
    assert!(
        !h.is_finished(),
        "组里还有成员在服务，创建者掉线不能把监听器一起带走"
    );

    r.release_port(6000, &b, "b");
    assert!(
        !r.reserved_ports().contains(&6000),
        "最后一个后端走了，端口必须释放"
    );
    // abort 是异步生效的，给它一点时间（也让出线程给被 abort 的任务）
    for _ in 0..50 {
        if h.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(h.is_finished(), "端口空掉后监听器必须被收掉");
}

#[test]
fn removing_a_client_reclaims_all_its_ports() {
    let r = Registry::unlimited();
    let a = client("a");
    let b = client("b");
    assert!(r.reserve_port(6000, "web", "", "a", a.clone()).is_ok());
    assert!(r.reserve_port(6001, "", "", "a", a.clone()).is_ok());
    assert!(r.reserve_port(6000, "web", "", "b", b.clone()).is_ok());

    // 客户端掉线：它占的端口要全部收回，同组其他后端不受影响
    r.release_ports_of(&a);
    assert!(!r.reserved_ports().contains(&6001), "独占端口应被释放");
    assert_eq!(r.backend_count(6000), 1, "组里只剩另一个后端");
    assert_eq!(r.pick(6000).unwrap().client.run_id(), b.run_id());
}

/// 同一个客户端重连时重复注册，不该把成员表越撑越大。
#[test]
fn reregistration_does_not_duplicate_members() {
    let r = Registry::unlimited();
    let a = client("a");
    for _ in 0..3 {
        assert!(r.reserve_port(6000, "web", "", "a", a.clone()).is_ok());
    }
    assert_eq!(
        r.backend_count(6000),
        1,
        "同一 run_id 重复注册应视作同一个后端"
    );
}

#[test]
fn vhost_table_is_optional() {
    let r = Registry::unlimited();
    assert!(r.vhosts().is_none());
    r.attach_vhosts(Arc::new(VhostTable::default()));
    assert!(r.vhosts().is_some());
}

#[test]
fn removing_client_reclaims_its_domains_and_visitors() {
    let r = Registry::unlimited();
    let table = Arc::new(VhostTable::default());
    r.attach_vhosts(table.clone());
    let c = client("reap1");
    r.insert(c.clone()).expect("登记");

    use crate::vhost::{VhostKind, VhostRoute};

    table
        .register(Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: c.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: Default::default(),
            resp_headers: Default::default(),
            kind: VhostKind::Http,
        }))
        .expect("注册域名");
    assert!(table
        .lookup("a.example.com", "/", None, VhostKind::Http)
        .is_some());

    r.remove("reap1");
    assert!(
        table
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .is_none(),
        "客户端断开后它的域名必须回收，否则别人再也注册不了这个域名"
    );
}

#[test]
fn per_client_limits_derive_from_config() {
    let limits = ServerLimits {
        max_conns_per_client: 5,
        max_pending_per_client: 7,
        max_proxies_per_client: 3,
        ..Default::default()
    };
    let (conn, backlog, proxy) = limits.per_client();
    assert_eq!(conn.max(), 5);
    assert_eq!(backlog.max(), 7);
    assert_eq!(proxy.max(), 3);
    // 配置为 0 时应不限制
    let (c2, b2, p2) = ServerLimits::default().per_client();
    assert!(!c2.is_enabled() && !b2.is_enabled() && !p2.is_enabled());
    let _ = pool::dummy_client("unused");
}
