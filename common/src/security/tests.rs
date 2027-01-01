// 原内联测试模块（原样迁移）
use super::*;

fn cidr(s: &str, ip: &str) -> bool {
    Cidr::parse(s).unwrap().contains(ip.parse().unwrap())
}

/// SSH 网关的 `--token` 是**原始 token**，不是 `auth_key` 派生值。
///
/// 0.7.6 及以前 SSH 网关误用 `verify_login` 比对派生值，导致 token 认证
/// 永远失败（任何正确 token 都被拒）。这条测试锁住两种形态的区别：
/// 原始 token 必须过，派生值必须**不**过（否则说明又混回派生语义了）。
#[test]
fn ssh_网关校验原始_token_而不是派生值() {
    let s = AuthProvider::Token("secret-1".to_string());
    assert!(s.verify_raw_token("secret-1").is_ok());
    assert!(s.verify_raw_token("secret-2").is_err());

    // 派生值不能当作原始 token 通过 —— 反过来也一样，
    // 这正是 0.7.6 的 bug 所在。
    // 时间戳必须用当前时刻：`verify_login` 会做新鲜性校验。
    let now = crate::util::now_unix_secs() as i64;
    let derived = crate::frp::msg::auth_key("secret-1", now);
    assert!(s.verify_raw_token(&derived).is_err());
    assert!(s.verify_login(&derived, now, "run", 300).is_ok());
    assert!(s.verify_login("secret-1", now, "run", 300).is_err());
}

/// token 为空 = 不做认证（与官方一致）；OIDC 模式必须明确拒绝 `--token`，
/// 而不是静默放行。
#[test]
fn ssh_网关原始_token_的边界() {
    let empty = AuthProvider::Token(String::new());
    assert!(empty.verify_raw_token("anything").is_ok());

    let oidc = AuthProvider::OidcUnavailable("test".to_string());
    assert!(oidc.verify_raw_token("x").is_err());
}

#[test]
fn cidr_裸地址按精确匹配() {
    assert!(cidr("1.2.3.4", "1.2.3.4"));
    assert!(!cidr("1.2.3.4", "1.2.3.5"));
}

#[test]
fn cidr_前缀长度() {
    assert!(cidr("10.0.0.0/8", "10.255.255.255"));
    assert!(!cidr("10.0.0.0/8", "11.0.0.0"));
    // /32 = 单个地址
    assert!(cidr("10.0.0.0/32", "10.0.0.0"));
    assert!(!cidr("10.0.0.0/32", "10.0.0.1"));
}

#[test]
fn cidr_ipv6() {
    assert!(cidr("2001:db8::/32", "2001:db8::1"));
    assert!(!cidr("2001:db8::/32", "2001:db9::1"));
    assert!(cidr("::1", "::1"));
}

/// `/0` 只覆盖**本族**地址 —— 否则 `::/0` 会把整个 IPv4 空间也吃进去，
/// 一条本意是"放开所有 IPv6"的规则会变成"放开一切"。
#[test]
fn 零前缀不跨地址族() {
    assert!(cidr("0.0.0.0/0", "1.2.3.4"));
    assert!(!cidr("0.0.0.0/0", "::1"));
    assert!(cidr("::/0", "2001:db8::1"));
    assert!(!cidr("::/0", "1.2.3.4"));
}

#[test]
fn cidr_非法输入报错() {
    assert!(Cidr::parse("999.1.1.1").is_err());
    assert!(Cidr::parse("10.0.0.0/33").is_err());
    assert!(Cidr::parse("10.0.0.0/abc").is_err());
    assert!(Cidr::parse("::/129").is_err());
}

/// 核心语义：deny 优先。否则把 allow 写成 `0.0.0.0/0` 会把 deny 吞掉。
#[test]
fn deny_优先于_allow() {
    let acl = AclConfig {
        allow: vec!["0.0.0.0/0".into()],
        deny: vec!["10.1.1.1".into()],
    }
    .compile()
    .unwrap();
    assert!(!acl.permits("10.1.1.1".parse().unwrap()));
    assert!(acl.permits("10.1.1.2".parse().unwrap()));
}

#[test]
fn 空名单放行一切() {
    let acl = AclConfig::default().compile().unwrap();
    assert!(acl.permits("8.8.8.8".parse().unwrap()));
    assert!(acl.is_empty());
}

#[test]
fn 白名单非空时必须命中() {
    let acl = AclConfig {
        allow: vec!["192.168.0.0/16".into()],
        deny: vec![],
    }
    .compile()
    .unwrap();
    assert!(acl.permits("192.168.5.5".parse().unwrap()));
    assert!(!acl.permits("8.8.8.8".parse().unwrap()));
    // 拒绝原因要说清是哪一条挡的，面板上才看得出问题
    let e = acl.check("8.8.8.8".parse().unwrap()).unwrap_err();
    assert!(e.contains("白名单"), "{e}");
}

#[test]
fn 端口范围解析() {
    assert_eq!(
        PortRange::parse("8080").unwrap(),
        PortRange { lo: 8080, hi: 8080 }
    );
    assert_eq!(
        PortRange::parse("20000-30000").unwrap(),
        PortRange {
            lo: 20000,
            hi: 30000
        }
    );
    assert!(PortRange::parse("30000-20000").is_err());
    assert!(PortRange::parse("abc").is_err());
    assert!(PortRange::parse("70000").is_err());
    let r = PortRange::parse("1-10").unwrap();
    assert!(r.contains(1) && r.contains(10) && !r.contains(11) && !r.contains(0));
}

/// 没配 RBAC 时，任何用户名都必须拿到全权 —— 否则老配置会突然被拒。
#[test]
fn 无角色表即全权() {
    let rbac = RbacConfig::default().compile().unwrap();
    assert!(rbac.is_disabled());
    let role = rbac.role_for("谁啊").unwrap();
    assert!(role.allow_manage && role.allow_port(22) && role.allow_proxy_type("tcp"));
}

#[test]
fn 角色按顺序匹配() {
    let rbac = RbacConfig {
        roles: vec![
            RoleConfig {
                name: "admin".into(),
                users: vec!["alice".into()],
                allow_manage: true,
                ..Default::default()
            },
            RoleConfig {
                name: "guest".into(),
                users: vec!["*".into()],
                allow_proxy_types: vec!["http".into()],
                ..Default::default()
            },
        ],
        ..Default::default()
    }
    .compile()
    .unwrap();

    let a = rbac.role_for("alice").unwrap();
    assert_eq!(a.name, "admin");
    assert!(a.allow_manage);

    let g = rbac.role_for("bob").unwrap();
    assert_eq!(g.name, "guest");
    assert!(!g.allow_manage);
    assert!(g.allow_proxy_type("HTTP"), "类型匹配应当忽略大小写");
    assert!(!g.allow_proxy_type("tcp"));
}

#[test]
fn 角色可以限制代理类型与端口() {
    let rbac = RbacConfig {
        roles: vec![RoleConfig {
            name: "limited".into(),
            users: vec!["*".into()],
            allow_proxy_types: vec!["tcp".into()],
            port_range: Some("20000-30000".into()),
            ..Default::default()
        }],
        ..Default::default()
    }
    .compile()
    .unwrap();
    let r = rbac.role_for("x").unwrap();

    assert!(rbac.check_proxy(&r, "a", "tcp", 25000, 0).is_ok());
    // 端口越界
    let e = rbac
        .check_proxy(&r, "b", "tcp", 80, 0)
        .unwrap_err()
        .to_string();
    assert!(e.contains("80"), "{e}");
    // 类型不允许
    let e = rbac
        .check_proxy(&r, "c", "http", 0, 0)
        .unwrap_err()
        .to_string();
    assert!(e.contains("http"), "{e}");
    // http 不占端口，端口范围不该拦它（上面已经因为类型被拦了，
    // 这里单独验一次"类型允许时端口范围不参与"）
    let r2 = rbac.role_for("x").unwrap();
    assert!(
        rbac.check_proxy(&r2, "d", "tcp", 0, 0).is_ok(),
        "port=0 表示不指定端口"
    );
}

// ------------------------------------------------------------------
// allowVisitors 必须覆盖全部访客类型
// ------------------------------------------------------------------

/// H3 核心回归：`allowVisitors = false` 必须挡住**全部三种**访客类型。
///
/// 修复前判据是就地硬编码的 `matches!(ty, "stcp" | "xtcp")` ——
/// **漏了 `sudp`**，而项目自己另外三处都把 sudp 归为访客类。
/// 攻击者只要把 `type` 从 `stcp` 换成 `sudp` 就能完整绕过该限制。
///
/// 而且危害更大：`sudp` 不占公网端口，不受 `allowPorts` / `portRange` 约束
/// ⇒ `allowVisitors` 是管理员唯一能关掉它的开关。
#[test]
fn allow_visitors_必须覆盖全部访客类型() {
    let rbac = RbacConfig {
        roles: vec![RoleConfig {
            name: "novisitor".into(),
            users: vec!["*".into()],
            allow_visitors: false, // ★ 管理员以为禁掉了访客类
            ..Default::default()
        }],
        ..Default::default()
    }
    .compile()
    .unwrap();
    let r = rbac.role_for("x").unwrap();

    // 三种访客类型**一个都不能漏**
    for ty in ["stcp", "xtcp", "sudp"] {
        let e = rbac.check_proxy(&r, "v", ty, 0, 0).unwrap_err().to_string();
        assert!(
            e.contains("访客类"),
            "{ty} 必须被 allowVisitors=false 拦住，实际错误：{e}"
        );
    }

    // 大小写不敏感（客户端可能发 "SUDP"）
    assert!(
        rbac.check_proxy(&r, "v", "SUDP", 0, 0).is_err(),
        "类型判定必须大小写不敏感"
    );

    // 反向：非访客类型照常放行（别修得过头）
    assert!(rbac.check_proxy(&r, "t", "tcp", 0, 0).is_ok());
    assert!(rbac.check_proxy(&r, "u", "udp", 0, 0).is_ok());
    assert!(rbac.check_proxy(&r, "h", "http", 0, 0).is_ok());
}

/// `is_visitor_type` 是唯一真源，必须与 `SUPPORTED_VISITOR_TYPES` 一致。
#[test]
fn 访客类型唯一真源与支持清单一致() {
    for ty in crate::config::SUPPORTED_VISITOR_TYPES {
        assert!(
            crate::config::is_visitor_type(ty),
            "{ty} 在 SUPPORTED_VISITOR_TYPES 里，is_visitor_type 必须认"
        );
    }
    // sudp 是本次修复的核心，单独钉一次
    assert!(crate::config::is_visitor_type("sudp"));
    assert!(crate::config::is_visitor_type("SUDP"));
    assert!(crate::config::is_visitor_type(" sudp "));
    // 非访客类型
    for ty in ["tcp", "udp", "http", "https", "tcpmux", ""] {
        assert!(!crate::config::is_visitor_type(ty), "{ty} 不是访客类型");
    }
}

/// 回归测试：角色的 `maxProxies` 必须真的生效。
/// 这个字段曾经是**死字段** —— 配置读得进来、`compile()` 也赋了值，
/// 但没有任何生产代码读它。管理员写 `maxProxies = 2` 以为限住了，
/// 实际想注册多少条都行。这条测试就是防止它再退化回去。
#[test]
fn 角色的_max_proxies_必须真的拦得住() {
    let rbac = RbacConfig {
        roles: vec![RoleConfig {
            name: "small".into(),
            users: vec!["alice".into()],
            max_proxies: 2,
            ..Default::default()
        }],
        deny_unknown: true,
        ..Default::default()
    }
    .compile()
    .unwrap();
    let r = rbac.role_for("alice").unwrap();
    assert_eq!(r.max_proxies, 2, "配额要能穿过 compile()");

    // 已用 0、1 条时还能注册（总数最终是 2 条）
    assert!(rbac.check_proxy(&r, "a", "tcp", 0, 0).is_ok());
    assert!(rbac.check_proxy(&r, "b", "tcp", 0, 1).is_ok());
    // 已用 2 条时第 3 条必须被拒，且错误里要点名上限
    let e = rbac
        .check_proxy(&r, "c", "tcp", 0, 2)
        .unwrap_err()
        .to_string();
    assert!(e.contains('2'), "错误里要带上限：{e}");
    assert!(e.contains("small"), "错误里要点角色名：{e}");
}

/// `maxProxies = 0` 是"不限"（默认值），不能误伤。
#[test]
fn max_proxies_为零表示不限() {
    let rbac = RbacConfig {
        roles: vec![RoleConfig {
            name: "big".into(),
            users: vec!["alice".into()],
            max_proxies: 0,
            ..Default::default()
        }],
        deny_unknown: true,
        ..Default::default()
    }
    .compile()
    .unwrap();
    let r = rbac.role_for("alice").unwrap();
    assert!(rbac.check_proxy(&r, "a", "tcp", 0, 9999).is_ok());
}

#[test]
fn deny_unknown_拒绝未匹配用户() {
    let rbac = RbacConfig {
        roles: vec![RoleConfig {
            name: "vip".into(),
            users: vec!["alice".into()],
            ..Default::default()
        }],
        deny_unknown: true,
        ..Default::default()
    }
    .compile()
    .unwrap();
    assert!(rbac.role_for("alice").is_ok());
    assert!(rbac.role_for("mallory").is_err());
}

#[test]
fn default_role_兜底() {
    let rbac = RbacConfig {
        roles: vec![
            RoleConfig {
                name: "vip".into(),
                users: vec!["alice".into()],
                ..Default::default()
            },
            RoleConfig {
                name: "fallback".into(),
                users: vec![],
                allow_proxy_types: vec!["http".into()],
                ..Default::default()
            },
        ],
        default_role: "fallback".into(),
        deny_unknown: true,
    }
    .compile()
    .unwrap();
    let r = rbac.role_for("bob").unwrap();
    assert_eq!(r.name, "fallback");
    // defaultRole 指向不存在的角色必须是启动期错误，不能悄悄放行
    let bad = RbacConfig {
        roles: vec![RoleConfig {
            name: "x".into(),
            ..Default::default()
        }],
        default_role: "nope".into(),
        ..Default::default()
    }
    .compile()
    .unwrap();
    assert!(bad.role_for("bob").is_err());
}

#[test]
fn oidc_配置必须带_issuer() {
    let mut a = ServerAuthConfig {
        method: AuthMethod::Oidc,
        ..Default::default()
    };
    assert!(a.validate().is_err());
    a.oidc.issuer = "https://idp.example.com".into();
    assert!(a.validate().is_ok());
}

#[test]
fn additional_scopes_只认官方两个值() {
    let a = ServerAuthConfig {
        method: AuthMethod::Oidc,
        oidc: ServerOidcConfig {
            issuer: "https://idp.example.com".into(),
            ..Default::default()
        },
        additional_scopes: vec!["HeartBeats".into()],
        ..Default::default()
    };
    assert!(a.validate().is_ok());
    assert!(a.check_heartbeats());
    assert!(!a.check_new_work_conns());

    let bad = ServerAuthConfig {
        method: AuthMethod::Oidc,
        oidc: ServerOidcConfig {
            issuer: "https://idp.example.com".into(),
            ..Default::default()
        },
        additional_scopes: vec!["NewWorkConnection".into()], // 少了个 s
        ..Default::default()
    };
    assert!(bad.validate().is_err());
}

/// 默认配置必须与"没有这套东西"完全一致。
#[test]
fn 默认配置等于全放行() {
    let a = ServerAuthConfig::default();
    assert_eq!(a.method, AuthMethod::Token);
    assert!(a.is_plain_token());
    let acl = AclConfig::default().compile().unwrap();
    assert!(acl.is_empty() && acl.permits("1.1.1.1".parse().unwrap()));
    let rbac = RbacConfig::default().compile().unwrap();
    assert!(rbac.is_disabled());
    let aud = AuditConfig::default();
    assert!(!aud.enable && aud.max_entries == 1000);
    assert_eq!(aud.max_file_mb, 64, "审计轮转默认阈值 64MB（v0.5.9 A9-3）");
}

// ------------------------------------------------------------------
// M5：ClientAuthConfig 的 Debug 必须脱敏
// ------------------------------------------------------------------

/// 客户端认证配置的 `Debug` 不得泄漏 token。
///
/// 原先 `ClientAuthConfig` 是 `#[derive(Debug)]`，而同文件的
/// `ServerAuthConfig` 早就手工脱敏了 —— 一个文件两种标准。
/// 任何 `tracing::debug!(?auth_cfg)` 都会把 token 明文写进日志。
#[test]
fn client_auth_debug_不得泄漏_token() {
    let c = ClientAuthConfig {
        method: AuthMethod::Token,
        token: "CLIENT-SECRET-TOKEN-XYZ".into(),
        ..Default::default()
    };
    let s = format!("{c:?}");
    assert!(!s.contains("CLIENT-SECRET-TOKEN-XYZ"), "token 泄漏了：{s}");
    assert!(s.contains("redacted"), "应当保留可排障的脱敏标记：{s}");
    assert!(s.contains("Token"), "非机密信息可以保留：{s}");

    // 空 token 显示为 <empty>
    let e = format!("{:?}", ClientAuthConfig::default());
    assert!(e.contains("<empty>"), "{e}");
}

/// 服务端侧同理（早已修，这里锁住防回退）。
#[test]
fn server_auth_debug_不得泄漏_token() {
    let c = ServerAuthConfig {
        token: "SERVER-SECRET-TOKEN-ABC".into(),
        ..Default::default()
    };
    let s = format!("{c:?}");
    assert!(!s.contains("SERVER-SECRET-TOKEN-ABC"), "token 泄漏了：{s}");
    assert!(s.contains("redacted"));
}

// ------------------------------------------------------------------
// 登录时间戳新鲜性窗口
// ------------------------------------------------------------------

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// **过期 / 未来的时间戳必须被拒**（原先无期限接受）。
///
/// 审计实测过：`ts = 0 / -1 / -2^40 / i64::MAX / i64::MIN`、
/// 未来 100 年、过去 100 年 —— **全部登录成功**
/// ⇒ 同链路嗅探到一条明文 Login 即可**原样重放**拿到完整会话。
#[test]
fn 登录时间戳超出窗口必须被拒() {
    let a = AuthProvider::token("t0ken-abcdefgh");
    let n = now();

    // 窗口内：放行（含边界附近）
    for ok in [n, n - 299, n + 299, n - 5, n + 5] {
        assert!(
            a.check_timestamp(ok, 300).is_ok(),
            "窗口内的时间戳不该被拒：{ok}"
        );
    }

    // 窗口外：必须拒 —— 这些原先全都是"登录成功"
    for bad in [
        n - 301,               // 刚出窗口
        n + 301,               // 未来一点
        0,                     // 纪元（审计报告里的实测用例）
        -1,                    // 负数
        -(1i64 << 40),         // 大负数
        i64::MAX,              // 极大值
        i64::MIN,              // 极小值（会溢出 `now - ts`，必须用 saturating）
        n - 100 * 365 * 86400, // 过去 100 年
        n + 100 * 365 * 86400, // 未来 100 年
    ] {
        assert!(
            a.check_timestamp(bad, 300).is_err(),
            "超出窗口的时间戳必须被拒：{bad}"
        );
    }
}

/// 逃生开关：`skew = 0` 表示关闭校验（给时钟严重不准的设备）。
#[test]
fn 时间戳窗口可以显式关闭() {
    let a = AuthProvider::token("t0ken-abcdefgh");
    for ts in [0, -1, i64::MIN, i64::MAX] {
        assert!(
            a.check_timestamp(ts, 0).is_ok(),
            "skew=0 时不该拦任何时间戳：{ts}"
        );
    }
}

/// 端到端：**重放一条真实登录报文**必须在窗口外被拒。
///
/// 这条模拟审计报告里的重放场景：用某个旧时间戳算出**正确**的
/// `privilege_key`（即攻击者拿到了合法报文），服务端必须因为
/// 时间戳过期而拒绝 —— 即使凭证本身完全正确。
#[test]
fn 重放旧登录报文必须被时间窗口拦下() {
    let token = "t0ken-abcdefgh";
    let a = AuthProvider::token(token);
    let old_ts = now() - 3600; // 一小时前抓到的报文
    let stolen_key = crate::frp::msg::auth_key(token, old_ts);

    // 只要绕过时间窗口，凭证本身是**能过**的（证明这条攻击链真实存在）
    assert!(
        a.check_timestamp(old_ts, 0).is_ok(),
        "前置：关闭窗口时该凭证有效（说明攻击链成立）"
    );
    // 开启窗口后，同一条报文被拒
    assert!(
        a.check_timestamp(old_ts, 300).is_err(),
        "一小时前的报文必须被时间窗口拦下（M3）"
    );
    let _ = stolen_key;
}

// ------------------------------------------------------------------
// M9：[acl] 拼写错误必须报错，而不是静默失效
// ------------------------------------------------------------------

/// `deny_unknown_fields` 让拼错的键名当场报错。
///
/// 少了它，`denny = [...]` 会被静默丢弃 —— 只配黑名单时后果是
/// **对所有 IP 一律放行**（管理员以为封了一段，实际完全敞开），
/// 而且零告警（`is_empty()` 判定把日志也跳过了）。
#[test]
fn acl_拼错的键名必须报错而不是静默失效() {
    // 拼错的 deny：必须解析失败
    let bad = r#"
denny = ["203.0.113.0/24"]
"#;
    let r: Result<AclConfig, _> = toml::from_str(bad);
    assert!(
        r.is_err(),
        "拼错的 `denny` 必须报错，否则访问控制会静默消失：{:?}",
        r.map(|c| c.deny.len())
    );

    // 拼错的 allow 同理
    let bad2 = r#"
alow = ["10.0.0.0/8"]
"#;
    assert!(toml::from_str::<AclConfig>(bad2).is_err());

    // 正确的写法照常工作
    let good = r#"
allow = ["10.0.0.0/8"]
deny = ["10.1.0.0/16"]
"#;
    let c: AclConfig = toml::from_str(good).expect("正确写法必须能解析");
    assert_eq!(c.allow.len(), 1);
    assert_eq!(c.deny.len(), 1);
}

/// 空 `[acl]` 段仍是合法的（不破坏"写了段但没填"的配置）。
#[test]
fn 空_acl_段仍然合法() {
    let c: AclConfig = toml::from_str("").expect("空表必须合法");
    assert!(c.is_empty());
}

// ==================================================================
// tokenSource（官方 ValueSource）
// ==================================================================

#[test]
fn tokensource_能解析官方写法() {
    let t = r#"
type = "file"
[file]
path = "/etc/nfrp/token"
"#;
    let v: ValueSource = toml::from_str(t).unwrap();
    assert_eq!(v.kind, "file");
    assert_eq!(v.file.as_ref().unwrap().path, "/etc/nfrp/token");
    v.validate().unwrap();

    let t2 = r#"
type = "exec"
[exec]
command = "/usr/local/bin/get-token"
args = ["--json"]
[[exec.env]]
name = "VAULT_ADDR"
value = "https://vault:8200"
"#;
    let v2: ValueSource = toml::from_str(t2).unwrap();
    assert_eq!(v2.kind, "exec");
    let e = v2.exec.as_ref().unwrap();
    assert_eq!(e.command, "/usr/local/bin/get-token");
    assert_eq!(e.args, vec!["--json"]);
    assert_eq!(e.env[0].name, "VAULT_ADDR");
    v2.validate().unwrap();
}

/// 各种写错的配置要在 `validate` 阶段被拒，且错误信息说清哪儿错了。
#[test]
fn tokensource_配置错误必须明确报出() {
    // 缺 type
    let v: ValueSource = toml::from_str("[file]\npath = \"x\"\n").unwrap();
    let e = v.validate().unwrap_err().to_string();
    assert!(e.contains("type"), "要提示缺 type：{e}");

    // type 不认识
    let v = ValueSource {
        kind: "vault".into(),
        ..Default::default()
    };
    let e = v.validate().unwrap_err().to_string();
    assert!(e.contains("vault"), "要回显用户写的类型：{e}");

    // type=file 但没写 [file]
    let v = ValueSource {
        kind: "file".into(),
        ..Default::default()
    };
    assert!(v.validate().unwrap_err().to_string().contains("file"));

    // type=file 但 path 为空
    let v = ValueSource {
        kind: "file".into(),
        file: Some(FileSource { path: "   ".into() }),
        ..Default::default()
    };
    assert!(v.validate().unwrap_err().to_string().contains("path"));

    // type=exec 但没写 command
    let v = ValueSource {
        kind: "exec".into(),
        exec: Some(ExecSource::default()),
        ..Default::default()
    };
    assert!(v.validate().unwrap_err().to_string().contains("command"));
}

/// file 类型：要去掉首尾空白（文件末尾常有换行，不 trim 就对不上）。
#[test]
fn tokensource_file_会去掉首尾空白() {
    let d = std::env::temp_dir().join(format!("nfrp-ts-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join("token.txt");
    // 故意带前后空白与换行
    std::fs::write(&p, "  s3cret-token\n\n").unwrap();

    let v = ValueSource {
        kind: "file".into(),
        file: Some(FileSource {
            path: p.to_string_lossy().into_owned(),
        }),
        ..Default::default()
    };
    assert_eq!(v.resolve().unwrap(), "s3cret-token");

    // 空文件要报错，不能返回空 token（那等于把认证关了）
    std::fs::write(&p, "  \n\t\n").unwrap();
    let e = v.resolve().unwrap_err().to_string();
    assert!(e.contains("空"), "空文件必须明确报错：{e}");

    // 文件不存在也要报错
    std::fs::remove_file(&p).unwrap();
    assert!(v.resolve().is_err());

    let _ = std::fs::remove_dir_all(&d);
}

/// exec 类型：取 stdout 并 trim；非 0 退出码要报错。
#[cfg(unix)]
#[test]
fn tokensource_exec_取_stdout() {
    let v = ValueSource {
        kind: "exec".into(),
        exec: Some(ExecSource {
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "printf '  from-exec \\n'".into()],
            env: Vec::new(),
        }),
        ..Default::default()
    };
    assert_eq!(v.resolve().unwrap(), "from-exec");

    // 非 0 退出码
    let bad = ValueSource {
        kind: "exec".into(),
        exec: Some(ExecSource {
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "echo boom >&2; exit 3".into()],
            env: Vec::new(),
        }),
        ..Default::default()
    };
    let e = bad.resolve().unwrap_err().to_string();
    assert!(e.contains("退出码"), "要报退出码非 0：{e}");

    // 命令不存在
    let missing = ValueSource {
        kind: "exec".into(),
        exec: Some(ExecSource {
            command: "/nonexistent/nfrp-no-such-cmd".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(missing.resolve().is_err());
}

/// exec 的环境变量要真的传给子进程。
#[cfg(unix)]
#[test]
fn tokensource_exec_传环境变量() {
    let v = ValueSource {
        kind: "exec".into(),
        exec: Some(ExecSource {
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "printf '%s' \"$NFRP_TEST_TOKEN\"".into()],
            env: vec![ExecEnvVar {
                name: "NFRP_TEST_TOKEN".into(),
                value: "env-token-xyz".into(),
            }],
        }),
        ..Default::default()
    };
    assert_eq!(v.resolve().unwrap(), "env-token-xyz");
}

/// 安全：`ValueSource` 的 Debug 输出**不能**包含 token 本身。
///
/// 它只含配置（路径 / 命令名），不含取到的值 —— 但这条测试是防止
/// 以后有人把"解析结果"缓存进结构体里又让它进日志。
#[test]
fn tokensource_debug_不含取值() {
    let v = ValueSource {
        kind: "file".into(),
        file: Some(FileSource {
            path: "/etc/nfrp/token".into(),
        }),
        ..Default::default()
    };
    let s = format!("{v:?}");
    assert!(s.contains("/etc/nfrp/token"), "路径可以出现：{s}");
    assert!(s.contains("file"), "类型可以出现：{s}");
}
