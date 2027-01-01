// 原内联测试模块（原样迁移）
use super::*;
use crate::config::{parse_client, parse_client_toml, parse_server};

/// legacy INI 里的新字段（官方同名键）要能搬进来 ——
/// 客户端 `dial_server_timeout` / `connect_server_local_ip` /
/// `disable_log_color`，服务端 `proxy_bind_addr` / `user_conn_timeout` /
/// `max_pool_count` / `disable_log_color`。
#[test]
fn ini_批次1字段映射到位() {
    let client = r#"[common]
server_addr = 127.0.0.1
server_port = 7000
dial_server_timeout = 7
connect_server_local_ip = 192.168.1.5
disable_log_color = true
"#;
    let cfg = parse_client(client).unwrap();
    assert_eq!(cfg.dial_server_timeout, 7);
    assert_eq!(cfg.connect_server_local_ip, "192.168.1.5");
    assert!(cfg.disable_print_color);

    let server = r#"[common]
bind_port = 7000
proxy_bind_addr = 192.168.1.5
user_conn_timeout = 3
max_pool_count = 4
disable_log_color = true
"#;
    let cfg = parse_server(server).unwrap();
    assert_eq!(cfg.proxy_bind_addr, "192.168.1.5");
    assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(3));
    assert_eq!(cfg.max_pool_count, 4);
    assert!(cfg.disable_print_color);
}

/// keepalive 组在 legacy INI 里的同名键也要能搬进来 ——
/// 客户端 `dial_server_keepalive` / `tcp_mux_keepalive_interval`，
/// 服务端 `tcp_mux_keepalive_interval` / `tcp_keepalive`。
#[test]
fn ini_批次2字段映射到位() {
    let client = r#"[common]
server_addr = 127.0.0.1
server_port = 7000
dial_server_keepalive = 111
tcp_mux_keepalive_interval = 22
"#;
    let cfg = parse_client(client).unwrap();
    assert_eq!(cfg.dial_server_keepalive, 111);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 22);

    let server = r#"[common]
bind_port = 7000
tcp_mux_keepalive_interval = 33
tcp_keepalive = 444
"#;
    let cfg = parse_server(server).unwrap();
    assert_eq!(cfg.tcp_mux_keepalive_interval, 33);
    assert_eq!(cfg.tcp_keepalive, 444);
}

/// 樱花（SakuraFrp）真实下发的 INI —— 结构与线上那份**逐字一致**，
/// 只把 token 换成了占位值。
///
/// 这份就是报 `line 2, column 8 / expected newline` 的元凶。
const SAKURA_INI: &str = r#"[common]
user = 2ko6vise7hy1nyuyyekm4ek5t75a0pc5

sakura_mode = true
login_fail_exit = false

server_addr = frp-gap.com
server_port = 8088

[MCCC]
# id = 29104209
type = tcp
local_ip = 127.0.0.1
local_port = 25565
remote_port = 27064
"#;

#[test]
fn 樱花下发的_ini_能被识别并解析() {
    assert!(
        is_legacy_ini(SAKURA_INI),
        "有 [common] 段 → 判定为 legacy ini"
    );
    assert!(
        !is_legacy_ini("serverAddr = \"x\"\n"),
        "TOML 不该被认成 ini"
    );

    let cfg = parse_client(SAKURA_INI).unwrap();
    assert_eq!(cfg.server_addr, "frp-gap.com");
    assert_eq!(cfg.server_port, 8088);
    assert_eq!(cfg.user, "2ko6vise7hy1nyuyyekm4ek5t75a0pc5");
    // 樱花把凭证放在 user 里，token 没有 → 不能凭空造一个
    assert!(cfg.token.is_empty());
    // `login_fail_exit = false` 必须被读到（否则启动器会误判隧道已起）
    assert!(!cfg.login_fail_exit);

    assert_eq!(cfg.proxies.len(), 1);
    let p = &cfg.proxies[0];
    // 段名现在**统一小写**。
    //
    // 这份 INI 里写的是 `[MCCC]`，而官方 frp 用 `go-ini` 解析 ——
    // go-ini 对段名做 `strings.ToLower`，`SectionStrings()` 返回的就是
    // 小写名，官方 `Name: name` 于是也得到 `mccc`。
    // ⇒ 改成小写**不是**偏离官方，而是**修正**成一个本就该一致的行为
    //   （改之前 `[MCCC]` 在官方是 `mccc`、在 NFrp 是 `MCCC`，
    //     同一份配置在两个实现里产生不同的代理名）。
    assert_eq!(p.name, "mccc", "段名小写化，与官方 go-ini 一致");
    assert_eq!(p.proxy_type, "tcp");
    assert_eq!(p.local_addr, "127.0.0.1:25565");
    assert_eq!(p.remote_port, 27064);
}

/// INI 的**段名与键名必须大小写不敏感**。
///
/// 官方 `go-ini` 对两者都做 `strings.ToLower`，而 NFrp 原先严格区分大小写
/// ⇒ 同一份配置在两个实现里行为不同，而且是**静默失效**
/// （取不到值就落到默认值，配置看起来"配了"）。
#[test]
fn ini_的段名与键名必须大小写不敏感() {
    // 键名的大小写变体都要认
    for key in ["server_addr", "Server_Addr", "SERVER_ADDR", "sErVeR_aDdR"] {
        let text = format!("[common]\n{key} = example.com\n");
        let cfg = parse_client(&text).expect("应能解析");
        assert_eq!(
            cfg.server_addr, "example.com",
            "键名 {key} 必须被识别（官方 go-ini 会小写化）"
        );
    }

    // 段名的大小写变体都要认
    for sec in ["proxy", "Proxy", "PROXY"] {
        let text = format!(
                "[common]\nserver_addr = x\n\n[{sec}]\ntype = tcp\nlocal_port = 80\nremote_port = 8080\n"
            );
        let cfg = parse_client(&text).expect("应能解析");
        assert_eq!(cfg.proxies.len(), 1, "段 [{sec}] 必须被识别为一条代理");
        assert_eq!(cfg.proxies[0].name, "proxy", "代理名统一小写");
    }

    // 安全键的拼写变体：`tls_enable` 写错大小写时原先会静默走默认值
    let text = "[common]\nserver_addr = x\nTLS_Enable = true\n";
    let cfg = parse_client(text).expect("应能解析");
    assert!(cfg.tls_enable, "TLS_Enable 必须等同于 tls_enable");

    // 反向：段前的裸键仍归 default 段、**不得**被当成代理
    //
    // 注意 `[common]` 仍要写全（server_addr 从它读），裸键那份只是
    // 用来验证"不会被当成一条代理"。
    let text = "local_port = 1234\n\n[common]\nserver_addr = x\n";
    let cfg = parse_client(text).expect("应能解析");
    assert!(
        cfg.proxies.is_empty(),
        "段前裸键不得产出代理，实际得到 {:?}",
        cfg.proxies.iter().map(|p| &p.name).collect::<Vec<_>>()
    );

    // 大小写不敏感的核心价值：**同一份配置在官方与 NFrp 上行为一致**。
    //   下面这份是"大小写混写"的真实样子，必须完整可用。
    let mixed = "[Common]\nServer_Addr = frp.example.com\nServer_Port = 7000\nLogin_Fail_Exit = false\n\n[Web01]\nTYPE = tcp\nLocal_IP = 127.0.0.1\nLocal_Port = 80\nRemote_Port = 8080\n";
    let cfg = parse_client(mixed).expect("混写大小写的配置必须能解析");
    assert_eq!(cfg.server_addr, "frp.example.com");
    assert_eq!(cfg.server_port, 7000);
    assert!(!cfg.login_fail_exit);
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].name, "web01");
    assert_eq!(cfg.proxies[0].proxy_type, "tcp");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:80");
    assert_eq!(cfg.proxies[0].remote_port, 8080);
}

/// 关键默认值：INI 不写 `tls_enable` 时，官方 frpc 是**开 TLS** 的
/// （v0.50 起默认 true），而 NFrp 自身默认 false。
/// 不显式补这一项，樱花这种配置就会明文握手、被服务端拒掉。
#[test]
fn ini_缺省_tls_enable_时按官方默认开_tls() {
    let cfg = parse_client(SAKURA_INI).unwrap();
    assert!(cfg.tls_enable, "legacy ini 缺省 tls_enable = true");
    // NFrp 的 `tls_custom_first_byte` 与 frp 的 `disable_custom_tls_first_byte` 相反；
    // frp 默认 disable=true → 我们应为 false
    assert!(
        !cfg.tls_custom_first_byte,
        "legacy ini 缺省 disable_custom_tls_first_byte = true，取反后应是 false"
    );

    // 显式写 false 时要能覆盖
    let off = parse_client("[common]\nserver_addr = x\ntls_enable = false\n").unwrap();
    assert!(!off.tls_enable);

    // 显式写 disable=true/false 也都要对
    let d1 =
        parse_client("[common]\nserver_addr = x\ndisable_custom_tls_first_byte = false\n").unwrap();
    assert!(d1.tls_custom_first_byte);
}

/// 老配置里没有 `type` 时默认 tcp（对齐 `NewProxyConfFromIni`）。
#[test]
fn ini_缺省_type_按官方默认取_tcp() {
    let cfg =
        parse_client("[common]\nserver_addr = x\n\n[web]\nlocal_port = 80\nremote_port = 6000\n")
            .unwrap();
    assert_eq!(cfg.proxies[0].proxy_type, "tcp");
    // local_ip 缺省补 127.0.0.1（对齐 v1 的 Complete()）
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:80");
}

/// `meta_xxx` 进 Login.metas；代理段里的 `meta_xxx` 进 NewProxy.metas。
/// 两者不能串台（线上就是靠它认隧道）。
#[test]
fn ini_的_meta_前缀分顶层与代理级() {
    let text = r#"
[common]
server_addr = x
meta_token = login-token

[web]
type = tcp
local_port = 80
remote_port = 6000
meta_role = proxy-role
"#;
    let cfg = parse_client(text).unwrap();
    assert_eq!(
        cfg.metas.get("token").map(String::as_str),
        Some("login-token")
    );
    assert_eq!(
        cfg.proxies[0].metas.get("role").map(String::as_str),
        Some("proxy-role")
    );
    assert!(!cfg.metas.contains_key("role"));
    assert!(!cfg.proxies[0].metas.contains_key("token"));
}

/// 插件：`plugin_*` 前缀参数要归一到 NFrp 的平铺字段；
/// socks5 用 `plugin_user`、http_proxy/static_file 用 `plugin_http_user`。
#[test]
fn ini_的插件参数要归一化() {
    let socks = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcp\nremote_port = 1080\nplugin = socks5\nplugin_user = u\nplugin_passwd = p\n",
        )
        .unwrap();
    assert_eq!(socks.proxies[0].plugin, "socks5");
    assert_eq!(socks.proxies[0].plugin_user, "u");
    assert_eq!(socks.proxies[0].plugin_passwd, "p");

    let stat = parse_client(
            "[common]\nserver_addr = x\n\n[p]\ntype = tcp\nremote_port = 8080\nplugin = static_file\nplugin_local_path = /srv/www\nplugin_strip_prefix = /static\nplugin_http_user = hu\nplugin_http_passwd = hp\n",
        )
        .unwrap();
    let p = &stat.proxies[0];
    assert_eq!(p.plugin_local_path, "/srv/www");
    assert_eq!(p.plugin_strip_prefix, "/static");
    assert_eq!(p.plugin_user, "hu");
    assert_eq!(p.plugin_passwd, "hp");
}

/// http 代理的路由类字段 + 逗号分隔列表。
#[test]
fn ini_的_http_代理字段() {
    let cfg = parse_client(
        r#"
[common]
server_addr = x

[web]
type = http
local_port = 8080
custom_domains = a.example.com, b.example.com
subdomain = sub
locations = /api, /v2
http_user = u
http_pwd = p
host_header_rewrite = backend.internal
group = g1
group_key = k1
health_check_type = http
health_check_url = /healthz
bandwidth_limit = 25MB
bandwidth_limit_mode = server
"#,
    )
    .unwrap();
    let p = &cfg.proxies[0];
    assert_eq!(p.proxy_type, "http");
    assert_eq!(p.custom_domains, vec!["a.example.com", "b.example.com"]);
    assert_eq!(p.subdomain, "sub");
    assert_eq!(p.locations, vec!["/api", "/v2"]);
    assert_eq!(p.http_user, "u");
    assert_eq!(p.http_pwd, "p");
    assert_eq!(p.host_header_rewrite, "backend.internal");
    assert_eq!(p.group, "g1");
    assert_eq!(p.group_key, "k1");
    assert_eq!(p.health_check_type, "http");
    assert_eq!(p.health_check_url, "/healthz");
    assert_eq!(p.bandwidth_limit, "25MB");
    assert_eq!(p.bandwidth_limit_mode, "server");
}

/// sudp：与 stcp 同一套鉴权（`sk` / `allow_users`），但没有公网端口。
///
/// 真机验证抓到的回归：sudp 是后加的类型，凡是"按类型分派"的地方都要
/// 记得把它带上 —— 漏了的特征是**配置能解析、注册却被拒**（服务端报
/// "必须配置 secret_key"），只在真跑一遍时才暴露。
#[test]
fn ini_的_sudp() {
    let cfg = parse_client(
        r#"
[common]
server_addr = x
user = alice

[p]
type = sudp
local_ip = 127.0.0.1
local_port = 18089
sk = s3cret
allow_users = bob

[v]
type = sudp
role = visitor
server_name = p
sk = s3cret
bind_addr = 127.0.0.1
bind_port = 19088
"#,
    )
    .unwrap();

    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].proxy_type, "sudp");
    assert_eq!(cfg.proxies[0].secret_key, "s3cret");
    assert_eq!(cfg.proxies[0].allow_users, vec!["bob"]);

    assert_eq!(cfg.visitors.len(), 1);
    assert_eq!(cfg.visitors[0].visitor_type, "sudp");
    assert_eq!(cfg.visitors[0].secret_key, "s3cret");
}

/// stcp / xtcp：`sk` → `secret_key`，`allow_users` 逗号分隔。
#[test]
fn ini_的_stcp_与_xtcp() {
    let cfg = parse_client(
        r#"
[common]
server_addr = x
user = alice

[secret]
type = stcp
local_port = 22
sk = s3cret
allow_users = bob, carol

[vis]
type = stcp
role = visitor
server_name = secret
server_user = alice
sk = s3cret
bind_addr = 127.0.0.1
bind_port = 9001
"#,
    )
    .unwrap();

    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].secret_key, "s3cret");
    assert_eq!(cfg.proxies[0].allow_users, vec!["bob", "carol"]);

    assert_eq!(cfg.visitors.len(), 1);
    let v = &cfg.visitors[0];
    assert_eq!(v.visitor_type, "stcp");
    assert_eq!(v.server_name, "secret");
    assert_eq!(v.server_user, "alice");
    assert_eq!(v.secret_key, "s3cret");
    assert_eq!(v.bind_port, 9001);
}

/// 访客的 `bind_addr` 缺省补 127.0.0.1（对齐 frp 的 `unmarshalFromIni`）。
#[test]
fn ini_访客缺省_bind_addr() {
    let cfg = parse_client(
            "[common]\nserver_addr = x\n\n[v]\ntype = stcp\nrole = visitor\nserver_name = p\nbind_port = 9001\n",
        )
        .unwrap();
    assert_eq!(cfg.visitors[0].bind_addr, "127.0.0.1");
}

/// `[range:名字]` 模板：按位配对展开成 `名字_0` / `名字_1`…
/// （迁移自 `renderRangeProxyTemplates`）
#[test]
fn ini_的_range_模板要展开() {
    let cfg = parse_client(
        r#"
[common]
server_addr = x

[range:web]
type = tcp
local_port = 8000-8002
remote_port = 6000,7000,8000
"#,
    )
    .unwrap();

    assert_eq!(cfg.proxies.len(), 3);
    assert_eq!(cfg.proxies[0].name, "web_0");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:8000");
    assert_eq!(cfg.proxies[0].remote_port, 6000);
    assert_eq!(cfg.proxies[1].name, "web_1");
    assert_eq!(cfg.proxies[1].local_addr, "127.0.0.1:8001");
    assert_eq!(cfg.proxies[1].remote_port, 7000);
    assert_eq!(cfg.proxies[2].name, "web_2");
    assert_eq!(cfg.proxies[2].remote_port, 8000);
}

#[test]
fn range_端口区间解析对齐官方() {
    assert_eq!(parse_range_numbers("6000").unwrap(), vec![6000]);
    assert_eq!(
        parse_range_numbers("6000-6002").unwrap(),
        vec![6000, 6001, 6002]
    );
    assert_eq!(
        parse_range_numbers("1000-1001,2000").unwrap(),
        vec![1000, 1001, 2000]
    );
    // 上界小于下界 → 官方也是报错
    assert!(parse_range_numbers("6002-6000").is_err());
    assert!(parse_range_numbers("abc").is_err());
}

/// range 模板两段数量不一致要报错（官方：`local ports number should be same...`）
#[test]
fn range_模板数量不一致要报错() {
    let e = parse_client(
        "[common]\nserver_addr = x\n\n[range:web]\nlocal_port = 8000-8002\nremote_port = 6000\n",
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("数量不一致"), "实际报错：{e:#}");
}

/// INI 的行内注释**不剥离**（frp 用的是 `IgnoreInlineComment: true`），
/// 而整行注释要跳过。这条容易"顺手做对"却和官方行为分叉，
/// 所以直接断言原始值长什么样。
#[test]
fn ini_的行内注释不剥离而整行注释跳过() {
    let ini = parse_ini(
            "[common]\n; 整行注释\n# 也是整行注释\nserver_addr = x\n\n[web]\nremote_port = 6000 # 注释是值的一部分\n",
        )
        .unwrap();

    assert_eq!(ini.section("common").unwrap().get("server_addr"), Some("x"));
    assert_eq!(
        ini.section("web").unwrap().get("remote_port"),
        Some("6000 # 注释是值的一部分"),
        "行内注释必须原样留在值里，与 frp 的 IgnoreInlineComment 一致"
    );
}

/// `local_port = 80 # 注释` 在官方 INI 下值就是 `80 # 注释`，解析成整数会失败。
/// 这里确认我们会报出**看得懂**的错误，而不是悄悄当成 0。
#[test]
fn ini_端口值带注释时报错要看得懂() {
    let e = parse_client(
        "[common]\nserver_addr = x\n\n[web]\ntype = tcp\nlocal_port = 80 # c\nremote_port = 6000\n",
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("local_port"), "实际报错：{e:#}");
}

/// 官方不认的类型要报错；官方认但 NFrp 没实现的类型也要报错
/// （**不能**静默当成 tcp，那会让隧道"看起来通了"但语义是错的）。
#[test]
fn ini_类型校验() {
    let bad = parse_client("[common]\nserver_addr = x\n\n[p]\ntype = nonsense\nlocal_port = 1\n");
    assert!(bad.is_err());

    let tcpmux = parse_client("[common]\nserver_addr = x\n\n[p]\ntype = tcpmux\nlocal_port = 1\n")
        .unwrap_err();
    assert!(format!("{tcpmux:#}").contains("尚未实现"));

    let bad_role = parse_client(
        "[common]\nserver_addr = x\n\n[p]\ntype = tcp\nrole = neither\nlocal_port = 1\n",
    )
    .unwrap_err();
    assert!(format!("{bad_role:#}").contains("role"));
}

/// 整数键写错必须**报错**，绝不能静默退回默认值。
///
/// 这条测试是有来历的：`put_int` 一开始漏了 `?`，于是 `server_port = abc`
/// 会被悄悄忽略、继续用默认的 7000 去连 —— 表面"能起来"，实际连到了别的
/// 端口。表驱动地把每个整数键都点一遍，以后新增字段忘了处理也会红。
#[test]
fn ini_整数键写错要报错不能静默用默认值() {
    // 顶层 [common]
    for key in [
        "server_port",
        "heartbeat_interval",
        "heartbeat_timeout",
        "pool_count",
    ] {
        let text = format!("[common]\nserver_addr = x\n{key} = abc\n");
        let e = parse_client(&text)
            .map_err(|e| format!("{e:#}"))
            .expect_err(&format!("[{key}] 写错必须报错，不能静默用默认值"));
        assert!(e.contains("整数"), "[{key}] 的报错要说得清：{e}");
    }

    // 代理段
    for key in ["local_port", "remote_port"] {
        let text = format!("[common]\nserver_addr = x\n\n[p]\ntype = tcp\n{key} = abc\n");
        let e = parse_client(&text)
            .map_err(|e| format!("{e:#}"))
            .expect_err(&format!("[p] {key} 写错必须报错"));
        assert!(e.contains("整数"), "[p] {key} 的报错要说得清：{e}");
    }

    // 布尔键同样不能静默
    let e = parse_client("[common]\nserver_addr = x\ntls_enable = maybe\n").unwrap_err();
    assert!(format!("{e:#}").contains("布尔"), "实际报错：{e:#}");

    // 服务端也点一遍
    let e = parse_server("[common]\nbind_port = abc\n").unwrap_err();
    assert!(format!("{e:#}").contains("整数"), "实际报错：{e:#}");
}

/// 正方向检查：这些键**确实写进去了**（和上面那条互为补集，
/// 光有"写错报错"是发现不了"整项被跳过"的）。
#[test]
fn ini_的整数与布尔键真的生效() {
    let cfg = parse_client(
            "[common]\nserver_addr = x\nserver_port = 8088\nheartbeat_interval = 11\nheartbeat_timeout = 33\npool_count = 4\ntcp_mux = false\n",
        )
        .unwrap();
    assert_eq!(cfg.server_port, 8088);
    assert_eq!(cfg.heartbeat_interval, 11);
    assert_eq!(cfg.heartbeat_timeout, 33);
    assert_eq!(cfg.pool_count, 4);
    assert!(!cfg.tcp_mux);
}

/// 没有 `[common]` 段 → 不是 legacy ini，退回 TOML 解析（对齐官方嗅探顺序）
#[test]
fn 没有_common_段的文本不当_ini() {
    assert!(!is_legacy_ini("[web]\ntype = tcp\n"));
    // 于是这份文本会走 TOML 路径并失败（TOML 里 `[web]` 是合法表，
    // 但没有 `server_addr` → 缺字段报错）
    assert!(parse_client("[web]\ntype = tcp\n").is_err());
}

/// 同名段/键重复：段合并、键取最后一个（对齐 ini.v1 的 `KeysHash()`）
#[test]
fn ini_重复段与重复键() {
    let ini = parse_ini(
        "[common]\nserver_addr = a\nserver_addr = b\n[web]\ntype = tcp\n[web]\nlocal_port = 80\n",
    )
    .unwrap();
    let common = ini.section("common").unwrap();
    assert_eq!(common.get("server_addr"), Some("b"));
    let web = ini.section("web").unwrap();
    assert_eq!(web.get("type"), Some("tcp"));
    assert_eq!(web.get("local_port"), Some("80"));
}

/// `key : value` 也是合法分隔符（ini.v1 支持冒号）
#[test]
fn ini_支持冒号分隔() {
    let cfg = parse_client("[common]\nserver_addr : x\nserver_port : 7000\n").unwrap();
    assert_eq!(cfg.server_addr, "x");
    assert_eq!(cfg.server_port, 7000);
}

/// 段前的裸键归 DEFAULT 段，且**不会**被当成代理。
#[test]
fn ini_段前内容不会变成代理() {
    let cfg = parse_client("loose = 1\n\n[common]\nserver_addr = x\n").unwrap();
    assert!(cfg.proxies.is_empty(), "DEFAULT 段不该产出代理");
}

/// NFrp 原生 TOML 完全不受影响（两条入口各走各的）
#[test]
fn 原生_toml_仍走_toml_路径() {
    let cfg = parse_client_toml(
            "server_addr = \"127.0.0.1\"\nserver_port = 17000\n\n[[proxies]]\nname = \"ssh\"\ntype = \"tcp\"\nlocal_addr = \"127.0.0.1:22\"\nremote_port = 6000\n",
        )
        .unwrap();
    assert_eq!(cfg.server_port, 17000);
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
}

/// 原版 frps 的 ini 也要能认
#[test]
fn ini_服务端配置() {
    let cfg = parse_server(
        r#"
[common]
bind_addr = 0.0.0.0
bind_port = 7000
vhost_http_port = 8080
subdomain_host = example.com
token = st
log_level = info
tls_only = true

dashboard_addr = 0.0.0.0
dashboard_port = 7500
dashboard_user = admin
dashboard_pwd = pw
"#,
    )
    .unwrap();
    assert_eq!(cfg.bind_addr, "0.0.0.0");
    assert_eq!(cfg.bind_port, Some(7000));
    assert_eq!(cfg.vhost_http_port, Some(8080));
    assert_eq!(cfg.subdomain_host, "example.com");
    assert_eq!(cfg.token, "st");
    assert!(cfg.tls_force);
    assert_eq!(cfg.dashboard_port, Some(7500));
    assert_eq!(cfg.dashboard_user, "admin");
    assert_eq!(cfg.dashboard_pwd, "pw");
}

/// IPv6 的 local_ip 合并要带方括号
#[test]
fn ini_ipv6_本机地址() {
    let cfg = parse_client(
            "[common]\nserver_addr = x\n\n[v6]\ntype = tcp\nlocal_ip = ::1\nlocal_port = 22\nremote_port = 6000\n",
        )
        .unwrap();
    assert_eq!(cfg.proxies[0].local_addr, "[::1]:22");
}

/// 未实现的键（面板、`start`、`includes`、OIDC…）按 frp 的 `strict=false` 忽略，
/// 不能把整份配置弄挂。
#[test]
fn ini_未知键要忽略() {
    let cfg = parse_client(
        r#"
[common]
server_addr = x
sakura_mode = true
dns_server = 8.8.8.8
admin_port = 7400
authentication_method = oidc
start = web
udp_packet_size = 1500
"#,
    )
    .unwrap();
    assert_eq!(cfg.server_addr, "x");
}
