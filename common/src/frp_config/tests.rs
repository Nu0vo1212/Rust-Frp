// 原内联测试模块（原样迁移）
use super::{
    CLIENT_TOP, PROXY_FIELDS, UNSUPPORTED_CLIENT_FIELDS, UNSUPPORTED_SERVER_FIELDS, VISITOR_FIELDS,
};
use crate::config::{parse_client_toml, parse_server_toml};

// ---- UNSUPPORTED_CLIENT_FIELDS：官方有、NFrp 没实现的字段 ----

/// 清单里的字段**必须**是 NFrp 真没实现的：一旦某个名字被加进搬家表
/// （说明开始支持了），这里就红，提醒把它从清单里删掉 —— 否则会给出
/// 错误的"未实现"提示，比不提示更误导。
#[test]
fn 未实现字段清单不得与已支持字段重叠() {
    let known: Vec<&str> = CLIENT_TOP
        .iter()
        .chain(PROXY_FIELDS)
        .chain(VISITOR_FIELDS)
        .map(|(frp, _)| *frp)
        .collect();
    for f in UNSUPPORTED_CLIENT_FIELDS {
        assert!(
            !known.contains(f),
            "{f} 已进搬家表（说明已支持），请从 UNSUPPORTED_CLIENT_FIELDS 删掉"
        );
    }
}

/// `useEncryption` / `useCompression` 是最要紧的两个：用户以为加密了，
/// 实际是明文。TOML 的 camelCase 写法必须能识别出来。
#[test]
fn tom_里_use_encryption_已经实现所以不再报未实现() {
    // `useEncryption` / `useCompression` 已经真正实现了
    // （数据面 AES-128-CFB + Snappy framing），所以它们**不该**再出现在
    // "未实现字段"清单里 —— 否则会出现"说没实现而实际能用"的反向假警报。
    let raw = r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.transport]
useEncryption = true
useCompression = true
"#;
    let cfg = parse_client_toml(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "实现之后不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
    // 值要真的落到配置里
    assert!(cfg.proxies[0].use_encryption, "useEncryption 要读进来");
    assert!(cfg.proxies[0].use_compression, "useCompression 要读进来");
}

/// 官方 legacy INI 用的是 snake_case（`use_encryption`），也要认。
#[test]
fn ini_里_use_encryption_已经实现所以不再报未实现() {
    // legacy INI 同理：`use_encryption` 现在会真的生效。
    let raw = "\n[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n\n\
[ssh]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n\
use_encryption = true\nuse_compression = true\n";
    let cfg = crate::config::parse_client(raw).unwrap();
    assert!(
        !cfg.unsupported_fields
            .contains(&"use_encryption".to_string()),
        "实现之后不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
}

/// **已支持**的字段不能被误报。`poolCount` 是搬家里有的（→ `pool_count`），
/// 上一轮排查就因为"没报错就算忽略"把它误判成缺失了。
#[test]
fn 已支持字段不得被误报() {
    let raw = r#"
serverAddr = "127.0.0.1"
poolCount = 4
heartbeatInterval = 30
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
secretKey = "sk"
"#;
    let cfg = parse_client_toml(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "已支持的配置不该报未实现字段，实际：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.pool_count, 4);
    assert_eq!(cfg.heartbeat_interval, 30);
}

// ---- UNSUPPORTED_SERVER_FIELDS：官方 frps 有、NFrp 没实现的服务端字段 ----

/// 与客户端同理：清单里的名字一旦进了搬家表（说明开始支持了）这里就红。
#[test]
fn 未实现服务端字段清单不得与已支持字段重叠() {
    for (frp, _) in super::SERVER_TOP {
        assert!(
            !UNSUPPORTED_SERVER_FIELDS.contains(frp),
            "{frp} 已进搬家表（说明已支持），请从 UNSUPPORTED_SERVER_FIELDS 删掉"
        );
    }
}

/// `allowPorts` / `maxPortsPerClient` 是**安全相关**：配了不生效比不配更危险
/// （管理员以为端口被限制住了，实际全放开）。TOML camelCase 必须真读进来。
#[test]
fn 服务端的_allow_ports_与_max_ports_per_client_能读进来() {
    let raw = r#"
bindPort = 7000
allowPorts = [
  { start = 2000, end = 3000 },
  { single = 3001 },
]
maxPortsPerClient = 20
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "这两项已经实现，不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.allow_ports.len(), 2);
    assert_eq!(cfg.allow_ports[0].to_string(), "2000-3000");
    assert_eq!(cfg.allow_ports[1].to_string(), "3001");
    assert!(cfg.port_allowed(2500));
    assert!(cfg.port_allowed(3001));
    assert!(!cfg.port_allowed(3002), "名单外的端口必须被拒");
    assert!(!cfg.port_allowed(22), "22 不能被放行");
    assert_eq!(cfg.max_ports_per_client, 20);
}

/// 官方 frps_full_example 里的字符串写法（legacy `--allow_ports` 的形式）也要认。
#[test]
fn 服务端的_allow_ports_也认字符串写法() {
    let raw = r#"
bindPort = 7000
allowPorts = ["20000-30000", "8443"]
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert_eq!(
        crate::config::format_port_ranges(&cfg.allow_ports),
        "20000-30000,8443"
    );
    assert!(cfg.port_allowed(20000));
    assert!(cfg.port_allowed(8443));
    assert!(!cfg.port_allowed(8442));
}

/// 空名单 = 不限制（与官方 `ports.Manager` 一致），不能变成"全禁止"。
#[test]
fn 未配_allow_ports_等于不限制() {
    let cfg = parse_server_toml("bindPort = 7000").unwrap();
    assert!(cfg.allow_ports.is_empty());
    assert!(cfg.port_allowed(22));
    assert!(cfg.port_allowed(65535));
}

/// 官方 legacy INI 用 snake_case + 逗号串，且必须真的搬过 allow_ports
/// （INI 转换器只搬认识的键）。
#[test]
fn ini能搬服务端的_allow_ports_与端口上限() {
    let raw = r#"
[common]
bind_port = 7000
allow_ports = 2000-3000,3001
max_ports_per_client = 20
vhost_http_timeout = 30
detailed_errors_to_client = false
log_file = /var/log/frps.log
log_max_days = 7
"#;
    let cfg = crate::config::parse_server(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "已实现的字段不该报未实现：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(
        crate::config::format_port_ranges(&cfg.allow_ports),
        "2000-3000,3001"
    );
    assert_eq!(cfg.max_ports_per_client, 20);
    assert_eq!(cfg.vhost_http_timeout, 30);
    assert!(!cfg.detailed_errors_to_client);
    assert_eq!(cfg.log_to, "/var/log/frps.log");
    assert_eq!(cfg.max_days, 7);
}

/// 写错的 `allow_ports` 必须报错，不能静默变成"不限制"。
/// 官方 INI 转换器把解析错误吞掉 → AllowPorts 为空 → **全端口放开**，
/// 这是"配了安全策略却等于没配"的经典翻车现场。
#[test]
fn ini里写错的_allow_ports_要报错而不是放开全部() {
    let raw = "[common]\nbind_port = 7000\nallow_ports = 3000-2000\n";
    let err = crate::config::parse_server(raw).unwrap_err().to_string();
    assert!(err.contains("allow_ports"), "错误里要点名字段：{err}");
}

/// 已实现的服务端字段不能被误报。`bindPort` / `logLevel` 都在搬家表里。
#[test]
fn 已实现服务端字段不得被误报() {
    let raw = r#"
bindAddr = "0.0.0.0"
bindPort = 7000
logLevel = "info"
transportProtocol = "tcp"
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "已支持的服务端配置不该报未实现字段，实际：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.frp_bind_port(), 7000);
}

/// LoliaFRP 平台真实下发的配置（`GET /user/frpc/config`，Base64 解出来的原文）。
/// 这份就是线上报 `missing field local_addr` 的那一份；仅 `[metadatas] token`
/// 换成占位符（审计 H1：真实凭据不入库），其余字段一字未改。
pub(crate) const LOLIA_FRPC: &str = r#"
serverAddr = 'cn-hz-2.qwq.fan'
serverPort = 30000
user = '2569'

[metadatas]
token = 'fixture-metadata-token-placeholder'

[[proxies]]
name = 'c0462d9ce7e44bce97e626c4ae880905'
type = 'tcp'
localIP = '127.0.0.1'
localPort = 25565
remotePort = 38725

[proxies.transport]
bandwidthLimit = '25MB'
bandwidthLimitMode = 'server'
"#;

#[test]
fn 原版_frp_配置应当可以直接解析() {
    let cfg = parse_client_toml(LOLIA_FRPC).unwrap();

    assert_eq!(cfg.server_addr, "cn-hz-2.qwq.fan");
    assert_eq!(cfg.server_port, 30000);
    assert_eq!(cfg.user, "2569");
    // `[metadatas]` 里的 token 不是认证 token（frp 语义：它只随消息带给服务端）
    assert!(cfg.token.is_empty(), "metadatas.token 不该被当成认证 token");
    // 关键：`[metadatas]` 必须原样进 Login.metas / NewProxy.metas，
    //   否则服务端认不出隧道，只会回「FRPC 配置文件错误」
    assert_eq!(
        cfg.metas.get("token").map(String::as_str),
        Some("fixture-metadata-token-placeholder")
    );

    assert_eq!(cfg.proxies.len(), 1);
    let p = &cfg.proxies[0];
    assert_eq!(p.name, "c0462d9ce7e44bce97e626c4ae880905");
    assert_eq!(p.proxy_type, "tcp");
    // 两段式 localIP/localPort 合并成一段
    assert_eq!(p.local_addr, "127.0.0.1:25565");
    assert_eq!(p.remote_port, 38725);
    // [proxies.transport] bandwidthLimit → 平铺的 bandwidth_limit
    assert_eq!(p.bandwidth_limit, "25MB");
    assert_eq!(p.bandwidth_limit_mode, "server");
    // 代理级 metadatas：这份 Lolia 配置里没有，就该是空的（顶层那份不算）
    assert!(
        p.metas.is_empty(),
        "顶层 [metadatas] 不该跑到代理级 metas 里"
    );
}

/// 原版 frp 的 `loginFailExit` 也要认，默认值跟随官方取 `true`。
///
/// 这一项直接决定"启动器能不能看出隧道没起来"，见 `ClientConfig::login_fail_exit`。
#[test]
fn login_fail_exit_默认跟随官方取_true() {
    // 没写 → 默认 true（官方 `util.EmptyOr(..., lo.ToPtr(true))`）
    assert!(
        parse_client_toml("server_addr = \"x\"")
            .unwrap()
            .login_fail_exit
    );

    // 原版 frp 写法
    let off = parse_client_toml("server_addr = \"x\"\nloginFailExit = false").unwrap();
    assert!(!off.login_fail_exit);

    // NFrp 原生写法，以及"原生优先"规则
    let native = parse_client_toml("server_addr = \"x\"\nlogin_fail_exit = false").unwrap();
    assert!(!native.login_fail_exit);
    let both =
        parse_client_toml("server_addr = \"x\"\nloginFailExit = true\nlogin_fail_exit = false")
            .unwrap();
    assert!(!both.login_fail_exit, "两种写法混用时应以原生字段为准");
}

/// 代理级 `[proxies.metadatas]` 与顶层 `[metadatas]` 是两份互不干扰的数据。
#[test]
fn 顶层与代理级_metadatas_各归各的() {
    let text = r#"
serverAddr = "x"
user = "alice"

[metadatas]
token = "login-token"

[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 1
remotePort = 2

[proxies.metadatas]
role = "proxy-role"
"#;
    let cfg = parse_client_toml(text).unwrap();
    assert_eq!(
        cfg.metas.get("token").map(String::as_str),
        Some("login-token")
    );
    assert_eq!(
        cfg.proxies[0].metas.get("role").map(String::as_str),
        Some("proxy-role")
    );
    // 不能互相串台
    assert!(!cfg.proxies[0].metas.contains_key("token"));
    assert!(!cfg.metas.contains_key("role"));
}

#[test]
fn frp_现代写法的_auth_与_transport_子表也要认() {
    let text = r#"
serverAddr = "example.com"
serverPort = 7000
logLevel = "debug"

[auth]
token = "s3cret"

[transport]
poolCount = 4
tcpMux = false
protocol = "quic"

[transport.tls]
enable = true
serverName = "example.com"
disableCustomTLSFirstByte = true
trustedCaFile = "ca.pem"
certFile = "client.pem"
keyFile = "client-key.pem"

[[proxies]]
name = "web"
type = "http"
localIP = "10.0.0.5"
localPort = 8080
customDomains = ["a.example.com", "b.example.com"]
httpUser = "u"
httpPwd = "p"
hostHeaderRewrite = "backend"

[proxies.loadBalancer]
group = "g1"
groupKey = "k1"

[proxies.healthCheck]
type = "http"
path = "/healthz"
timeoutSeconds = 5
maxFailed = 2
intervalSeconds = 7
"#;
    let cfg = parse_client_toml(text).unwrap();

    assert_eq!(cfg.token, "s3cret");
    assert_eq!(cfg.log_level, "debug");
    assert_eq!(cfg.pool_count, 4);
    assert!(!cfg.tcp_mux);
    assert_eq!(cfg.transport_protocol, "quic");
    assert!(cfg.tls_enable);
    assert_eq!(cfg.tls_server_name, "example.com");
    assert_eq!(cfg.tls_trusted_ca_file, "ca.pem");
    assert_eq!(cfg.tls_cert_file, "client.pem");
    assert_eq!(cfg.tls_key_file, "client-key.pem");
    // frp 说的是"禁用自定义首字节"，NFrp 说的是"启用" —— 语义相反
    assert!(!cfg.tls_custom_first_byte);

    let p = &cfg.proxies[0];
    assert_eq!(p.local_addr, "10.0.0.5:8080");
    assert_eq!(p.custom_domains, vec!["a.example.com", "b.example.com"]);
    assert_eq!(p.http_user, "u");
    assert_eq!(p.http_pwd, "p");
    assert_eq!(p.host_header_rewrite, "backend");
    assert_eq!(p.group, "g1");
    assert_eq!(p.group_key, "k1");
    assert_eq!(p.health_check_type, "http");
    assert_eq!(p.health_check_url, "/healthz");
    assert_eq!(p.health_check_timeout_s, 5);
    assert_eq!(p.health_check_max_failed, 2);
    assert_eq!(p.health_check_interval_s, 7);
}

/// 官方：`healthCheck.httpHeaders` 必须被识别。
///
/// 官方 `HealthCheckConfig.HTTPHeaders` 用于需要鉴权的健康检查端点。
/// 在支持它之前，这类端点一律探测失败 —— 表现为"服务明明活着，
/// 客户端却判定它不健康、把流量摘掉"。
#[test]
fn 官方的_healthcheck_httpheaders_能被解析() {
    let text = r#"
serverAddr = "127.0.0.1"
serverPort = 17000

[[proxies]]
name = "api"
type = "tcp"
localIP = "10.0.0.5"
localPort = 8080

[proxies.healthCheck]
type = "http"
path = "/healthz"
intervalSeconds = 5

[[proxies.healthCheck.httpHeaders]]
name = "Authorization"
value = "Bearer secret-token"

[[proxies.healthCheck.httpHeaders]]
name = "X-Health-Source"
value = "nfrp"
"#;
    let cfg = parse_client_toml(text).expect("官方写法应当能解析");
    let p = &cfg.proxies[0];

    assert_eq!(p.health_check_type, "http");
    assert_eq!(p.health_check_url, "/healthz");
    assert_eq!(
        p.health_check_http_headers.len(),
        2,
        "两个 httpHeaders 都该被搬过来，实际：{:?}",
        p.health_check_http_headers
    );
    assert_eq!(p.health_check_http_headers[0].name, "Authorization");
    assert_eq!(p.health_check_http_headers[0].value, "Bearer secret-token");
    assert_eq!(p.health_check_http_headers[1].name, "X-Health-Source");
    assert_eq!(p.health_check_http_headers[1].value, "nfrp");
}

/// 不配 `httpHeaders` 时应当是空表，而不是报错。
#[test]
fn 没配_httpheaders_时是空表() {
    let text = r#"
serverAddr = "127.0.0.1"
serverPort = 17000

[[proxies]]
name = "api"
type = "tcp"
localIP = "10.0.0.5"
localPort = 8080

[proxies.healthCheck]
type = "http"
path = "/healthz"
"#;
    let cfg = parse_client_toml(text).expect("应当能解析");
    assert!(
        cfg.proxies[0].health_check_http_headers.is_empty(),
        "没配 httpHeaders 时必须是空表"
    );
}

#[test]
fn nfrp_原生写法完全不受影响() {
    let text = r#"
server_addr = "127.0.0.1"
server_port = 17000
token = "t"

[[proxies]]
name = "ssh"
type = "tcp"
local_addr = "127.0.0.1:22"
remote_port = 6000
"#;
    let cfg = parse_client_toml(text).unwrap();
    assert_eq!(cfg.server_addr, "127.0.0.1");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
}

#[test]
fn 两种写法混用时以_nfrp_原生字段为准() {
    let text = r#"
serverAddr = "frp.example.com"
server_addr = "native.example.com"
serverPort = 7000

[[proxies]]
name = "mix"
type = "tcp"
local_addr = "1.1.1.1:11"
localIP = "2.2.2.2"
localPort = 22
"#;
    let cfg = parse_client_toml(text).unwrap();
    // `server_addr` 已存在 → 保留原生值，丢弃 serverAddr
    assert_eq!(cfg.server_addr, "native.example.com");
    // `local_addr` 已存在 → 保留原生值，忽略 localIP/localPort
    assert_eq!(cfg.proxies[0].local_addr, "1.1.1.1:11");
}

#[test]
fn ipv6_地址合并要加方括号() {
    let text = r#"
server_addr = "x"
[[proxies]]
name = "v6"
type = "tcp"
localIP = "::1"
localPort = 22
remote_port = 1
"#;
    let cfg = parse_client_toml(text).unwrap();
    assert_eq!(cfg.proxies[0].local_addr, "[::1]:22");
}

#[test]
fn visitors_里的_frp_键名也能认() {
    let text = r#"
server_addr = "x"
[[visitors]]
name = "v"
type = "xtcp"
serverName = "p2p-echo"
serverUser = "alice"
secretKey = "sk"
bindAddr = "127.0.0.1"
bindPort = 9001
"#;
    let cfg = parse_client_toml(text).unwrap();
    let v = &cfg.visitors[0];
    assert_eq!(v.server_name, "p2p-echo");
    assert_eq!(v.server_user, "alice");
    assert_eq!(v.secret_key, "sk");
    assert_eq!(v.bind_addr, "127.0.0.1");
    assert_eq!(v.bind_port, 9001);
}

/// 回归：官方 `frpc_full_example.toml` 的 `vnet-visitor` 写的是 `bindPort = -1`，
/// 官方语义为"不监听本地端口"。这里用 `u16` 会让**整份官方配置解析失败**。
#[test]
fn visitor_的_bind_port_接受官方的负数写法() {
    let text = r#"
server_addr = "x"
[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "your-secret-key"
bindPort = -1
"#;
    let cfg = parse_client_toml(text).expect("官方的 bindPort = -1 必须能解析");
    assert_eq!(cfg.visitors[0].bind_port, -1);
    assert!(cfg.visitors[0].bind_port <= 0, "负数表示不监听");
}

/// 官方整份 `frpc_full_example.toml` 里 visitor 之外还有 `bindPort = -1` 之外的坑，
/// 这里只锁"解析阶段不被 u16 拦住"这一条 —— 用官方原文里的那一段做逐字回归。
#[test]
fn 官方示例里的_visitors_段能整体解析() {
    let text = r#"
serverAddr = "x"
serverPort = 7000

[[visitors]]
name = "secret_tcp_visitor"
type = "stcp"
serverName = "secret_tcp"
secretKey = "abcdefg"
bindAddr = "127.0.0.1"
bindPort = 9000

[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "your-secret-key"
bindPort = -1
"#;
    let cfg = parse_client_toml(text).expect("官方 visitors 段必须能整体解析");
    assert_eq!(cfg.visitors.len(), 2);
    let ports: Vec<i32> = cfg.visitors.iter().map(|v| v.bind_port).collect();
    assert_eq!(ports, vec![9000, -1]);
}

#[test]
fn 插件代理省略本机地址时按_frp_默认值补齐() {
    let text = r#"
server_addr = "x"
[[proxies]]
name = "socks"
type = "tcp"
remote_port = 1080
[proxies.plugin]
type = "socks5"
"#;
    let cfg = parse_client_toml(text).unwrap();
    assert_eq!(cfg.proxies[0].plugin, "socks5");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");
}

#[test]
fn 原版_frps_配置的默认写法也要能解析() {
    let text = r#"
bindAddr = "0.0.0.0"
bindPort = 7000
logLevel = "info"
vhostHTTPPort = 8080
subdomainHost = "example.com"

[auth]
token = "st"

[transport.tls]
force = true
certFile = "server.pem"
keyFile = "server-key.pem"
trustedCaFile = "ca.pem"

[webServer]
port = 7500
user = "admin"
password = "pw"
"#;
    let cfg = parse_server_toml(text).unwrap();
    assert_eq!(cfg.bind_addr, "0.0.0.0");
    // frp 的 bindPort 是"控制+工作同端口"，对应 NFrp 的 bind_port
    assert_eq!(cfg.bind_port, Some(7000));
    assert_eq!(cfg.token, "st");
    assert_eq!(cfg.vhost_http_port, Some(8080));
    assert_eq!(cfg.subdomain_host, "example.com");
    assert!(cfg.tls_force);
    assert_eq!(cfg.tls_cert_file, "server.pem");
    assert_eq!(cfg.tls_key_file, "server-key.pem");
    assert_eq!(cfg.tls_trusted_ca_file, "ca.pem");
    assert_eq!(cfg.dashboard_port, Some(7500));
    assert_eq!(cfg.dashboard_user, "admin");
    assert_eq!(cfg.dashboard_pwd, "pw");
}

/// 官方文档与 `frps_full_example.toml` 里写的是 `subDomainHost`（大写 D）。
///
/// 官方 frp 读配置是 `toml → json → json.Unmarshal`，Go 的 `encoding/json`
/// 匹配字段名走 `strings.EqualFold`（**大小写不敏感**），所以这几种写法官方都认。
/// NFrp 早期只做精确匹配 → 官方写法被当成未知键静默丢掉，真机对拍表现为客户端报
/// 「代理注册失败：客户端用了 subdomain，但服务端未配置 subdomain_host」
/// （复现脚本：`tmp/interop_subdomain.py`）。
#[test]
fn 官方文档里的_subdomain_host_大小写变体都要认() {
    for key in [
        "subDomainHost",
        "subdomainHost",
        "SubDomainHost",
        "SUBDOMAINHOST",
    ] {
        let text = format!("bindPort = 7000\n{} = \"example.com\"\n", key);
        let cfg = parse_server_toml(&text).unwrap();
        assert_eq!(cfg.subdomain_host, "example.com", "服务端键 {key} 未被识别");
        assert!(
            cfg.unsupported_fields.is_empty(),
            "服务端键 {key} 不该被当成未实现字段"
        );
    }
}

/// 两套写法同时出现时，**NFrp 原生键优先**（只补不覆盖），
/// 且不能撞出 serde 的 "duplicate field"。
#[test]
fn 原生键优先于_frp_键的大小写变体() {
    let text = "bindPort = 7000\nsubdomain_host = \"native.com\"\n\
                    subDomainHost = \"frp.com\"\n";
    let cfg = parse_server_toml(text).unwrap();
    assert_eq!(cfg.subdomain_host, "native.com");
}

/// 客户端侧的分子表路径（`[transport.tls]`）同样要折叠大小写。
#[test]
fn 客户端分子表路径的键名也折叠大小写() {
    let text = r#"
serverAddr = "x"
serverPort = 7000
[Transport]
protocol = "kcp"
[Transport.TLS]
enable = true
"#;
    let cfg = parse_client_toml(text).unwrap();
    assert_eq!(cfg.transport_protocol, "kcp");
    assert!(cfg.tls_enable);
}

/// 已实现字段必须能读进来，且**不能**再被误报成“未实现”。
///
/// `PprofEnable` 是官方 `webServer.pprofEnable` 的顶层写法（老版本
/// frps 也认）；这里同时验证大小写不敏感。历史上 `AllowPorts` /
/// `ProxyBindAddr` / `QuicBindPort` 也当过这个测试的主角，实现后都应
/// 从“未实现”清单里删掉 —— 否则会出现反向的假警报。
#[test]
fn 已实现字段不再误报未实现且折叠大小写() {
    let text = "bindPort = 7000\nPprofEnable = true\n";
    let cfg = parse_server_toml(text).unwrap();
    assert!(cfg.pprof_enable);
    assert!(
        cfg.unsupported_fields.is_empty(),
        "PprofEnable 已实现，不应再报告未实现：{:?}",
        cfg.unsupported_fields
    );
}

/// `quicBindPort` 已实现 —— 必须能真正读进来，
/// 且**不再**出现在"未实现"清单里。
///
/// 官方语义：配了就开一个**独立** UDP 端口，与 `bindPort` 无关。
#[test]
fn quicbindport_已实现且能读进来() {
    // 官方 camelCase 写法
    let cfg = parse_server_toml("bindPort = 7000\nquicBindPort = 7101\n").unwrap();
    assert_eq!(
        cfg.quic_bind_port,
        Some(7101),
        "quicBindPort 必须读进 quic_bind_port"
    );
    assert!(
        cfg.unsupported_fields.is_empty(),
        "实现了就不能再报未实现，实际：{:?}",
        cfg.unsupported_fields
    );

    // NFrp 的 snake_case 写法也要认
    let cfg2 = parse_server_toml("bind_port = 7000\nquic_bind_port = 7102\n").unwrap();
    assert_eq!(cfg2.quic_bind_port, Some(7102));

    // 不配就是 None（旧行为：`transport_protocol = quic` 时才用 bindPort）
    let cfg3 = parse_server_toml("bind_port = 7000\n").unwrap();
    assert_eq!(cfg3.quic_bind_port, None);
}

/// 这批客户端字段已实现 —— 既不能再被报"未实现"，
/// 值也要真的落到配置里（含官方 camelCase 写法）。
#[test]
fn 批次1客户端字段读到值且不再报未实现() {
    let raw = r#"
serverAddr = "example.com"
serverPort = 7000

[transport]
dialServerTimeout = 7
connectServerLocalIP = "192.168.1.5"

[log]
disablePrintColor = true

[[proxies]]
name = "p-off"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
enabled = false

[[proxies]]
name = "p-on"
type = "tcp"
localIP = "127.0.0.1"
localPort = 23
remotePort = 6001
annotations = { "example.com/team" = "infra" }

[[visitors]]
name = "v-off"
type = "stcp"
serverName = "target"
secretKey = "k"
enabled = false
"#;
    let cfg = crate::config::parse_client(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.dial_server_timeout, 7);
    assert_eq!(cfg.connect_server_local_ip, "192.168.1.5");
    assert!(cfg.disable_print_color);
    // enabled = false 的代理 / 访客在解析期被摘掉（官方 FilterClientConfigurers）
    assert_eq!(cfg.proxies.len(), 1, "禁用的代理不该留下");
    assert_eq!(cfg.proxies[0].name, "p-on");
    assert_eq!(
        cfg.proxies[0]
            .annotations
            .get("example.com/team")
            .map(String::as_str),
        Some("infra")
    );
    assert!(cfg.visitors.is_empty(), "禁用的访客不该留下");
}

/// 服务端四个字段（proxyBindAddr / userConnTimeout /
/// maxPoolCount / disablePrintColor）同样要读进来且不报未实现。
#[test]
fn 批次1服务端字段读到值且不再报未实现() {
    let raw = r#"
bindAddr = "0.0.0.0"
bindPort = 7000
proxyBindAddr = "192.168.1.5"
userConnTimeout = 3

[transport]
maxPoolCount = 4

[log]
disablePrintColor = true
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.proxy_bind_addr, "192.168.1.5");
    assert_eq!(cfg.effective_proxy_bind_addr(), "192.168.1.5");
    assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(3));
    assert_eq!(cfg.max_pool_count, 4);
    assert!(cfg.disable_print_color);
}

/// keepalive 组四个字段（客户端 `dialServerKeepalive` /
/// `tcpMuxKeepaliveInterval`，服务端 `tcpMuxKeepaliveInterval` /
/// `tcpKeepalive`）既能读官方 camelCase 写法，也不再被报"未实现"。
#[test]
fn 批次2keepalive字段读到值且不再报未实现() {
    let c = r#"
serverAddr = "example.com"
serverPort = 7000

[transport]
dialServerKeepalive = 111
tcpMuxKeepaliveInterval = 22
"#;
    let cfg = crate::config::parse_client(c).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.dial_server_keepalive, 111);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 22);

    let s = r#"
bindAddr = "0.0.0.0"
bindPort = 7000

[transport]
tcpMuxKeepaliveInterval = 33
tcpKeepalive = 444
"#;
    let cfg = parse_server_toml(s).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "不该再报未实现：{:?}",
        cfg.unsupported_fields
    );
    assert_eq!(cfg.tcp_mux_keepalive_interval, 33);
    assert_eq!(cfg.tcp_keepalive, 444);
}

/// 默认值取官方（7200 / 30 / 30 / 7200），不写就是这四档；
/// 显式写 `0` 保持"关闭"的原意，不被折算成官方默认。
#[test]
fn 批次2keepalive默认值与零语义() {
    let cfg = crate::config::parse_client("serverAddr = \"x\"\n").unwrap();
    assert_eq!(cfg.dial_server_keepalive, 7200);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 30);

    let cfg = parse_server_toml("bindPort = 7000\n").unwrap();
    assert_eq!(cfg.tcp_mux_keepalive_interval, 30);
    assert_eq!(cfg.tcp_keepalive, 7200);

    // 0 = 关闭（不复刻官方 EmptyOr 的 0→默认 折算）
    let cfg = crate::config::parse_client(
        "serverAddr = \"x\"\n[transport]\ndialServerKeepalive = 0\ntcpMuxKeepaliveInterval = 0\n",
    )
    .unwrap();
    assert_eq!(cfg.dial_server_keepalive, 0);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 0);
    let cfg = parse_server_toml(
        "bindPort = 7000\n[transport]\ntcpMuxKeepaliveInterval = 0\ntcpKeepalive = 0\n",
    )
    .unwrap();
    assert_eq!(cfg.tcp_mux_keepalive_interval, 0);
    assert_eq!(cfg.tcp_keepalive, 0);
}

/// 官方 0.71 新增的四个服务端字段：`pprofEnable`、
/// `natholeAnalysisDataReserveHours`、`[[httpPlugins]]`、
/// `[sshTunnelGateway]`。它们不只是“能解析”，还必须真的落到运行时字段。
#[test]
fn 官方071新增服务端字段全部读入() {
    let raw = r#"
bindAddr = "127.0.0.1"
bindPort = 7000
pprofEnable = true
natholeAnalysisDataReserveHours = 12

[[httpPlugins]]
name = "auth"
addr = "127.0.0.1:9000"
path = "/handler"
ops = ["Login", "NewProxy"]
tlsVerify = true

[sshTunnelGateway]
bindPort = 2200
privateKeyFile = "/tmp/host_key"
autoGenPrivateKeyPath = "/tmp/autogen"
authorizedKeysFile = "/tmp/authorized_keys"
"#;
    let cfg = parse_server_toml(raw).unwrap();
    assert!(cfg.pprof_enable);
    assert_eq!(cfg.nathole_analysis_data_reserve_hours, 12);
    assert_eq!(cfg.http_plugins.len(), 1);
    assert_eq!(cfg.http_plugins[0].name, "auth");
    assert_eq!(cfg.http_plugins[0].ops, vec!["Login", "NewProxy"]);
    assert!(cfg.http_plugins[0].tls_verify);
    assert_eq!(cfg.ssh_tunnel_gateway.bind_port, 2200);
    assert_eq!(
        cfg.ssh_tunnel_gateway.authorized_keys_file,
        "/tmp/authorized_keys"
    );
    assert!(cfg.unsupported_fields.is_empty());
}

/// `webServer.pprofEnable` 的旧写法（官方文档把它列在 `[webServer]` 下）
/// 也要 hoist 到顶层，且大小写不敏感。
#[test]
fn web_server_pprof_enable也能读() {
    let cfg = parse_server_toml(
        "bindPort = 7000\n[webServer]\nPprofEnable = true\nassetsDir = \"/srv/www\"\n",
    )
    .unwrap();
    assert!(cfg.pprof_enable);
    assert_eq!(cfg.assets_dir, "/srv/www");
    assert!(cfg.unsupported_fields.is_empty());
}

/// `proxyBindAddr` 留空时跟随 `bind_addr`（官方 `Complete()` 语义），
/// 保证默认配置下行为与老版本完全一致。
#[test]
fn 代理绑定地址留空跟随_bind_addr() {
    let cfg = parse_server_toml("bindAddr = \"10.0.0.1\"\nbindPort = 7000\n").unwrap();
    assert_eq!(cfg.proxy_bind_addr, "");
    assert_eq!(cfg.effective_proxy_bind_addr(), "10.0.0.1");
}

/// `userConnTimeout = 0` 按官方 `EmptyOr` 口径折算为默认 10 秒（不是"不限"）。
#[test]
fn user_conn_timeout_零折算为官方默认() {
    let cfg = parse_server_toml("bindPort = 7000\n").unwrap();
    assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(10));
    let cfg = parse_server_toml("bindPort = 7000\nuserConnTimeout = 0\n").unwrap();
    assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(10));
}

/// 注解键按官方 `ValidateAnnotations` 口径校验：合法键放行（大写折叠、
/// 前缀 `x/y` 都算合法），非法键与超限总大小报错。
#[test]
fn 注解键按官方口径校验() {
    let ok = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
annotations = { "example.com/Team_Name" = "a", "Key" = "b" }
"#;
    let cfg = crate::config::parse_client(ok).unwrap();
    assert_eq!(cfg.proxies.len(), 1);

    let bad = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
annotations = { "has space" = "x" }
"#;
    let err = crate::config::parse_client(bad).unwrap_err().to_string();
    assert!(err.contains("注解"), "报错应点名注解键：{err}");

    let too_big = format!(
        r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
annotations = {{ "k" = "{}" }}
"#,
        "a".repeat(256 * 1024)
    );
    let err = crate::config::parse_client(&too_big)
        .unwrap_err()
        .to_string();
    assert!(err.contains("256"), "超限报错要给出上限：{err}");
}

/// 禁用条目的校验时机与官方一致：**解码类**错误（未知类型）照旧报
/// （官方在解码阶段就拦），**结构化**校验（tcpmux / 注解）跳过
/// （官方校验发生在 enabled 过滤之后）。
#[test]
fn 禁用条目的校验时机与官方一致() {
    // ① 禁用 + 未知代理类型 ⇒ 依然报错
    let raw = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tunnel"
localIP = "127.0.0.1"
localPort = 22
enabled = false
"#;
    assert!(
        crate::config::parse_client(raw).is_err(),
        "未知类型在官方解码阶段就报错，enabled = false 不能让它合法"
    );

    // ② 禁用 + tcpmux 缺约束 ⇒ 放行（过滤后才校验）
    let raw = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcpmux"
localIP = "127.0.0.1"
localPort = 22
enabled = false
"#;
    let cfg = crate::config::parse_client(raw).unwrap();
    assert!(cfg.proxies.is_empty(), "禁用条目应被摘掉而不是报错");
}

/// 已实现的字段即使写成**别的大小写**也不能再被误报。
#[test]
fn 已实现的字段换个大小写也不报未实现() {
    let text = "bindPort = 7000\nAllowPorts = [{ single = 8443 }]\nMaxPortsPerClient = 3\n";
    let cfg = parse_server_toml(text).unwrap();
    assert!(
        cfg.unsupported_fields.is_empty(),
        "实际：{:?}",
        cfg.unsupported_fields
    );
    assert!(cfg.port_allowed(8443));
    assert_eq!(cfg.max_ports_per_client, 3);
}

/// `transport.tls.certFile` 已实现，但 `webServer.tls.certFile` 没有；
/// 两者同名，必须按路径区分，不能因为前者实现就把后者一起“洗白”。
#[test]
fn 面板_tls_字段已经实现所以不再报未实现() {
    // `webServer.tls.certFile` / `keyFile` 已经真正实现了
    // （面板 HTTPS：rustls 包装 dashboard / client web 的监听器，
    //   并在 HTTPS 响应上带 HSTS）。
    //
    // 这条测试原来断言"仍要报未实现" —— 实现之后必须反过来，
    // 否则会出现"功能可用却告警说没实现"的反向假警报。
    let cfg =
        parse_server_toml("[webServer.tls]\ncertFile = \"server.crt\"\nkeyFile = \"server.key\"\n")
            .unwrap();

    assert!(
        !cfg.unsupported_fields
            .iter()
            .any(|f| f.starts_with("webServer.tls.")),
        "实现之后不该再报未实现：{:?}",
        cfg.unsupported_fields
    );

    // 而且值要真的落到配置里（不是"不报错但也没读进去"）
    let (cert, key) = cfg
        .web_tls()
        .files()
        .expect("cert/key 成对，不该报错")
        .expect("两个都配了，应当有值");
    assert_eq!(cert, "server.crt");
    assert_eq!(key, "server.key");
}

/// Stage 5 降级（Phaedra 不可得）：定向变异，只要求**不 panic**。
///
/// 这不是覆盖率 fuzz，也不声称发现了多少问题；它只把"解析器遇到
/// 任意截断/拼接/乱码 TOML 时会不会把进程带崩"变成可重复的门。
/// 断言故意很弱：`Ok` / `Err` 都接受，panic 就失败。
#[test]
fn 定向变异配置不应_panic() {
    let seeds = [
        r#"
serverAddr = "127.0.0.1"
serverPort = 7000
token = "t"
[transport.tls]
enable = true
serverName = "x"
[[proxies]]
name = "web"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18080
"#,
        r#"
bindAddr = "0.0.0.0"
bindPort = 7000
vhostHTTPPort = 8080
[auth]
method = "token"
token = "t"
[transport.tls]
force = true
"#,
        r#"
serverAddr = "x"
[[visitors]]
name = "v"
type = "stcp"
serverName = "s"
secretKey = "k"
bindAddr = "127.0.0.1"
bindPort = 9000
"#,
    ];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for seed in seeds {
        for _ in 0..400 {
            let mut bytes = seed.as_bytes().to_vec();
            match next() % 3 {
                0 if !bytes.is_empty() => {
                    let i = (next() as usize) % bytes.len();
                    bytes[i] = (next() % 0x7f) as u8;
                }
                1 if !bytes.is_empty() => {
                    let i = (next() as usize) % bytes.len();
                    bytes.remove(i);
                }
                _ => {
                    let i = (next() as usize) % (bytes.len() + 1);
                    bytes.insert(i, (next() % 0x7f) as u8);
                }
            }
            // 只喂合法 UTF-8；非法字节序列由 TOML 解析器直接拒绝，
            // 不在本测试的断言范围内（那属于字节层 fuzz）。
            let text = String::from_utf8_lossy(&bytes);
            let _ = parse_client_toml(&text);
            let _ = parse_server_toml(&text);
        }
    }
}
