use super::helpers::*;
use super::*;

// 客户端
// ---------------------------------------------------------------------------

/// 官方 frp **支持**、但 nfrp **未实现**的配置字段。
///
/// # 为什么要有这个清单
///
/// 官方 frpc 的解析默认 `--strict-config=true`（见 `frpc --help`）：**未知字段直接
/// 报错**。NFrp 的 serde 不拒绝未知字段，于是用户照官方文档写
/// `useEncryption = true` 会被**静默吞掉** —— 他以为流量加密了，实际走的是明文，
/// 日志里一个字都不说。这比"解析报错"危险得多（报错至少会让人来查），
/// 所以这里把它们挑出来，交给启动日志明说"这一项没生效"。
///
/// # 维护规则（重要）
///
/// **只放"官方 0.71 确认支持、且 NFrp 确实没实现"的字段**，实现后删掉。
/// 判定方法：拿官方 `frpc verify -c <配置>` 逐个测（默认 strict，未知字段会报错）。
///
/// 不要凭印象往里加 —— 实测证明官方 0.71 **没有** `loginFailExitDelay` /
/// `loginRetryInterval` / `multiplexMaxStreams` / `multiplexMaxConns` /
/// `tunnelProxy` / `udpMultiplexer` 这些字段（verify 直接回 `unknown field`）。
/// 把它们列进来，会让用户以为"官方有而 NFrp 缺"，实际是两边都没有。
pub(crate) const UNSUPPORTED_CLIENT_FIELDS: &[&str] = &[
    // 官方 0.71 的客户端顶层 / 代理 / visitor 字段已全部落地。
    // useEncryption、useCompression、proxyURL、tokenSource、udpPacketSize、
    // natHoleStunServer、dnsServer、includes、pprofEnable、assetsDir 均已在
    // 配置层与实际执行路径接通。
];

/// 扫描一份配置里出现的、[`UNSUPPORTED_CLIENT_FIELDS`] 中的字段名。
///
/// 只按**键名**匹配、不看层级：这些名字在官方配置里都是唯一的，
/// 按层级匹配反而会因写法差异（`[proxies.transport] useEncryption` 与
/// 顶层写法）而漏掉。返回去重排序后的字段名。
pub fn unsupported_fields(root: &Value) -> Vec<String> {
    let mut found = Vec::new();
    collect_unsupported(root, &mut found);
    found.sort();
    found.dedup();
    found
}

/// 官方 frps **支持**、但 nfrp **未实现**的服务端配置字段。
///
/// 与 [`UNSUPPORTED_CLIENT_FIELDS`] 同样的道理：`ServerConfig` 的 serde 不拒绝
/// 未知字段，官方 frps 配置里的这些项会被**静默忽略** —— 其中 `tokenSource`
/// （从外部源取 token）、`sshTunnelGateway` / `httpPlugins`（都能开新入口）
/// 都属于"配了不生效"会让人误判的那类，尤其值得留意。
///
/// 维护规则同客户端清单：只放"官方 0.71 确认支持、且 NFrp 确实没实现"的，
/// 实现后删掉。清单按官方 `frps_full_example.toml`（v0.71.0）逐项比对得出。
pub(crate) const UNSUPPORTED_SERVER_FIELDS: &[&str] = &[
    // 官方 0.71 的 frps 顶层字段已全部落地。
    // pprofEnable、natholeAnalysisDataReserveHours、sshTunnelGateway、
    // httpPlugins 均已在配置层与执行路径接通。
    // 唯一仍单独检测的是 `webServer.tls.*`（面板 HTTPS），见下方路径扫描。
];

/// 从 **legacy INI 原文**里扫未实现字段（返回出现的原始键名）。
///
/// INI 不能复用 [`unsupported_fields`]：`frp_legacy::legacy_client_to_value`
/// 只把 nfrp **认识**的键搬进 `toml::Value`，不认识的当场丢掉 ——
/// 扫"转换后的 value"必然一个都扫不到。所以只能读原文。
pub fn unsupported_fields_ini(text: &str) -> Vec<String> {
    scan_ini_keys(text, UNSUPPORTED_CLIENT_FIELDS)
}

/// 扫描一份**服务端**配置里出现的、[`UNSUPPORTED_SERVER_FIELDS`] 中的字段名。
pub fn unsupported_server_fields(root: &Value) -> Vec<String> {
    let mut found = Vec::new();
    collect_named(root, UNSUPPORTED_SERVER_FIELDS, &mut found);
    // 注意：`webServer.tls.certFile` / `keyFile` 已实现（面板 HTTPS），
    // 不能再按路径补扫成“未实现”告警 —— 否则启动日志会和实际行为矛盾。
    found.sort();
    found.dedup();
    found
}

/// 扫描一份**服务端 legacy INI 原文**里的未实现字段。
pub fn unsupported_server_fields_ini(text: &str) -> Vec<String> {
    scan_ini_keys(text, UNSUPPORTED_SERVER_FIELDS)
}

/// 按给定清单递归收集键名。
fn collect_named(v: &Value, list: &[&str], out: &mut Vec<String>) {
    match v {
        Value::Table(t) => {
            for (k, val) in t {
                if list.iter().any(|f| field_matches(f, k)) {
                    out.push(k.clone());
                }
                collect_named(val, list, out);
            }
        }
        Value::Array(a) => {
            for item in a {
                collect_named(item, list, out);
            }
        }
        _ => {}
    }
}

/// 清单里的字段名与配置里读到的键名是否指同一个东西。
///
/// 三种写法都要认：TOML 的 camelCase（`allowPorts`）、官方 legacy INI 的
/// snake_case（`allow_ports` / `use_encryption`），以及**任意大小写变体** ——
/// 官方 frp 走 Go 的 `encoding/json`，字段匹配是按大小写折叠的（`strings.EqualFold`），
/// 所以 `AllowPorts` 在官方那边照样算数，NFrp 的"未实现字段"提示也得跟上。
fn field_matches(f: &str, k: &str) -> bool {
    f == k
        || camel_to_snake(f) == k
        || f.eq_ignore_ascii_case(k)
        || camel_to_snake(f).eq_ignore_ascii_case(k)
}

/// 在 legacy INI 原文里找给定清单中的键名（INI 用 snake_case）。
fn scan_ini_keys(text: &str, list: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if list.iter().any(|f| field_matches(f, key)) {
            found.push(key.to_string());
        }
    }
    found.sort();
    found.dedup();
    found
}

/// 客户端版：直接按 [`UNSUPPORTED_CLIENT_FIELDS`] 递归收集。
fn collect_unsupported(v: &Value, out: &mut Vec<String>) {
    collect_named(v, UNSUPPORTED_CLIENT_FIELDS, out);
}

/// `useEncryption` → `use_encryption`（清单按 TOML 的 camelCase 维护，
/// 这里换成官方 legacy INI 的 snake_case 形式一起比对）。
fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// 客户端配置的顶层键名映射。
pub(crate) const CLIENT_TOP: Renames = &[
    ("serverAddr", "server_addr"),
    ("serverPort", "server_port"),
    ("serverWorkPort", "server_work_port"),
    ("clientID", "client_id"),
    ("clientId", "client_id"),
    ("logLevel", "log_level"),
    ("transportProtocol", "transport_protocol"),
    ("heartbeatInterval", "heartbeat_interval"),
    ("heartbeatTimeout", "heartbeat_timeout"),
    ("reconnectInterval", "reconnect_interval"),
    ("loginFailExit", "login_fail_exit"),
    ("poolCount", "pool_count"),
    ("tcpMux", "tcp_mux"),
    ("p2pPort", "p2p_port"),
    ("p2pEnable", "p2p_enable"),
];

/// `[[proxies]]` 一条记录里的键名映射。
pub(crate) const PROXY_FIELDS: Renames = &[
    ("localIP", "local_ip"),
    ("localPort", "local_port"),
    ("remotePort", "remote_port"),
    ("customDomains", "custom_domains"),
    ("httpUser", "http_user"),
    ("httpPwd", "http_pwd"),
    ("httpPassword", "http_pwd"),
    ("hostHeaderRewrite", "host_header_rewrite"),
    ("secretKey", "secret_key"),
    ("allowUsers", "allow_users"),
    // tcpmux：`multiplexer` 两边同名，但官方是 camelCase 小写开头、TEngine 那种
    // 平台偶尔会写成 `multiplexer`/`Multiplexer` 两种；走搬家表就能统一折叠。
    ("multiplexer", "multiplexer"),
    ("routeByHTTPUser", "route_by_http_user"),
];

/// `[[visitors]]` 一条记录里的键名映射。
pub(crate) const VISITOR_FIELDS: Renames = &[
    ("serverName", "server_name"),
    ("bindAddr", "bind_addr"),
    ("bindPort", "bind_port"),
];

/// frp 用 `[proxies.plugin]` **子表**描述客户端插件，NFrp 却用平铺的
/// `plugin` **字符串**字段 —— 键名正好撞车，所以不能走 [`hoist`]（目标键已存在
/// 会被判成"保留原生值"而跳过）。这里单独处理：先把子表整个摘下来，再逐键提上去。
fn extract_plugin(p: &mut toml::Table) {
    // 原生写法（`plugin = "socks5"` 已是字符串）就什么都不做
    let Some(actual) = find_key_ci(p, "plugin") else {
        return;
    };
    if !matches!(p.get(&actual), Some(Value::Table(_))) {
        return;
    }
    let Some(Value::Table(mut sub)) = p.remove(&actual) else {
        return;
    };
    let pairs: Renames = &[
        ("type", "plugin"),
        // 官方 `static_file` 用的是 `localPath`，`unix_domain_socket` 用的是 `unixPath`，
        // 两者在 NFrp 里是同一个字段 —— 漏了 `unixPath` 会让一份合法的官方配置
        // 报"必须配置 plugin_local_path"，而用户明明配了。
        ("localPath", "plugin_local_path"),
        ("unixPath", "plugin_local_path"),
        ("stripPrefix", "plugin_strip_prefix"),
        ("username", "plugin_user"),
        ("httpUser", "plugin_user"),
        ("password", "plugin_passwd"),
        ("httpPassword", "plugin_passwd"),
        ("localAddr", "plugin_local_addr"),
        ("crtPath", "plugin_crt_path"),
        ("keyPath", "plugin_key_path"),
        ("hostHeaderRewrite", "plugin_host_header_rewrite"),
    ];
    for (from, to) in pairs {
        // 用**大小写折叠**查找，而不是精确匹配。
        //
        // 官方 frp 读配置走 `toml → json → json.Unmarshal`，Go 的
        // `encoding/json` 匹配字段名用 `strings.EqualFold` —— 即 `localPath`
        // 与 `LOCALPATH` 官方都认。而这里原来是 `sub.remove(*from)` 精确匹配，
        // 于是官方能用的 `LocalPath` / `LOCALPATH` 被 NFrp **静默丢弃**，
        // 随后报"必须配置 plugin_local_path" —— 用户明明配了却被告知没配。
        //
        // 定级说明：后果是 **fail-closed** 的（必填缺失 ⇒ 明确报错），
        // 不构成安全漏洞；但与模块文档"对齐 Go 的 EqualFold"的承诺不符，
        // 而且错误提示会误导人。
        //
        // 已核实不存在反向风险：大小写折叠只影响"能不能找到这个键"，
        //   不会把危险字段偷渡进 `validate_remote_proxy`
        //   （那个函数读的是规范化后的结构体字段；远程下发路径不经过本兼容层）。
        let key = sub.keys().find(|k| k.eq_ignore_ascii_case(from)).cloned();
        if let Some(k) = key {
            if let Some(v) = sub.remove(&k) {
                if !p.contains_key(*to) {
                    p.insert((*to).to_string(), v);
                }
            }
        }
    }

    // `requestHeaders` 在官方是 `{ set = { "K" = "V" } }`，NFrp 只要里面那张 `set` 表。
    // 官方 `HeaderOperations` 目前只有 `set` 一个字段，但**不能假定**它永远只有它 ——
    // 所以只取 `set`，遇到别的字段就当没配（而不是把整张表塞进字符串 map 里炸掉）。
    if let Some(Value::Table(mut rh)) = sub.remove("requestHeaders") {
        if let Some(set @ Value::Table(_)) = rh.remove("set") {
            if !p.contains_key("plugin_request_headers") {
                p.insert("plugin_request_headers".to_string(), set);
            }
        }
    }
}

/// 把一份客户端配置的键名从 frp 风格规范化成 NFrp 风格（原地修改）。
pub fn normalize_client(root: &mut toml::Value) {
    let Some(t) = root.as_table_mut() else {
        return;
    };

    rename_all(t, CLIENT_TOP);

    // `[transport]`：frp 把多路复用 / 心跳 / 传输协议都塞在这里，NFrp 是平铺字段
    hoist(
        t,
        &["transport"],
        &[
            ("poolCount", "pool_count"),
            ("tcpMux", "tcp_mux"),
            ("protocol", "transport_protocol"),
            // frp 的线协议版本（`"v1"` / `"v2"`，默认 `"v1"`）。
            // NFrp 里就叫 `protocol`，取值也兼容 `"v1"` / `"v2"` 的裸写法。
            ("wireProtocol", "protocol"),
            ("heartbeatInterval", "heartbeat_interval"),
            ("heartbeatTimeout", "heartbeat_timeout"),
            // 连接服务端的超时 / 本机出口绑定（语义对齐官方
            // `connector.go`：仅走 TCP 拨号路径，KCP 不适用）。
            ("dialServerTimeout", "dial_server_timeout"),
            ("connectServerLocalIP", "connect_server_local_ip"),
            // TCP keepalive / yamux 保活（官方同名键，
            // 语义与落法见 config.rs 对应字段的文档）。
            ("dialServerKeepalive", "dial_server_keepalive"),
            ("tcpMuxKeepaliveInterval", "tcp_mux_keepalive_interval"),
            // 数据面加密/压缩、出站代理、自定义 DNS。
            // 官方 GetRealConn 读的是 pxy.baseCfg.Transport.*（客户端级），
            // 所以这几项必须从 [transport] 提升到顶层，否则配了也不生效。
            ("useEncryption", "useEncryption"),
            ("useCompression", "useCompression"),
            ("proxyURL", "proxyURL"),
            ("dnsServer", "dnsServer"),
            ("natHoleStunServer", "natHoleStunServer"),
        ],
    );
    hoist(
        t,
        &["transport", "tls"],
        &[
            ("enable", "tls_enable"),
            ("serverName", "tls_server_name"),
            // mTLS / 自定义证书。官方把这几项放在
            // `[transport.tls]`，NFrp 结构体是平铺字段，必须 hoist 才生效。
            // 目标键保持官方 camelCase —— 结构体字段带 `rename`，serde 认的是它。
            ("trustedCaFile", "trustedCaFile"),
            ("certFile", "certFile"),
            ("keyFile", "keyFile"),
        ],
    );
    hoist_inverted_bool(
        t,
        &["transport", "tls"],
        "disableCustomTLSFirstByte",
        "tls_custom_first_byte",
    );

    // 认证令牌：frp 新写法 `auth.token`，老写法 `[common] token`。
    // NFrp 只有顶层 `token` 一个。
    hoist(t, &["auth"], &[("token", "token")]);

    // `[metadatas]` 要**整表透传**（→ `metas` → `Login.metas`）：LoliaFRP 这类
    // 平台就是靠 `metas["token"]` 认出隧道的，丢了它服务端只会回一句
    // 「FRPC 配置文件错误」。
    //
    // 注意这是**顶层**的 `[metadatas]`，只进登录消息；`[[proxies]]` 里那份
    // `[proxies.metadatas]` 是另一回事（进 `NewProxy.metas`），在下面单独搬。
    //
    // 千万别顺手把 `metadatas.token` 当成本地认证 token —— 实测反过来：
    //   frp 里 `metadatas` 只是"随消息带过去的附加信息"，**不参与认证**。
    //   平台给的这份配置没有 `auth.token`，服务端的全局 token 也是空的，
    //   于是官方 frpc 发的是 `md5("" + timestamp)`。我们若拿 `metadatas.token`
    //   去算 privilege_key，服务端会直接回
    //   「token in login doesn't match token from configuration」。
    rename(t, "metadatas", "metas");

    // 日志：`[log] level` 与顶层 `logLevel` 等价；`to` / `maxDays` /
    // `disablePrintColor` 只在 `[log]` 里。
    hoist(
        t,
        &["log"],
        &[
            ("level", "log_level"),
            ("to", "log_to"),
            ("maxDays", "max_days"),
            ("disablePrintColor", "disable_print_color"),
        ],
    );

    for_each_record(root, "proxies", |p| {
        rename_all(p, PROXY_FIELDS);

        hoist(
            p,
            &["transport"],
            &[
                ("bandwidthLimit", "bandwidth_limit"),
                ("bandwidthLimitMode", "bandwidth_limit_mode"),
                // 数据面加密/压缩在官方的 [proxies.transport] 段里
                ("useEncryption", "use_encryption"),
                ("useCompression", "use_compression"),
            ],
        );
        hoist(
            p,
            &["loadBalancer"],
            &[("group", "group"), ("groupKey", "group_key")],
        );
        hoist(
            p,
            &["healthCheck"],
            &[
                ("type", "health_check_type"),
                ("timeoutSeconds", "health_check_timeout_s"),
                ("maxFailed", "health_check_max_failed"),
                ("intervalSeconds", "health_check_interval_s"),
                ("path", "health_check_url"),
                // 官方 `healthCheck.httpHeaders` ——
                //   `[{ name = "Authorization", value = "Bearer x" }]`
                //   整个数组搬过来，serde 按 `Vec<HttpHeader>` 解析。
                ("httpHeaders", "health_check_http_headers"),
            ],
        );

        extract_plugin(p);

        // 代理级 `[proxies.metadatas]` → `metas`（会随 `NewProxy` 上报）。
        // 注意这和顶层的 `[metadatas]`（→ `Login.metas`）是两份东西，
        // 官方 frpc 也是分开的：顶层进 `Login.Metas`，这一份进 `NewProxy.Metas`。
        rename(p, "metadatas", "metas");

        merge_local_addr(p);
    });

    for_each_record(root, "visitors", |v| {
        rename_all(v, VISITOR_FIELDS);
    });
}

// ---------------------------------------------------------------------------
