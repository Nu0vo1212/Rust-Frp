use super::*;

// ---------------------------------------------------------------------------
// [common] → NFrp 原生顶层配置
// ---------------------------------------------------------------------------

/// 把 `[common]` 段搬成 NFrp 原生的客户端顶层键。
///
/// 对应 `legacy.ClientCommonConf` + `Convert_ClientCommonConf_To_v1`，**只搬
/// NFrp 真正有对应字段的部分**；剩下的（`admin_*` 面板、`dns_server`、
/// `includes`、`start`、`quic_*`、`*_oidc_*` 之类）按 frp 的 `strict=false` 语义忽略。
///
/// 专门说明两个**不能照搬 NFrp 默认值**的项，理由见模块文档。
pub(crate) fn common_section_to_table(sec: &IniSection, out: &mut toml::Table) -> Result<()> {
    put_str(out, sec, "server_addr", "server_addr");
    put_int(out, sec, "server_port", "server_port")?;
    put_str(out, sec, "user", "user");
    // `authentication_method` 只支持默认的 token（NFrp 没实现 OIDC）；
    // 老配置里的 `token` 就是它。
    put_str(out, sec, "token", "token");

    put_int(out, sec, "heartbeat_interval", "heartbeat_interval")?;
    put_int(out, sec, "heartbeat_timeout", "heartbeat_timeout")?;
    put_int(out, sec, "reconnect_interval", "reconnect_interval")?;
    // 连接服务端的超时与本机出口绑定（官方 legacy 同名键，
    // 见 `legacy/conversion.go` 的 `out.Transport.DialServerTimeout` /
    // `ConnectServerLocalIP` 两行）。
    put_int(out, sec, "dial_server_timeout", "dial_server_timeout")?;
    put_str(
        out,
        sec,
        "connect_server_local_ip",
        "connect_server_local_ip",
    );
    // TCP keepalive / yamux 保活（官方 legacy 同名键，
    // 见 `legacy/conversion.go` 的 `out.Transport.DialServerKeepAlive` /
    // `TCPMuxKeepaliveInterval` 两行）。
    put_int(out, sec, "dial_server_keepalive", "dial_server_keepalive")?;
    put_int(
        out,
        sec,
        "tcp_mux_keepalive_interval",
        "tcp_mux_keepalive_interval",
    )?;
    put_int(out, sec, "pool_count", "pool_count")?;
    put_bool(out, sec, "tcp_mux", "tcp_mux")?;
    put_str(out, sec, "log_level", "log_level");
    // 日志落盘：官方 `Convert_ClientCommonConf_To_v1` 里是
    // `out.Log.To = conf.LogFile`（LogFile 默认 "console"），**完全不看** `log_way`
    // —— 所以这里也只认 `log_file`，语义与官方逐字一致。
    put_str(out, sec, "log_file", "log_to");
    put_int(out, sec, "log_max_days", "max_days")?;
    // 官方 legacy 的 `disable_log_color` → v1 的 `log.disablePrintColor`
    // （`conversion.go:70` 同一行）。
    put_bool(out, sec, "disable_log_color", "disable_print_color")?;
    put_str(out, sec, "tls_server_name", "tls_server_name");

    // 传输协议：INI 里叫 `protocol`（tcp / kcp / quic / websocket / wss），
    // NFrp 叫 `transport_protocol`（只实现了 tcp / quic）。
    put_str(out, sec, "protocol", "transport_protocol");

    // frp legacy 的 `tls_enable` 默认 **true**（v0.50 起），NFrp 自身默认 false。
    //   缺省时必须显式补 true，否则樱花那种不写 tls_enable 的配置会变成明文握手。
    let tls_enable = bool_or(sec, "tls_enable", true)?;
    out.insert("tls_enable".to_string(), Value::Boolean(tls_enable));

    // `disable_custom_tls_first_byte` 默认 true，而 NFrp 的
    //   `tls_custom_first_byte` **语义相反**，所以取反后写。
    let disable_first_byte = bool_or(sec, "disable_custom_tls_first_byte", true)?;
    out.insert(
        "tls_custom_first_byte".to_string(),
        Value::Boolean(!disable_first_byte),
    );

    // `login_fail_exit` 两边默认值恰好都是 true，但仍显式写一遍，
    // 免得将来某一边改了默认值就悄悄漂掉。
    let login_fail_exit = bool_or(sec, "login_fail_exit", true)?;
    out.insert(
        "login_fail_exit".to_string(),
        Value::Boolean(login_fail_exit),
    );

    // `meta_xxx` → Login.metas（frp 的 `GetMapWithoutPrefix(keys, "meta_")`）
    let metas = collect_prefixed(sec, "meta_");
    if !metas.is_empty() {
        out.insert("metas".to_string(), Value::Table(metas));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 代理段 → NFrp 原生 [[proxies]]
// ---------------------------------------------------------------------------

/// 官方 `legacy.proxyConfTypeMap` 里承认的代理类型。
pub(crate) const LEGACY_PROXY_TYPES: &[&str] = &[
    "tcp", "udp", "tcpmux", "http", "https", "stcp", "xtcp", "sudp",
];

/// 把一条代理段搬成 NFrp 原生的 `[[proxies]]` 记录。
///
/// 对应 `legacy.NewProxyConfFromIni` + `BaseProxyConf.decorate` +
/// `Convert_ProxyConf_To_v1`。要点：
///
/// * 段名就是代理名（`decorate` 里的 `cfg.ProxyName = name`）；
/// * `type` 缺省是 **tcp**（不是 NFrp 的"必填"）；
/// * `local_ip` + `local_port` 两段 → `local_addr = "ip:port"`；
///   `local_ip` 缺省补 `127.0.0.1`（对齐 v1 的 `Complete()`）；
/// * `meta_xxx` → 代理级 `metas`（进 `NewProxy.metas`，**不是**登录 metas）；
/// * `plugin_xxx` → NFrp 的 `plugin_*` 平铺字段。
pub(crate) fn proxy_section_to_table(sec: &IniSection) -> Result<toml::Table> {
    let mut t = toml::Table::new();

    t.insert("name".to_string(), Value::String(sec.name.clone()));

    // `type` 缺省按 frp 取 tcp
    let ty = sec.non_empty("type").unwrap_or("tcp").to_ascii_lowercase();
    if !LEGACY_PROXY_TYPES.contains(&ty.as_str()) {
        return Err(err(
            &sec.name,
            "type",
            &format!("不是合法的代理类型：{ty:?}"),
        ));
    }
    // NFrp 真正实现了 tcp / udp / http / https / stcp / sudp / xtcp；
    // 仅 tcpmux 没实现。**宁可报错也不静默当成 tcp** ——
    // 静默降级会"看起来跑通了"，实际把用户的流量按错的语义转发，
    // 比在启动阶段报一句清楚的话危险得多。
    if ty == "tcpmux" {
        return Err(Error::Protocol(format!(
            "代理 [{}] 的类型 {ty} 是原版 frp 的类型，NFrp 尚未实现；\
             请改用 tcp/udp/http/https/stcp/sudp/xtcp，或在原版 frpc 上运行",
            sec.name
        )));
    }
    t.insert("type".to_string(), Value::String(ty));

    // 本机地址：两段合并成一段。`local_port` 缺省按 0（插件代理用不到它）。
    let host = sec.non_empty("local_ip").unwrap_or("127.0.0.1");
    let port: i64 = match sec.non_empty("local_port") {
        Some(raw) => raw.parse().map_err(|_| {
            err(
                &sec.name,
                "local_port",
                &format!("需要整数，实际是 {raw:?}"),
            )
        })?,
        None => 0,
    };
    t.insert(
        "local_addr".to_string(),
        Value::String(join_host_port(host, port)),
    );

    put_int(&mut t, sec, "remote_port", "remote_port")?;
    put_list(&mut t, sec, "custom_domains", "custom_domains");
    put_str(&mut t, sec, "subdomain", "subdomain");
    put_list(&mut t, sec, "locations", "locations");
    put_str(&mut t, sec, "http_user", "http_user");
    put_str(&mut t, sec, "http_pwd", "http_pwd");
    put_str(&mut t, sec, "host_header_rewrite", "host_header_rewrite");
    // 官方 INI 里 http 与 tcpmux 都认 `route_by_http_user`，tcpmux 还要 `multiplexer`
    // （`pkg/config/legacy/proxy.go` 的 `HTTPProxyConf` / `TCPMuxProxyConf`）
    put_str(&mut t, sec, "route_by_http_user", "route_by_http_user");
    put_str(&mut t, sec, "multiplexer", "multiplexer");

    put_str(&mut t, sec, "group", "group");
    put_str(&mut t, sec, "group_key", "group_key");

    put_str(&mut t, sec, "bandwidth_limit", "bandwidth_limit");
    put_str(&mut t, sec, "bandwidth_limit_mode", "bandwidth_limit_mode");

    put_str(&mut t, sec, "health_check_type", "health_check_type");
    put_int(
        &mut t,
        sec,
        "health_check_timeout_s",
        "health_check_timeout_s",
    )?;
    put_int(
        &mut t,
        sec,
        "health_check_max_failed",
        "health_check_max_failed",
    )?;
    put_int(
        &mut t,
        sec,
        "health_check_interval_s",
        "health_check_interval_s",
    )?;
    put_str(&mut t, sec, "health_check_url", "health_check_url");

    // stcp / xtcp：`sk` → `secret_key`，`allow_users` 是逗号分隔
    put_str(&mut t, sec, "sk", "secret_key");
    put_list(&mut t, sec, "allow_users", "allow_users");

    // 代理级 metas（`meta_xxx`，进 NewProxy.metas）
    let metas = collect_prefixed(sec, "meta_");
    if !metas.is_empty() {
        t.insert("metas".to_string(), Value::Table(metas));
    }

    // 插件：`plugin = socks5` + `plugin_xxx` 参数。
    // NFrp 的插件字段是平铺的，所以要把 frp 那套按插件不同的参数名
    // （socks5 用 plugin_user / http_proxy 用 plugin_http_user）归一到同一组字段。
    put_str(&mut t, sec, "plugin", "plugin");
    if let Some(v) = sec.non_empty("plugin_local_path") {
        t.insert(
            "plugin_local_path".to_string(),
            Value::String(v.to_string()),
        );
    }
    if let Some(v) = sec.non_empty("plugin_strip_prefix") {
        t.insert(
            "plugin_strip_prefix".to_string(),
            Value::String(v.to_string()),
        );
    }
    // unix_domain_socket 插件用 plugin_unix_path 指套接字
    if !t.contains_key("plugin_local_path") {
        if let Some(v) = sec.non_empty("plugin_unix_path") {
            t.insert(
                "plugin_local_path".to_string(),
                Value::String(v.to_string()),
            );
        }
    }
    // 用户名/密码：优先 socks5 的 `plugin_user`，退回 http_proxy / static_file 的 `plugin_http_user`
    if let Some(v) = sec
        .non_empty("plugin_user")
        .or_else(|| sec.non_empty("plugin_http_user"))
    {
        t.insert("plugin_user".to_string(), Value::String(v.to_string()));
    }
    if let Some(v) = sec
        .non_empty("plugin_passwd")
        .or_else(|| sec.non_empty("plugin_http_passwd"))
    {
        t.insert("plugin_passwd".to_string(), Value::String(v.to_string()));
    }

    Ok(t)
}

// ---------------------------------------------------------------------------
// 访客段 → NFrp 原生 [[visitors]]
// ---------------------------------------------------------------------------

/// 官方 `legacy.visitorConfTypeMap` 里承认的访客类型。
pub(crate) const LEGACY_VISITOR_TYPES: &[&str] = &["stcp", "xtcp", "sudp"];

/// 把一条 `role = visitor` 的段搬成 `[[visitors]]`。
///
/// 对应 `legacy.BaseVisitorConf` + `Convert_VisitorConf_To_v1`。
/// `bind_addr` 缺省补 `127.0.0.1`（frp 的 `unmarshalFromIni` 就是这么干的）。
pub(crate) fn visitor_section_to_table(sec: &IniSection) -> Result<toml::Table> {
    let mut t = toml::Table::new();

    t.insert("name".to_string(), Value::String(sec.name.clone()));

    let ty = sec.non_empty("type").unwrap_or("").to_ascii_lowercase();
    if !LEGACY_VISITOR_TYPES.contains(&ty.as_str()) {
        return Err(err(
            &sec.name,
            "type",
            &format!("不是合法的访客类型（stcp/xtcp/sudp）：{ty:?}"),
        ));
    }
    t.insert("type".to_string(), Value::String(ty));

    put_str(&mut t, sec, "server_name", "server_name");
    put_str(&mut t, sec, "server_user", "server_user");
    put_str(&mut t, sec, "sk", "secret_key");
    put_int(&mut t, sec, "bind_port", "bind_port")?;

    let bind_addr = sec.non_empty("bind_addr").unwrap_or("127.0.0.1");
    t.insert(
        "bind_addr".to_string(),
        Value::String(bind_addr.to_string()),
    );

    Ok(t)
}
