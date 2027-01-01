use super::*;

// ---------------------------------------------------------------------------
// 入口：INI 文本 → 原生值树
// ---------------------------------------------------------------------------

/// 一份 legacy INI 客户端配置 → NFrp 原生键名的 [`toml::Value`]。
///
/// 对应 `legacy.ParseClientConfig` → `Convert_*_To_v1` 的整条链路。
pub fn legacy_client_to_value(text: &str) -> Result<Value> {
    let ini = parse_ini(text)
        .ok_or_else(|| Error::Protocol("不是合法的 ini 配置（存在无法解析的行）".to_string()))?;
    let common = ini
        .section("common")
        .ok_or_else(|| Error::Protocol("配置里找不到 [common] 段".to_string()))?;

    let mut root = toml::Table::new();
    common_section_to_table(common, &mut root)?;

    let sections = expand_range_sections(&ini)?;

    let mut proxies: Vec<Value> = Vec::new();
    let mut visitors: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for sec in &sections {
        // `DEFAULT`（段前裸键）与 `common` 不是代理；`range:` 已被展开
        //
        // 段名从本版起统一小写，所以这里必须用小写的
        //   `"default"` —— 否则段前的裸键会被**当成一个代理**去加载。
        if sec.name == "common" || sec.name == "default" || sec.name.starts_with("range:") {
            continue;
        }

        // 对齐官方 `validateNoDuplicateNames`：同名代理会被静默覆盖、
        // 永远不启动，所以宁可报错。
        if !seen.insert(sec.name.clone()) {
            return Err(Error::Protocol(format!(
                "代理名 [{}] 重复（原版 frp 会拒绝这种配置）",
                sec.name
            )));
        }

        // `role` 缺省是 server（= 代理）
        match sec.non_empty("role").unwrap_or("server") {
            "server" => proxies.push(Value::Table(proxy_section_to_table(sec)?)),
            "visitor" => visitors.push(Value::Table(visitor_section_to_table(sec)?)),
            other => {
                return Err(Error::Protocol(format!(
                    "[{}] 的 role 只能是 server 或 visitor，实际是 {other:?}",
                    sec.name
                )))
            }
        }
    }

    if !proxies.is_empty() {
        root.insert("proxies".to_string(), Value::Array(proxies));
    }
    if !visitors.is_empty() {
        root.insert("visitors".to_string(), Value::Array(visitors));
    }

    Ok(Value::Table(root))
}

/// 一份 legacy INI 服务端配置 → NFrp 原生键名的 [`toml::Value`]。
///
/// 对应 `legacy.ServerCommonConf` + `Convert_ServerCommonConf_To_v1`。
/// 同样只搬 NFrp 有对应字段的部分。
pub fn legacy_server_to_value(text: &str) -> Result<Value> {
    let ini = parse_ini(text)
        .ok_or_else(|| Error::Protocol("不是合法的 ini 配置（存在无法解析的行）".to_string()))?;
    let common = ini
        .section("common")
        .ok_or_else(|| Error::Protocol("配置里找不到 [common] 段".to_string()))?;

    let mut root = toml::Table::new();
    let out = &mut root;

    put_str(out, common, "bind_addr", "bind_addr");
    // 数据面监听地址（官方 `conversion.go:111`：
    // `out.ProxyBindAddr = conf.ProxyBindAddr`）。
    put_str(out, common, "proxy_bind_addr", "proxy_bind_addr");
    put_int(out, common, "bind_port", "bind_port")?;
    put_str(out, common, "token", "token");
    put_str(out, common, "log_level", "log_level");
    put_int(out, common, "vhost_http_port", "vhost_http_port")?;
    put_int(out, common, "vhost_https_port", "vhost_https_port")?;
    put_str(out, common, "subdomain_host", "subdomain_host");
    put_bool(out, common, "tcp_mux", "tcp_mux")?;
    put_int(out, common, "heartbeat_timeout", "heartbeat_timeout")?;
    // 等用户连接配工作连接的超时 + 单客户端空闲池上限（
    // 官方 `conversion.go:140/147`）。
    put_int(out, common, "user_conn_timeout", "user_conn_timeout")?;
    put_int(out, common, "max_pool_count", "max_pool_count")?;
    // yamux 保活间隔 + 主端口 TCP keepalive（
    // 官方 `conversion.go:145/146`）。
    put_int(
        out,
        common,
        "tcp_mux_keepalive_interval",
        "tcp_mux_keepalive_interval",
    )?;
    put_int(out, common, "tcp_keepalive", "tcp_keepalive")?;
    // frp 的 `tls_only`（强制客户端走 TLS）对应 NFrp 的 `tls_force`
    put_bool(out, common, "tls_only", "tls_force")?;

    // ---- 虚拟主机 ----
    put_int(out, common, "vhost_http_timeout", "vhost_http_timeout")?;
    put_str(out, common, "custom_404_page", "custom_404_page");
    // tcpmux： INI 里的键是 `tcpmux_httpconnect_port`（`http` 与 `connect`
    // 之间**没有**下划线），照 TOML 的 `tcpmux_http_connect_port` 去查会一个都
    // 匹配不到 —— 于是老 frps.ini 的 tcpmux 端口被静默丢掉，tcpmux 代理全部注册失败。
    put_int(
        out,
        common,
        "tcpmux_httpconnect_port",
        "tcpmux_http_connect_port",
    )?;
    put_bool(out, common, "tcpmux_passthrough", "tcpmux_passthrough")?;

    // ---- 端口管控（安全相关）----
    //
    // 官方这里写的是 `out.AllowPorts, _ = types.NewPortsRangeSliceFromString(...)`
    //   —— 解析错误被**吞掉**，AllowPorts 变成空集合，语义正好是"所有端口都允许"。
    //   一份把 `allow_ports = 22,3306` 写错一个字符的 frps.ini，在官方那边会
    //   **静默放开全部端口**。这里反过来：解析失败直接报错，绝不降级成"不限制"。
    if let Some(s) = common.non_empty("allow_ports") {
        let rs = crate::config::parse_port_ranges(s)
            .map_err(|e| Error::Protocol(format!("[common] allow_ports 解析失败：{e}")))?;
        let arr: Vec<Value> = rs
            .iter()
            .map(|r| {
                let mut t = toml::Table::new();
                if r.start == r.end {
                    t.insert("single".to_string(), Value::Integer(r.start as i64));
                } else {
                    t.insert("start".to_string(), Value::Integer(r.start as i64));
                    t.insert("end".to_string(), Value::Integer(r.end as i64));
                }
                Value::Table(t)
            })
            .collect();
        out.insert("allow_ports".to_string(), Value::Array(arr));
    }
    put_int(out, common, "max_ports_per_client", "max_ports_per_client")?;
    put_bool(
        out,
        common,
        "detailed_errors_to_client",
        "detailed_errors_to_client",
    )?;

    // ---- 日志 ----
    // 同客户端：官方 `out.Log.To = conf.LogFile`，不看 `log_way`。
    put_str(out, common, "log_file", "log_to");
    put_int(out, common, "log_max_days", "max_days")?;
    // `disable_log_color` → `log.disablePrintColor`（`conversion.go:135`）。
    put_bool(out, common, "disable_log_color", "disable_print_color")?;

    // 内置面板：frp 叫 dashboard_*，NFrp 也叫 dashboard_*
    put_int(out, common, "dashboard_port", "dashboard_port")?;
    put_str(out, common, "dashboard_user", "dashboard_user");
    put_str(out, common, "dashboard_pwd", "dashboard_pwd");

    // 传输协议：INI 里没有 `protocol`，但老配置有 `kcp_bind_port` / `quic_bind_port`
    // 这类"用端口开协议"的写法。NFrp 只实现了 tcp/quic，这里只在
    // 明确开了 quic 端口时映射，其余保持默认。
    if common
        .non_empty("quic_bind_port")
        .and_then(|s| s.parse::<u16>().ok())
        .is_some_and(|p| p != 0)
    {
        out.insert(
            "transport_protocol".to_string(),
            Value::String("quic".to_string()),
        );
    }

    Ok(Value::Table(root))
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------
