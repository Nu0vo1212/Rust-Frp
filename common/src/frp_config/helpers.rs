use super::*;

// 基础操作
// ---------------------------------------------------------------------------

/// 在表里按 frp 的键名找出**实际存在的那个键**，匹配时折叠 ASCII 大小写。
///
/// 为什么必须折叠：官方 frp 读配置走的是 `toml → json → json.Unmarshal`，而 Go 的
/// `encoding/json` 匹配字段名用的是 `strings.EqualFold`（**大小写不敏感**）。所以官方
/// frps 对 `subDomainHost` / `subdomainHost` / `SubDomainHost` 一视同仁 ——
/// `frps_full_example.toml` 里写的正是 `subDomainHost`（大写 D）。
///
/// NFrp 早期只做精确匹配，于是**官方文档里的那种拼写被当成未知键静默丢掉**：
/// 真机对拍表现为客户端报「代理注册失败：客户端用了 subdomain，但服务端未配置
/// subdomain_host」（见 tmp/interop_subdomain.py）。这里对齐 Go 的行为。
///
/// 只折叠大小写，**不折叠下划线**：官方同样不把 `subdomain_host` 当成
/// `subDomainHost`（Go 的 EqualFold 不忽略 `_`）。snake_case 是 NFrp 自己额外
/// 容忍的写法，由 serde 的原生字段直接接住。
pub(super) fn find_key_ci(t: &toml::Table, name: &str) -> Option<String> {
    // 精确匹配优先，保证"NFrp 原生写法优先"的语义稳定、不引入歧义
    if t.contains_key(name) {
        return Some(name.to_string());
    }
    t.keys()
        .find(|k| k.as_str().eq_ignore_ascii_case(name))
        .cloned()
}

/// 把 `from` 的值搬到 `to`。
///
/// 目标已存在时**保留目标值**（NFrp 原生写法优先），并丢弃来源键 ——
/// 否则两套写法同时出现会让 serde 撞上 "duplicate field"。
pub(super) fn rename(t: &mut toml::Table, from: &str, to: &str) {
    // 即使 `from == to` 也要继续：官方 Go 的 JSON/TOML 解析对键名大小写
    // 不敏感，`PprofEnable` 与 `pprofEnable` 等价。早退会让这种写法被
    // serde 静默忽略（字段还在，值却是默认值）。
    let Some(actual) = find_key_ci(t, from) else {
        return;
    };
    // 实际键名已经就是目标（只是大小写不同），不用搬
    if actual == to {
        return;
    }
    if t.contains_key(to) {
        t.remove(&actual);
        return;
    }
    if let Some(v) = t.remove(&actual) {
        t.insert(to.to_string(), v);
    }
}

/// 批量搬家。
pub(super) fn rename_all(t: &mut toml::Table, pairs: Renames) {
    for (from, to) in pairs {
        rename(t, from, to);
    }
}

/// 沿 `path` 逐段下钻取一张子表。
///
/// 路径段同样按 [`find_key_ci`] 折叠大小写：官方 `[transport.tls]` 写
/// `[Transport.TLS]` 也能被 Go 认下来。
pub(super) fn sub_table_at<'a>(t: &'a toml::Table, path: &[&str]) -> Option<&'a toml::Table> {
    let first = find_key_ci(t, path.first()?)?;
    let mut node = t.get(&first)?;
    for seg in &path[1..] {
        let sub = node.as_table()?;
        let key = find_key_ci(sub, seg)?;
        node = sub.get(&key)?;
    }
    node.as_table()
}

/// 沿 `path` 找到一张子表，把其中 `pairs` 列出的键搬到 `t` 上（不覆盖已有键）。
///
/// 用于 `[proxies.transport]` / `[proxies.healthCheck]` 这类"frp 分子表、
/// NFrp 平铺字段"的差异。任一路径段不存在或不是表则什么都不做。
pub(super) fn hoist(t: &mut toml::Table, path: &[&str], pairs: Renames) {
    // 先把值 clone 出来，块结束后对 t 的可变借用才不会被读取时的借用挡住
    let picked: Vec<(&'static str, Value)> = match sub_table_at(t, path) {
        Some(sub) => pairs
            .iter()
            .filter_map(|(from, to)| {
                let k = find_key_ci(sub, from)?;
                sub.get(&k).map(|v| (*to, v.clone()))
            })
            .collect(),
        None => return,
    };
    for (to, v) in picked {
        if !t.contains_key(to) {
            t.insert(to.to_string(), v);
        }
    }
}

/// 与 [`hoist`] 同款，但搬运的布尔值要**取反** —— 用于 `disableCustomTLSFirstByte`
/// 这种"frp 说禁用、NFrp 说启用"的反义键。
pub(super) fn hoist_inverted_bool(t: &mut toml::Table, path: &[&str], from: &str, to: &str) {
    let v = sub_table_at(t, path)
        .and_then(|sub| find_key_ci(sub, from).and_then(|k| sub.get(&k)))
        .and_then(|v| v.as_bool());
    if let Some(b) = v {
        if !t.contains_key(to) {
            t.insert(to.to_string(), Value::Boolean(!b));
        }
    }
}

/// 遍历根表下某个数组表（`[[proxies]]` / `[[visitors]]`）里的每条记录。
pub(super) fn for_each_record(root: &mut toml::Value, key: &str, f: impl Fn(&mut toml::Table)) {
    let Some(t) = root.as_table() else {
        return;
    };
    let Some(actual) = find_key_ci(t, key) else {
        return;
    };
    let Some(Value::Array(items)) = root.get_mut(&actual) else {
        return;
    };
    for item in items.iter_mut() {
        if let Value::Table(t) = item {
            f(t);
        }
    }
}

/// 把整数或数字字符串统一成端口号的十进制写法。
pub(super) fn port_text(v: &Value) -> Option<String> {
    if let Some(i) = v.as_integer() {
        return Some(i.to_string());
    }
    v.as_str().map(|s| s.trim().to_string())
}

/// IPv6 字面量必须带方括号，否则 `::1` + `22` 拼出来的 `::1:22` 没法解析。
pub(super) fn bracket_if_v6(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

/// `localIP` + `localPort` 两段式 → NFrp 的 `local_addr = "ip:port"` 合并式。
///
/// 只补不覆盖：`local_addr` 已经写了就原样保留（顺手清掉那两个 frp 键，免得留冗余）。
pub(super) fn merge_local_addr(p: &mut toml::Table) {
    if p.contains_key("local_addr") {
        p.remove("local_ip");
        p.remove("local_port");
        return;
    }
    let ip = p.remove("local_ip");
    let port = p.remove("local_port");

    let addr = match (ip, port) {
        (Some(ip_v), Some(port_v)) => {
            let host = ip_v.as_str().unwrap_or("").trim().to_string();
            match port_text(&port_v) {
                Some(pt) if host.is_empty() => format!("127.0.0.1:{}", pt),
                Some(pt) => format!("{}:{}", bracket_if_v6(&host), pt),
                None if !host.is_empty() => host,
                None => return,
            }
        }
        // 只给 localIP：原样留着当地址，让下游解析给出明确的错误
        (Some(ip_v), None) => match ip_v.as_str() {
            Some(s) if !s.trim().is_empty() => s.trim().to_string(),
            _ => return,
        },
        // frp 的 localIP/localPort 都带默认值，可以全省略 —— 那种写法只在插件
        // 代理上成立（插件本身就是本地服务）。按 frp 的默认值补齐，免得用户从
        // frp 搬过来的插件配置直接死在 "missing field local_addr" 上。
        (None, None) => {
            if p.contains_key("plugin") {
                "127.0.0.1:0".to_string()
            } else {
                return;
            }
        }
        (None, Some(port_v)) => match port_text(&port_v) {
            Some(pt) => format!("127.0.0.1:{}", pt),
            None => return,
        },
    };

    p.insert("local_addr".to_string(), Value::String(addr));
}

// ---------------------------------------------------------------------------
