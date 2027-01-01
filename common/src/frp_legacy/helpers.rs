use super::*;

// ---------------------------------------------------------------------------
// 取值助手
// ---------------------------------------------------------------------------

pub(crate) fn parse_bool(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" | "y" | "on" => Some(true),
        "0" | "f" | "false" | "no" | "n" | "off" => Some(false),
        _ => None,
    }
}

pub(crate) fn err(section: &str, key: &str, why: &str) -> Error {
    Error::Protocol(format!("ini 配置 [{section}] 的 {key} {why}"))
}

/// 字符串键：非空才写入。
pub(crate) fn put_str(out: &mut toml::Table, sec: &IniSection, ini_key: &str, native: &str) {
    if let Some(v) = sec.non_empty(ini_key) {
        out.insert(native.to_string(), Value::String(v.to_string()));
    }
}

/// 整数键：非空才写入，写不进去就报错（对齐 ini 的 `MapTo` 行为：
/// 类型不对是**错误**，不是静默忽略）。
pub(crate) fn put_int(
    out: &mut toml::Table,
    sec: &IniSection,
    ini_key: &str,
    native: &str,
) -> Result<()> {
    let Some(raw) = sec.non_empty(ini_key) else {
        return Ok(());
    };
    let n: i64 = raw
        .parse()
        .map_err(|_| err(&sec.name, ini_key, &format!("需要整数，实际是 {raw:?}")))?;
    out.insert(native.to_string(), Value::Integer(n));
    Ok(())
}

/// 布尔键：非空才写入。
pub(crate) fn put_bool(
    out: &mut toml::Table,
    sec: &IniSection,
    ini_key: &str,
    native: &str,
) -> Result<()> {
    let Some(raw) = sec.non_empty(ini_key) else {
        return Ok(());
    };
    let b =
        parse_bool(raw).ok_or_else(|| err(&sec.name, ini_key, &format!("不是布尔值：{raw:?}")))?;
    out.insert(native.to_string(), Value::Boolean(b));
    Ok(())
}

/// 取布尔键，缺省时用 `default` —— 给"frp 默认值与 NFrp 不同"的几项用。
pub(crate) fn bool_or(sec: &IniSection, ini_key: &str, default: bool) -> Result<bool> {
    match sec.non_empty(ini_key) {
        Some(raw) => {
            parse_bool(raw).ok_or_else(|| err(&sec.name, ini_key, &format!("不是布尔值：{raw:?}")))
        }
        None => Ok(default),
    }
}

/// 逗号分隔列表（对齐 ini.v1 把 `[]string` 按 `,` 切开的行为）。
pub(crate) fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// 取逗号分隔列表键。
pub(crate) fn put_list(out: &mut toml::Table, sec: &IniSection, ini_key: &str, native: &str) {
    if let Some(raw) = sec.non_empty(ini_key) {
        let items = split_list(raw);
        if !items.is_empty() {
            out.insert(
                native.to_string(),
                Value::Array(items.into_iter().map(Value::String).collect()),
            );
        }
    }
}

/// 取 `前缀_xxx` 形式的键，产出一张子表（`meta_*` / `plugin_*`）。
pub(crate) fn collect_prefixed(sec: &IniSection, prefix: &str) -> toml::Table {
    sec.with_prefix(prefix)
        .into_iter()
        .map(|(k, v)| (k, Value::String(v)))
        .collect()
}

/// IPv6 字面量必须带方括号（`::1` + `22` → `[::1]:22`）。
pub(crate) fn join_host_port(host: &str, port: i64) -> String {
    let h = host.trim();
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}
