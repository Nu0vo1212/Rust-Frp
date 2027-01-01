//! 内置可观测面板：`/metrics`（Prometheus）、`/api/status`（JSON）、`/`（HTML 面板）。
//!
//! 之前这个项目**完全黑盒**：想知道有几个客户端在线、转发有没有成功、
//! 流量走了多少，只能靠看日志猜。这里把进程内的原子指标直接暴露出来，
//! 不引入 Prometheus client crate —— 指标只有十几个时序，手写导出器更省体积。

use super::*;
pub(crate) fn status_json(registry: &Registry, snap: &Snapshot) -> String {
    // （P0）：不能用 `format!` + `{:?}` 拼 JSON。
    //
    // Rust 的 `Debug` 对控制字符输出 **`\u{1}`**（Rust 语法），
    // 而 JSON 只接受 **`\u0001`**（4 位十六进制）。
    //
    // 实测（本机复现，commit c7214ab）：只要一个已注册客户端把
    // `client_id` 里塞一个 `\u{1}`，`/api/status` 就变成非法 JSON
    // （Python / PowerShell 两个独立解析器都报错），面板 `JSON.parse` 直接白屏。
    // 等于“让管理员看不见我”。
    //
    // 这里交给 serde_json，转义规则不再由我们自己担。
    let clients: Vec<serde_json::Value> = registry
        .clients()
        .iter()
        .map(|c| {
            serde_json::json!({
                // run_id 必须带上：面板的"新增代理 / 踢出"是拿它当主键的。
                // client_id 会重复（同一个 client_id 重连多次），不能当主键用。
                "run_id": c.run_id,
                "client_id": c.client_id,
                "user": c.user,
                "proxies": c.proxies,
                "backlog": c.backlog,
                "idle_work_conns": c.idle_work_conns,
                "managed": c.managed,
            })
        })
        .collect();

    let visitors: Vec<serde_json::Value> = registry
        .visitors
        .list()
        .iter()
        .map(|v| {
            serde_json::json!({
                "proxy_name": v.proxy_name,
                "type": v.proxy_type,
                "provider_user": v.provider_user,
                "allow_users": v.allow_users,
            })
        })
        .collect();

    let ports: Vec<u16> = registry.reserved_ports();

    serde_json::json!({
        // `status` 段原本就走 `encode_json`（数字字段，本来就安全）；
        // 这里把它作为**已序列化的 JSON 片段**嵌入，保持输出结构完全不变。
        "status": serde_json::from_str::<serde_json::Value>(&encode_json(snap))
            .unwrap_or(serde_json::Value::Null),
        "clients": clients,
        "visitors": visitors,
        "ports": ports,
        "p2p_enabled": registry.p2p().is_some(),
        "limits": {
            "max_clients": registry.limits().max_clients,
            "max_total_conns": registry.limits().max_total_conns,
            "max_conns_per_client": registry.limits().max_conns_per_client,
        }
    })
    .to_string()
}

/// 面板页面：纯静态 HTML + 一点 JS 轮询 `/api/status`。
/// 从 `assets_dir` 里取一个静态文件；返回 `(内容, MIME)`。
///
/// `rel` 是请求路径（可能带前导 `/`）。返回 `None` 表示"没有这个文件"，
/// 由调用方回退到内嵌面板 / 404。
///
/// # 安全：三道防线
///
/// 1. `assets_dir` 为空 ⇒ 直接返回 `None`（默认行为，一个字节都不多读）；
/// 2. 把 `rel` 里的 `..` / 绝对路径段挡掉 —— 光靠 `canonicalize` 不够，
///    Windows 上 `..\\` 与 `..%5c` 都可能是穿越向量；
/// 3. `canonicalize` 之后**再确认结果仍在 assets_dir 之内** ——
///    这一步才真正挡住符号链接把根指到目录外。
pub(crate) fn load_asset(assets_dir: &str, rel: &str) -> Option<(Vec<u8>, &'static str)> {
    if assets_dir.trim().is_empty() {
        return None;
    }

    // 只保留正常的路径段；任何 `..` 或盘符直接拒
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return None;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return None;
    }

    let root = std::path::Path::new(assets_dir);
    let mut full = root.to_path_buf();
    for p in &parts {
        full.push(p);
    }

    // ② 解析真实路径，并确认没有跑出根目录
    let canon_root = root.canonicalize().ok()?;
    let canon_full = full.canonicalize().ok()?;
    if !canon_full.starts_with(&canon_root) {
        tracing::warn!(
            assets_dir,
            requested = rel,
            "静态资源路径越出 assets_dir，已拒绝"
        );
        return None;
    }
    if !canon_full.is_file() {
        return None;
    }

    let body = std::fs::read(&canon_full).ok()?;
    Some((body, mime_of(&canon_full)))
}

/// 按扩展名给 MIME。认不出来的按二进制流 —— 宁可让浏览器下载，
/// 也不要把未知内容当 HTML 渲染（那是 XSS 面）。
pub(crate) fn mime_of(p: &std::path::Path) -> &'static str {
    match p
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("txt") | Some("map") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
