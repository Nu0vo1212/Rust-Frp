use super::*;

// ---------------------------------------------------------------------------
// 读接口
// ---------------------------------------------------------------------------

pub(crate) fn data_response(v: serde_json::Value) -> Response {
    Response::json(
        200,
        serde_json::json!({ "api": API_VERSION, "data": v }).to_string(),
    )
}

pub(crate) fn list_response(items: serde_json::Value, page: Page, total: usize) -> Response {
    Response::json(
        200,
        serde_json::json!({
            "api": API_VERSION,
            "data": items,
            "pagination": {
                "page": page.page,
                "page_size": page.size,
                "total": total,
                "total_pages": page.total_pages(total),
            }
        })
        .to_string(),
    )
}

pub(crate) fn version_response() -> Response {
    data_response(serde_json::json!({
        "api": API_VERSION,
        "server": env!("CARGO_PKG_VERSION"),
        // 本进程能说哪几代 frp 线协议。客户端据此决定要不要降级。
        "wire_protocols": ["v1", "v2"],
        "frp_wire_version": nfrp_common::frp::FRP_WIRE_VERSION,
    }))
}

pub(crate) fn status_response(registry: &Registry) -> Response {
    let snap = registry.observ.snapshot();
    let clients = registry.clients();
    let proxy_count: usize = clients.iter().map(|c| c.proxies.len()).sum();
    let limits = registry.limits();
    // 指标是手写导出的（`encode_json`），这里转成 Value 嵌进 data 里，
    // 免得同一份指标写两遍序列化逻辑。
    let metrics = serde_json::from_str::<serde_json::Value>(&encode_json(&snap))
        .unwrap_or(serde_json::Value::Null);
    data_response(serde_json::json!({
        "metrics": metrics,
        "counts": {
            "clients": clients.len(),
            "clients_online": snap.clients_active,
            "proxies": proxy_count,
            "visitors": registry.visitors.list().len(),
            "reserved_ports": registry.reserved_ports().len(),
        },
        "limits": {
            "max_clients": limits.max_clients,
            "max_total_conns": limits.max_total_conns,
            "max_conns_per_client": limits.max_conns_per_client,
        },
        "features": {
            "p2p": registry.p2p().is_some(),
            "vnet": registry.vnet_enabled(),
            "vhost": registry.vhosts().is_some(),
            "audit": registry.audit().is_enabled(),
        },
        "audit": {
            "enabled": registry.audit().is_enabled(),
            "buffered": registry.audit().len(),
            "total": registry.audit().total(),
        },
    }))
}

pub(crate) fn clients_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 不带过滤条件即全平台枚举 ⇒ 必须显式 ?all=1
    require_explicit_enumeration(q, "/api/v2/clients", &["user", "q"])?;
    let page = Page::from_query(q)?;
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut all: Vec<serde_json::Value> = registry
        .clients()
        .into_iter()
        .filter(|c| user.is_empty() || c.user == user)
        .filter(|c| {
            needle.is_empty()
                || c.client_id.to_ascii_lowercase().contains(&needle)
                || c.run_id.to_ascii_lowercase().contains(&needle)
                || c.user.to_ascii_lowercase().contains(&needle)
        })
        .map(|c| {
            serde_json::json!({
                "run_id": c.run_id,
                "client_id": c.client_id,
                "user": c.user,
                "proxies": c.proxies.len(),
                "proxy_names": c.proxies,
                "backlog": c.backlog,
                "idle_work_conns": c.idle_work_conns,
                "managed": c.managed,
            })
        })
        .collect();

    // **必须排序**：注册表是 HashMap，迭代顺序每次都不一样。
    // 不排序的话第 1 页和第 2 页会随机重叠/漏掉条目 —— 分页会变成"看起来能翻"。
    all.sort_by(|a, b| a["run_id"].as_str().cmp(&b["run_id"].as_str()));

    let total = all.len();
    let page_items: Vec<serde_json::Value> = all
        .into_iter()
        .skip(page.offset())
        .take(page.size)
        .collect();
    Ok(list_response(
        serde_json::Value::Array(page_items),
        page,
        total,
    ))
}

/// **枚举门槛**：不带任何过滤条件时，必须显式写 `?all=1`
///
/// # 问题
///
/// `/clients`、`/proxies`、`/visitors`、`/audit` 原先在**不传 `user` 时返回全平台数据**：
///
/// ```text
/// .filter(|c| user.is_empty() || c.user == user)   // user 为空 ⇒ 全部放行
/// ```
///
/// 而 `run_id` / 代理名正是写接口（`POST /clients/kick`、`/proxies/remove`）
/// 的**主键** ⇒ **读接口直接喂出了写接口所需的全部标识**。
///
/// # 影响（诚实定位）
///
/// * 写接口仍受 `allow_manage`（RBAC）拦截 ⇒ **配了 `[[roles]]` 的部署下不构成越权**；
/// * 但**默认配置（无 roles）**下 `role_for` 对任何用户返回 `unrestricted`
///   ⇒ **面板凭据即等于全平台管理权**。
///
/// 另需明确：`api_v2` 挂在面板之下，**需要面板 Basic 凭据** ——
/// 它不是一个未认证接口。所以这不是"匿名可达"，而是
/// "面板凭据的权限边界比使用者以为的更宽"。
///
/// # 修法与其局限（如实说明）
///
/// 要求显式 `?all=1`：**不能阻止**持有面板凭据的人枚举，
/// 但能让"全量导出"成为一个**有意识的选择**而不是默认行为，
/// 也让审计日志 / 反向代理日志里能看出这是一次全量查询。
///
/// 根本解法是给面板引入**只读角色**（面板凭据 → 受限 scope），
///   那是一次接口与配置的扩展，不在本轮范围（已记进 SECURITY-FIXES-ROUND5.md）。
///
/// `/status` 与 `/version` **不适用**本门槛：它们只回聚合计数、
/// 不含任何租户标识。
pub(crate) fn require_explicit_enumeration(
    q: &Query,
    what: &str,
    filter_keys: &[&str],
) -> Result<(), ApiError> {
    // 审计 21：只认该端点**真正会生效**的过滤键 —— 否则传一个被忽略的键
    // （例如给 /audit 传 `?q=`）就能绕过闸门导出全量数据。
    let has_filter = filter_keys
        .iter()
        .any(|k| q.get(*k).is_some_and(|v| !v.trim().is_empty()));
    if has_filter {
        return Ok(());
    }
    // `all=1` / `all=true` / `all=yes` 都认（大小写不敏感）
    let all = q
        .get("all")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "1" || v == "true" || v == "yes"
        })
        .unwrap_or(false);
    if all {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "{what} 的全量枚举需要显式确认：请加过滤条件（?user= / ?client= / ?q=），\
         或显式写 ?all=1 表明你要导出全平台数据。\n\
         注意：面板凭据在全平台范围内有效，默认配置下没有租户隔离。"
    )))
}

pub(crate) fn proxies_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 全量枚举要显式确认
    require_explicit_enumeration(q, "/api/v2/proxies", &["user", "client", "q"])?;
    let page = Page::from_query(q)?;
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let client = q.get("client").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // 代理名在注册表里是**线上全名**（带 `{user}.` 前缀），因为
    // 那正是服务端内部表的键。这里原样给出，需要配置里那个原始名的话
    // 由调用方自己剥前缀（`util::strip_user_prefix`）。
    let mut all: Vec<serde_json::Value> = Vec::new();
    for c in registry.clients() {
        if !user.is_empty() && c.user != user {
            continue;
        }
        if !client.is_empty() && c.run_id != client && c.client_id != client {
            continue;
        }
        for name in c.proxies {
            if !needle.is_empty() && !name.to_ascii_lowercase().contains(&needle) {
                continue;
            }
            all.push(serde_json::json!({
                "name": name,
                "user": c.user,
                "client_id": c.client_id,
                "run_id": c.run_id,
            }));
        }
    }
    all.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    let total = all.len();
    let page_items: Vec<serde_json::Value> = all
        .into_iter()
        .skip(page.offset())
        .take(page.size)
        .collect();
    Ok(list_response(
        serde_json::Value::Array(page_items),
        page,
        total,
    ))
}

pub(crate) fn visitors_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 全量枚举要显式确认
    require_explicit_enumeration(q, "/api/v2/visitors", &["q"])?;
    let page = Page::from_query(q)?;
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut all: Vec<serde_json::Value> = registry
        .visitors
        .list()
        .into_iter()
        .filter(|v| needle.is_empty() || v.proxy_name.to_ascii_lowercase().contains(&needle))
        .map(|v| {
            serde_json::json!({
                "proxy_name": v.proxy_name,
                "type": v.proxy_type,
                "provider_user": v.provider_user,
                "client_id": v.client_id,
                "allow_users": v.allow_users,
            })
        })
        .collect();
    all.sort_by(|a, b| a["proxy_name"].as_str().cmp(&b["proxy_name"].as_str()));

    let total = all.len();
    let page_items: Vec<serde_json::Value> = all
        .into_iter()
        .skip(page.offset())
        .take(page.size)
        .collect();
    Ok(list_response(
        serde_json::Value::Array(page_items),
        page,
        total,
    ))
}

pub(crate) fn ports_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 审计 22：`backends` 里是线上全名（带 `{user}.` 前缀）⇒ 会泄漏租户代理名；
    // 此前 `/ports` 被当成"只含聚合计数"而豁免了枚举闸。现在同样要显式确认，
    // 并支持 `?user=` 只看某个租户的端口（其它租户的端口整条隐藏）。
    require_explicit_enumeration(q, "/api/v2/ports", &["user"])?;
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let prefix = if user.is_empty() {
        String::new()
    } else {
        format!("{user}.")
    };
    let ports: Vec<serde_json::Value> = registry
        .reserved_ports()
        .into_iter()
        .filter_map(|p| {
            // 同 group 的几个代理会共享一个端口，`backends` 就是它们 ——
            // 面板上"这个端口后面挂着谁"全靠它。
            let backends: Vec<serde_json::Value> = registry
                .backend_loads(p)
                .into_iter()
                .filter(|(name, _)| prefix.is_empty() || name.starts_with(&prefix))
                .map(
                    |(client_id, load)| serde_json::json!({ "client_id": client_id, "load": load }),
                )
                .collect();
            if !prefix.is_empty() && backends.is_empty() {
                return None;
            }
            Some(serde_json::json!({ "port": p, "backends": backends }))
        })
        .collect();
    Ok(data_response(serde_json::Value::Array(ports)))
}

pub(crate) fn audit_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 审计日志含全部租户的 run_id / user / IP ⇒ 全量枚举要显式确认
    require_explicit_enumeration(q, "/api/v2/audit", &["user", "kind", "ok"])?;
    let page = Page::from_query(q)?;
    let ok = match q.get("ok") {
        Some(v) if !v.trim().is_empty() => Some(parse_bool(v.trim()).ok_or_else(|| {
            ApiError::bad_request(format!("ok 只能是 true/false/1/0，收到 {v:?}"))
        })?),
        _ => None,
    };
    let filter = AuditFilter {
        kind: q.get("kind").filter(|s| !s.is_empty()).cloned(),
        user: q.get("user").filter(|s| !s.is_empty()).cloned(),
        ok,
        offset: page.offset(),
        limit: page.size,
    };
    let (total, events) = registry.audit().query(&filter);
    // 审计默认是关的。这时 `total` 为 0，前端只会看到空列表 ——
    // 一句"没配 audit"比一片空白有用得多，所以额外带上开关状态。
    let body = serde_json::to_value(&events).unwrap_or(serde_json::Value::Null);
    let mut resp = list_response(body, page, total);
    if !registry.audit().is_enabled() {
        resp.body = serde_json::json!({
            "api": API_VERSION,
            "data": serde_json::Value::Array(vec![]),
            "pagination": {
                "page": page.page,
                "page_size": page.size,
                "total": 0,
                "total_pages": 1,
            },
            "notice": "服务端未启用审计日志（在 [audit] 里配 path）",
        })
        .to_string();
    }
    Ok(resp)
}

pub(crate) fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}
