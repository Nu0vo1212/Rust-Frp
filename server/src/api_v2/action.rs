use super::*;

// ---------------------------------------------------------------------------
// 写接口
// ---------------------------------------------------------------------------

pub(crate) fn body_value(body: &str) -> Result<serde_json::Value, ApiError> {
    if body.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(body)
        .map_err(|e| ApiError::bad_request(format!("请求体不是合法 JSON：{e}")))
}

pub(crate) fn str_field(v: &serde_json::Value, k: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

pub(crate) fn action_ok(message: String) -> Response {
    data_response(serde_json::json!({ "message": message }))
}

/// 管理操作的人话错误 → 带错误码的 v2 错误。
///
/// `admin::*` 返回的是给面板直接显示的中文，这里只做**分类**：
/// "没有这个客户端"是 404（路径/资源问题），其余是下游没配合。
pub(crate) fn admin_error(message: String) -> ApiError {
    if message.contains("没有在线客户端") {
        ApiError::not_found(message)
    } else {
        ApiError::admin_failed(message)
    }
}

pub(crate) async fn add_proxy_response(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    body: &str,
) -> Result<Response, ApiError> {
    let v = body_value(body)?;
    let run_id = str_field(&v, "run_id");
    if run_id.is_empty() {
        return Err(
            ApiError::bad_request("缺少 run_id").with_details(serde_json::json!({
                "hint": "run_id 从 GET /api/v2/clients 拿；client_id 会重复，不能当主键"
            })),
        );
    }
    let proxy = v
        .get("proxy")
        .ok_or_else(|| ApiError::bad_request("缺少 proxy 配置对象"))?;
    let p: ProxyConfig = serde_json::from_value(proxy.clone())
        .map_err(|e| ApiError::bad_request(format!("proxy 配置解析失败：{e}")))?;
    admin::add_proxy(cfg, registry, &run_id, p)
        .await
        .map(action_ok)
        .map_err(admin_error)
}

pub(crate) async fn remove_proxy_response(
    registry: &Arc<Registry>,
    body: &str,
) -> Result<Response, ApiError> {
    let v = body_value(body)?;
    let run_id = str_field(&v, "run_id");
    if run_id.is_empty() {
        return Err(ApiError::bad_request("缺少 run_id"));
    }
    let name = str_field(&v, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("缺少 name"));
    }
    admin::remove_proxy(registry, &run_id, &name)
        .await
        .map(action_ok)
        .map_err(admin_error)
}

pub(crate) async fn kick_response(
    registry: &Arc<Registry>,
    body: &str,
) -> Result<Response, ApiError> {
    let v = body_value(body)?;
    let run_id = str_field(&v, "run_id");
    if run_id.is_empty() {
        return Err(ApiError::bad_request("缺少 run_id"));
    }
    admin::kick(registry, &run_id, &str_field(&v, "reason"))
        .await
        .map(action_ok)
        .map_err(admin_error)
}
