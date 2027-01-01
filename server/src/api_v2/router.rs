use super::*;

/// 只接受 GET 的路径。
pub(crate) const GET_PATHS: &[&str] = &[
    "",
    "/",
    "/version",
    "/status",
    "/clients",
    "/proxies",
    "/visitors",
    "/ports",
    "/audit",
];

/// 只接受 POST 的路径（写操作）。
pub(crate) const POST_PATHS: &[&str] = &["/proxies/add", "/proxies/remove", "/clients/kick"];

/// 尝试按 v2 处理一条请求。
///
/// 返回 `None` 表示"这不是 v2 的路径"，调用方应当继续走 v1 的老分支 ——
/// 这正是"v1 零行为变化"的实现方式：v2 拦不到的请求一个字节都不碰。
pub async fn route(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Option<Response> {
    let rest = path.strip_prefix(PREFIX)?;
    let q = parse_query(query);
    Some(
        match dispatch(registry, cfg, method, rest, &q, body).await {
            Ok(r) => r,
            // **走 `detailedErrorsToClient` 脱敏**。
            //
            // 原先这里直接回 `e.to_json()` —— 而 v2 的错误文案里含
            // **别的租户的代理名 / 客户端名 / 端口占用情况**
            // （如"域名 x 已被代理 alice.web 占用"）。
            //
            // 同一个错误在 `serve.rs` 的客户端路径上**套了** `cfg.error_to_client()`
            // （那里注释明确写着"详细错误里往往带着别人的代理名 / 端口占用"），
            // 而面板这条路径**没套** —— 又是"同一语义只加固了一半"。
            //
            // 只在 `detailed_errors_to_client = false` 时改变行为；
            //   默认（true，与官方一致）**逐字不变**。
            Err(e) => Response::json(e.status, e.to_json_redacted(cfg)),
        },
    )
}

pub(crate) async fn dispatch(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    method: &str,
    rest: &str,
    q: &Query,
    body: &str,
) -> Result<Response, ApiError> {
    let m = method.to_ascii_uppercase();
    let out = match (m.as_str(), rest) {
        ("GET", "" | "/") | ("GET", "/version") => Ok(version_response()),
        ("GET", "/status") => Ok(status_response(registry)),
        ("GET", "/clients") => clients_response(registry, q),
        ("GET", "/proxies") => proxies_response(registry, q),
        ("GET", "/visitors") => visitors_response(registry, q),
        ("GET", "/ports") => Ok(ports_response(registry)),
        ("GET", "/audit") => audit_response(registry, q),
        ("POST", "/proxies/add") => add_proxy_response(registry, cfg, body).await,
        ("POST", "/proxies/remove") => remove_proxy_response(registry, body).await,
        ("POST", "/clients/kick") => kick_response(registry, body).await,
        _ => {
            // 路径对但方法不对，要给 405 而不是 404 ——
            // 前者能让调用方立刻发现自己漏了 POST，后者会被误当成"接口写错了"
            if GET_PATHS.contains(&rest) || POST_PATHS.contains(&rest) {
                Err(ApiError::method_not_allowed(format!(
                    "{PREFIX}{rest} 不支持 {m}"
                )))
            } else {
                Err(ApiError::not_found(format!(
                    "API v2 里没有 {PREFIX}{rest}（可用：{}）",
                    GET_PATHS
                        .iter()
                        .chain(POST_PATHS.iter())
                        .filter(|p| !p.is_empty())
                        .map(|p| format!("{PREFIX}{p}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                )))
            }
        }
    };
    out
}
