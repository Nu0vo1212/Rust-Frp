//! 内置可观测面板：`/metrics`（Prometheus）、`/api/status`（JSON）、`/`（HTML 面板）。

use super::html::html_page;
use super::static_file::{load_asset, status_json};
use super::*;

pub(crate) async fn handle<S>(
    mut stream: S,
    peer: SocketAddr,
    registry: Arc<Registry>,
    auth: DashboardAuth,
    cfg: Arc<ServerConfig>,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 读到"请求头结束"为止，如果带了 `Content-Length`，还要把**请求体读全**。
    //
    // 只按 `\r\n\r\n` 收尾是不够的，会踩两个坑：
    // * 请求体被拆到第二个 TCP 段里 → 我们提前收手，body 被截断，
    //   JSON 解析失败；
    // * 更隐蔽的：客户端发来了数据而我们没读完就关 socket，
    //   内核会回 RST 而不是 FIN —— Windows 上表现为客户端拿到
    //   `ConnectionResetError`，连已经写出去的响应都一起丢了。
    //   鉴权失败的 POST 就正好卡在这条上：面板明明回了 401，客户端却看不到。
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    // 读头阶段加**整体超时**。
    //
    // 原先这个循环没有任何时限 —— 128 个连接各发一个字节就能长期占满
    // 面板的并发闸门（`MAX_DASHBOARD_CONNS`），构成 slowloris。
    // 面板与业务跑在**同一个进程**里，被占满会连带拖累业务。
    //
    // 取 10s 与 vhost 路径同一量级；正常面板请求是毫秒级，无可感知影响。
    let read_head = async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            let head_done = buf.windows(4).any(|w| w == b"\r\n\r\n");
            if !head_done {
                if buf.len() > MAX_LINE * 4 {
                    break;
                }
                continue;
            }
            // 头齐了：按 Content-Length 补齐请求体（没有该字段就当作没有体）
            let want = content_length_of(&String::from_utf8_lossy(&buf));
            let have = buf_body_len(&buf);
            if have >= want || buf.len() > MAX_LINE * 4 {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    match tokio::time::timeout(HEAD_READ_TIMEOUT, read_head).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            debug!(%peer, "面板读头超时（{:?}），断开", HEAD_READ_TIMEOUT);
            return Ok(());
        }
    }
    let req = String::from_utf8_lossy(&buf).to_string();
    let (method, path) = parse_request_line(&req);
    let given = basic_auth_of(&req);
    let body = body_of(&req);
    let query = query_of(&req);

    // `HEAD` 只回响应头，不回 body。
    // 见 [`send`] 的 `head_only` 参数说明。
    let head_only = method == "HEAD";

    // 安全相关头必须唯一。出现两个以上 Authorization
    // 直接当畸形请求拒掉，而不是“取第一个”——否则与前置代理 / WAF 的
    // 取值口径一旦相反，就是鉴权差异（请求走私类问题的典型前提）。
    if unique_header(&req, "authorization").is_err() {
        send(
            &mut stream,
            400,
            "text/plain; charset=utf-8",
            b"Duplicate Authorization header\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // 健康探针必须在鉴权**之前**处理。
    //
    // k8s 的 liveness/readiness、docker 的 HEALTHCHECK、各类 LB 的健康检查
    // 都不方便带 Basic Auth，而放行它泄露的信息量为零（只回一个 "ok"）。
    // 早先它排在鉴权后面，于是探针永远拿到 401 —— 容器会被反复重启。
    // 注意：`/metrics` 不在此列，它含业务信息，Prometheus 可以配 basic_auth 抓。
    if path == HEALTHZ_PATH {
        if method != "GET" && method != "HEAD" {
            send(
                &mut stream,
                405,
                "text/plain; charset=utf-8",
                b"Method Not Allowed\n",
                SEC_HEADERS,
                head_only,
            )
            .await?;
            return Ok(());
        }
        send(
            &mut stream,
            200,
            "text/plain; charset=utf-8",
            b"ok\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        debug!(%peer, "健康检查");
        return Ok(());
    }

    // Basic Auth：只在配置了**完整**凭据时才校验。
    //
    // 必须比对完整的 `user:password` —— 只比用户名等于把面板敞开，
    // 这里用定长比较，避免通过响应耗时逐字节猜密码。
    //
    // **用户名非空但密码为空
    //   一律按"没有凭据"处理**（`expected` 视为 None）⇒ 走下面的拒绝分支。
    //
    //   为什么不能去比 `"admin:"`：那等于"知道用户名就能进"，
    //   攻击者随手构造一个 `Authorization: Basic YWRtaW46` 就通过了。
    // 这正是 H1 攻击链的第 ⑤⑥ 步。
    //
    //   注意这条是**纵深防御**：真正的闸门在启动校验与热重载闸门
    //   （它们已经用 `has_dashboard_creds()` 拦住了这种配置）。
    //   但鉴权点是"最后一米"，这里也必须自己站得住 ——
    //   不能假设上游永远拦住了（`serve_with` 可被别的宿主直接调用）。
    let expected = auth
        .read()
        .ok()
        .and_then(|g| g.clone())
        .filter(|(u, p)| nfrp_common::config::has_dashboard_creds(u, p));
    if let Some((user, pwd)) = expected {
        let expect_cred = format!("{}:{}", user, pwd);
        match &given {
            Some(g) if constant_time_eq(g, &expect_cred) => {}
            _ => {
                // 认证失败加一个小延迟，压低暴力破解速率。
                //
                // 定长比较挡住了"按耗时逐字节猜"，但挡不住"猜得快"——
                // 面板走 TCP，本地/内网链路上每秒能试几千次。加 200ms
                // 之后单连接降到 ~5 次/秒，配合上面的并发上限（128），
                // 整体速率被压到可控范围。
                //
                // 用 `sleep` 而不是"按 IP 计数熔断"：后者要引入一张会
                // 无限增长的表（还得处理过期清理），对面板这个低频接口
                // 不划算。
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                send(
                    &mut stream,
                    401,
                    "text/plain; charset=utf-8",
                    b"Unauthorized\n".as_slice(),
                    SEC_HEADERS_WITH_AUTH.as_slice(),
                    head_only,
                )
                .await?;
                return Ok(());
            }
        }
    }

    // `/api/v2/*` 例外：让 v2 自己回它的统一错误信封。
    //
    // 否则 `DELETE /api/v2/clients` 会先撞上这道总闸、拿到一段纯文本 405，
    // 而调用方（都按信封解析）看到的是"响应体解析不了"—— 版本化 API 的
    // 错误格式必须是**全路径一致**的，不能一半信封一半纯文本。
    if !matches!(method.as_str(), "GET" | "HEAD" | "POST") && !path.starts_with(api_v2::PREFIX) {
        send(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            b"Method Not Allowed\n",
            SEC_HEADERS,
            head_only,
        )
        .await?;
        return Ok(());
    }

    // API v2 在这里整段接管。
    //
    // 放在这个位置（鉴权之后、v1 的 POST 表之前）有两个理由：
    // * **鉴权之后** —— v2 里同样有开端口、踢人的写接口，绝不能绕开 Basic Auth；
    // * **v1 分支之前** —— v2 自带一套完整的路由和错误信封，不需要 v1 的
    //   路径表参与；而 `route` 对非 `/api/v2/` 的路径返回 `None`，
    //   v1 那些老路径一个字节都不会被碰到。
    if let Some(resp) = api_v2::route(&registry, &cfg, &method, &path, &query, body).await {
        send(
            &mut stream,
            resp.status,
            "application/json; charset=utf-8",
            resp.body.as_bytes(),
            SEC_HEADERS,
            head_only,
        )
        .await?;
        debug!(%peer, %method, %path, status = resp.status, "面板 v2 请求已处理");
        return Ok(());
    }

    // 写操作：**所有 POST 都走这里**。
    //
    // 位置很关键 —— 必须排在鉴权**之后**。这些接口能开端口、能踢人，
    // 绝不能因为"没配 dashboard_user"就对全世界敞开。
    // 路径集中写在 `ADMIN_PATHS` 一张表里，散在 match 里迟早漏一个，
    // 而漏掉的那一个就是后门。
    if method == "POST" {
        if let Some((_, op)) = ADMIN_PATHS.iter().find(|(p, _)| *p == path.as_str()) {
            let outcome = admin_dispatch(*op, &registry, &cfg, body).await;
            let (code, payload) = match outcome {
                Ok(msg) => (200, format!("{{\"ok\":true,\"message\":{:?}}}", msg)),
                Err(e) => (400, format!("{{\"ok\":false,\"error\":{:?}}}", e)),
            };
            send(
                &mut stream,
                code,
                "application/json; charset=utf-8",
                payload.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await?;
            return Ok(());
        }

        // **未匹配的 POST 一律 405**。
        //
        // 旧行为是落进下面的 `match path`，于是 `POST /api/status` 会命中
        // `"/api/status"` 分支、返回 200 + 完整状态 JSON。那既违反直觉
        // （只读端点接受了写方法），也让只按"状态码 200 就算成功"的
        // 客户端 / 监控误判。
        //
        // 用 405 而不是 404：路径确实存在，只是方法不对 —— 这是 HTTP 语义
        // 要求，顺带用 `Allow` 告诉调用方该用什么方法。
        send(
            &mut stream,
            405,
            "text/plain; charset=utf-8",
            b"Method Not Allowed: read-only endpoint\n",
            SEC_HEADERS_WITH_ALLOW.as_slice(),
            head_only,
        )
        .await?;
        return Ok(());
    }

    let snapshot = registry.observ.snapshot();
    match path.as_str() {
        // 官方 frps 的 `webServer.pprofEnable`：在面板监听器上挂 Go pprof。
        // Rust 侧用 pprof-rs 输出同格式的 protobuf，路径与参数保持一致。
        "/debug/pprof" | "/debug/pprof/" => {
            if !cfg.effective_pprof_enable() {
                send(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"pprof disabled: set webServer.pprofEnable = true\n",
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            } else {
                send(
                    &mut stream,
                    200,
                    "text/plain; charset=utf-8",
                    b"GET /debug/pprof/profile?seconds=N\n",
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            }
        }
        "/debug/pprof/profile" => {
            if !cfg.effective_pprof_enable() {
                send(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"pprof disabled: set webServer.pprofEnable = true\n",
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            } else {
                let secs = nfrp_common::pprof_http::parse_seconds(&query);
                // 采集是阻塞的（pprof guard 在 drop 时收尾），必须离开 async
                // 执行器；否则一个 60 秒的请求会把整块 worker 占死。
                match tokio::task::spawn_blocking(move || {
                    nfrp_common::pprof_http::capture_cpu_profile(secs)
                })
                .await
                {
                    Ok(Ok(body)) => {
                        send(
                            &mut stream,
                            200,
                            "application/octet-stream",
                            &body,
                            SEC_HEADERS,
                            head_only,
                        )
                        .await?;
                    }
                    Ok(Err(e)) => {
                        let text = format!("pprof failed: {e:#}\n");
                        let code = if text.contains("only supported on") {
                            501
                        } else {
                            500
                        };
                        send(
                            &mut stream,
                            code,
                            "text/plain; charset=utf-8",
                            text.as_bytes(),
                            SEC_HEADERS,
                            head_only,
                        )
                        .await?;
                    }
                    Err(e) => {
                        let text = format!("pprof task failed: {e}\n");
                        send(
                            &mut stream,
                            500,
                            "text/plain; charset=utf-8",
                            text.as_bytes(),
                            SEC_HEADERS,
                            head_only,
                        )
                        .await?;
                    }
                }
            }
        }
        "/metrics" => {
            //   官方默认**不开**这个端点，配了 `enablePrometheus = true` 才有
            //   （`server.go`："EnablePrometheus will export prometheus metrics
            //   on {dashboard_addr}:{dashboard_port}"）。
            //
            //   我们之前是无条件开放的 —— 两处不妥：
            //   ① 与官方默认不一致，照官方文档部署的人会以为它关着；
            //   ② 指标含业务信息（在线客户端数、代理数、流量字节），
            //      在"只想开个面板"的部署里**默认多暴露一份数据面**。
            //
            //   所以默认改成关闭、与官方一致；要开就显式配。
            //   `/api/healthz` 不受影响 —— 健康探针本来就该永远可用。
            if cfg.enable_prometheus {
                let body = encode_prometheus(&snapshot, METRIC_PREFIX);
                send(
                    &mut stream,
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    body.as_bytes(),
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            } else {
                send(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    b"metrics disabled: set enablePrometheus = true\n",
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            }
        }
        "/api/status" | "/api/status.json" => {
            let body = status_json(&registry, &snapshot);
            send(
                &mut stream,
                200,
                "application/json; charset=utf-8",
                body.as_bytes(),
                SEC_HEADERS,
                head_only,
            )
            .await?;
        }
        "/" | "/index.html" | "/dashboard" => {
            // 配了目录就优先用里面的 index.html，否则用内嵌的那份。
            match load_asset(cfg.effective_assets_dir(), "index.html") {
                Some((body, ctype)) => {
                    send(&mut stream, 200, ctype, &body, SEC_HEADERS, head_only).await?;
                }
                None => {
                    let body = html_page();
                    send(
                        &mut stream,
                        200,
                        "text/html; charset=utf-8",
                        body.as_bytes(),
                        SEC_HEADERS,
                        head_only,
                    )
                    .await?;
                }
            }
        }
        other => {
            // 配了 assets_dir 时，其余路径也当作静态资源找一遍
            // （面板换皮通常还带 css/js/图片）。找不到才 404。
            if let Some((body, ctype)) = load_asset(cfg.effective_assets_dir(), other) {
                send(&mut stream, 200, ctype, &body, SEC_HEADERS, head_only).await?;
            } else {
                let body = format!("404 Not Found: {other}\n");
                send(
                    &mut stream,
                    404,
                    "text/plain; charset=utf-8",
                    body.as_bytes(),
                    SEC_HEADERS,
                    head_only,
                )
                .await?;
            }
        }
    }
    debug!(%peer, %method, %path, "面板请求已处理");
    Ok(())
}

// ---------------------------------------------------------------------------
// 写操作接口
// ---------------------------------------------------------------------------

/// 面板支持的写操作路径。
///
/// 集中列成一张表，是为了让"哪些路径要 POST + 鉴权"只有一处定义 ——
/// 散在 match 里迟早会漏一个，那一个就是后门。
pub(crate) const ADMIN_PATHS: &[(&str, AdminOp)] = &[
    ("/api/proxies/add", AdminOp::AddProxy),
    ("/api/proxies/remove", AdminOp::RemoveProxy),
    ("/api/clients/kick", AdminOp::Kick),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum AdminOp {
    AddProxy,
    RemoveProxy,
    Kick,
}

pub(crate) async fn admin_dispatch(
    op: AdminOp,
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    body: &str,
) -> Result<String, String> {
    // body 是 JSON：手工取字段，不引 serde 派生 —— 面板的请求体只有三四个键，
    // 为一个 {"run_id": "..."} 建一整套结构体不划算。
    let v: serde_json::Value = if body.trim().is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_str(body).map_err(|e| format!("请求体不是合法 JSON：{e}"))?
    };
    let str_field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let run_id = str_field("run_id");
    if run_id.is_empty() {
        return Err("缺少 run_id".to_string());
    }

    match op {
        AdminOp::AddProxy => {
            let proxy = v
                .get("proxy")
                .ok_or_else(|| "缺少 proxy 配置".to_string())?;
            let p: nfrp_common::config::ProxyConfig = serde_json::from_value(proxy.clone())
                .map_err(|e| format!("proxy 配置解析失败：{e}"))?;
            admin::add_proxy(cfg, registry, &run_id, p).await
        }
        AdminOp::RemoveProxy => {
            let name = str_field("name");
            if name.is_empty() {
                return Err("缺少 name".to_string());
            }
            admin::remove_proxy(registry, &run_id, &name).await
        }
        AdminOp::Kick => admin::kick(registry, &run_id, &str_field("reason")).await,
    }
}

/// 请求头里的 `Content-Length`（没有就当 0）。
pub(crate) fn content_length_of(req: &str) -> usize {
    header_value(req, "content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0)
}

/// 已经收到的请求体字节数。
pub(crate) fn buf_body_len(buf: &[u8]) -> usize {
    let sep = b"\r\n\r\n";
    match buf.windows(4).position(|w| w == sep) {
        Some(i) => buf.len() - (i + 4),
        None => 0,
    }
}

/// 取请求体：HTTP 头结束（空行）之后的全部内容。
pub(crate) fn body_of(req: &str) -> &str {
    match req.find("\r\n\r\n") {
        Some(i) => &req[i + 4..],
        None => "",
    }
}

pub(crate) fn parse_request_line(req: &str) -> (String, String) {
    let mut parts = req.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/").to_string();
    // 去掉 query string
    let path = target.split('?').next().unwrap_or("/").to_string();
    (method, if path.is_empty() { "/".into() } else { path })
}

/// 请求行里的 query string（`?` 之后的部分，不含 `?`）。
///
/// `parse_request_line` 会把 query 丢掉（v1 的路径表是按纯路径匹配的），
/// 但 v2 的分页/过滤全靠它，所以单独再抽一次。没带 query 就是空串。
pub(crate) fn query_of(req: &str) -> String {
    let target = req.split_whitespace().nth(1).unwrap_or("");
    match target.split_once('?') {
        Some((_, q)) => q.to_string(),
        None => String::new(),
    }
}

pub(crate) fn header_value(req: &str, name: &str) -> Option<String> {
    // 只看**头区**，body 行不得参与解析。
    //
    // `req` 是整个读缓冲的转码（见 `handle` 里的读循环）—— 与请求头同一批
    // 到达的请求体字节也在里面。原先逐行扫描整个缓冲，于是写在 body 里的
    // `Authorization: Basic ...` 会被当成头参与鉴权（实测：同段发送
    // 时 control=401 / body 行=200）。这与标准 HTTP 语义、以及上游中间件
    // （反代/WAF/网关只按头区判定）的口径不一致，属解析卫生问题；
    // 按纵深防御收紧到头区（`\r\n\r\n` 之前）。
    let head = req.split("\r\n\r\n").next().unwrap_or(req);
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// 安全相关头：**必须唯一**。重复即为畸形请求。
///
/// 为什么不能“取第一个就算了”：面板前面经常挂 Nginx / WAF / SSO 网关，
/// 上游与 NFrp 对“哪个 `Authorization` 生效”理解一旦相反，就是鉴权差异，
/// 属于请求走私类问题的经典前置条件。
///
/// 返回 `Err(())` 表示同名头出现两次以上，调用方应直接回 400。
pub(crate) fn unique_header(req: &str, name: &str) -> std::result::Result<Option<String>, ()> {
    let head = req.split("\r\n\r\n").next().unwrap_or(req);
    let mut it = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case(name))
        .map(|(_, v)| v.trim().to_string());

    match (it.next(), it.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => Ok(Some(v)),
        _ => Err(()),
    }
}

pub(crate) fn basic_auth_of(req: &str) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let raw = header_value(req, "authorization")?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(value.trim().as_bytes()).ok()?;
    String::from_utf8(decoded).ok()
}

/// 定长比较：避免通过响应时间推测密码。
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    nfrp_common::frp::msg::constant_time_eq(a, b)
}

/// 把「调用点自己的头」与 [`SEC_HEADERS`] 合并。
///
/// 401 要带 `WWW-Authenticate`、405 要带 `Allow` —— 这些是**协议必需**的头，
/// 不能因为加安全头而丢掉。
///
/// 注意：这里**不用**运行时拼接函数。`send` 收的是 `&[(&str, &str)]`，
/// 写 `&with_sec_headers(...)` 会产生临时值、活不过调用表达式；改成两个
/// `static` 数组在编译期就固定下来，零运行时开销、也没有生命周期问题。
/// 只有需要额外头的调用点才用它们，其余直接传 [`SEC_HEADERS`]。
pub(crate) static SEC_HEADERS_WITH_AUTH: [(&str, &str); SEC_HEADERS.len() + 1] =
    concat_headers_auth();

pub(crate) static SEC_HEADERS_WITH_ALLOW: [(&str, &str); SEC_HEADERS.len() + 1] =
    concat_headers_allow();

/// 401 用：`WWW-Authenticate` + 安全头。
pub(crate) const fn concat_headers_auth() -> [(&'static str, &'static str); SEC_HEADERS.len() + 1] {
    let mut out = [("", ""); SEC_HEADERS.len() + 1];
    out[0] = ("WWW-Authenticate", "Basic realm=\"nfrp\"");
    let mut i = 0;
    while i < SEC_HEADERS.len() {
        out[i + 1] = SEC_HEADERS[i];
        i += 1;
    }
    out
}

/// 405 用：`Allow` + 安全头。
pub(crate) const fn concat_headers_allow() -> [(&'static str, &'static str); SEC_HEADERS.len() + 1]
{
    let mut out = [("", ""); SEC_HEADERS.len() + 1];
    out[0] = ("Allow", "GET, HEAD");
    let mut i = 0;
    while i < SEC_HEADERS.len() {
        out[i + 1] = SEC_HEADERS[i];
        i += 1;
    }
    out
}

/// 写一个完整的 HTTP 响应。
///
/// # `head_only`
///
/// `HEAD` 请求**必须只回头、不回头**（RFC 9110 §9.3.2）。
/// 早先这里无差别地写 body，于是一个 `HEAD /` 会回 10368 字节 HTML。
///
/// 危害有限（不是漏洞，是协议违规），但会带来实际问题：
/// * 一些健康检查 / 监控用 HEAD 探测，白白拉一遍完整页面；
/// * 某些缓存与代理对 HEAD 的 body 处理不一致，可能污染缓存。
///
/// `Content-Length` **仍然按真实 body 长度发送** —— 这正是 HEAD 的语义：
/// 告诉对端 GET 会拿到多少字节，但不真的发。
pub(crate) async fn send<S>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
    head_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    let mut out = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    // HEAD：只回头，body 一个字节都不写
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 内容生成
// ---------------------------------------------------------------------------
