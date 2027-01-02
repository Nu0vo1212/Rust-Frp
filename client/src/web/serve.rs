use super::*;

/// 客户端管理界面同时处理的连接上限（审计 32）。
const MAX_WEB_CONNS: usize = 64;

/// 取一个管理界面的并发连接名额（审计 32：预认证阶段也要有上限）。
fn try_acquire_web_slot(
    gate: &Arc<tokio::sync::Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    gate.clone().try_acquire_owned().ok()
}

/// 从请求体里取代理名。
///
/// 两种写法都收：`{"name":"web"}` 和裸的 `web`
/// —— `curl -d web` 比 `curl -d '{"name":"web"}'` 好敲得多。
pub(crate) fn proxy_name_of(body: &str) -> Result<String, String> {
    let t = body.trim();
    if t.is_empty() {
        return Err("请求体不能为空（代理名或 {\"name\":\"...\"}）".to_string());
    }
    if !t.starts_with('{') {
        return Ok(t.to_string());
    }
    let v: serde_json::Value =
        serde_json::from_str(t).map_err(|e| format!("请求体不是合法 JSON：{e}"))?;
    let n = v
        .get("name")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    if n.is_empty() {
        return Err("缺少 name".to_string());
    }
    Ok(n)
}

/// 启动本地管理界面。
///
/// 调用方负责在 `[webServer] port != 0` 时才调用它 —— 函数本身不做判断，
/// 免得"要不要监听"这件事有两个地方各判一次。
pub async fn run(listener: TcpListener, hub: Arc<Hub>) {
    run_with_tls(listener, hub, None).await
}

/// [`run`] 的 TLS 版本。`tls = Some(..)` 时只接受 HTTPS。
pub async fn run_with_tls(listener: TcpListener, hub: Arc<Hub>, tls: Option<TlsAcceptor>) {
    let addr = listener.local_addr().ok();
    let secure = tls.is_some();
    info!(
        "客户端管理界面已启动：{}://{}/  （/api/status 状态、/api/proxies 代理表）",
        if secure { "https" } else { "http" },
        addr.map(|a| a.to_string()).unwrap_or_default()
    );
    let user = hub.cfg.web_server.user.trim();
    if user.is_empty() {
        // 真正的拒绝发生在 `main.rs` 里 **bind 之前** —— 只有那里 bail 才是
        // "拒绝启动"。这里只记一条日志，否则会出现"日志说拒绝了、端口却开着"
        // 这种比不检查更误导的状态。
        if nfrp_common::util::is_loopback_addr(&hub.cfg.web_server.addr) {
            debug!("管理界面只监听回环地址，未配置凭据（本机可用）");
        } else {
            warn!(
                addr = %hub.cfg.web_server.addr,
                "管理界面监听在非回环地址上却没有配置 user/password —— \
                 任何能访问这个端口的人都能增删你的隧道。"
            );
        }
    } else {
        info!("管理界面已启用 Basic Auth（用户 {user}）");
    }

    // 审计 32：并发连接闸门 —— 预认证阶段的连接（含 TLS 握手）也算进来。
    let gate = Arc::new(tokio::sync::Semaphore::new(MAX_WEB_CONNS));

    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // 审计 32：超过并发上限直接关闭连接（不再无界 spawn）
                let Some(permit) = try_acquire_web_slot(&gate) else {
                    debug!(%peer, "管理界面并发连接已达上限 {MAX_WEB_CONNS}，关闭连接");
                    drop(stream);
                    continue;
                };
                let hub = hub.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let result = match tls {
                        Some(acceptor) => match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(s)) => handle(s, peer, hub, true).await,
                            Ok(Err(e)) => Err(anyhow::anyhow!("客户端管理界面 TLS 握手失败：{e}")),
                            Err(_) => Err(anyhow::anyhow!("客户端管理界面 TLS 握手超时")),
                        },
                        None => handle(stream, peer, hub, false).await,
                    };
                    if let Err(e) = result {
                        debug!(%peer, "客户端管理界面连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("客户端管理界面 accept 失败：{e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// 回环判定统一走 `common::util` —— 原先这里有第二份实现，口径还不一样
/// （本地版认 `localhost`，common 版不认）。两份实现迟早漂移，删掉这份。
/// 一次管理界面请求的处理结果（不涉及 socket）。
///
/// 把 `handle` 里**与 socket 无关**的
/// 判定逻辑抽出来，让测试可以直接调它 —— 与官方
/// `frp-0.71.0/server/http/controller_v2_test.go` 里的
/// `resp := httptest.NewRecorder(); handler.ServeHTTP(resp, req)` 同构。
///
/// # 为什么必须这么改
///
/// 原测试辅助函数 `handle_over_socket` 开真 socket、`tokio::spawn` 服务端、
/// 客户端再连过去 —— **自己造了一个竞态**。云端 Linux 上实测：
/// 时间线插桩显示 `accept()` 有时**永不返回**（`TL S2 accept 返回` 缺失），
/// 于是 4 个用它写的测试必然失败（每个卡满 5 秒）。
///
/// 而产品本身没有这个问题：真实部署里 frpc 与"客户端"是**两个进程**，
/// 双进程实测 `ok=100 fails=0`。
///
/// ⇒ 测试不该为了"真实"而付出引入竞态的代价。官方 frp 就不这么做。
pub(crate) struct Decision {
    pub code: u16,
    pub ctype: &'static str,
    /// 用字节而不是 `String`：pprof 输出是 protobuf，不保证是合法 UTF-8。
    pub body: Vec<u8>,
}

impl Decision {
    fn text(code: u16, ctype: &'static str, body: impl Into<String>) -> Self {
        Self {
            code,
            ctype,
            body: body.into().into_bytes(),
        }
    }
}

/// 纯逻辑：给定一条已解析的请求，算出该回什么。**不碰 socket。**
///
/// 判定顺序与 `handle` 原先**逐字一致**（这只是搬家，不是改语义）：
/// 1. `/api/healthz` 免鉴权（容器探针不方便带凭据，且只回 `ok`）
/// 2. Basic Auth 失败 → 401
/// 3. 写操作：任何一条 `Origin` 非本机 → 403
/// 4. 写操作：缺 `X-Nfrp-Client` 头 → 403
/// 5. 其余交给 [`route`]
pub(crate) async fn decide(hub: &Arc<Hub>, req: &http1::Request, peer: SocketAddr) -> Decision {
    let path = req.path.as_str();
    let method = req.method.as_str();

    // 健康探针排在鉴权**之前**：容器探针不方便带凭据，
    // 而它只回一个 "ok"，泄露的信息量为零。
    if path == HEALTHZ_PATH {
        if method != "GET" && method != "HEAD" {
            return Decision::text(405, CT_JSON, err_body("method_not_allowed", "只支持 GET"));
        }
        return Decision::text(200, "text/plain; charset=utf-8", "ok\n");
    }

    // 审计 31：Host 校验（防 DNS rebinding）。健康探针不受此限。
    if !host_allowed(&hub.cfg.web_server, req) {
        debug!(%peer, host = ?req.headers_all("host"), "拒绝非法 Host 头");
        return Decision::text(
            403,
            CT_JSON,
            err_body(
                "forbidden",
                "Host 不在允许列表（仅回环地址或绑定地址可访问面板）",
            ),
        );
    }

    if let Some(body) = auth_failure(hub, req) {
        return Decision::text(401, CT_JSON, body);
    }

    // pprof 必须在鉴权之后；输出是二进制，不能走下面的 `route -> String`。
    if method == "GET" || method == "HEAD" {
        if let Some(d) = pprof_decision(hub, req).await {
            return d;
        }
    }

    // ---- CSRF / DNS rebinding 防线 ----
    //
    // 这个界面原先**只看 Basic Auth**，而 `user` 留空时连鉴权都跳过。
    // 于是恶意网页可以：① 盲打 `POST /api/proxies/add` 增删隧道；
    // ② 盲打 `POST /api/stop` 直接把客户端关掉；③ 用 DNS rebinding
    // 把自己伪装成 `http://evil.com` 再访问 127.0.0.1 上的这个端口。
    //
    // 两道检查，都只对**写操作**生效（读接口不产生副作用）：
    //
    // 1. **来源校验**：带了 `Origin` 就必须是本机回环来源。浏览器发的
    //    跨站请求一定会带 `Origin`（fetch/XHR/表单都带），而 curl / 脚本
    //    这类合法调用方默认不带 —— 所以"没有 Origin 就放行"是安全的，
    //    且不会误伤命令行用法。
    // 2. **自定义头**：要求写操作带 `X-Nfrp-Client: 1`。自定义头会触发
    //    浏览器的 CORS 预检，而本界面**不回应任何预检**，于是跨站
    //    写请求根本发不出来。命令行调用方带一下这个头即可。
    if is_write_method(method) {
        // 检查**所有** `Origin` 头，而不是只看第一个。
        //
        // 原先用 `req.header("origin")` —— 它只返回第一个同名头的值。
        // 攻击者发两个 `Origin`（一个本机、一个跨站）时，若某个中间层/浏览器
        // 取的是**后一个**，就会出现"我们放行了、对方认为是跨站"的认知差。
        // 逐跳校验任何一条不本机就拒绝，代价为零。
        for origin in req.headers_all("origin") {
            if !origin_is_local(&origin) {
                debug!(%peer, origin, "拒绝跨站写请求");
                return Decision::text(
                    403,
                    CT_JSON,
                    err_body("forbidden", "写操作不允许跨站来源（Origin 不是本机）"),
                );
            }
        }
        if req.header(CSRF_HEADER).is_none() {
            debug!(%peer, %method, %path, "拒绝缺少防伪头的写请求");
            return Decision::text(
                403,
                CT_JSON,
                err_body(
                    "forbidden",
                    &format!("写操作必须带 {CSRF_HEADER} 头（防止网页盲打本地接口）"),
                ),
            );
        }
    }

    let (code, ctype, body) = route(hub, method, path, req).await;
    Decision::text(code, ctype, body)
}

/// `webServer.pprofEnable`：客户端管理界面上的 CPU profile。
///
/// 返回 `None` 表示这不是 pprof 路径，继续走普通路由。
pub(crate) async fn pprof_decision(hub: &Arc<Hub>, req: &http1::Request) -> Option<Decision> {
    let path = req.path.as_str();
    if path != "/debug/pprof" && path != "/debug/pprof/" && path != "/debug/pprof/profile" {
        return None;
    }
    if !hub.cfg.web_server.pprof_enable {
        return Some(Decision::text(
            404,
            "text/plain; charset=utf-8",
            "pprof disabled: set webServer.pprofEnable = true\n",
        ));
    }
    if path != "/debug/pprof/profile" {
        return Some(Decision::text(
            200,
            "text/plain; charset=utf-8",
            "GET /debug/pprof/profile?seconds=N\n",
        ));
    }

    let secs = nfrp_common::pprof_http::parse_seconds(&req.query);
    match tokio::task::spawn_blocking(move || nfrp_common::pprof_http::capture_cpu_profile(secs))
        .await
    {
        Ok(Ok(body)) => Some(Decision {
            code: 200,
            ctype: "application/octet-stream",
            body,
        }),
        Ok(Err(e)) => {
            let text = format!("pprof failed: {e:#}\n");
            let code = if text.contains("only supported on") {
                501
            } else {
                500
            };
            Some(Decision::text(code, "text/plain; charset=utf-8", text))
        }
        Err(e) => Some(Decision::text(
            500,
            "text/plain; charset=utf-8",
            format!("pprof task failed: {e}\n"),
        )),
    }
}

pub(crate) async fn handle<S>(
    mut stream: S,
    peer: SocketAddr,
    hub: Arc<Hub>,
    hsts: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = http1::read_request(&mut stream).await?;
    let d = decide(&hub, &req, peer).await;
    let extra: &[(&str, &str)] = if hsts {
        &[(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains",
        )]
    } else {
        &[]
    };
    http1::send(&mut stream, d.code, d.ctype, &d.body, extra).await?;
    debug!(%peer, method = %req.method, path = %req.path, code = d.code, "客户端管理界面请求已处理");
    Ok(())
}

/// 防 CSRF 用的自定义头名。
///
/// 名字里带 `X-` 且非标准 ⇒ 浏览器把它当**非简单请求**，跨站时会先发
/// OPTIONS 预检；本界面不回应预检，所以跨站写请求到不了这里。
pub const CSRF_HEADER: &str = "x-nfrp-client";

/// 会产生副作用的 HTTP 方法。
pub(crate) fn is_write_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

/// `Origin` 是不是本机来源。
///
/// 只认 `http://127.x.x.x[:port]` / `http://localhost[:port]` / `http://[::1][:port]`。
/// 判定从严：解析不出主机名就当作非本机。
pub(crate) fn origin_is_local(origin: &str) -> bool {
    let rest = match origin.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        // https 来源不可能是这个明文界面，直接拒
        _ => return false,
    };
    // 去掉路径（Origin 规范上不含路径，但防御性地处理一下）
    let host_port = rest.split('/').next().unwrap_or(rest);
    let host = if let Some(h) = host_port.strip_prefix('[') {
        // IPv6：`[::1]:8080`
        h.split(']').next().unwrap_or(h)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.eq_ignore_ascii_case("localhost") || nfrp_common::util::is_loopback_addr(host)
}

/// 审计 31：从 `Host` 头里取出主机名（去端口、去 IPv6 方括号、转小写）。
///
/// 非法格式（裸 IPv6、空主机名、非法端口）一律返回 `None`。
pub(crate) fn host_name(host: &str) -> Option<String> {
    let h = host.trim();
    if h.is_empty() {
        return None;
    }
    let name = if let Some(rest) = h.strip_prefix('[') {
        let end = rest.find(']')?;
        let addr = &rest[..end];
        let after = &rest[end + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            return None;
        }
        addr
    } else if h.matches(':').count() > 1 {
        // HTTP/1.1 要求 IPv6 字面量带方括号
        return None;
    } else {
        match h.rsplit_once(':') {
            Some((name, port)) => {
                if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                name
            }
            None => h,
        }
    };
    if name.is_empty() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

/// 审计 31：按**实际监听地址**判定 `Host` 是否允许（防 DNS rebinding）。
///
/// * 绑 `127.0.0.1` / `::1` / `localhost`：只认回环 Host；
/// * 绑非回环：认回环 + 任意字面 IP（LAN 访问）+ 绑定主机名 + 本机主机名；
/// * `allowNonLoopbackHost = true`：显式放行任意 Host（反代逃生开关）。
///
/// 缺失 `Host`（HTTP/1.0）放行：没有可 rebinding 的主机名，鉴权与 CSRF
/// 防线仍然生效。多个 `Host` 头一律拒绝。
pub(crate) fn host_allowed(
    cfg: &nfrp_common::config::WebServerConfig,
    req: &http1::Request,
) -> bool {
    if cfg.allow_non_loopback_host {
        return true;
    }
    let hosts = req.headers_all("host");
    if hosts.len() > 1 {
        return false;
    }
    let Some(raw) = hosts.first() else {
        return true;
    };
    let Some(name) = host_name(raw) else {
        return false;
    };

    let is_loopback = name == "localhost" || nfrp_common::util::is_loopback_addr(&name);
    let bind = cfg
        .addr
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let bind_is_loopback =
        bind.eq_ignore_ascii_case("localhost") || nfrp_common::util::is_loopback_addr(bind);

    if bind_is_loopback {
        return is_loopback;
    }
    if is_loopback || name.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if name == bind.to_ascii_lowercase() {
        return true;
    }
    let local_host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    !local_host.is_empty() && name == local_host
}

/// `Some(响应体)` 表示鉴权没过。
pub(crate) fn auth_failure(hub: &Hub, req: &http1::Request) -> Option<String> {
    let user = hub.cfg.web_server.user.trim();
    if user.is_empty() {
        return None;
    }
    let expected = format!("{}:{}", user, hub.cfg.web_server.password);
    match http1::basic_auth(req.authorization().as_deref()) {
        Some(g) if http1::constant_time_eq(&g, &expected) => None,
        _ => Some(err_body("unauthorized", "需要 Basic Auth 凭证")),
    }
}

pub(crate) const CT_JSON: &str = "application/json; charset=utf-8";
pub(crate) const CT_HTML: &str = "text/html; charset=utf-8";

pub(crate) async fn route(
    hub: &Arc<Hub>,
    method: &str,
    path: &str,
    req: &http1::Request,
) -> (u16, &'static str, String) {
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => (200, CT_HTML, html_page()),
        ("GET", "/api/status") => (200, CT_JSON, status_json(hub)),
        ("GET", "/api/proxies") => (200, CT_JSON, proxies_json(hub)),
        ("POST", "/api/proxies/add") => match hub.add(&req.body).await {
            Ok(m) => (200, CT_JSON, ok_body(&m)),
            Err(e) => (400, CT_JSON, err_body("add_failed", &e)),
        },
        ("POST", "/api/proxies/remove") => match hub.remove(&req.body).await {
            Ok(m) => (200, CT_JSON, ok_body(&m)),
            Err(e) => (400, CT_JSON, err_body("remove_failed", &e)),
        },
        // 等价原版 `frpc stop`：官方也是打本地 admin API 让进程退出。
        ("POST", "/api/stop") => {
            hub.request_stop();
            (200, CT_JSON, ok_body("客户端正在停止"))
        }
        _ => {
            const KNOWN: &[&str] = &[
                "/",
                "/index.html",
                "/api/status",
                "/api/proxies",
                "/api/proxies/add",
                "/api/proxies/remove",
                "/api/stop",
                "/debug/pprof",
                "/debug/pprof/",
                "/debug/pprof/profile",
            ];
            if KNOWN.contains(&path) {
                (
                    405,
                    CT_JSON,
                    err_body("method_not_allowed", &format!("{path} 不支持 {method}")),
                )
            } else {
                (
                    404,
                    CT_JSON,
                    err_body("not_found", &format!("没有这个路径：{path}")),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 会话侧：在主循环里执行写请求
// ---------------------------------------------------------------------------

/// 执行一条来自 Web 界面的写请求。
///
/// 由会话主循环调用 —— 它此刻**独占着控制连接**，所以能安全地发消息、
/// 并在等回应的同时处理 `ReqWorkConn`。
#[allow(clippy::too_many_arguments)]
pub async fn handle_request(
    req: Request,
    conn: &mut FrpConn,
    link: &Arc<ServerLink>,
    run_id: &Arc<String>,
    proxies: &ProxyTable,
    store: &Store,
    health: &Arc<health::Monitor>,
    cfg: &ClientConfig,
) {
    match req {
        Request::AddProxy { proxy, reply } => {
            let r = add_live(conn, link, run_id, proxies, store, health, cfg, *proxy).await;
            let _ = reply.send(r);
        }
        Request::RemoveProxy { name, reply } => {
            let r = remove_live(conn, proxies, store, cfg, &name).await;
            let _ = reply.send(r);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 审计 32：管理界面并发连接上限（预认证阶段也要算）——
    /// 名额耗尽时必须拒绝新连接，归还后重新放行。
    #[test]
    fn 管理界面并发连接上限生效() {
        let gate = Arc::new(tokio::sync::Semaphore::new(MAX_WEB_CONNS));
        let mut held = Vec::new();
        for i in 0..MAX_WEB_CONNS {
            held.push(try_acquire_web_slot(&gate).unwrap_or_else(|| panic!("第 {i} 个名额")));
        }
        assert!(
            try_acquire_web_slot(&gate).is_none(),
            "名额耗尽后必须拒绝新连接"
        );
        held.pop();
        assert!(
            try_acquire_web_slot(&gate).is_some(),
            "归还名额后必须重新放行"
        );
    }
}
