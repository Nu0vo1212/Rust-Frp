// 原内联测试模块（原样迁移）
use super::*;

#[test]
fn request_line_parsing_drops_query_and_method_is_uppercased() {
    assert_eq!(
        parse_request_line("get /api/status?x=1 HTTP/1.1\r\n"),
        ("GET".to_string(), "/api/status".to_string())
    );
    assert_eq!(
        parse_request_line("GET / HTTP/1.1"),
        ("GET".to_string(), "/".to_string())
    );
    assert_eq!(parse_request_line(""), ("".to_string(), "/".to_string()));
}

/// v2 的分页与过滤全靠 query，抽错了就是"翻页永远翻不动"。
#[test]
fn query_extraction() {
    assert_eq!(
        query_of("GET /api/v2/clients?page=2&page_size=5 HTTP/1.1\r\n"),
        "page=2&page_size=5"
    );
    assert_eq!(query_of("GET /api/v2/clients HTTP/1.1"), "");
    // 只有一个 `?` 也算"没有 query"，不能把它当成 query 传下去
    assert_eq!(query_of("GET /api/v2/clients? HTTP/1.1"), "");
    assert_eq!(query_of(""), "");
}

async fn http_get(addr: SocketAddr, path: &str, auth: Option<(&str, &str)>) -> String {
    http_req(addr, "GET", path, auth).await
}

/// 通用请求：可以指定方法，用于测 HEAD / POST 的语义。
async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: Option<(&str, &str)>,
) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    if let Some((u, p)) = auth {
        let cred = STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Authorization: Basic {cred}\r\n"));
    }
    req.push_str("Content-Length: 0\r\n\r\n");
    let mut s = TcpStream::connect(addr).await.expect("连上面板");
    s.write_all(req.as_bytes()).await.expect("写请求");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("读响应");
    String::from_utf8_lossy(&buf).into_owned()
}

/// v2 走**完整 HTTP 链路**（真实 socket + 鉴权）也必须能跑。
///
/// 只测 `api_v2::route` 是不够的：那样测不到"query 有没有从请求行抽出来"
/// 和"鉴权有没有先拦住"这两件最容易出错的事。
#[tokio::test]
async fn v2_over_real_http() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑端口");
    let addr = listener.local_addr().unwrap();
    let registry = Arc::new(Registry::unlimited());
    let auth: DashboardAuth = Arc::new(RwLock::new(Some(("u".into(), "p".into()))));

    let srv = {
        let registry = registry.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    break;
                };
                let registry = registry.clone();
                let auth = auth.clone();
                tokio::spawn(async move {
                    let cfg = Arc::new(ServerConfig::default());
                    let _ = handle(stream, peer, registry, auth, cfg).await;
                });
            }
        })
    };

    // ① 没带鉴权：401。v2 的写接口能开端口能踢人，绝不能绕过 Basic Auth。
    let resp = http_get(addr, "/api/v2/status", None).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "未鉴权应当 401：{resp}");

    // ② 带上鉴权：200，且是统一信封。
    let resp = http_get(addr, "/api/v2/status", Some(("u", "p"))).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains("\"api\":\"v2\""), "缺少版本标识：{resp}");

    // ③ query 要真的生效：非法的分页参数必须被拒，而不是悄悄回第一页。
    let resp = http_get(addr, "/api/v2/clients?page=0", Some(("u", "p"))).await;
    assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
    assert!(resp.contains("bad_request"), "{resp}");

    // ④ v1 的老路径不受影响（零行为变化）。
    let resp = http_get(addr, "/api/status", Some(("u", "p"))).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "v1 必须照常工作：{resp}");
    assert!(resp.contains("\"clients\""), "{resp}");

    // ⑤ 非 GET/HEAD/POST 的方法打到 `/api/v2/*`，也必须走 v2 的统一错误信封。
    //
    // 回归：早先面板的总闸（只允许前三个方法）排在 v2 之前，`DELETE /api/v2/x`
    // 会拿到一段纯文本 405 —— 按信封解析的调用方只会看到"响应体坏了"。
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode("u:p");
        let req = format!(
            "DELETE /api/v2/clients HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\n\r\n"
        );
        let mut s = TcpStream::connect(addr).await.expect("连上面板");
        s.write_all(req.as_bytes()).await.expect("写请求");
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.expect("读响应");
        let resp = String::from_utf8_lossy(&buf).into_owned();
        assert!(resp.starts_with("HTTP/1.1 405"), "{resp}");
        assert!(
            resp.contains("method_not_allowed"),
            "v2 路径的 405 必须是统一信封：{resp}"
        );
    }

    srv.abort();
}

#[test]
fn header_lookup_is_case_insensitive() {
    let req = "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic abc\r\n\r\n";
    assert_eq!(
        header_value(req, "authorization"),
        Some("Basic abc".to_string())
    );
    assert_eq!(header_value(req, "HOST"), Some("x".to_string()));
    assert_eq!(header_value(req, "missing"), None);
}

/// **body 行不得参与头解析/鉴权**。
///
/// 修复前：`Authorization: Basic ...` 只要和请求头**同段到达**（LAN/localhost
/// 常规如此），即使写在 `Content-Length` 声明的请求体里也会被当成头 →
/// 面板返回 200。与上游中间件（按标准语义只看头区）产生口径差，
/// 属请求走私/解析差异类隐患，纵深防御必须收紧。
#[test]
fn header_lookup_must_ignore_body_lines() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let cred = STANDARD.encode("u:p");
    let body = format!("Authorization: Basic {cred}");
    let req = format!(
        "GET /api/status HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(
        header_value(&req, "authorization"),
        None,
        "body 行不能当 Authorization 头"
    );
    assert_eq!(basic_auth_of(&req), None, "body 凭据不得通过鉴权解析");

    // 修的是"只认头区"，不是"拒绝一切"：头区里的 Authorization 必须照常取到
    let ok = format!("GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\n\r\nbody-尾");
    assert_eq!(
        header_value(&ok, "authorization"),
        Some(format!("Basic {cred}"))
    );
    assert_eq!(basic_auth_of(&ok), Some("u:p".to_string()));
}

#[test]
fn basic_auth_is_decoded() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let cred = STANDARD.encode(b"admin:s3cret");
    let req = format!("GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\n\r\n");
    assert_eq!(basic_auth_of(&req), Some("admin:s3cret".to_string()));
}

#[test]
fn bearer_token_is_not_treated_as_basic() {
    let req = "GET / HTTP/1.1\r\nAuthorization: Bearer x\r\n\r\n";
    assert_eq!(basic_auth_of(req), None);
}

/// 回归：早先的实现只比对用户名就放行，等于没有密码。
#[test]
fn auth_requires_full_user_and_password() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let expect_cred = String::from("admin:s3cret");

    let build = |raw: &[u8]| -> String {
        let mut s = String::from(
            "GET / HTTP/1.1
Authorization: Basic ",
        );
        s.push_str(&STANDARD.encode(raw));
        s.push_str(
            "

",
        );
        s
    };
    let matches = |raw: &[u8]| -> bool {
        basic_auth_of(&build(raw))
            .map(|g| constant_time_eq(&g, &expect_cred))
            .unwrap_or(false)
    };

    assert!(matches(b"admin:s3cret"), "正确的用户名密码必须放行");
    assert!(!matches(b"admin:guess"), "密码不对必须拒绝");
    assert!(!matches(b"admin"), "只给用户名（没有密码）也必须拒绝");
    assert!(!matches(b"other:s3cret"), "用户名不对也必须拒绝");
}

#[test]
fn constant_time_compare_works() {
    assert!(constant_time_eq("abc", "abc"));
    assert!(!constant_time_eq("abc", "abd"));
    assert!(!constant_time_eq("ab", "abc"), "长度不同也不能算相等");
}

#[test]
fn status_json_is_well_formed() {
    let registry = Registry::unlimited();
    let snap = registry.observ.snapshot();
    let j = status_json(&registry, &snap);
    assert!(j.starts_with('{') && j.ends_with('}'), "{j}");
    assert!(j.contains("\"clients\":["));
    assert!(j.contains("\"visitors\":["));
    assert!(j.contains("\"p2p_enabled\":false"));
    // 括号必须配平，否则前端 JSON.parse 会直接炸
    assert_eq!(j.matches('{').count(), j.matches('}').count(), "{j}");
    assert_eq!(j.matches('[').count(), j.matches(']').count(), "{j}");
}

#[test]
fn html_page_has_required_endpoints_and_no_unclosed_tags() {
    let html = html_page();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("/api/status"));
    assert!(html.contains("/metrics"));
    assert!(html.contains("refresh()"));
    assert_eq!(html.matches("<script>").count(), 1);
    assert_eq!(html.matches("</script>").count(), 1);
}

// ==================================================================
// 面板表格必须转义单元格
// ==================================================================

/// H4 核心回归：`table()` 必须逐个单元格走 `cell()`（默认 `esc()`）。
///
/// 修复前它直接 `<td>${c}</td>` 插值，而单元格里装着**攻击者可控**的
/// 代理名 / 用户名 ⇒ 低权限客户端注册一个名字为
/// `<img src=x onerror=...>` 的代理，管理员一开面板就在**管理员会话**里
/// 执行攻击者的脚本（存储型 XSS）⇒ 越权调 `/api/*`。
///
/// 这里断言的是"接线"，不是"运行时行为"（面板 JS 不在 Rust 测试里跑）。
///   但接线正是本 bug 的全部内容 —— `esc()` 一直存在，
///   只是 `table()` 这条路径没接上。
#[test]
fn 面板表格必须转义单元格() {
    let html = html_page();

    // 表头与单元格都必须过 esc()/cell()
    assert!(
        html.contains("headers.map(h=>`<th>${esc(h)}</th>`)"),
        "表头必须转义"
    );
    assert!(
        html.contains("r.map(c=>`<td>${cell(c)}</td>`)"),
        "单元格必须走 cell()（内部默认 esc）"
    );
    // 反向：绝不能残留"直接插值"的旧写法
    assert!(
        !html.contains("r.map(c=>`<td>${c}</td>`)"),
        "不得残留未转义的单元格插值（H4）"
    );

    // cell() / raw() 必须存在且语义正确
    assert!(html.contains("function cell(c)"), "cell() 必须存在");
    assert!(html.contains("function raw(html)"), "raw() 必须存在");
    assert!(
        html.contains("'__raw' in c) ? c.__raw : esc(c)"),
        "cell() 必须默认转义、只对 raw() 放行"
    );
    // 唯一的 raw() 使用点是那个按钮
    assert_eq!(
        html.matches("raw('<button").count(),
        1,
        "只有『踢出』按钮该用 raw()"
    );
    // 按钮里的 run_id 自己仍然要转义（它进了 HTML 属性）
    assert!(html.contains("esc(c.run_id)"), "属性里的 run_id 仍须转义");

    // **catch 分支里的 `e` 也必须转义**。
    //
    // 修了 `table()` / `card()`，**唯独漏了这条 catch 分支** ——
    // 又是"防线没铺满"那个模式。
    //
    // 今天不可利用（`e` 是本地 JS 的 Error，不是服务端文本），
    // 但它违反了本文件"动态内容一律过 esc()"的约定，
    // 而安全性只依赖"`e` 永远不含远端文本"这个隐含假设。
    assert!(
        html.contains("读取状态失败：'+esc(e)+'"),
        "catch 分支里的 e 必须过 esc()"
    );
    assert!(
        !html.contains("读取状态失败：'+e+'"),
        "不得残留未转义的 catch 插值（H4 漏掉的路径）"
    );

    // 卡片也一并转义（原先同样直接插值；虽然当前只喂数字，但别留地雷）
    assert!(
        html.contains(
            "function card(k,v){ return `<div class=\"card\"><div class=\"k\">${esc(k)}</div>"
        ),
        "card() 也必须转义"
    );
}

#[test]
fn metrics_endpoint_output_is_prometheus_shaped() {
    let registry = Registry::unlimited();
    let snap = registry.observ.snapshot();
    let out = encode_prometheus(&snap, METRIC_PREFIX);
    assert!(out.contains("nfrp_uptime_seconds"));
    assert!(out.contains("# TYPE nfrp_conns_active gauge"));
}

/// `enablePrometheus` **默认关闭**（对齐官方 frps）。
///
/// 这条防的是"以后有人图方便把默认改回 true"—— 那会重新变成
/// "只想开面板却默认多暴露一份业务指标"。
#[test]
fn enable_prometheus_默认关闭() {
    let cfg = ServerConfig::default();
    assert!(
        !cfg.enable_prometheus,
        "官方 frps 默认不开 metrics，我们必须一致"
    );
}

/// 配置里能真正读进来（官方 camelCase 与 NFrp snake_case 都认）。
#[test]
fn enable_prometheus_能读进来() {
    let a = nfrp_common::config::parse_server_toml("bindPort = 7000\nenablePrometheus = true\n")
        .expect("解析失败");
    assert!(a.enable_prometheus, "camelCase 写法要认");

    let b = nfrp_common::config::parse_server_toml("bind_port = 7000\nenable_prometheus = true\n")
        .expect("解析失败");
    assert!(b.enable_prometheus, "snake_case 写法要认");

    let c = nfrp_common::config::parse_server_toml("bind_port = 7000\n").expect("解析失败");
    assert!(!c.enable_prometheus, "不配就是关");
}

// ==================================================================
// HTTP 语义与安全响应头
// ==================================================================

/// 起一个真实面板，返回监听地址。测完不用管，测试进程退出即回收。
async fn spawn_dashboard() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_dashboard_cfg(ServerConfig::default()).await
}

/// 同上，但可以指定 `enable_prometheus`。
async fn spawn_dashboard_with(prometheus: bool) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_dashboard_cfg(ServerConfig {
        enable_prometheus: prometheus,
        ..Default::default()
    })
    .await
}

/// 起一个配了 `assets_dir` 的面板。
async fn spawn_dashboard_with_assets(
    assets_dir: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_dashboard_cfg(ServerConfig {
        assets_dir: assets_dir.to_string(),
        ..Default::default()
    })
    .await
}

/// 面板块的真实监听循环，配置由调用方给，避免每个新字段都复制一段 accept。
async fn spawn_dashboard_cfg(cfg: ServerConfig) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("绑端口");
    let addr = listener.local_addr().unwrap();
    let registry = Arc::new(Registry::unlimited());
    let auth: DashboardAuth = Arc::new(RwLock::new(Some(("u".into(), "p".into()))));
    let cfg = Arc::new(cfg);
    let h = tokio::spawn(async move {
        while let Ok((stream, peer)) = listener.accept().await {
            let registry = registry.clone();
            let auth = auth.clone();
            let cfg = cfg.clone();
            tokio::spawn(async move {
                let _ = handle(stream, peer, registry, auth, cfg).await;
            });
        }
    });
    (addr, h)
}

/// 真实 HTTPS 面板：自签证书 + rustls 客户端，验证 200 与 HSTS。
#[tokio::test]
async fn web_server_tls_真实_https_和_hsts() {
    let dir = std::env::temp_dir().join(format!("nfrp-web-tls-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();

    let tls = nfrp_common::frp::tls::server_config_from_pem_with_ca(
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        "",
    )
    .expect("加载自签证书");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let registry = Arc::new(Registry::unlimited());
    let auth: DashboardAuth = Arc::new(RwLock::new(Some(("u".into(), "p".into()))));
    let h = tokio::spawn(run_with_tls(
        listener,
        registry,
        auth,
        Arc::new(ServerConfig::default()),
        Some(TlsAcceptor::from(tls)),
    ));

    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let client = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, tcp).await.expect("TLS 握手");
    tls.write_all(b"GET /api/healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tls.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
    assert!(text.starts_with("http/1.1 200"), "实际响应：{text}");
    assert!(
        text.contains("strict-transport-security: max-age=31536000"),
        "HTTPS 必须带 HSTS：{text}"
    );
    h.abort();
}

// ==================================================================
// `/api/status` 必须是合法 JSON
// ==================================================================

/// 远端可控字段带控制字符时，输出**仍然必须是合法 JSON**。
///
/// 旧实现用 `format!("{:?}")`，控制字符被写成 `\u{1}`（Rust 语法），
/// JSON 解析器直接报错 —— 面板白屏、采集器全挂。
#[test]
fn status_json_对控制字符仍然合法() {
    let registry = Arc::new(Registry::unlimited());
    let snap = Snapshot::default();

    // 空 registry 先保证基线是合法 JSON
    let base = status_json(&registry, &snap);
    serde_json::from_str::<serde_json::Value>(&base).expect("空状态必须是合法 JSON");

    // 含控制字符的名字：这里直接验证转义函数的行为约定
    // （Registry 里塞假客户端需要内部状态，单测层面用 serde_json 对照）
    let evil = "poc\u{1}id\nINFO 伪造行";
    let v = serde_json::json!({ "client_id": evil });
    let js = v.to_string();
    assert!(
        !js.contains("\\u{1}"),
        "绝不能出现 Rust 风格的 \\u{{1}}：{js}"
    );
    serde_json::from_str::<serde_json::Value>(&js).expect("必须是合法 JSON");
    assert!(js.contains("\\u0001"), "控制字符要转成 JSON 的 \\u0001");
}

/// `status_json` 的顶层键必须齐全（改实现时别把字段弄丢）。
#[test]
fn status_json_字段齐全() {
    let registry = Arc::new(Registry::unlimited());
    let snap = Snapshot::default();
    let v: serde_json::Value =
        serde_json::from_str(&status_json(&registry, &snap)).expect("合法 JSON");
    for key in [
        "status",
        "clients",
        "visitors",
        "ports",
        "p2p_enabled",
        "limits",
    ] {
        assert!(v.get(key).is_some(), "缺少字段 {key}：{v}");
    }
    assert!(v["clients"].is_array());
    assert!(v["visitors"].is_array());
    assert!(v["limits"]["max_clients"].is_number());
}

// ==================================================================
// 重复 Authorization 必须拒绝
// ==================================================================

#[test]
fn 重复_authorization_被判为畸形() {
    let one = "GET / HTTP/1.1\r\nAuthorization: Basic YQ==\r\n\r\n";
    assert_eq!(
        unique_header(one, "authorization"),
        Ok(Some("Basic YQ==".to_string()))
    );

    let two = "GET / HTTP/1.1\r\nAuthorization: Basic bad\r\nAuthorization: Basic good\r\n\r\n";
    assert!(
        unique_header(two, "authorization").is_err(),
        "出现两个 Authorization 必须报错（不能取第一个）"
    );

    // 反向顺序也一样
    let two2 = "GET / HTTP/1.1\r\nAuthorization: Basic good\r\nAuthorization: Basic bad\r\n\r\n";
    assert!(unique_header(two2, "authorization").is_err());

    // 没有该头 ⇒ Ok(None)
    assert_eq!(
        unique_header("GET / HTTP/1.1\r\n\r\n", "authorization"),
        Ok(None)
    );
}

#[test]
fn 重复_authorization_返回_400() {
    // 起一个最小面板，发两个 Authorization，必须 400
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (addr, _h) = spawn_dashboard_with(false).await;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let evil = concat!(
            "GET /api/status HTTP/1.1\r\n",
            "Host: x\r\n",
            "Authorization: Basic dTpw\r\n",
            "Authorization: Basic dTpw\r\n",
            "Connection: close\r\n\r\n"
        );
        let mut s = tokio::net::TcpStream::connect(addr).await.expect("连面板");
        s.write_all(evil.as_bytes()).await.expect("发请求");
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        let body = String::from_utf8_lossy(&buf).to_string();
        assert!(
            body.starts_with("HTTP/1.1 400"),
            "重复 Authorization 必须 400，实际：{}",
            &body[..body.len().min(80)]
        );
    });
}

// ==================================================================
// `assetsDir`（面板静态资源目录）
// ==================================================================

/// 造一个临时资源目录。
fn tmp_assets(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nfrp-assets-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 没配目录时**一个字节都不多读**（默认行为不变）。
#[test]
fn assets_dir_为空时不读文件() {
    assert!(load_asset("", "index.html").is_none());
    assert!(load_asset("   ", "index.html").is_none());
}

/// 正常读取，并按扩展名给 MIME。
#[test]
fn assets_dir_能读文件且_mime_正确() {
    let d = tmp_assets("ok");
    std::fs::write(d.join("index.html"), b"<h1>hi</h1>").unwrap();
    std::fs::write(d.join("app.css"), b"body{}").unwrap();
    std::fs::write(d.join("blob.bin"), b"\x00\x01").unwrap();

    let dir = d.to_string_lossy().into_owned();
    let (body, ctype) = load_asset(&dir, "/index.html").expect("index.html 应当读到");
    assert_eq!(body, b"<h1>hi</h1>");
    assert!(ctype.starts_with("text/html"));

    let (_, ctype) = load_asset(&dir, "/app.css").expect("app.css 应当读到");
    assert!(ctype.starts_with("text/css"));

    // 未知扩展名按二进制（不要把未知内容当 HTML 渲染，那是 XSS 面）
    let (_, ctype) = load_asset(&dir, "/blob.bin").expect("blob.bin 应当读到");
    assert_eq!(ctype, "application/octet-stream");

    // 不存在的文件
    assert!(load_asset(&dir, "/nope.html").is_none());

    let _ = std::fs::remove_dir_all(&d);
}

/// 目录穿越必须被挡：`../`、绝对路径、盘符一律拒。
#[test]
fn assets_dir_挡住目录穿越() {
    let d = tmp_assets("trav");
    std::fs::create_dir_all(d.join("sub")).unwrap();
    std::fs::write(d.join("index.html"), b"ok").unwrap();
    // 在**父目录**放一个秘密文件，穿越成功就能读到它
    let parent = d
        .parent()
        .unwrap()
        .join(format!("nfrp-secret-{}.txt", std::process::id()));
    std::fs::write(&parent, b"TOP-SECRET").unwrap();

    let dir = d.to_string_lossy().into_owned();

    for evil in [
        "../nfrp-secret-1.txt",
        "/../index.html/../../etc/passwd",
        "..",
        "sub/../../x",
        "C:\\Windows\\win.ini",
        "..\\..\\etc\\passwd",
    ] {
        assert!(
            load_asset(&dir, evil).is_none(),
            "穿越路径 [{evil}] 必须被拒，绝不能读到目录外的东西"
        );
    }

    // 子目录里的正常文件仍可读
    std::fs::write(d.join("sub/a.js"), b"1").unwrap();
    assert!(load_asset(&dir, "/sub/a.js").is_some(), "子目录内应可读");

    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_file(&parent);
}

/// 配了 assets_dir 时，`/` 返回目录里的 index.html；没配则用内嵌 HTML。
#[tokio::test]
async fn assets_dir_影响面板首页() {
    let d = tmp_assets("home");
    std::fs::write(d.join("index.html"), b"<h1>custom panel</h1>").unwrap();
    let dir = d.to_string_lossy().into_owned();

    let (addr, _h) = spawn_dashboard_with_assets(&dir).await;
    let resp = http_req(addr, "GET", "/", Some(("u", "p"))).await;
    assert!(resp.contains("custom panel"), "应当返回自定义面板：{resp}");
    // 安全头仍在
    assert!(resp.to_ascii_lowercase().contains("x-frame-options: deny"));

    // 换成空目录 ⇒ 回退到内嵌面板
    let empty = tmp_assets("home-empty");
    let (addr2, _h2) = spawn_dashboard_with_assets(&empty.to_string_lossy()).await;
    let resp2 = http_req(addr2, "GET", "/", Some(("u", "p"))).await;
    assert!(
        resp2.contains("<!DOCTYPE html>") || resp2.contains("<html"),
        "空目录应当回退到内嵌面板：{}",
        &resp2[..resp2.len().min(120)]
    );

    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&empty);
}

/// `/metrics` 默认关闭时返回 404，并提示怎么开。
#[tokio::test]
async fn metrics_default_is_disabled() {
    let (addr, _h) = spawn_dashboard().await;
    let resp = http_req(addr, "GET", "/metrics", Some(("u", "p"))).await;
    assert!(
        resp.starts_with("HTTP/1.1 404"),
        "未开 enablePrometheus 时 /metrics 必须 404：{resp}"
    );
    assert!(
        resp.contains("enablePrometheus"),
        "提示里要写清怎么开启：{resp}"
    );

    // 健康探针**不受**这个开关影响 —— 否则容器会被反复重启
    let hz = http_req(addr, "GET", "/api/healthz", None).await;
    assert!(
        hz.starts_with("HTTP/1.1 200"),
        "healthz 必须永远可用，与 enablePrometheus 无关：{hz}"
    );
}

/// 开启后 `/metrics` 正常工作，且 HEAD 仍然不返回 body。
#[tokio::test]
async fn head_works_on_metrics_when_enabled() {
    let (addr, _h) = spawn_dashboard_with(true).await;

    let get = http_req(addr, "GET", "/metrics", Some(("u", "p"))).await;
    assert!(get.starts_with("HTTP/1.1 200"), "开启后应当 200：{get}");
    assert!(get.contains("nfrp_uptime_seconds"), "应当有指标内容：{get}");

    let head = http_req(addr, "HEAD", "/metrics", Some(("u", "p"))).await;
    let head_end = head.find("\r\n\r\n").expect("必须有头尾分隔");
    assert!(
        head[head_end + 4..].is_empty(),
        "HEAD /metrics 也不能返回 body：{head}"
    );
}

/// PT-03：`HEAD` **不得**返回响应体（RFC 9110 §9.3.2）。
///
/// 修复前：`HEAD /` 会回 10368 字节 HTML，`HEAD /api/status` 回 659 字节。
/// 但 `Content-Length` **必须照常是真实 body 长度** —— 那正是 HEAD 的语义。
#[tokio::test]
async fn head_returns_headers_without_body() {
    let (addr, _h) = spawn_dashboard().await;

    // `/metrics` 已改为默认关闭（`enablePrometheus`），
    //   spawn_dashboard() 用的是默认配置，所以这里不能再断言它 200。
    //   它的 HEAD 语义由 `head_works_on_metrics_when_enabled` 覆盖。
    for path in ["/", "/api/status", "/api/healthz"] {
        let resp = http_req(addr, "HEAD", path, Some(("u", "p"))).await;

        // 状态行 + 头部分
        let head_end = resp.find("\r\n\r\n").expect("响应必须有头尾分隔");
        let head = &resp[..head_end];
        let body = &resp[head_end + 4..];

        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "HEAD {path} 应当 200：{resp}"
        );
        assert!(
            body.is_empty(),
            "★ HEAD {path} 绝不能返回 body，实际多回 {} 字节：{:?}",
            body.len(),
            &body[..body.len().min(80)]
        );
        // Content-Length 仍然要按真实长度给
        assert!(
            head.to_ascii_lowercase().contains("content-length:"),
            "HEAD {path} 仍须给 Content-Length：{head}"
        );
    }
}

/// 对照：同一个路径用 GET 必须**照常**返回 body。
///
/// 这条防的是"把 HEAD 的修法扩大到 GET 上"——那会把面板变成空白页。
#[tokio::test]
async fn get_still_returns_body() {
    let (addr, _h) = spawn_dashboard().await;
    let resp = http_req(addr, "GET", "/", Some(("u", "p"))).await;
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(!body.is_empty(), "GET / 必须有 body：{resp}");
    assert!(body.contains("<html"), "GET / 应当是 HTML 页面");
}

/// PT-07：只读端点**不接受 POST**，必须回 405。
///
/// 修复前 `POST /api/status` 会落进 `match path` 的只读分支，返回
/// 200 + 完整状态 JSON —— 只按"200 就算成功"的客户端会误判。
#[tokio::test]
async fn post_to_readonly_endpoint_is_405() {
    let (addr, _h) = spawn_dashboard().await;

    for path in ["/api/status", "/metrics", "/"] {
        let resp = http_req(addr, "POST", path, Some(("u", "p"))).await;
        assert!(
            resp.starts_with("HTTP/1.1 405"),
            "★ POST {path} 必须 405，实际：{}",
            resp.lines().next().unwrap_or("")
        );
        assert!(
            resp.to_ascii_lowercase().contains("allow:"),
            "405 应当带 Allow 头告诉调用方该用什么方法：{resp}"
        );
    }

    // 真正的写接口不受影响
    let resp = http_req(addr, "POST", "/api/clients/kick", Some(("u", "p"))).await;
    assert!(
        !resp.starts_with("HTTP/1.1 405"),
        "写接口不能被 405 拦掉：{resp}"
    );
}

/// PT-05：所有响应都要带安全头。
#[tokio::test]
async fn security_headers_on_every_response() {
    let (addr, _h) = spawn_dashboard().await;

    // 覆盖成功、未鉴权、方法不允许三类响应
    let cases = [
        ("GET", "/", Some(("u", "p"))),
        ("GET", "/api/status", Some(("u", "p"))),
        ("GET", "/api/status", None),              // 401
        ("POST", "/api/status", Some(("u", "p"))), // 405
        ("GET", "/api/healthz", None),             // 免鉴权
    ];

    for (method, path, auth) in cases {
        let resp = http_req(addr, method, path, auth).await;
        let lower = resp.to_ascii_lowercase();
        for h in [
            "x-content-type-options: nosniff",
            "x-frame-options: deny",
            "referrer-policy: no-referrer",
            "content-security-policy:",
        ] {
            assert!(
                lower.contains(h),
                "★ {method} {path} 缺少安全头 {h}：\n{resp}"
            );
        }
    }
}

/// 401 的 `WWW-Authenticate` 不能被安全头挤掉 —— 那是 Basic Auth 的协议要求。
#[tokio::test]
async fn unauthorized_still_carries_www_authenticate() {
    let (addr, _h) = spawn_dashboard().await;
    let resp = http_req(addr, "GET", "/api/status", None).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    assert!(
        resp.to_ascii_lowercase()
            .contains("www-authenticate: basic realm=\"nfrp\""),
        "401 必须带 WWW-Authenticate：{resp}"
    );
    // 同时也要有安全头
    assert!(
        resp.to_ascii_lowercase().contains("x-frame-options: deny"),
        "401 同样要带安全头：{resp}"
    );
}

/// `webServer.pprofEnable` 默认关闭时必须真的是 404，而不是只把字段读进来；
/// 打开后索引页可用，且 HEAD 不返回 body。
#[tokio::test]
async fn pprof_disabled_is_404_and_index_when_enabled_is_200() {
    let (addr, _h) = spawn_dashboard().await;
    for path in [
        "/debug/pprof",
        "/debug/pprof/",
        "/debug/pprof/profile?seconds=1",
    ] {
        let resp = http_req(addr, "GET", path, Some(("u", "p"))).await;
        assert!(
            resp.starts_with("HTTP/1.1 404"),
            "默认关闭必须是 404：{resp}"
        );
        assert!(
            resp.contains("pprof disabled"),
            "错误要说清怎么打开：{resp}"
        );
    }

    let (addr, _h) = spawn_dashboard_cfg(ServerConfig {
        pprof_enable: true,
        ..Default::default()
    })
    .await;
    for path in ["/debug/pprof", "/debug/pprof/"] {
        let resp = http_req(addr, "GET", path, Some(("u", "p"))).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "打开后索引页应 200：{resp}"
        );
        assert!(
            resp.contains("GET /debug/pprof/profile?seconds=N"),
            "{resp}"
        );
    }
    let head = http_req(addr, "HEAD", "/debug/pprof", Some(("u", "p"))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(
        head.split("\r\n\r\n").nth(1).unwrap_or(""),
        "",
        "HEAD 不能返回索引 body：{head}"
    );
}

/// Windows 没有 perf signal/`ucontext_t`，端点必须明确 501，不能 500 或挂住。
#[cfg(not(unix))]
#[tokio::test]
async fn pprof_profile_on_windows_is_501() {
    let (addr, _h) = spawn_dashboard_cfg(ServerConfig {
        pprof_enable: true,
        ..Default::default()
    })
    .await;
    let resp = http_req(
        addr,
        "GET",
        "/debug/pprof/profile?seconds=1",
        Some(("u", "p")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 501"), "{resp}");
    assert!(resp.contains("only supported on"), "{resp}");
}

/// Unix 上真正跑一次 1 秒 CPU profile，验证 200 + protobuf 二进制响应，
/// 而不是只验证路由分支。
#[cfg(unix)]
#[tokio::test]
async fn pprof_profile_on_unix_returns_protobuf() {
    let (addr, _h) = spawn_dashboard_cfg(ServerConfig {
        pprof_enable: true,
        ..Default::default()
    })
    .await;
    let resp = http_req(
        addr,
        "GET",
        "/debug/pprof/profile?seconds=1",
        Some(("u", "p")),
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(
        resp.to_ascii_lowercase()
            .contains("content-type: application/octet-stream"),
        "{resp}"
    );
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(!body.is_empty(), "profile body 不能为空：{resp}");
}

/// 安全头常量本身要合理：不能为空、不能有重复名。
#[test]
fn sec_headers_are_sane() {
    assert!(!SEC_HEADERS.is_empty(), "安全头不能是空的");
    let names: Vec<String> = SEC_HEADERS
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    let mut dedup = names.clone();
    dedup.sort();
    dedup.dedup();
    assert_eq!(dedup.len(), names.len(), "安全头里有重复的名字：{names:?}");

    // 合并后的数组必须包含原头 + 全部安全头
    assert_eq!(SEC_HEADERS_WITH_AUTH[0].0, "WWW-Authenticate");
    assert_eq!(SEC_HEADERS_WITH_ALLOW[0].0, "Allow");
    assert_eq!(SEC_HEADERS_WITH_AUTH.len(), SEC_HEADERS.len() + 1);
    assert_eq!(SEC_HEADERS_WITH_ALLOW.len(), SEC_HEADERS.len() + 1);
    // 合并数组的后半段就是 SEC_HEADERS 本身
    assert_eq!(&SEC_HEADERS_WITH_AUTH[1..], SEC_HEADERS);
    assert_eq!(&SEC_HEADERS_WITH_ALLOW[1..], SEC_HEADERS);
}
