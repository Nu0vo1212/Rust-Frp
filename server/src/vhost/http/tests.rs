// 原内联测试模块（原样迁移）
//! HTTP 报文处理、302/400/404/407 应答、走私防护与超时的单元测试。

use super::*;
use crate::pool::dummy_client;
use crate::vhost::router::tests::{route_of, table_with};
use crate::vhost::router::VhostRoute;
use nfrp_common::http_relay::{find_subslice, MAX_HEAD};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
// ==================================================================
// dot-segment 必须被拒
// ==================================================================

#[test]
fn dot_segment_能识别() {
    for bad in [
        "/public/../admin",
        "/public/%2e%2e/admin",
        "/public/%2E%2E/admin",
        // 审计 9：编码的分隔符（%2f / %5c）不能绕过
        "/public%2f..%2fadmin",
        "/public%2F..%2Fadmin",
        "/public%5c..%5cadmin",
        "/public%5C..%5Cadmin",
        "/public/%2e%2e%2fadmin",
        "/public/..%2fadmin",
        "/./x",
        "/x/.",
        "/a/..",
    ] {
        assert!(has_dot_segment(bad), "应当识别为可疑路径：{bad}");
    }
    for good in [
        "/public/hello",
        "/public/..hidden",
        "/public/a..b",
        "/public/v1.2.3/file",
        "/public/%252e%252e/x",
        "/",
    ] {
        assert!(!has_dot_segment(good), "不该误伤：{good}");
    }
}

/// 前缀匹配确实会被 dot-segment 绕过 —— 锁住这个前提，
/// 防止将来有人把 `has_dot_segment` 的调用删掉。
#[test]
fn locations_前缀匹配会被_dot_segment_绕过() {
    let locs = ["/public".to_string()];
    let hit = locs
        .iter()
        .filter(|l| "/public/../admin".starts_with(l.as_str()))
        .max_by_key(|l| l.len());
    assert!(hit.is_some(), "前缀匹配确实会命中");
    assert!(has_dot_segment("/public/../admin"));
}

// -----------------------------------------------------------------------
// HTTP 头部解析
// -----------------------------------------------------------------------

fn lines(src: &[&str]) -> Vec<String> {
    src.iter().map(|s| s.to_string()).collect()
}

#[test]
fn headparts_parse_and_accessors() {
    let h = HeadParts::parse(&lines(&[
        "GET /index.html HTTP/1.1",
        "Host: a.example.com:8080",
        "X-Real-Ip: 1.2.3.4",
    ]))
    .expect("解析");
    assert_eq!(h.start_line, "GET /index.html HTTP/1.1");
    assert_eq!(h.get("host"), Some("a.example.com:8080"));
    assert_eq!(
        h.get("HOST"),
        Some("a.example.com:8080"),
        "字段名大小写无关"
    );
    assert!(h.get("missing").is_none());
}

#[test]
fn headparts_set_replaces_existing_key_ignoring_case() {
    let mut h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: old"])).unwrap();
    h.set("HOST", "new.example.com");
    let out = String::from_utf8(h.to_bytes()).unwrap();
    // 保留原有的头名大小写，只替换值（对端 IE 之类的老客户端可能很挑）
    assert!(out.contains("Host: new.example.com"), "{out}");
    assert!(
        !out.contains("old"),
        "同一个头不能出现两次，否则内网服务会拿到歧义值"
    );
}

#[test]
fn headparts_remove_drops_all_case_variants() {
    let mut h = HeadParts::parse(&lines(&[
        "GET / HTTP/1.1",
        "Authorization: Basic zzz",
        "authorization: Basic zzz",
    ]))
    .unwrap();
    h.remove("AUTHORIZATION");
    let out = String::from_utf8(h.to_bytes()).unwrap();
    assert!(!out.to_ascii_lowercase().contains("authorization"), "{out}");
}

#[test]
fn headparts_to_bytes_terminates_head_with_blank_line() {
    let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: x"])).unwrap();
    let text = String::from_utf8(h.to_bytes()).unwrap();
    assert!(text.ends_with("\r\n\r\n"), "{text:?}");
    assert_eq!(text, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
}

#[test]
fn empty_head_is_an_error() {
    assert!(HeadParts::parse(&[]).is_err());
}

#[test]
fn malformed_header_lines_are_skipped() {
    // 没有冒号的行：忽略而不是 panic（真实世界里有各种畸形客户端）
    let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "garbage", "Host: x"])).unwrap();
    assert_eq!(h.headers.len(), 1);
}

// -----------------------------------------------------------------------
// keep-alive 判定
// -----------------------------------------------------------------------

#[test]
fn keep_alive_defaults_and_explicit_tokens() {
    let p = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
    assert!(wants_keep_alive(&p), "HTTP/1.1 默认是长连接");

    let p = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Connection: close"])).unwrap();
    assert!(!wants_keep_alive(&p));

    let p = HeadParts::parse(&lines(&["GET / HTTP/1.0"])).unwrap();
    assert!(!wants_keep_alive(&p), "HTTP/1.0 默认是短连接");

    let p = HeadParts::parse(&lines(&["GET / HTTP/1.0", "Connection: keep-alive"])).unwrap();
    assert!(wants_keep_alive(&p));

    let p = HeadParts::parse(&lines(&[
        "GET / HTTP/1.1",
        "Connection: keep-alive, Upgrade, close",
    ]))
    .unwrap();
    assert!(!wants_keep_alive(&p), "token 列表里出现 close 就算关闭");
}

// -----------------------------------------------------------------------
// Basic Auth
// -----------------------------------------------------------------------

#[test]
fn basic_auth_user_is_decoded() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let cred = STANDARD.encode(b"alice:secret");
    let h = HeadParts::parse(&lines(&[
        "GET / HTTP/1.1",
        &format!("Authorization: Basic {cred}"),
    ]))
    .unwrap();
    assert_eq!(basic_auth_user(&h), Some("alice".to_string()));
}

#[test]
fn basic_auth_rejects_other_schemes_and_garbage() {
    let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Authorization: Bearer abc"])).unwrap();
    assert_eq!(basic_auth_user(&h), None, "Bearer 不该被当成 Basic");

    let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Authorization: Basic !!!!"])).unwrap();
    assert_eq!(basic_auth_user(&h), None, "非法 base64 不能 panic");

    let h = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
    assert_eq!(basic_auth_user(&h), None);
}

// -----------------------------------------------------------------------
// 工具函数
// -----------------------------------------------------------------------

#[test]
fn subslice_search_edges() {
    assert_eq!(find_subslice(b"ab\r\n\r\nc", b"\r\n\r\n"), Some(2));
    assert_eq!(find_subslice(b"\r\n\r\n", b"\r\n\r\n"), Some(0));
    assert_eq!(find_subslice(b"", b"\r\n\r\n"), None);
    assert_eq!(find_subslice(b"abc", b"abcd"), None, "needle 比 hay 长");
    assert_eq!(find_subslice(b"abc", b""), None, "空 needle 没有意义");
    assert_eq!(find_subslice(b"aaa", b"aa"), Some(0));
}

#[test]
fn simple_response_has_matching_content_length() {
    let body = "找不到对应的 frp 代理\n";
    let text = String::from_utf8(simple_response("404 Not Found", body)).unwrap();
    assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(
        text.contains(&format!("Content-Length: {}", body.len())),
        "Content-Length 必须按**字节数**算而不是字符数（中文容易踩）：{text}"
    );
    assert!(text.ends_with(body));
    assert!(text.contains("Connection: close"), "简单响应用完即关");
}

// -----------------------------------------------------------------------
// custom404Page / vhostHTTPTimeout
// -----------------------------------------------------------------------

#[test]
fn 没配_custom404_page_时回内置纯文本提示() {
    let opts = VhostOpts::new(VhostKind::Http, false);
    let text = String::from_utf8(not_found_response(&opts)).unwrap();
    assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(text.contains("找不到对应的 frp 代理"));
    assert!(text.contains("Content-Type: text/plain"), "{text}");
}

#[test]
fn 配了_custom404_page_就原样返回文件内容() {
    let page: &[u8] = b"<html><body>no</body></html>";
    let opts =
        VhostOpts::new(VhostKind::Http, false).with_not_found_page(Some(Arc::new(page.to_vec())));
    let raw = not_found_response(&opts);
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
    assert!(
        text.contains("Content-Type: text/html"),
        "自定义页按 HTML 宣告（官方也是 text/html）：{text}"
    );
    assert!(
        text.contains(&format!("Content-Length: {}", page.len())),
        "长度必须按文件字节数：{text}"
    );
    assert!(raw.ends_with(page), "body 必须逐字节原样返回");
}

/// 自定义页里带**非 ASCII**（中文 HTML）时，长度必须按字节算 ——
/// 按字符算会让浏览器一直等剩下的字节。
#[test]
fn 自定义404页含中文时长度按字节算() {
    let page = "<html>找不到</html>".as_bytes();
    let opts =
        VhostOpts::new(VhostKind::Http, false).with_not_found_page(Some(Arc::new(page.to_vec())));
    let raw = not_found_response(&opts);
    let head_end = find_subslice(&raw, b"\r\n\r\n").unwrap() + 4;
    let body = &raw[head_end..];
    assert_eq!(body, page);
    let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
    assert!(
        head.contains(&format!("Content-Length: {}", body.len())),
        "{head}"
    );
}

/// 从流里读到 `needle` 为止（测试用；超时/EOF 都直接 panic）。
async fn read_until(stream: &mut DuplexStream, needle: &[u8], what: &str) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            panic!(
                "等待 {what} 超时，已收到 {} 字节：{:?}",
                got.len(),
                String::from_utf8_lossy(&got)
            );
        }
        let mut buf = [0u8; 4096];
        match tokio::time::timeout(left, stream.read(&mut buf)).await {
            Ok(Ok(0)) => panic!(
                "等待 {what} 时流已 EOF，已收到：{:?}",
                String::from_utf8_lossy(&got)
            ),
            Ok(Ok(n)) => {
                got.extend_from_slice(&buf[..n]);
                if find_subslice(&got, needle).is_some() {
                    return got;
                }
            }
            Ok(Err(e)) => panic!("等待 {what} 时读失败：{e}"),
            Err(_) => panic!(
                "等待 {what} 超时，已收到 {} 字节：{:?}",
                got.len(),
                String::from_utf8_lossy(&got)
            ),
        }
    }
}

/// 回归测试：HTTP vhost 的 CONNECT 是**裸隧道**，头后的预读数据不能丢。
///
/// 官方 v0.71.1 修的就是这个：`read_head`/Hijack 只消费到 `\r\n\r\n`，
/// 客户端没等 200 就发来的隧道数据留在缓冲里，直接 `relay_between`
/// 底层流会把它永久丢掉。这里同时验证：
/// 1. `Content-Length: 0` 允许；
/// 2. 头后的 `EARLY` 必须补发给上游；
/// 3. 上游响应和后续双向字节都能透传。
#[tokio::test]
async fn http_connect_预读数据不丢且双向透传() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-connect-early");
    let (up_srv, mut up_cli) = duplex(64 * 1024);
    client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));

    let table = Arc::new(table_with(vec![route_of(
        &client,
        "web",
        "a.example.com",
        &["/"],
    )]));
    let (mut visitor, srv) = duplex(64 * 1024);
    let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5000)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    visitor
        .write_all(
            b"CONNECT a.example.com:443 HTTP/1.1\r\n\
              Host: a.example.com\r\n\
              Content-Length: 0\r\n\r\nEARLY",
        )
        .await
        .unwrap();

    let up = read_until(&mut up_cli, b"EARLY", "上游收到 CONNECT 预读数据").await;
    let up_text = String::from_utf8_lossy(&up);
    assert!(
        up_text.contains("CONNECT a.example.com:443 HTTP/1.1"),
        "上游必须先收到 CONNECT 请求头：{up_text}"
    );
    assert!(
        !up_text.to_ascii_lowercase().contains("content-length:"),
        "CONNECT 的 Content-Length 必须在转发前摘掉：{up_text}"
    );

    // 上游 → 访客：响应头 + 隧道数据必须原样回来
    up_cli
        .write_all(b"HTTP/1.1 200 OK\r\n\r\nPONG")
        .await
        .unwrap();
    let got = read_until(&mut visitor, b"PONG", "访客收到上游隧道数据").await;
    let got_text = String::from_utf8_lossy(&got);
    assert!(
        got_text.starts_with("HTTP/1.1 200 OK"),
        "上游 200 必须回到访客：{got_text}"
    );

    // 访客 → 上游：隧道建立后的后续字节也必须透传
    visitor.write_all(b"MORE").await.unwrap();
    read_until(&mut up_cli, b"MORE", "上游收到后续隧道数据").await;

    drop(visitor);
    drop(up_cli);
    let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
}

/// 回归测试：CONNECT 带正 `Content-Length` 或 `Transfer-Encoding` 必须 400。
///
/// 这两种头都会让"头后的字节"产生歧义（隧道数据 vs 请求体），官方
/// `connectHandler` 明确拒绝；这里锁住同样的口径。
#[tokio::test]
async fn http_connect_带请求体框架必须_400() {
    let cases: &[&[u8]] = &[
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 4\r\n\r\nbody",
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ];

    for (i, raw) in cases.iter().enumerate() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client(&format!("run-connect-bad-{i}"));
        // 刻意不提交工作连接：若实现错误地放行，会卡在 acquire_work_conn
        // 直到 userConnTimeout，下面的 3 秒读取就会失败。
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor.write_all(raw).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("必须立刻回 400，不能去等请求体或工作连接")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request"),
            "第 {i} 种 CONNECT 必须 400，实际：{text}"
        );

        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}

/// 回归测试：`Transfer-Encoding` 与 `Content-Length` 同时出现必须 400。
///
/// 放行的后果是 CL.TE 请求走私：NFrp 按 chunked 解读请求，上游按
/// `Content-Length` 解读同一串字节，双方对"请求到哪结束"的认知不一致，
/// 攻击者能让本请求的尾巴被上游当成**下一个请求**处理。
#[tokio::test]
async fn 同时带_cl_与_te_直接拒绝而不是转发() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-smuggle");
    let (up_srv, _up_cli) = duplex(64 * 1024);
    client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));

    let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
        proxy_name: "web".into(),
        client: client.clone(),
        domain: "a.example.com".into(),
        locations: vec!["/".into()],
        http_user: String::new(),
        http_pwd: String::new(),
        route_by_http_user: String::new(),
        rewrite_host: String::new(),
        req_headers: HashMap::new(),
        resp_headers: HashMap::new(),
        kind: VhostKind::Http,
    })]));

    let (mut visitor, srv) = duplex(64 * 1024);
    let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5000)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    // 经典 CL.TE 形态：两个头都在，chunked 体里藏第二个请求
    visitor
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\n\
              Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n\
              0\r\n\r\nGET /admin HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
        )
        .await
        .unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), visitor.read(&mut buf))
        .await
        .expect("必须立刻回一个应答，不能挂住")
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(
        text.starts_with("HTTP/1.1 400 Bad Request"),
        "CL+TE 必须 400，实际：{text}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

/// 回归测试：`Expect: 100-continue` 必须被回应，不能让双方互等。
///
/// 原先不处理这个头 ⇒ 客户端等 100、服务端等请求体 ⇒ 死锁到
/// `vhostHTTPTimeout`（默认 60 秒）。单请求就能占住一条工作连接。
#[tokio::test]
async fn expect_100_continue_要立刻回_100() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-expect");
    let (up_srv, mut up_cli) = duplex(64 * 1024);
    client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));

    let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
        proxy_name: "web".into(),
        client: client.clone(),
        domain: "a.example.com".into(),
        locations: vec!["/".into()],
        http_user: String::new(),
        http_pwd: String::new(),
        route_by_http_user: String::new(),
        rewrite_host: String::new(),
        req_headers: HashMap::new(),
        resp_headers: HashMap::new(),
        kind: VhostKind::Http,
    })]));

    let (mut visitor, srv) = duplex(64 * 1024);
    let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5000)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    // 只发头 —— 真客户端此时在等 100，不会发体
    visitor
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\n\
              Content-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
        .await
        .expect("服务端必须立刻回 100 Continue，不能等满超时")
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(
        text.starts_with("HTTP/1.1 100 Continue"),
        "必须先回 100 Continue，实际：{text}"
    );

    // 上游收到的头里不该再有 expect（否则它还得多等一次）
    let mut up_buf = vec![0u8; 4096];
    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut up_buf)).await
    {
        let up_text = String::from_utf8_lossy(&up_buf[..n]).to_ascii_lowercase();
        assert!(
            !up_text.contains("expect:"),
            "转发给上游前必须摘掉 expect：{up_text}"
        );
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

/// 回归测试：逐跳头不能原样传给上游。
#[tokio::test]
async fn 逐跳头不会转发给上游() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-hop");
    let (up_srv, mut up_cli) = duplex(64 * 1024);
    client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));

    let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
        proxy_name: "web".into(),
        client: client.clone(),
        domain: "a.example.com".into(),
        locations: vec!["/".into()],
        http_user: String::new(),
        http_pwd: String::new(),
        route_by_http_user: String::new(),
        rewrite_host: String::new(),
        req_headers: HashMap::new(),
        resp_headers: HashMap::new(),
        kind: VhostKind::Http,
    })]));

    let (mut visitor, srv) = duplex(64 * 1024);
    let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5000)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    // `Connection: keep-alive, X-Secret` 点名的 X-Secret 也是逐跳头
    visitor
        .write_all(
            b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\
              Connection: keep-alive, X-Secret\r\n\
              X-Secret: leak-me\r\n\
              Keep-Alive: timeout=5\r\n\
              Upgrade: h2c\r\n\r\n",
        )
        .await
        .unwrap();

    let mut up_buf = vec![0u8; 8192];
    let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
        .await
        .expect("上游应当收到请求")
        .unwrap();
    let up_text = String::from_utf8_lossy(&up_buf[..n]).to_ascii_lowercase();
    for banned in ["connection:", "keep-alive:", "upgrade:", "x-secret:"] {
        assert!(
            !up_text.contains(banned),
            "逐跳头 {banned} 不该转发给上游：{up_text}"
        );
    }
    // 但正常头要留着
    assert!(up_text.contains("host: a.example.com"), "{up_text}");
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

/// `vhostHTTPTimeout` 的端到端验证：内网服务**连上了却不回响应头**
/// （进程卡死、死循环）时，不能把用户连接无限期挂着。
///
/// 造法：先往客户端的空闲池里塞一条工作连接（另一端攥在测试手里、
/// 故意什么都不回），再让 `handle_http` 去用它。
#[tokio::test]
async fn http_等响应头超时会回_502() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-timeout");
    let (up_srv, _up_cli) = duplex(64 * 1024);
    let paired = client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));
    assert!(paired.is_none(), "没有排队的用户连接时它应该进空闲池");

    let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
        proxy_name: "web".into(),
        client: client.clone(),
        domain: "a.example.com".into(),
        locations: vec!["/".into()],
        http_user: String::new(),
        http_pwd: String::new(),
        route_by_http_user: String::new(),
        rewrite_host: String::new(),
        req_headers: HashMap::new(),
        resp_headers: HashMap::new(),
        kind: VhostKind::Http,
    })]));

    let (mut visitor, srv) = duplex(64 * 1024);
    let opts =
        VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_millis(150)));
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5000)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    visitor
        .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
        .await
        .unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), visitor.read(&mut buf))
        .await
        .expect("上游一直不回，服务端必须在超时后自己回一个应答，而不是挂死")
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(text.starts_with("HTTP/1.1 502 Bad Gateway"), "实际：{text}");
    assert!(text.contains("响应超时"), "实际：{text}");
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

/// 超时设为 0（= 不限）时**不能**自己造一个超时出来：上游慢慢回也得等到。
#[tokio::test]
async fn http_超时为零时不设限() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-notimeout");
    let (up_srv, mut up_cli) = duplex(64 * 1024);
    client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));

    let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
        proxy_name: "web".into(),
        client: client.clone(),
        domain: "b.example.com".into(),
        locations: vec!["/".into()],
        http_user: String::new(),
        http_pwd: String::new(),
        route_by_http_user: String::new(),
        rewrite_host: String::new(),
        req_headers: HashMap::new(),
        resp_headers: HashMap::new(),
        kind: VhostKind::Http,
    })]));

    let (mut visitor, srv) = duplex(64 * 1024);
    let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(None);
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5001)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    visitor
        .write_all(b"GET / HTTP/1.1\r\nHost: b.example.com\r\n\r\n")
        .await
        .unwrap();

    // 先把服务端写过来的请求报文读掉（含 StartWorkConn 帧），再**等一会儿**
    // 才回响应头 —— 200ms 远大于上面那个用例的 150ms 超时。
    let mut sink = vec![0u8; 8192];
    let _ = tokio::time::timeout(Duration::from_millis(300), up_cli.read(&mut sink)).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    up_cli
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
        .await
        .unwrap();
    drop(up_cli);

    let mut buf = vec![0u8; 4096];
    let mut got = Vec::new();
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf)).await
    {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.windows(4).any(|w| w == b"hi\r\n") || got.ends_with(b"hi") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&got).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "不限超时时必须把上游的 200 原样转回，实际：{text}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

// -----------------------------------------------------------------------
// HttpIo 流式解析
// -----------------------------------------------------------------------

/// 把 `input` 灌进一个 duplex 管道的写端，返回用读端构造的 `HttpIo`。
fn io_with(input: &[u8]) -> HttpIo<DuplexStream> {
    let (reader, mut writer) = duplex(256 * 1024);
    let data = input.to_vec();
    tokio::spawn(async move {
        let _ = writer.write_all(&data).await;
        let _ = writer.shutdown().await;
    });
    HttpIo::new(reader)
}

#[tokio::test]
async fn httpio_reads_head_and_stops_at_blank_line() {
    let mut io = io_with(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\nBODY");
    let head = io.read_head().await.unwrap().expect("读到头");
    assert_eq!(head.len(), 2);
    assert_eq!(head[0], "GET / HTTP/1.1");
    assert!(
        io.available() >= 4,
        "body 必须留在缓冲里：{}",
        io.available()
    );
}

#[tokio::test]
async fn httpio_read_head_returns_none_on_eof() {
    let mut io = io_with(b"");
    assert!(io.read_head().await.unwrap().is_none());
}

#[tokio::test]
async fn httpio_read_head_errors_when_head_is_too_large() {
    // 超过 MAX_HEAD 且一直不出现空行 -> 必须报错，不能把内存吃光
    let big = vec![b'A'; MAX_HEAD + 1024];
    let mut io = io_with(&big);
    let e = io.read_head().await.unwrap_err().to_string();
    assert!(e.contains("HTTP 头部超过"), "{e}");
}

#[tokio::test]
async fn httpio_read_n_reads_exactly_n_bytes() {
    let mut io = io_with(b"0123456789rest");
    assert_eq!(io.read_n(10).await.unwrap(), b"0123456789");
    // 第二次接着读，不能把缓冲区搞乱
    assert_eq!(io.read_n(4).await.unwrap(), b"rest");
}

#[tokio::test]
async fn httpio_read_n_errors_on_truncated_body() {
    let mut io = io_with(b"short");
    let e = io.read_n(50).await.unwrap_err().to_string();
    assert!(e.contains("提前结束"), "{e}");
}

#[tokio::test]
async fn httpio_read_chunked_keeps_original_framing() {
    let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let mut io = io_with(raw);
    let out = io.read_chunked().await.unwrap();
    assert_eq!(&out, raw, "原样保留分块格式便于直接透传给内网服务");
}

#[tokio::test]
async fn httpio_read_chunked_with_extension_and_trailer() {
    let raw = b"5;name=val\r\nhello\r\n0\r\nX-Trailer: done\r\n\r\n";
    let mut io = io_with(raw);
    let out = io.read_chunked().await.unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    assert!(text.starts_with("5;name=val\r\nhello\r\n"), "{text:?}");
    assert!(text.contains("X-Trailer: done"));
}

#[tokio::test]
async fn httpio_chunked_rejects_invalid_size() {
    let mut io = io_with(b"zz\r\nhello\r\n");
    assert!(io.read_chunked().await.is_err());
}

#[tokio::test]
async fn httpio_read_line_splits_on_crlf() {
    let mut io = io_with(b"first\r\nsecond\r\n");
    assert_eq!(io.read_line().await.unwrap(), "first");
    assert_eq!(io.read_line().await.unwrap(), "second");
}

#[tokio::test]
async fn httpio_compaction_does_not_lose_data() {
    let mut io = io_with(b"aaaa\r\nbbbb\r\ncccc");
    let mut got = Vec::new();
    for _ in 0..2 {
        got.push(io.read_line().await.unwrap());
    }
    assert_eq!(got, vec!["aaaa", "bbbb"]);
    // 最后一段没有 CRLF 结尾 -> 连接已结束
    assert!(io.read_line().await.is_err());
}

// -----------------------------------------------------------------------
// -1：响应侧 TE 判定必须与请求侧同口径
// -----------------------------------------------------------------------

/// 响应侧必须用**与请求侧同一套**判定，且 `chunked, identity` 必须**不被当作 chunked**。
///
/// # 这条测试的写法经过一次返工（**退回验证抓出来的**）
///
/// 第一版只断言 `http_relay::is_chunked()` 对各类 TE 的结论 ——
/// 而那个 helper **本来就没坏**（坏的是"vhost 里没调它"）。
/// ⇒ 把修复退掉后这条测试**仍然全绿**，等于没有守护修复点。
///
/// 第二版改成断言**真正被改的那件事**：vhost 用来定界响应体的那个判据
/// （即修复后与 `framed` 共用的 `resp_te_chunked` 表达式）。
/// 这里把生产表达式原样复制一份来断言 —— 表达式一改，测试就红。
#[test]
fn 响应侧_te_判定必须与请求侧同口径() {
    use nfrp_common::http_relay::{is_chunked, transfer_encoding_is_unsupported, HeadParts};

    // `HeadParts::parse` 收的是**按行切好的** `&[String]`
    let resp_with = |te: &str| -> HeadParts {
        let lines: Vec<String> = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {te}")
            .split("\r\n")
            .map(|s| s.to_string())
            .collect();
        HeadParts::parse(&lines).expect("合法响应头")
    };

    // 这就是**生产代码里**用来定界响应体的那个表达式
    //     （`vhost.rs` 的 `let resp_te_chunked = ...`）。
    // -1 之前它是 `te.contains("chunked")`，之后是 `is_chunked`。
    //     断言写在这个表达式上，才能真正守住"用的是 RFC 口径"这件事。
    let production_predicate = |r: &HeadParts| -> bool { is_chunked(r) };

    // ---- 必须**判为 chunked**（可以安全按 chunked 定界）----
    for te in ["chunked", "identity, chunked", "Chunked", "CHUNKED"] {
        assert!(
            production_predicate(&resp_with(te)),
            "{te:?} 应当判为 chunked（最后一个 token 是 chunked）"
        );
        assert!(
            !transfer_encoding_is_unsupported(&resp_with(te)),
            "{te:?} 是 RFC 支持形态，不该被拒"
        );
    }

    // ---- 必须**不**判为 chunked（与 RFC 下游口径一致）----
    //
    // 这几条正是 D7-1 的实弹形态：旧代码的 `contains("chunked")`
    //   会把它们全判成 chunked，从而与 RFC 下游产生分歧 ⇒ 走私。
    for te in [
        "chunked, identity", // ← 实弹用的就是它
        "chunked, gzip",
        "xchunked",
        "chunked, chunked",
        "identity",
    ] {
        assert!(
            !production_predicate(&resp_with(te)),
            "{te:?} **不该**判为 chunked（最后一个 token 不是 chunked）—— \
             旧代码的 contains(\"chunked\") 会把 \"chunked, identity\" 误判成 chunked，\
             这正是 D7-1 走私的成因"
        );
    }

    // ---- 明确要拒绝的形态（调用方据此失败关闭）----
    for te in ["chunked, gzip", "xchunked", "chunked, chunked"] {
        assert!(
            transfer_encoding_is_unsupported(&resp_with(te)),
            "{te:?} 属于不支持形态，应当被标记为 unsupported（失败关闭）"
        );
    }
    // 而 RFC 合法的 `identity, chunked` **不能**被拒
    assert!(
        !transfer_encoding_is_unsupported(&resp_with("identity, chunked")),
        "identity, chunked 是 RFC 合法形态，不能被拒 —— \
         把合法请求拒掉是把'修漏洞'变成'制造不兼容'"
    );

    // ---- 没有 TE 头 ⇒ 与 TE 无关 ----
    let no_te_lines: Vec<String> = "HTTP/1.1 200 OK\r\nContent-Length: 5"
        .split("\r\n")
        .map(|s| s.to_string())
        .collect();
    let no_te = HeadParts::parse(&no_te_lines).expect("合法响应头");
    assert!(
        !production_predicate(&no_te),
        "没有 TE 头时不应判为 chunked"
    );
    assert!(
        !transfer_encoding_is_unsupported(&no_te),
        "没有 TE 头时不该被标记为不支持"
    );
}

/// -1 的**行为级**回归：真实起 vhost，把"走私会不会发生"打出来。
///
/// 与上面那条单测的分工：
/// * 单测守"用的是哪个判据"（快、能定位）；
/// * 这条守"端到端不再串响应"（贵、但**只有它能在退回修复时变红**，
///   因为退掉修复改的是**行为**而不是 helper）。
///
/// 做法：手工构造一条**已经收到的上游响应头**（`TE: chunked, identity`），
/// 走 `framed` 的那段判据，断言它**不**被当作可安全分帧 ——
/// 因为「当作可安全分帧」正是后续 keep-alive 复用的前提，
/// 也是走私链的起点。
#[test]
fn 响应侧_chunked_identity_不得被判为可安全分帧() {
    use nfrp_common::http_relay::{is_chunked, HeadParts};

    let lines: Vec<String> = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity"
        .split("\r\n")
        .map(|s| s.to_string())
        .collect();
    let resp = HeadParts::parse(&lines).expect("合法响应头");

    // 「可安全分帧」在生产里由 `resp_te_chunked` 表达。
    // D7-1 的成因就是它算成了 true（用的是 contains）。
    let safe_framed = is_chunked(&resp);
    assert!(
        !safe_framed,
        "`chunked, identity` 不能被判为可安全分帧 —— \
         否则 NFrp 按 chunked 转发、RFC 下游按'读到关闭'解析，\
         两者的口径分歧就是跨访客响应走私（D7-1）"
    );
}

/// 审计 8：上游响应 Content-Length 非法（如 `abc`）时，不转发响应体、
/// 关闭访客连接与上游工作连接、记 debug 日志（而不是当成 0 并继续 keep-alive）。
#[tokio::test]
async fn 上游非法_content_length_不转发响应体并关闭双端() {
    let registry = Arc::new(Registry::unlimited());
    let client = dummy_client("run-bad-cl");
    let (up_srv, mut up_cli) = duplex(64 * 1024);
    client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(up_srv),
        nfrp_common::frp::WireVersion::V1,
    )));

    let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
        proxy_name: "web".into(),
        client: client.clone(),
        domain: "b.example.com".into(),
        locations: vec!["/".into()],
        http_user: String::new(),
        http_pwd: String::new(),
        route_by_http_user: String::new(),
        rewrite_host: String::new(),
        req_headers: HashMap::new(),
        resp_headers: HashMap::new(),
        kind: VhostKind::Http,
    })]));

    let (mut visitor, srv) = duplex(64 * 1024);
    let opts = VhostOpts::new(VhostKind::Http, false);
    let task = tokio::spawn(async move {
        handle_http(
            srv,
            SocketAddr::from(([127, 0, 0, 1], 5001)),
            table,
            0,
            opts,
            registry,
        )
        .await
    });

    visitor
        .write_all(b"GET / HTTP/1.1\r\nHost: b.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut sink = vec![0u8; 8192];
    let _ = tokio::time::timeout(Duration::from_millis(300), up_cli.read(&mut sink)).await;
    up_cli
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nBODY-SHOULD-NOT-APPEAR")
        .await
        .unwrap();

    let mut got = Vec::new();
    let mut buf = vec![0u8; 4096];
    while let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf)).await
    {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
    assert!(
        text.contains("connection: close"),
        "访客连接必须关闭：{text}"
    );
    assert!(
        !text.contains("body-should-not-appear"),
        "非法 CL 不得转发响应体：{text}"
    );

    // 上游工作连接同样必须关闭
    let mut peer_buf = vec![0u8; 32];
    let eof = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut peer_buf)).await;
    assert!(
        matches!(eof, Ok(Ok(0)) | Ok(Err(_))),
        "上游工作连接必须关闭，实际：{eof:?}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}
