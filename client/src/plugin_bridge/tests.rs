// 原内联测试模块（原样迁移）
use super::*;

fn parts(v: &[&str]) -> HeadParts {
    HeadParts::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
}

fn bridge(kind: &str) -> Bridge {
    let c = BridgeConfig {
        local_addr: "127.0.0.1:8080".into(),
        host_rewrite: String::new(),
        extra_headers: BTreeMap::new(),
        crt_path: String::new(),
        key_path: String::new(),
    };
    match kind {
        "http2http" => Bridge::http2http(c).unwrap(),
        "http2https" => Bridge::http2https(c).unwrap(),
        _ => unreachable!(),
    }
}

fn ctx() -> Ctx<'static> {
    Ctx {
        proxy_name: "p",
        src: Some("203.0.113.7:1234".parse().unwrap()),
    }
}

#[test]
fn 上游主机名解析() {
    assert_eq!(host_part("127.0.0.1:8080"), "127.0.0.1");
    assert_eq!(host_part("example.com:443"), "example.com");
    assert_eq!(host_part("example.com"), "example.com");
    assert_eq!(host_part("[::1]:8080"), "::1");
    assert_eq!(host_part("  a.b:1  "), "a.b");
}

#[test]
fn 绝对形式还原成原始形式() {
    assert_eq!(origin_form("http://a.b/c?d=1"), Some("/c?d=1".to_string()));
    assert_eq!(origin_form("https://a.b"), Some("/".to_string()));
    assert_eq!(origin_form("/c?d=1"), None);
    assert_eq!(origin_form("*"), None);
}

// ==================================================================
// 客户端插件路径补齐服务端已有的防护
//
// 这组测试盯的是"同一语义写了两遍、只加固了一遍"这个模式：
// 服务端 `vhost.rs` 早就做了全套 framing 校验与逐跳头剥离，
// 客户端 `plugin_bridge.rs` 只做了其中一部分。
// ==================================================================

/// **请求 framing 校验**（服务端有、客户端原先一项都没有）。
///
/// 危害是请求走私：`relay_request_body` 用的 `body_length()` 是弱判据
/// （只取第一个同名头、垃圾值静默变 None），与上游的解读可能不一致。
#[test]
fn 客户端插件路径必须做请求_framing_校验() {
    use nfrp_common::http_relay::validate_request_framing as check;

    // 合法请求：三种形态都该放行
    for ok in [
        vec!["POST / HTTP/1.1", "Host: x", "Content-Length: 5"],
        vec!["POST / HTTP/1.1", "Host: x", "Transfer-Encoding: chunked"],
        // `identity, chunked` 是 RFC 允许的（末尾是 chunked）
        vec![
            "POST / HTTP/1.1",
            "Host: x",
            "Transfer-Encoding: identity, chunked",
        ],
        vec!["GET / HTTP/1.1", "Host: x"],
    ] {
        let p = parts(&ok);
        assert!(
            check(&p).is_ok(),
            "合法请求被误拒：{ok:?} -> {:?}",
            check(&p)
        );
    }

    // TE + CL 并存 ⇒ 拒绝（CL.TE 走私）
    let p = parts(&[
        "POST / HTTP/1.1",
        "Host: x",
        "Content-Length: 5",
        "Transfer-Encoding: chunked",
    ]);
    assert!(check(&p).is_err(), "TE 与 CL 并存必须拒绝");

    // 重复的 Content-Length ⇒ 拒绝（CL.CL 走私）
    let p = parts(&[
        "POST / HTTP/1.1",
        "Host: x",
        "Content-Length: 5",
        "Content-Length: 6",
    ]);
    assert!(check(&p).is_err(), "重复的 Content-Length 必须拒绝");

    // 不支持的 TE 形态 ⇒ 拒绝（TE.TE 走私）
    for bad_te in ["chunked, identity", "xchunked", "chunked, gzip"] {
        let p = parts(&[
            "POST / HTTP/1.1",
            "Host: x",
            &format!("Transfer-Encoding: {bad_te}"),
        ]);
        assert!(check(&p).is_err(), "TE={bad_te} 必须拒绝");
    }
}

/// **响应侧必须剥掉全部逐跳头**（原先只处理 `connection` 一个）。
///
/// 实测泄漏场景（审计报告给的复现）：内网服务回
/// `Connection: keep-alive, x-secret` + `x-secret` + `upgrade` + `keep-alive`，
/// 服务端会全部吸收，而客户端把 `x-secret` 等**原样泄漏给公网访客**。
#[test]
fn 客户端响应侧必须剥掉全部逐跳头() {
    use nfrp_common::http_relay::strip_hop_by_hop;

    let mut resp = parts(&[
        "HTTP/1.1 200 OK",
        "Content-Type: text/html",
        "Connection: keep-alive, x-secret",
        "X-Secret: internal-token-abc",
        "Upgrade: h2c",
        "Keep-Alive: timeout=5",
        "Proxy-Authenticate: Basic",
        "Trailer: X-Foo",
        "Te: trailers",
    ]);
    strip_hop_by_hop(&mut resp);

    // 业务头必须留着
    assert_eq!(resp.get("content-type"), Some("text/html"));
    // 常驻逐跳头 + Connection 点名的自定义头，全部不许剩
    for gone in [
        "connection",
        "x-secret", // ← 这就是原先泄漏的那个内部令牌
        "upgrade",
        "keep-alive",
        "proxy-authenticate",
        "trailer",
        "te",
    ] {
        assert!(
            resp.get(gone).is_none(),
            "{gone} 必须被剥掉，实际仍在：{:?}",
            resp.get(gone)
        );
    }
    // 序列化出来也不许含敏感值
    let raw = String::from_utf8(resp.to_bytes())
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        !raw.contains("internal-token-abc"),
        "内网令牌绝不能出现在转发给客户的响应里：{raw}"
    );
}

#[test]
fn http2http_要删掉客户端的_x_forwarded() {
    let b = bridge("http2http");
    let mut req = parts(&[
        "GET / HTTP/1.1",
        "Host: vhost.example.com",
        "X-Forwarded-For: 1.2.3.4",
        "Connection: keep-alive",
    ]);
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
    assert!(
        !raw.to_ascii_lowercase().contains("x-forwarded-for"),
        "http2http 不该透传伪造的 XFF：{raw}"
    );
    assert!(
        raw.contains("Host: vhost.example.com"),
        "Host 默认透传：{raw}"
    );
    assert!(raw.contains("Connection: close"), "{raw}");
}

/// **`http2http` 必须删掉官方删除的完整 4 个头 —— 含 `Forwarded`。**
///
/// # 判据来自官方，不是"我觉得该删哪些"
///
/// 官方 `rewriteHTTPPluginRequest`（`tmp/frp-0.71.0/pkg/plugin/client/http_common.go:36-51`）
/// **自己一个头都不删**；真正删头的是 Go 的 `httputil.ReverseProxy`，
/// 它在调用 `Rewrite` **之前**就把这些头移掉。Go 官方文档原文：
///
/// > The **Forwarded, X-Forwarded, X-Forwarded-Host, and X-Forwarded-Proto**
/// > headers are removed from the outbound request before Rewrite is called.
///
/// ⇒ 官方删 **4 个**；NFrp 原先只删 3 个，**漏了 `Forwarded`**
///   （实测 `tmp/audit7/e_independent/repro_e3_forwarded.py`，6/6：
///   上游收到了 `forwarded`）。
///
/// # 反向也要锁住：**不该删的不能删**
///
/// `X-Real-IP` / `X-Client-IP` / `CF-Connecting-IP` 等 8 个"客户端 IP 类"头
/// **官方也不删**（不在那份清单里）。删它们会偏离官方语义、
/// 破坏依赖这些头的后端 —— 那是"**修得过头**"，
/// 已经因为"修得过头把合法的也拒了"返工过一次。
#[test]
fn http2http_要删掉官方清单里的全部四个头() {
    let b = bridge("http2http");
    let mut req = parts(&[
        "GET / HTTP/1.1",
        "Host: h",
        "Forwarded: for=6.6.6.6",
        "X-Forwarded-For: 6.6.6.6",
        "X-Forwarded-Host: evil.example.com",
        "X-Forwarded-Proto: https",
        // 官方**不删**的两个代表（用来守住"别修得过头"）
        "X-Real-IP: 6.6.6.6",
        "CF-Connecting-IP: 6.6.6.6",
    ]);
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
    let low = raw.to_ascii_lowercase();

    // ---- ① 官方清单里的 4 个必须全删 ----
    for h in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
    ] {
        assert!(
            !low.contains(&format!("{h}:")),
            "★ `{h}` 必须被删除（Go Rewrite 在调用前就移除它）—— \
                 原先漏了 `Forwarded`，与官方语义不一致（E-3）。实际报文：{raw}"
        );
    }

    // ---- ② 官方不删的不能被误删（防"修得过头"）----
    for h in ["x-real-ip", "cf-connecting-ip"] {
        assert!(
            low.contains(&format!("{h}:")),
            "`{h}` **不该**被删 —— 官方也不删它（不在 Go 那份清单里）。\
                 删掉会偏离官方语义、破坏依赖它的后端。实际报文：{raw}"
        );
    }
}

#[test]
fn http2https_要原样透传_x_forwarded() {
    let b = bridge("http2https");
    let mut req = parts(&["GET / HTTP/1.1", "Host: h", "X-Forwarded-For: 1.2.3.4"]);
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
    assert!(raw.contains("X-Forwarded-For: 1.2.3.4"), "{raw}");
    // 官方 http2https 不补 X-Forwarded-Proto
    assert!(!raw.contains("X-Forwarded-Proto"), "{raw}");
}

#[test]
fn https2http_要补_x_forwarded_并追加真实客户端_ip() {
    // 直接构造（不加载证书，测的是改写逻辑）
    let b = Bridge {
        in_tls: Some(Arc::new(
            rustls::ServerConfig::builder_with_provider(nfrp_common::frp::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCerts)),
        )),
        out_tls: false,
        raw: false,
        local_addr: "127.0.0.1:8080".into(),
        host_rewrite: String::new(),
        extra_headers: BTreeMap::new(),
        set_x_forwarded: true,
    };
    let mut req = parts(&[
        "GET / HTTP/1.1",
        "Host: vhost.example.com",
        "X-Forwarded-For: 10.0.0.1",
    ]);
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
    assert!(
        raw.contains("X-Forwarded-For: 10.0.0.1, 203.0.113.7"),
        "必须追加**真实客户端** IP：{raw}"
    );
    assert!(raw.contains("X-Forwarded-Host: vhost.example.com"), "{raw}");
    assert!(raw.contains("X-Forwarded-Proto: https"), "{raw}");
}

#[test]
fn host_rewrite_与自定义头生效() {
    let mut b = bridge("http2http");
    b.host_rewrite = "backend.internal".into();
    b.extra_headers.insert("X-From-Where".into(), "frp".into());
    let mut req = parts(&["GET /a?b=1 HTTP/1.1", "Host: old"]);
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
    assert!(raw.starts_with("GET /a?b=1 HTTP/1.1\r\n"), "{raw}");
    assert!(raw.contains("Host: backend.internal"), "{raw}");
    assert!(raw.contains("X-From-Where: frp"), "{raw}");
    assert!(!raw.contains("Host: old"), "{raw}");
}

#[test]
fn 绝对形式请求行会被还原() {
    let b = bridge("http2http");
    let mut req = parts(&["GET http://vhost.example.com/a?b=1 HTTP/1.1", "Host: x"]);
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
    assert!(raw.starts_with("GET /a?b=1 HTTP/1.1\r\n"), "{raw}");
}

#[test]
fn 升级请求必须留着_connection_和_upgrade() {
    let b = bridge("http2http");
    let mut req = parts(&[
        "GET /ws HTTP/1.1",
        "Host: h",
        "Connection: Upgrade",
        "Upgrade: websocket",
    ]);
    assert!(wants_upgrade(&req));
    let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), true)).unwrap();
    assert!(
        raw.to_ascii_lowercase().contains("upgrade: websocket"),
        "{raw}"
    );
    assert!(
        raw.to_ascii_lowercase().contains("connection: upgrade"),
        "{raw}"
    );
    assert!(
        !raw.contains("Connection: close"),
        "升级时不能改成 close：{raw}"
    );
}

#[test]
fn 没有_upgrade_头的_connection_upgrade_不算升级() {
    assert!(!wants_upgrade(&parts(&[
        "GET / HTTP/1.1",
        "Connection: upgrade"
    ])));
    assert!(!wants_upgrade(&parts(&["GET / HTTP/1.1", "Upgrade: h2c"])));
    assert!(wants_upgrade(&parts(&[
        "GET / HTTP/1.1",
        "Connection: TE, Upgrade",
        "Upgrade: h2c"
    ])));
}

// ------------------------------------------------------------------
// 真跑一遍：起一个假上游，内存管道当工作连接，走完整的 `serve` 流程。
//
// 上面那些改写断言只能证明"头拼得对"，证明不了"请求真到了上游、
// 响应真回到了客户端"。尤其**请求体**那条：实现一旦退化成"读到 EOF"，
// 改写断言照样全绿，只有这种真跑会挂住（由超时抓出来）。
// ------------------------------------------------------------------

use std::net::SocketAddr;
use std::time::Duration;

use nfrp_common::http_relay::find_subslice;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const TIMEOUT: Duration = Duration::from_secs(5);

/// 从流里读出一条完整请求：请求头 + 按 `Content-Length` 声明的体。
async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    let head_end = loop {
        let n = tokio::time::timeout(TIMEOUT, s.read(&mut b))
            .await
            .expect("上游读请求头超时")
            .expect("上游读请求头出错");
        assert!(
            n > 0,
            "头没读完客户端就断了：{:?}",
            String::from_utf8_lossy(&got)
        );
        got.extend_from_slice(&b[..n]);
        if let Some(i) = find_subslice(&got, b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&got[..head_end]).to_ascii_lowercase();
    let want: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    while got.len() < head_end + want {
        let n = tokio::time::timeout(TIMEOUT, s.read(&mut b))
            .await
            .expect("上游读请求体超时")
            .expect("上游读请求体出错");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&b[..n]);
    }
    got
}

/// 上游收一条请求 → 回固定响应 → 把收到的原始请求交回来对账。
async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, reply: &[u8]) -> Vec<u8> {
    let got = read_request(&mut s).await;
    s.write_all(reply).await.expect("上游写响应失败");
    s.flush().await.expect("上游 flush 失败");
    got
}

/// 明文假上游。
async fn fake_upstream(reply: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定假上游失败");
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let (s, _) = l.accept().await.expect("假上游 accept 失败");
        serve_one(s, reply).await
    });
    (addr, h)
}

/// TLS 假上游。出站客户端不校验证书，所以用 frp 那套自签证书就能握上手。
#[allow(clippy::type_complexity)]
async fn fake_tls_upstream(reply: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定假上游失败");
    let addr = l.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let (s, _) = l.accept().await.expect("假上游 accept 失败");
        let s = TlsAcceptor::from(nfrp_common::frp::tls::server_config().unwrap())
            .accept(s)
            .await
            .expect("假上游 TLS 握手失败");
        serve_one(s, reply).await
    });
    (addr, h)
}

/// 假上游：accept 后**永远沉默**（不回任何字节）。
///
/// - `got`：已经读到对端第一段数据（明文请求 / TLS ClientHello）时汇报
///   —— 用例据此确认"插件真的连上并走到了等待点"再撤离访问方；
/// - `closed`：看守到对端关闭（EOF/RST）时汇报 —— 用例据此断言
///   "上游连接真的被释放了"。
///
/// 两个通道都只是观测用，mod 里没有超时就靠 300ms 轮询 + 20 次保底收尾。
#[allow(clippy::type_complexity)]
async fn silent_upstream() -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<()>,
    tokio::sync::oneshot::Receiver<()>,
) {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定假上游失败");
    let addr = l.local_addr().unwrap();
    let (got_tx, got_rx) = tokio::sync::oneshot::channel();
    let (cls_tx, cls_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("假上游 accept 失败");
        let mut b = [0u8; 4096];
        // 第一段数据（请求 / ClientHello）读到就汇报，之后闭嘴
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await {
            let _ = got_tx.send(());
        }
        let mut idle = 0u32;
        loop {
            match tokio::time::timeout(Duration::from_millis(300), s.read(&mut b)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(_)) => {}
                Err(_) => {
                    idle += 1;
                    if idle > 20 {
                        break;
                    }
                }
            }
        }
        let _ = cls_tx.send(());
    });
    (addr, got_rx, cls_rx)
}

/// 假上游：读到请求后**延迟**再回响应（模拟合法的慢上游 / 长轮询）。
async fn slow_upstream(reply: &'static [u8], delay: Duration) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("绑定假上游失败");
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.expect("假上游 accept 失败");
        let _ = read_request(&mut s).await;
        tokio::time::sleep(delay).await;
        let _ = s.write_all(reply).await;
        let _ = s.flush().await;
    });
    addr
}

/// 起一个 `Bridge::plain` 并把访问侧端点交给用例（不读响应、不做断言）。
fn spawn_drive(b: Bridge) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>) {
    let (cli, srv) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let ctx = real_ctx();
        b.serve(Box::pin(srv), Vec::new(), &ctx).await
    });
    (cli, task)
}

/// 上游 accept 后悬挂、
/// 访问方撤离（FIN），插件必须**立刻**释放上游连接 —— 而不是像修复前
/// 那样替一个已经离开的访问者一直等响应（每轮访问留 1 条 ESTABLISHED，
/// 公开访问方可反复放大）。
#[tokio::test]
async fn 上游悬挂时访问方撤离必须释放上游连接() {
    let (addr, got, closed) = silent_upstream().await;
    let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, false));
    write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    // 确认插件已经连上并走到"等响应"再撤离（否则断在别处也算过，测不准）
    tokio::time::timeout(Duration::from_secs(2), got)
        .await
        .expect("上游 2s 内应当收到请求")
        .expect("通道不该丢");
    drop(cli); // 访问方撤离
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .expect("访问方撤离后 2s 内上游连接必须被释放")
        .expect("通道不该丢");
    let r = tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("插件应当立即收尾")
        .expect("插件任务不 panic");
    assert!(r.is_ok(), "访问方撤离应当安静收尾：{r:?}");
}

/// 的「关门测试」：`wait_upstream` **不许忙等**。
///
/// 前两次修复（第十五 / 十七轮）都栽在这里：改成 `read_buf` 之后，
/// `loop { select! }` 里总有一路立刻就绪，于是 100% CPU 空转
/// （云端 4 个进程各烧 20 分钟 CPU，本地单进程烧 1288 秒）。
///
/// 所以这里**数 poll 次数**，而不是看耗时：一个永不完成的 fut + 一个沉默
/// 的对端，等 200ms。正常实现只会被 poll 个位数次；忙等会是几十万次。
/// 这条测试是这次重构的验收条件 —— 没有它，同样的错误会第三次发生。
#[tokio::test]
async fn wait_upstream_不许忙等() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll};

    struct Never(Arc<AtomicUsize>);
    impl std::future::Future for Never {
        type Output = Result<()>;
        fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
            // 数到 1 万次就**直接 panic**，而不是靠外面那个 200ms 超时：
            //   忙等会把单线程 runtime 占死，连定时器都轮不到，测试会**挂住**
            //   而不是失败（实测：旧写法跑 60s 还没退出）。挂住的测试在 CI 里
            //   只是一条超时，看不出原因；这里让它在毫秒级给出明确断言。
            if n > 10_000 {
                panic!("wait_upstream 在忙等：已轮询 {n} 次（阈值 10000）");
            }
            Poll::Pending
        }
    }

    let (mut cli, mut srv) = tokio::io::duplex(64);
    let mut io = HttpIo::new(&mut srv);
    // 关键前提：先把**字节灌进缓冲**，模拟"管道化的下一条请求已经到齐"。
    //   这正是前两次翻车的形状 —— 缓冲非空时 `watch_closed` 立刻返回，
    //   `loop { select! }` 就转成了死循环。缓冲空时谁也转不起来，
    //   所以那种测法抓不到忙等（第一版这条测试就写错了）。
    cli.write_all(b"x").await.unwrap();
    io.fill().await.unwrap();
    assert_eq!(io.available(), 1, "前置条件：缓冲里必须有 1 个字节");

    let polls = Arc::new(AtomicUsize::new(0));
    let r = tokio::time::timeout(
        Duration::from_millis(200),
        Bridge::wait_upstream(&mut io, Never(polls.clone())),
    )
    .await;
    assert!(
        r.is_err(),
        "fut 永不完成、对端沉默 ⇒ 应当一直等（200ms 超时）"
    );
    let n = polls.load(Ordering::Relaxed);
    assert!(
        n < 50,
        "wait_upstream 在忙等：200ms 内轮询了 {n} 次（阈值 50）"
    );
}

/// 修之前这条路径在 Linux 上 10 次跑出 5 次 5 秒超时
/// （"插件收到连接却从未把请求转给上游"）。单跑一次抓不住竞态，
/// 所以连跑 20 次 —— 单次失败概率 50% 时，20 次全过的概率是 1e-6。
#[tokio::test]
async fn 端到端_http2http_连跑20次不许偶发挂住() {
    for i in 0..20 {
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (out, r) = drive(
            b,
            b"POST /a HTTP/1.1\r\nHost: vhost.example.com\r\nContent-Length: 5\r\n\
                  Connection: close\r\n\r\nhello",
        )
        .await;
        r.unwrap_or_else(|e| panic!("第 {i} 轮插件应当正常收尾：{e:?}"));
        let up_req = got
            .await
            .unwrap_or_else(|e| panic!("第 {i} 轮上游任务：{e:?}"));
        assert!(
            up_req.ends_with(b"\r\n\r\nhello"),
            "第 {i} 轮请求体必须完整到达上游：{:?}",
            String::from_utf8_lossy(&up_req)
        );
        assert!(
            out.ends_with(b"ok"),
            "第 {i} 轮响应必须完整搬回：{:?}",
            String::from_utf8_lossy(&out)
        );
    }
}

/// （上游 TLS 握手悬挂）：`https2https`
/// 卡在"与上游握手"时访问方撤离，同样必须**立刻**放弃并释放那条 TCP 连接。
#[tokio::test]
async fn 上游tls握手悬挂时访问方撤离必须释放连接() {
    let (addr, got, closed) = silent_upstream().await; // 纯 TCP 沉默，不回应 ClientHello
    let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, true)); // out_tls = true
    write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    // 上游收到 ClientHello ⇒ 插件确实卡在握手里
    tokio::time::timeout(Duration::from_secs(2), got)
        .await
        .expect("上游 2s 内应当收到 ClientHello")
        .expect("通道不该丢");
    drop(cli);
    tokio::time::timeout(Duration::from_secs(2), closed)
        .await
        .expect("访问方撤离后 2s 内上游连接必须被释放")
        .expect("通道不该丢");
    let r = tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("插件应当立即收尾")
        .expect("插件任务不 panic");
    assert!(r.is_ok(), "访问方撤离应当安静收尾：{r:?}");
}

/// （上游 TLS 握手无超时）：访问方
/// 还活着、上游 accept 后沉默时，上游 TLS 握手必须**有界**失败 ——
/// 修复前会永久卡住（连接永不释放）。测试用缩短的超时（800ms）。
#[tokio::test]
async fn 上游tls握手沉默时有界失败() {
    let (addr, _got, _closed) = silent_upstream().await;
    let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, true));
    let t0 = std::time::Instant::now();
    write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let r = tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("上游 TLS 握手必须**有界**失败，不能永久挂住")
        .expect("插件任务不 panic");
    let e = r.expect_err("沉默上游 + 在线访问方：应当报握手超时");
    assert!(format!("{e:#}").contains("超时"), "错误要说清是超时：{e:#}");
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "应当快速失败（test 超时 800ms），实际 {:?}",
        t0.elapsed()
    );
}

/// 反向回归（F8T-1 的兼容性约束）：上游只是**慢**（2s 才出响应）时不能
/// 误伤 —— 访问方在线，响应必须完整送达；"等响应头"阶段故意没有人为
/// 超时（长轮询 / SSE 的合法等待不能被砍）。
#[tokio::test]
async fn 慢响应上游照常送达不误伤() {
    let addr = slow_upstream(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        Duration::from_millis(2000),
    )
    .await;
    let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, false));
    write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    let out = read_resp(&mut cli).await; // TIMEOUT = 5s，2s 的响应在窗口内
    assert!(
        out.starts_with(b"HTTP/1.1 200"),
        "慢上游的响应必须完整送达：{:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(out.ends_with(b"ok"));
    let r = tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("插件应正常收尾")
        .expect("插件任务不 panic");
    assert!(r.is_ok(), "{r:?}");
}

/// 生成一对自签证书落盘，返回 `(crtPath, keyPath)` —— 给 `https2*` / `tls2raw` 用。
fn tmp_cert(tag: &str) -> (String, String) {
    let k = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!("nfrp-plugin-{tag}"));
    std::fs::create_dir_all(&dir).unwrap();
    let crt = dir.join("crt.pem");
    let key = dir.join("key.pem");
    std::fs::write(&crt, k.cert.pem()).unwrap();
    std::fs::write(&key, k.key_pair.serialize_pem()).unwrap();
    (
        crt.to_string_lossy().into_owned(),
        key.to_string_lossy().into_owned(),
    )
}

fn cfg_to(addr: SocketAddr) -> BridgeConfig {
    BridgeConfig {
        local_addr: addr.to_string(),
        host_rewrite: String::new(),
        extra_headers: BTreeMap::new(),
        crt_path: String::new(),
        key_path: String::new(),
    }
}

fn real_ctx() -> Ctx<'static> {
    Ctx {
        proxy_name: "p",
        src: Some("203.0.113.7:1234".parse().unwrap()),
    }
}

async fn write_req<S: AsyncWrite + Unpin>(s: &mut S, b: &[u8]) {
    tokio::time::timeout(TIMEOUT, s.write_all(b))
        .await
        .expect("写请求超时")
        .expect("写请求失败");
}

/// 读到 EOF。超时基本就是"响应没有边界"或请求体那边死锁了。
async fn read_resp<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        match tokio::time::timeout(TIMEOUT, s.read(&mut b)).await {
            Err(_) => panic!("读响应超时，已读到 {:?}", String::from_utf8_lossy(&out)),
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&b[..n]),
            Ok(Err(e)) => panic!("读响应出错：{e}"),
        }
    }
    out
}

/// 把桥接插件接到内存管道的一端，喂一段原始请求，返回 `(响应, serve 结果)`。
async fn drive(b: Bridge, req: &[u8]) -> (Vec<u8>, Result<()>) {
    let (mut cli, srv) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let ctx = real_ctx();
        b.serve(Box::pin(srv), Vec::new(), &ctx).await
    });
    write_req(&mut cli, req).await;
    let out = read_resp(&mut cli).await;
    let r = tokio::time::timeout(TIMEOUT, task)
        .await
        .expect("插件收尾超时")
        .expect("插件任务 panic");
    (out, r)
}

#[tokio::test]
async fn 端到端_http2http_把请求体一起送给上游并把响应搬回来() {
    let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let b = Bridge::http2http(cfg_to(up)).unwrap();
    let (out, r) = drive(
        b,
        b"POST /a?b=1 HTTP/1.1\r\nHost: vhost.example.com\r\n\
              X-Forwarded-For: 1.2.3.4\r\nContent-Length: 5\r\n\
              Connection: close\r\n\r\nhello",
    )
    .await;
    r.expect("插件应当正常收尾");

    let up_req = String::from_utf8(got.await.expect("假上游任务 panic")).unwrap();
    assert!(up_req.starts_with("POST /a?b=1 HTTP/1.1\r\n"), "{up_req}");
    assert!(
        up_req.ends_with("\r\n\r\nhello"),
        "请求体必须完整交给上游（少一个字节上游就会一直等）：{up_req}"
    );
    assert!(
        !up_req.to_ascii_lowercase().contains("x-forwarded-for"),
        "http2http 要删掉伪造的 XFF：{up_req}"
    );
    assert!(up_req.contains("Connection: close"), "{up_req}");

    let resp = String::from_utf8(out).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.ends_with("ok"), "响应体要原样搬回来：{resp}");
}

#[tokio::test]
async fn 端到端_http2https_上游握手与响应都通() {
    let (up, got) = fake_tls_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntls").await;
    let b = Bridge::http2https(cfg_to(up)).unwrap();
    let (out, r) = drive(
        b,
        b"GET / HTTP/1.1\r\nHost: vhost\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
    )
    .await;
    r.expect("插件应当正常收尾");
    assert!(
        String::from_utf8(got.await.unwrap())
            .unwrap()
            .contains("X-Forwarded-For: 1.2.3.4"),
        "http2https 要原样透传 XFF"
    );
    let resp = String::from_utf8(out).unwrap();
    assert!(resp.ends_with("tls"), "{resp}");
}

#[tokio::test]
async fn 端到端_https2http_终止tls并补真实客户端ip() {
    let (crt, key) = tmp_cert("h2h");
    let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let mut c = cfg_to(up);
    c.crt_path = crt;
    c.key_path = key;
    let b = Bridge::https2http(c).unwrap();

    let (cli, srv) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let ctx = real_ctx();
        b.serve(Box::pin(srv), Vec::new(), &ctx).await
    });
    // 客户端这一侧按 TLS 连（插件是 frpc 侧的 TLS 服务端）。
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
        .connect(name, cli)
        .await
        .expect("与插件做 TLS 握手失败");
    let mut tls = Box::pin(tls);
    write_req(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: vhost.example.com\r\nX-Forwarded-For: 10.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
    let out = read_resp(&mut tls).await;
    task.await.unwrap().unwrap();

    let up_req = String::from_utf8(got.await.unwrap()).unwrap();
    assert!(
        up_req.contains("X-Forwarded-For: 10.0.0.1, 203.0.113.7"),
        "要追加真实客户端 IP：{up_req}"
    );
    assert!(up_req.contains("X-Forwarded-Proto: https"), "{up_req}");
    assert!(
        up_req.contains("X-Forwarded-Host: vhost.example.com"),
        "{up_req}"
    );
    assert!(String::from_utf8(out)
        .unwrap()
        .starts_with("HTTP/1.1 200 OK"));
}

#[tokio::test]
async fn 端到端_https2https_两端都是tls() {
    let (crt, key) = tmp_cert("h2hs");
    let (up, got) = fake_tls_upstream(b"HTTP/1.1 204 No Content\r\n\r\n").await;
    let mut c = cfg_to(up);
    c.crt_path = crt;
    c.key_path = key;
    let b = Bridge::https2https(c).unwrap();

    let (cli, srv) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let ctx = real_ctx();
        b.serve(Box::pin(srv), Vec::new(), &ctx).await
    });
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
        .connect(name, cli)
        .await
        .expect("与插件做 TLS 握手失败");
    let mut tls = Box::pin(tls);
    write_req(
        &mut tls,
        b"GET /x HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    )
    .await;
    let out = read_resp(&mut tls).await;
    task.await.unwrap().unwrap();
    assert!(String::from_utf8(got.await.unwrap())
        .unwrap()
        .starts_with("GET /x HTTP/1.1"));
    assert!(String::from_utf8(out).unwrap().contains("204 No Content"));
}

#[tokio::test]
async fn 端到端_tls2raw_不解析http直接裸对流拷() {
    // 上游是个"收到 EOF 再回吐"的裸回显服务：能证明过去的是**明文**而不是 HTTP。
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap();
    let got = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.flush().await.unwrap();
        buf
    });

    let (crt, key) = tmp_cert("t2r");
    let mut c = cfg_to(up);
    c.crt_path = crt;
    c.key_path = key;
    let b = Bridge::tls2raw(c).unwrap();

    let (cli, srv) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move {
        let ctx = real_ctx();
        b.serve(Box::pin(srv), Vec::new(), &ctx).await
    });
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
        .connect(name, cli)
        .await
        .expect("与插件做 TLS 握手失败");
    let mut tls = Box::pin(tls);
    write_req(&mut tls, b"raw-bytes-not-http").await;
    tls.shutdown().await.expect("关掉 TLS 写方向失败");
    let out = read_resp(&mut tls).await;
    task.await.unwrap().unwrap();

    assert_eq!(
        got.await.unwrap(),
        b"raw-bytes-not-http",
        "上游该收到明文原样"
    );
    assert_eq!(out, b"raw-bytes-not-http", "回程也要原样");
}

// ---- 一个"永远不返回证书"的解析器，只为把 ServerConfig 造出来 ----
#[derive(Debug)]
struct NoCerts;
impl rustls::server::ResolvesServerCert for NoCerts {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        None
    }
}
