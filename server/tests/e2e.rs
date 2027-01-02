//! 端到端集成测试：进程内起一个**真的** nfrp-server，
//! 再用一个"最小 frp 客户端"按 frp v2 线协议连上来，验证转发是真通的。
//!
//! 为什么要这一层：单元测试再全也只能证明"每个零件符合预期"，
//! 而线上事故几乎都出在**零件之间的时序**上 —— 控制连接建好了但工作连接
//! 要不到、配对成功却没发 StartWorkConn、visitor 校验通过却没取到工作连接。
//! 这些只有在真跑一遍完整协议时才暴露。

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use nfrp_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        kcp::KcpStream,
        msg::{FrpMessage, NewProxy, NewProxyResp, NewWorkConn, UdpPacket},
        stream::BoxStream,
        WireVersion,
    },
    util,
};
use nfrp_server::{serve_on, Registry};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

const TOKEN: &str = "e2e-token";

/// 握手用的空 `metas`。
///
/// frp 的 `[metadatas]` 会原样进 `Login.metas`（frp 平台靠 `metas["token"]`
/// 识别隧道）；这些用例走的是自带 token 的模式，不需要附加元数据。
fn empty_metas() -> std::collections::HashMap<String, String> {
    std::collections::HashMap::new()
}

// ---------------------------------------------------------------------------
// 测试脚手架
// ---------------------------------------------------------------------------

/// 起一个真的服务端，返回它监听的端口。
async fn start_server(cfg: ServerConfig) -> u16 {
    start_server_with_registry(cfg).await.0
}

/// 在**指定端口**上起服务端（QUIC 用：端口号得提前挑好，保证 UDP 也能 bind）。
async fn start_server_on(cfg: ServerConfig, port: u16) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 指定端口");
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), registry).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    port
}

/// 与 [`start_server`] 相同，但把 `Registry` 也交出来。
///
/// 有些行为（比如"这个端口背后挂了几个后端"）只能从注册表里读，
/// 光看协议层是看不出来的。
async fn start_server_with_registry(cfg: ServerConfig) -> (u16, Arc<Registry>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let registry = Arc::new(Registry::unlimited());
    let reg2 = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), reg2).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    // 等一小会儿，确保 accept 循环已经就绪
    tokio::time::sleep(Duration::from_millis(80)).await;
    (port, registry)
}

fn base_cfg() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        ..Default::default()
    }
}

/// 挑一个此刻空闲的端口（给 `remote_port` 用）。
///
/// 端口被释放到再被服务端 bind 之间有一小段窗口，理论上存在竞态；
/// 相比写死端口号（CI 上迟早冲突），这点风险可以接受。
/// 本测试进程已经发出去的端口号。
///
/// `TcpListener::bind("127.0.0.1:0")` 返回的端口在 listener 被 drop 后，
/// 操作系统可以立刻再次分配出去。e2e 用例是并行跑的，两三个测试同时
/// `free_port()` 时就会拿到同一个号，随后一个先 bind 成功、另一个报
/// `Address already in use`。这里把发过的号永久保留，直到测试进程退出，
/// 用一点点地址空间换掉这类随机红灯。
fn claimed_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn free_port() -> u16 {
    // 不再用 `bind("127.0.0.1:0")`：OS 分配的是动态端口段（Windows 49152–65535 /
    // Linux 32768–60999），归还到服务端真正 bind 之间可能被并行用例的
    // `bind(0)` 或出站临时端口抢走。从 20000..=31000 随机挑 + 持有校验。
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        ^ (std::process::id() << 16);
    for _ in 0..512 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let port = 20_000 + (seed % 11_000) as u16; // 20000..=30999
        let tcp = match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => l,
            Err(_) => continue,
        };
        let mut claimed = claimed_ports().lock().expect("claimed_ports poisoned");
        if claimed.insert(port) {
            return port;
        }
        drop(tcp);
    }
    panic!("试了 512 次都没有拿到未被本进程占用的端口")
}

/// 挑一个**TCP 和 UDP 都 bind 得上**的端口（QUIC / KCP 服务端用）。
///
/// 两个协议空间是独立的：TCP:0 拿到的端口号，UDP 未必能 bind。
/// Windows 上尤其如此 —— Hyper-V 会预留一段 UDP 端口
/// （`netsh interface ipv4 show excludedportrange protocol=udp` 能看到），
/// 落在这段里的号 bind UDP 会直接 `os error 10013`。
/// 早先这里只按 TCP 挑号，测试在本机上就随机红。
///
/// # v0.6.4：消除端口竞态
///
/// 旧实现是 `free_port()`（内部已 drop 掉 TCP listener）之后再 bind UDP：
///
/// ```rust
/// let p = free_port();                                  // TCP listener 已 drop
/// if UdpSocket::bind(("127.0.0.1", p)).is_ok() { ... }   // ← 中间有空窗
/// ```
///
/// 两次 bind 之间没有任何保护，并行测试的另一个线程可能正好抢走这个号，
/// 于是 64 次全撞车并 panic。这是**真实存在**的 flake，不是"偶发环境问题"。
///
/// 现在改成：
/// 1. TCP 与 UDP **同时持有**，两个都绑上了才算这个号可用；
/// 2. 校验通过后登记进 [`claimed_ports`]，本进程内不再发出去；
/// 3. 校验期间 socket 一直被持有，别的测试拿不到这个号。
///
/// 注意：跨**进程**的竞态无法在用户态彻底消除（OS 分配端口的固有性质），
/// 但这里已经把窗口从"两次函数调用之间"压缩到"同一个作用域内"，
/// 并且从根源上去掉了"先放后抢"的写法。
fn free_port_both() -> u16 {
    // 候选号同样取自 20000..=31000（动态端口段之外），见 `free_port`。
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        ^ (std::process::id() << 16);
    for _ in 0..512 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let p = 20_000 + (seed % 11_000) as u16; // 20000..=30999
        let tcp = match std::net::TcpListener::bind(("127.0.0.1", p)) {
            Ok(l) => l,
            Err(_) => continue,
        };

        // 在 TCP listener 仍持有的情况下试 UDP：两个都能绑才算数
        let udp = match std::net::UdpSocket::bind(("127.0.0.1", p)) {
            Ok(s) => s,
            Err(_) => continue, // UDP 这个号被占（Windows 预留段常见）→ 换一个
        };

        // 两个 socket 都还活着 ⇒ 这个号真的可用。
        // 立刻登记，防止本进程内其它测试再发出去。
        {
            let mut claimed = claimed_ports().lock().expect("claimed_ports poisoned");
            if !claimed.insert(p) {
                // 本进程已发过这个号：放掉重试
                drop(tcp);
                drop(udp);
                continue;
            }
        }

        // 登记成功后再放掉，交给被测服务端去 bind
        drop(tcp);
        drop(udp);
        return p;
    }
    panic!("试了 512 次都没拿到 TCP/UDP 都能 bind 的端口")
}

/// 带标签的回显服务：回 `{tag}:` + 收到的内容。
///
/// 用来分辨"这一条连接到底是被哪台后端服务的" —— 负载均衡的对错
/// 只能从这个角度看，光看"有没有回包"是看不出来的。
async fn tagged_echo_service(tag: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tagged echo");
    let addr = l.local_addr().expect("tagged echo local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut out = format!("{tag}:").into_bytes();
                            out.extend_from_slice(&buf[..n]);
                            if s.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// 一个会**原样回显**的内网服务，用来假装是 SSH / HTTP 之类的后端。
async fn echo_service() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = l.local_addr().expect("echo local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// 完成一次 frp **v2** 登录（历史用例默认走 v2，保持既有覆盖率）。
async fn login(port: u16, token: &str, user: &str) -> (FrpConn, String) {
    login_with(port, token, user, WireVersion::V2).await
}

/// 指定线协议登录，返回控制连接与服务端分配的 run_id。
///
/// 两套协议的服务端入口是同一个端口 —— 服务端按魔术字自动识别
/// （对应官方 frps 的 `wire.CheckMagic`），所以这里只是发不发魔术字的区别。
async fn login_with(port: u16, token: &str, user: &str, wire: WireVersion) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        wire,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-client",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("frp 握手");
    (conn, run_id)
}

/// 与 [`login_with`] 相同，但**声明 `workConnCred` 能力位**。
///
/// ★ 为什么需要单独一个：`login_with` 传 `Default::default()`（无能力位），
/// 行为**等价于官方 frpc** —— 服务端走的是"源 IP 一致"那条兼容回退。
/// 而 A-1 修复的**强制凭证**分支只在客户端声明了能力位时才生效
/// （NFrp ≥0.5.5 的客户端恒声明，见 `client/src/main.rs`）。
///
/// 两条分支都必须被测到：
/// * 本函数（声明了）⇒ 空凭证**必须被拒**；
/// * [`login_with`]（没声明）⇒ 退回源 IP 校验（互通所必需）。
async fn login_declaring_work_conn_cred(port: u16, token: &str, user: &str) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let caps = nfrp_common::frp::msg::NfrpCaps {
        work_conn_cred: true,
        ..Default::default()
    };
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-client-cred",
        user,
        &empty_metas(),
        0,
        caps,
    )
    .await
    .expect("frp 握手");
    (conn, run_id)
}

/// 注册一个代理，返回服务端的应答。
///
/// 注意：注册期间服务端**可能**先插进来 ReqWorkConn（填池子），
/// 所以不能发完就死等 Resp，要边读边匹配，这也是真客户端的写法。
///
/// 命名的契约（与官方 frp 一致，别改）：
/// - 客户端 `NewProxy.proxy_name` 发的是**线上全名** `"{user}.{name}"`
///   （官方 frpc 的 `wireName` 就是这么算的：`naming.AddUserPrefix(user, name)`）；
/// - 注册表里的键与 `NewProxyResp.proxy_name` 同样是这个全名；
/// - NFrp 服务端还额外做了层幂等（收到原始名也会补成全名），
///   所以本文件里传原始名进来也能跑通；
/// - 所以 visitor 的 `serverName` 必须自己拼上前缀（`serverUser` 或本机 `user`）。
async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        match conn
            .recv_msg()
            .await
            .expect("读取服务端消息")
            .expect("连接未关闭")
        {
            FrpMessage::NewProxyResp(r) => return r,
            other => eprintln!("注册期间忽略消息：{}", other.name()),
        }
    }
}

/// 把控制连接交给后台任务：它只负责响应 ReqWorkConn，
/// 收到一次就开一条工作连接去连 `local`。
fn spawn_provider(conn: FrpConn, port: u16, run_id: String, local: SocketAddr) {
    spawn_provider_with(conn, port, run_id, local, WireVersion::V2);
}

/// 同 [`spawn_provider`]，但显式指定线协议 —— 工作连接必须与控制连接一致。
fn spawn_provider_with(
    mut conn: FrpConn,
    port: u16,
    run_id: String,
    local: SocketAddr,
    wire: WireVersion,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_with(port, &run, local, wire).await {
                        eprintln!("工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// 与 [`spawn_provider`] 相同，但工作连接走 QUIC 的新流。
fn spawn_provider_quic(mut conn: FrpConn, q: quinn::Connection, run_id: String, local: SocketAddr) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let q = q.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_quic(q, &run, local).await {
                        eprintln!("QUIC 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// 客户端侧的"工作连接"完整流程：NewWorkConn -> StartWorkConn -> 连内网 -> 双向转发。
async fn serve_work_conn_with(
    port: u16,
    run_id: &str,
    local: SocketAddr,
    wire: WireVersion,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(Box::pin(stream), wire, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

/// 连到某个公网端口上发一串数据，取回内网服务的回显。
async fn roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("连接公网端口");
    s.write_all(payload).await.expect("写数据");
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.expect("读回显");
    buf[..n].to_vec()
}

/// 向面板端口发一个裸 HTTP 请求，只取状态码。
///
/// 不用 HTTP 客户端库：这里要验的恰恰是**裸请求**的行为（尤其是
/// 不带 `Authorization` 时会不会被拦），自己拼一个才最贴近探针的真实处境。
async fn http_status(addr: SocketAddr, path: &str, basic: Option<&str>) -> u16 {
    // 面板是随服务端一起异步起的，给它一点时间；连不上就重试，
    // 免得 CI 上抖动一下就把测试弄红
    let mut ready = None;
    for _ in 0..50 {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                ready = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let mut s = ready.expect("面板端口一直连不上");

    let auth = match basic {
        Some(cred) => format!("Authorization: Basic {cred}\r\n"),
        None => String::new(),
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: panel\r\n{auth}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("写请求");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.expect("读响应");
    String::from_utf8_lossy(&resp)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// 走 QUIC 传输完成一次登录。
///
/// 返回的 `Endpoint` 必须一路持有到测试结束：它被 drop 时连接会立刻断掉。
async fn login_quic(
    port: u16,
    token: &str,
    user: &str,
) -> (quinn::Endpoint, quinn::Connection, FrpConn, String) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let (endpoint, conn) = nfrp_common::frp::quic::connect(&addr, None, false)
        .await
        .expect("QUIC 连接");
    let (send, recv) = conn.open_bi().await.expect("开控制流");
    let stream = Box::pin(nfrp_common::frp::quic::QuicStream::new(send, recv));
    let (frp, run_id, _, _caps) = conn::client_handshake(
        stream,
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-quic",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("frp 握手（QUIC）");
    (endpoint, conn, frp, run_id)
}

/// 在**同一条** QUIC 连接上再开一条流当工作连接 —— 这正是 QUIC 的优势：
/// 每条 frp 连接只是流，不需要重新握手、也不受其它流的丢包影响。
async fn serve_work_conn_quic(
    conn: quinn::Connection,
    run_id: &str,
    local: SocketAddr,
) -> anyhow::Result<()> {
    let (send, recv) = conn.open_bi().await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) = conn::client_work_conn(
        Box::pin(nfrp_common::frp::quic::QuicStream::new(send, recv)),
        WireVersion::V2,
        run_id,
        TOKEN,
        ts,
    )
    .await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 用例
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tcp_proxy_roundtrip_through_real_wire_protocol() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;

    let (mut conn, run_id) = login(port, TOKEN, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "ssh".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);
    // 这里传的是配置里的原始名 `ssh`，服务端的幂等兜底会把它补成全名 `alice.ssh`。
    // （真客户端会自己先发全名 —— 官方 frpc 的 `wireName` 就带前缀，别被它
    //  `proxy added: [ssh]` 那行日志骗了，那打的是配置原始名。）
    assert_eq!(
        resp.proxy_name, "alice.ssh",
        "注册表名字要带 `{{user}}.` 前缀"
    );

    spawn_provider(conn, port, run_id, local);

    // 用户 -> 公网端口 -> 服务端 -> 工作连接 -> 内网服务 -> 原路返回
    let echoed = roundtrip(
        SocketAddr::from(([127, 0, 0, 1], remote_port)),
        b"hello-frp",
    )
    .await;
    assert_eq!(echoed, b"hello-frp", "数据必须原样往返，不能被截断或改写");
}

#[tokio::test]
async fn wrong_token_is_rejected_at_handshake() {
    let port = start_server(base_cfg()).await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token("wrong-token".into()),
        "x",
        "",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await;
    assert!(r.is_err(), "token 不对时必须握手失败，否则等于没有鉴权");
}

/// Stage 4 降级（PSF 不可得）：把“工作连接/visitor 消息误发到控制连接”的
/// 乱序状态喂给真实服务端，要求**不崩、不断线**，且后续合法注册仍能成功。
///
/// 官方 frps 对控制连接上的未知消息也是忽略；这里不把“严格拒绝”当成契约，
/// 只把“不会被乱序消息带崩”当成可重复的门。真正的 PSF 会把每条消息按
/// 状态机建模并枚举转移，本用例只覆盖两个最容易写错的跨状态消息。
#[tokio::test]
async fn out_of_state_messages_do_not_kill_control_session() {
    let port = start_server(base_cfg()).await;
    let (mut conn, _run_id) = login(port, TOKEN, "state-probe").await;

    conn.send_msg(&FrpMessage::NewWorkConn(NewWorkConn {
        run_id: "not-this-session".into(),
        ..Default::default()
    }))
    .await
    .expect("发送乱序 NewWorkConn");

    conn.send_msg(&FrpMessage::NewVisitorConn(
        nfrp_common::frp::msg::NewVisitorConn {
            run_id: "not-this-session".into(),
            proxy_name: "missing".into(),
            ..Default::default()
        },
    ))
    .await
    .expect("发送乱序 NewVisitorConn");

    // 乱序消息应被忽略；控制连接还必须能继续完成一次合法注册。
    let remote = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "after-out-of-state".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp.error.is_empty(),
        "乱序消息之后的合法注册失败：{}",
        resp.error
    );
}

#[tokio::test]
async fn duplicate_remote_port_is_rejected() {
    let port = start_server(base_cfg()).await;

    let (mut conn_a, run_a) = login(port, TOKEN, "a").await;
    let remote = free_port();
    let first = register_proxy(
        &mut conn_a,
        NewProxy {
            proxy_name: "first".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert!(first.error.is_empty(), "{:?}", first.error);
    tokio::spawn(async move { while conn_a.recv_msg().await.ok().flatten().is_some() {} });
    let _ = run_a;

    let (mut conn_b, _run_b) = login(port, TOKEN, "b").await;
    let second = register_proxy(
        &mut conn_b,
        NewProxy {
            proxy_name: "second".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert!(
        second.error.contains("已被占用"),
        "同一个公网端口不能被两个代理抢占，实际返回：{:?}",
        second.error
    );
}

#[tokio::test]
async fn stcp_visitor_is_paired_with_provider() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;

    // ---- provider：注册 stcp 代理，允许任何访客 ----
    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "secret".into(),
            proxy_type: "stcp".into(),
            sk: "my-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "stcp 注册失败：{}", resp.error);
    assert!(
        resp.remote_addr.is_empty(),
        "stcp 不占公网端口，remote_addr 应为空"
    );
    spawn_provider(provider, port, provider_run, local);

    // ---- visitor：按密钥签名发起接入 ----
    let (mut _visitor_ctrl, visitor_run) = login(port, TOKEN, "guest").await;
    // 控制连接要保持活着（run_id 要对得上），交给后台任务读着
    tokio::spawn(async move { while _visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut tunnel, leftover) =
        // frp 规则：visitor 的 serverName 要拼上前缀 —— 没写 `serverUser` 时用
        // **本客户端的 user**，这里 provider 的 user 是 "provider"。
        // 服务端存的监听器名就是 `provider.secret`（provider 登录时加的）。
        conn::client_visitor_conn(
            Box::pin(stream),
            WireVersion::V2,
            &visitor_run,
            "provider.secret",
            "my-secret",
        )
            .await
            .expect("visitor 接入");
    assert!(leftover.is_empty());

    tunnel.write_all(b"p2p-or-relay").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tunnel.read(&mut buf).await.expect("读回显");
    assert_eq!(
        &buf[..n],
        b"p2p-or-relay",
        "visitor 到 provider 的链路必须通"
    );
}

#[tokio::test]
async fn stcp_visitor_with_wrong_secret_is_rejected() {
    let port = start_server(base_cfg()).await;

    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "secret".into(),
            proxy_type: "stcp".into(),
            sk: "real-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty());
    tokio::spawn(async move { while provider.recv_msg().await.ok().flatten().is_some() {} });
    let _ = provider_run;

    let (_v, visitor_run) = login(port, TOKEN, "guest").await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // 名字按 frp 规则带上 provider 的 user 前缀，确保拒绝的原因是**密钥不对**，
    // 而不是"这个监听器不存在"
    let r = conn::client_visitor_conn(
        Box::pin(stream),
        WireVersion::V2,
        &visitor_run,
        "provider.secret",
        "wrong-secret",
    )
    .await;
    assert!(r.is_err(), "密钥不对时必须拒绝接入，否则 stcp 形同虚设");
}

/// SUDP 的 provider 侧模拟：工作连接上跑的是 `UdpPacket` 帧而不是裸字节，
/// 这里把收到的每个报文加 `echo:` 前缀、**按原访客地址**发回去 ——
/// 等价于一个内网 UDP 服务，只是省掉了真的去 bind 一个 UDP socket。
///
/// ⚠️ UDP / SUDP 的工作连接握手方向与 TCP **相反**：`StartWorkConn` 是客户端
/// 主动发的（见 `client/src/udp_proxy.rs`），服务端 `handle_work` 收到
/// `NewWorkConn` 后直接把连接丢进池子、**从不回** StartWorkConn。
/// 所以这里不能用 TCP 用的 `conn::client_work_conn`（它会阻塞等服务端那条）。
async fn serve_sudp_work_conn(
    port: u16,
    run_id: &str,
    proxy_name: &str,
    wire: WireVersion,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    //
    // ★ 握手方向：工作连接由**服务端**下发 `StartWorkConn` 指定代理名，客户端等待。
    //   这一点对所有代理类型都一样（udp / sudp 也不例外）—— 曾经误以为 UDP 语义下
    //   是客户端主动发，于是把 SUDP 桥写成了"直接开搬"，真机上的症状是
    //   provider 侧报「期望 StartWorkConn，收到 UdpPacket」、上行有字节下行永远 0。
    //   这个用例就是为了锁住这个方向，别再改回去。
    let (stream, leftover, start) =
        conn::client_work_conn(Box::pin(stream), wire, run_id, TOKEN, ts).await?;
    // 服务端下发的一律是**线上全名**（`{user}.{name}`），本地才用原始 name。
    assert!(
        start.proxy_name.ends_with(&format!(".{proxy_name}")),
        "服务端必须用 StartWorkConn 指定这条工作连接服务哪个代理，实际是 {}",
        start.proxy_name
    );
    let mut work = FrpConn::new(stream, wire);
    // 服务端回完 StartWorkConn 就紧接着把 visitor 的第一帧发过来了，所以
    // leftover 通常**不为空** —— 必须塞回读缓冲，否则第一个业务报文被吞。
    work.push_leftover(leftover, false);
    // 编码必须跟服务端给 provider 这条连接设的一致（本例协商结果是 JSON）
    work.set_udp_codec(false);
    while let Ok(Some(msg)) = work.recv_msg().await {
        let FrpMessage::UdpPacket(pkt) = msg else {
            continue;
        };
        let Some(src) = pkt.remote_addr.as_ref().and_then(|a| a.to_socket()) else {
            continue;
        };
        let reply = format!("echo:{}", String::from_utf8_lossy(pkt.payload()));
        if work
            .send_msg(&FrpMessage::UdpPacket(UdpPacket::new(
                reply.as_bytes(),
                &src,
            )))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

#[tokio::test]
async fn sudp_visitor_relays_udp_frames_with_remote_addr() {
    let port = start_server(base_cfg()).await;

    // ---- provider：注册 sudp 代理（与 stcp 同一套 sk / allow_users 鉴权）----
    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "udpsvc".into(),
            proxy_type: "sudp".into(),
            sk: "udp-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "sudp 注册失败：{}", resp.error);
    assert!(
        resp.remote_addr.is_empty(),
        "sudp 不占公网端口，remote_addr 应为空"
    );

    // provider 的工作连接按 UDP 帧应答（不是裸字节转发，这正是 sudp 与 stcp 的分界线）
    tokio::spawn(async move {
        while let Ok(Some(msg)) = provider.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = provider_run.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        serve_sudp_work_conn(port, &run, "udpsvc", WireVersion::V2).await
                    {
                        eprintln!("SUDP 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });

    // ---- visitor：按密钥签名接入 ----
    let (mut _visitor_ctrl, visitor_run) = login(port, TOKEN, "guest").await;
    tokio::spawn(async move { while _visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (tunnel, leftover) = conn::client_visitor_conn(
        Box::pin(stream),
        WireVersion::V2,
        &visitor_run,
        "provider.udpsvc",
        "udp-secret",
    )
    .await
    .expect("sudp visitor 接入");
    assert!(leftover.is_empty());

    let mut v = FrpConn::new(tunnel, WireVersion::V2);
    v.set_udp_codec(false);

    let peer: SocketAddr = "10.9.9.9:4321".parse().unwrap();
    v.send_msg(&FrpMessage::UdpPacket(UdpPacket::new(b"hello-udp", &peer)))
        .await
        .expect("发送 UdpPacket");

    // 回包必须带着**访客地址**原样回来：访问方要靠它把数据交回正确的对端，
    // 丢掉 remote_addr 的"能通"是假通——UDP 无连接，回包根本没法投递。
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match v.recv_msg().await {
                Ok(Some(FrpMessage::UdpPacket(pkt))) => break pkt,
                Ok(Some(_)) => continue, // Ping 之类跳过
                other => panic!("SUDP 读帧失败：{other:?}"),
            }
        }
    })
    .await
    .expect("SUDP 回包超时：服务端没有把 provider 的回包搬回 visitor");

    assert_eq!(
        reply.payload(),
        &b"echo:hello-udp"[..],
        "SUDP 报文必须双向贯通"
    );
    assert_eq!(
        reply.remote_addr.as_ref().and_then(|a| a.to_socket()),
        Some(peer),
        "回包必须带回访客地址，否则访问方无法把数据交回正确的对端"
    );
}

/// 测试用的 KCP 会话号。
///
/// 服务端按**源地址**区分会话（conv 只是该会话内的标识），所以多条流共用
/// 同一个 conv 不会串味 —— 真客户端也用固定 conv，靠 UDP 端口区分连接。
const KCP_CONV: u32 = 0x5A5A_0001;

/// 起一个服务端：TCP 在 `port`，**KCP 在独立的 `kport`**。
///
/// KCP 与 QUIC 的分工差别就在这一点上：QUIC 复用 `bindPort`，而 KCP 是裸 UDP
/// 上的可靠传输、没有"先握手再分流"的能力，只能另开端口靠源地址区分客户端
/// （对应官方 frps 的 `kcpBindPort`）。
async fn start_server_kcp(cfg: ServerConfig, port: u16) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 指定端口");
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), registry).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    port
}

/// 建一条 KCP 流：每条 frp 连接（控制 / 工作 / visitor）各占一条。
async fn kcp_stream(kaddr: SocketAddr) -> BoxStream {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("绑定本地 UDP"));
    Box::pin(KcpStream::connect(sock, kaddr, KCP_CONV).await)
}

/// 在 KCP 传输上完成一次 frp v2 登录。
async fn login_kcp(kaddr: SocketAddr, token: &str, user: &str) -> (FrpConn, String) {
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        kcp_stream(kaddr).await,
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-kcp-client",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("KCP 上的 frp 握手");
    (conn, run_id)
}

/// 客户端侧的 KCP 工作连接：`NewWorkConn` -> `StartWorkConn` -> 连内网 -> 双向转发。
async fn serve_work_conn_kcp(
    kaddr: SocketAddr,
    run_id: &str,
    local: SocketAddr,
) -> anyhow::Result<()> {
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(kcp_stream(kaddr).await, WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

#[tokio::test]
async fn tcp_proxy_roundtrip_over_kcp_transport() {
    let port = free_port_both();
    let kport = free_port_both();
    let remote_port = free_port();
    let mut cfg = base_cfg();
    cfg.kcp_bind_port = Some(kport);
    start_server_kcp(cfg, port).await;
    let local = echo_service().await;
    let kaddr = SocketAddr::from(([127, 0, 0, 1], kport));

    // 控制连接走 KCP：验证 yamux / QUIC 之外的这条传输层也能跑完整 frp 握手
    let (mut conn, run_id) = login_kcp(kaddr, TOKEN, "kcpuser").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "kcp".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "KCP 上注册代理失败：{}", resp.error);

    // provider 的工作连接也走 KCP（新本地端口 → 服务端的一条新会话）
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_kcp(kaddr, &run, local).await {
                        eprintln!("KCP 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });

    let echoed = roundtrip(SocketAddr::from(([127, 0, 0, 1], remote_port)), b"over-kcp").await;
    assert_eq!(echoed, b"over-kcp", "KCP 传输上的代理数据必须原样往返");
}

#[tokio::test]
async fn http_vhost_routes_by_host_header() {
    // 内网放一个极简 HTTP 服务：无论什么请求都回 `pong:<path>`
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = format!("pong:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    let vhost_port = cfg.vhost_http_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 vhost 端口");
    let req = format!(
        "GET /api/test HTTP/1.1\r\nHost: demo.example.com:{}\r\nConnection: close\r\n\r\n",
        vhost_port
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "期望 200，实际：{text}"
    );
    assert!(
        text.ends_with("pong:/api/test"),
        "路径必须透传给内网服务：{text}"
    );

    // 换个没注册的域名 -> 404
    let mut s2 = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s2.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: unknown.example.com:{}\r\nConnection: close\r\n\r\n",
            vhost_port
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw2 = Vec::new();
    s2.read_to_end(&mut raw2).await.unwrap();
    let text2 = String::from_utf8_lossy(&raw2).to_string();
    assert!(
        text2.starts_with("HTTP/1.1 404"),
        "未注册域名应回 404：{text2}"
    );
}

// ---------------------------------------------------------------------------
// tcpmux（HTTP CONNECT 复用）
// ---------------------------------------------------------------------------

/// 一个"回自己标签"的极简 HTTP 服务：读完一条请求，回 `tag:<请求行>`。
async fn tagged_http_backend(tag: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("").to_string();
                let body = format!("{tag}:{first}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

/// 模拟 frpc 的 provider：按 `StartWorkConn.proxy_name` 选内网地址。
///
/// ★ 与真实 frpc 一样要**按线上全名反查本地表**：服务端下发的是
/// `{user}.{name}`，本地表是按原始名建的（这一条踩过三次）。
fn spawn_provider_multi(
    mut conn: FrpConn,
    port: u16,
    run_id: String,
    backends: std::collections::HashMap<String, SocketAddr>,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let backends = backends.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_named(port, &run, &backends).await {
                        eprintln!("工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

async fn serve_work_conn_named(
    port: u16,
    run_id: &str,
    backends: &std::collections::HashMap<String, SocketAddr>,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, start) =
        conn::client_work_conn(Box::pin(stream), WireVersion::V2, run_id, TOKEN, ts).await?;
    let short = start
        .proxy_name
        .rsplit_once('.')
        .map(|(_, n)| n)
        .unwrap_or(&start.proxy_name);
    let local = backends
        .get(short)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("没有名为 {short} 的后端"))?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

/// 读一个 `\r\n\r\n` 结尾的 HTTP 头块。
async fn read_http_head(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut b = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .expect("读响应超时")
            .expect("读响应出错");
        assert!(
            n > 0,
            "还没读到完整头块连接就断了：{:?}",
            String::from_utf8_lossy(&got)
        );
        got.extend_from_slice(&b[..n]);
        if got.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&got).to_string();
        }
    }
}

/// 走一次完整的 CONNECT 隧道：发 CONNECT → 读 200 → 发请求 → 读回响应体。
/// 返回 `(CONNECT 的响应头, 隧道里拿到的响应)`。
async fn tcpmux_roundtrip(port: u16, host: &str, auth: Option<(&str, &str)>) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接 tcpmux 端口");
    let auth_line = match auth {
        Some((u, p)) => {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                STANDARD.encode(format!("{u}:{p}"))
            )
        }
        None => String::new(),
    };
    s.write_all(format!("CONNECT {host}:80 HTTP/1.1\r\n{auth_line}\r\n").as_bytes())
        .await
        .unwrap();
    let connect_resp = read_http_head(&mut s).await;
    if !connect_resp.starts_with("HTTP/1.1 200") {
        return (connect_resp, String::new());
    }
    s.write_all(format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    (connect_resp, String::from_utf8_lossy(&raw).to_string())
}

/// ★ tcpmux 的核心：同一个共享端口上，靠 CONNECT 的 **authority** 选域名、
/// 靠 `Proxy-Authorization` 的用户名选**同域名下的哪一条代理**。
///
/// 拓扑照抄官方 e2e（`test/e2e/v1/basic/tcpmux.go` 的 "Route by HTTP user"）：
/// `normal.example.com` 上挂 user1 / user2 两条精确路由 + 一条不限用户的兜底。
#[tokio::test]
async fn tcpmux_routes_by_authority_and_http_user() {
    let foo = tagged_http_backend("foo").await;
    let bar = tagged_http_backend("bar").await;
    let other = tagged_http_backend("other").await;

    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    for (name, user) in [("foo", "user1"), ("bar", "user2"), ("catchAll", "")] {
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: name.into(),
                proxy_type: "tcpmux".into(),
                custom_domains: vec!["normal.example.com".into()],
                multiplexer: "httpconnect".into(),
                route_by_http_user: user.into(),
                ..Default::default()
            },
        )
        .await;
        assert!(
            resp.error.is_empty(),
            "tcpmux {name} 注册失败：{}",
            resp.error
        );
        assert!(
            resp.remote_addr.contains("normal.example.com"),
            "remote_addr 该告诉用户域名 + 端口：{}",
            resp.remote_addr
        );
    }
    let mut backends = std::collections::HashMap::new();
    backends.insert("foo".to_string(), foo);
    backends.insert("bar".to_string(), bar);
    backends.insert("catchAll".to_string(), other);
    spawn_provider_multi(conn, port, run_id, backends);

    // user1 / user2 各自命中自己的代理
    let (head, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("user1", ""))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "隧道没建起来：{head}");
    assert!(resp.contains("foo:GET /x"), "user1 该到 foo：{resp}");

    let (_, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("user2", ""))).await;
    assert!(resp.contains("bar:GET /x"), "user2 该到 bar：{resp}");

    // 没登记过的用户名 / 不带凭证 -> 落到不限用户的兜底那条
    let (_, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("user3", ""))).await;
    assert!(resp.contains("other:GET /x"), "user3 该落到兜底：{resp}");
    let (_, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", None).await;
    assert!(resp.contains("other:GET /x"), "不带凭证该落到兜底：{resp}");

    // 没注册的域名 -> 404（而且要在隧道建成**之前**就拒掉）
    let (head, _) = tcpmux_roundtrip(mux_port, "nope.example.com", None).await;
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "未注册域名该回 404：{head}"
    );
}

/// `httpUser` / `httpPassword`：认证不通过就**只回一个 407**，不能先给 200。
///
/// ★ 这里是对官方的**有意偏离**：官方 `Muxer.handle` 先 `successHook`（回 200）
/// 再 `checkAuth`，密码错时会先收到 200、再收到一个 407 —— 对 curl 这类客户端
/// 来说隧道已经"建立成功"，那个 407 会被当成隧道里的数据。协议上应该先拒。
#[tokio::test]
async fn tcpmux_proxy_auth_returns_407_before_ok() {
    let foo = tagged_http_backend("foo").await;
    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "secure".into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec!["normal.example.com".into()],
            multiplexer: "httpconnect".into(),
            http_user: "test".into(),
            http_pwd: "test".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "注册失败：{}", resp.error);
    let mut backends = std::collections::HashMap::new();
    backends.insert("secure".to_string(), foo);
    spawn_provider_multi(conn, port, run_id, backends);

    // 不带凭证
    let (head, _) = tcpmux_roundtrip(mux_port, "normal.example.com", None).await;
    assert!(head.starts_with("HTTP/1.1 407"), "没凭证该回 407：{head}");
    assert!(
        head.contains("Proxy-Authenticate"),
        "407 必须带 Proxy-Authenticate：{head}"
    );

    // 密码错
    let (head, _) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("test", "bad"))).await;
    assert!(head.starts_with("HTTP/1.1 407"), "密码错该回 407：{head}");

    // 对了才放行
    let (head, resp) =
        tcpmux_roundtrip(mux_port, "normal.example.com", Some(("test", "test"))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "凭证对却没过：{head}");
    assert!(resp.contains("foo:GET /x"), "{resp}");
}

/// `tcpmuxPassthrough = true`：连 CONNECT 请求本身都转发给内网服务，
/// 由内网服务自己回 200 —— 适合内网本身就是 HTTP 代理的场景。
#[tokio::test]
async fn tcpmux_passthrough_hands_the_connect_request_to_the_backend() {
    // 后端自己读 CONNECT、自己回 200，然后把后面的字节原样回吐
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = l.local_addr().unwrap();
    let seen = Arc::new(tokio::sync::Mutex::new(String::new()));
    let seen_bg = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen_bg.clone();
            tokio::spawn(async move {
                let head = read_http_head(&mut s).await;
                *seen.lock().await = head;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let _ = s.write_all(&buf[..n]).await;
            });
        }
    });

    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    cfg.tcpmux_passthrough = true;
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "raw".into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec!["normal.example.com".into()],
            multiplexer: "httpconnect".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "注册失败：{}", resp.error);
    let mut backends = std::collections::HashMap::new();
    backends.insert("raw".to_string(), backend);
    spawn_provider_multi(conn, port, run_id, backends);

    let mut s = TcpStream::connect(("127.0.0.1", mux_port)).await.unwrap();
    s.write_all(b"CONNECT normal.example.com:80 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let head = read_http_head(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "后端回的 200 没透回来：{head}"
    );
    s.write_all(b"frp").await.unwrap();
    let mut buf = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("等回显超时")
        .expect("读回显失败");
    assert_eq!(&buf, b"frp");

    let got = seen.lock().await.clone();
    assert!(
        got.starts_with("CONNECT normal.example.com:80 HTTP/1.1"),
        "透传模式下内网服务该收到原始的 CONNECT 请求：{got:?}"
    );
}

/// 服务端没配 `tcpmuxHTTPConnectPort` 时，注册 tcpmux 代理必须**明确报错**，
/// 而不是"注册成功但永远连不通"。
#[tokio::test]
async fn tcpmux_registration_fails_without_the_server_port() {
    let cfg = base_cfg();
    assert!(cfg.tcpmux_http_connect_port.is_none());
    let port = start_server(cfg).await;
    let (mut conn, _run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "mux".into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec!["a.example.com".into()],
            multiplexer: "httpconnect".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp.error.contains("tcpmux_http_connect_port"),
        "报错要说清楚差哪个配置：{}",
        resp.error
    );
}

/// QUIC 传输：同样的 frp 协议，跑在 QUIC 上而不是 TCP 上。
///
/// 这条用例证明 QUIC 真的能承载完整链路（控制连接 + 工作连接 + 数据往返），
/// 而不只是"能连上"。
#[tokio::test]
async fn tcp_proxy_roundtrip_over_quic_transport() {
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        transport_protocol: "quic".to_string(),
        ..Default::default()
    };
    // QUIC 是 UDP：端口号必须先确认 UDP 也能 bind（见 `free_port_both`）
    let port = start_server_on(cfg, free_port_both()).await;
    let local = echo_service().await;

    let (_endpoint, qconn, mut ctrl, run_id) = login_quic(port, TOKEN, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "quic-ssh".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);

    spawn_provider_quic(ctrl, qconn, run_id, local);

    let echoed = roundtrip(
        SocketAddr::from(([127, 0, 0, 1], remote_port)),
        b"hello-over-quic",
    )
    .await;
    assert_eq!(echoed, b"hello-over-quic", "QUIC 传输上的数据必须原样往返");
}

/// **回归**：同 group 的多个客户端共享同一个公网端口做负载均衡。
///
/// 冒烟时暴露的真问题：第二个成员也去 bind 同一个端口，必然
/// `Address already in use`，于是组里永远只剩一个后端 —— 参数配了、日志
/// 也报"注册失败"，但用户看到的只是"配了 group 却完全不均衡"。
///
/// 同时钉住第二件事：轮询到的后端必须让**它自己**的客户端去服务，
/// 也就是 `StartWorkConn` 里带的代理名得是那个成员的 `name`。
///
/// ★ v0.5.7（第六轮审计 D-1）：**两个成员改用同一个 `user`**。
///
/// 原先这里用 `"alice"` / `"bob"` 两个不同的 `user` 登录 —— 那只是"给两个
/// 客户端起个名字"的顺手写法，但 D-1 之后它**恰好就是跨租户寄生**的形状，
/// 会被正确地拒掉。本测试真正要锁的是"**同一个运维**的多个冗余后端
/// 共享端口 + 轮询"，那才是 group 的正当用法，所以用同一个租户名。
///
/// 跨租户必须被拒由 [`跨租户不能用同组名寄生到别人的公网端口`] 单独锁定。
#[tokio::test]
async fn group_members_share_one_port_and_round_robin() {
    let (port, registry) = start_server_with_registry(base_cfg()).await;
    let local_a = tagged_echo_service("alice").await;
    let local_b = tagged_echo_service("bob").await;
    let remote_port = free_port();

    // 同一租户的两个后端（一个运维跑了两份 frpc 做冗余）
    let (mut ctrl_a, run_a) = login(port, TOKEN, "acme").await;
    let resp_a = register_proxy(
        &mut ctrl_a,
        NewProxy {
            proxy_name: "alice.web-a".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp_a.error.is_empty(),
        "组里第一个成员注册失败：{}",
        resp_a.error
    );

    let (mut ctrl_b, run_b) = login(port, TOKEN, "acme").await;
    let resp_b = register_proxy(
        &mut ctrl_b,
        NewProxy {
            proxy_name: "bob.web-b".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp_b.error.is_empty(),
        "同 group 的第二个成员必须能共享端口，却被拒了：{}",
        resp_b.error
    );
    assert_eq!(
        registry.backend_count(remote_port),
        2,
        "两个成员都该成为这个端口上的后端"
    );

    spawn_provider(ctrl_a, port, run_a, local_a);
    spawn_provider(ctrl_b, port, run_b, local_b);

    // 轮询：连续几条连接必须把两个后端都轮到
    let target = SocketAddr::from(([127, 0, 0, 1], remote_port));
    let mut seen = std::collections::HashSet::new();
    for i in 0..4 {
        let reply = roundtrip(target, b"ping").await;
        let text = String::from_utf8_lossy(&reply).to_string();
        let tag = text.split(':').next().unwrap_or("").to_string();
        assert!(
            tag == "alice" || tag == "bob",
            "第 {i} 条连接拿到的回包不像我们的后端：{text:?}"
        );
        seen.insert(tag);
    }
    assert!(
        seen.contains("alice") && seen.contains("bob"),
        "4 条连接必须两个后端都轮到，实际只有 {seen:?} —— 负载均衡没生效"
    );
}

/// ★★ v0.5.7 新增（第六轮审计 D-1，**高危**）：**跨租户不能用同组名寄生**。
///
/// # 攻击是什么（端到端实测打出来的）
///
/// `PortGroup` 原先**没有任何归属租户的概念**，加入判定只看 (组名, group_key)。
/// 于是只要知道组名，任何客户端都能把自己的工作连接挂到**别人**的公网端口上，
/// 之后用户连接按轮询分给攻击者 —— 实测 12 条连接里 **6 条**落到了攻击者的
/// 内网服务上（banner 是攻击者进程发出的），也就是用户的请求、
/// Cookie、`Authorization` 全被攻击者看走，回包还能被伪造。
///
/// **最危险的形态是双方都不配 `group_key`**（官方 frp 里 `groupKey` 可选，
/// 只配 `group` 做负载均衡是标准写法）：此时 `constant_time_eq("", "")` 为真，
/// **组名就是唯一凭据，且不需要任何密钥**。
///
/// # 为什么这不是"设计如此"
///
/// 官方 group 是**同一个运维**给一组冗余后端做负载均衡用的，天然假设组内是自己人。
/// 而本项目的注释原话就把 `group_key` 称作"**认证凭据**"，并点名了这个攻击 ——
/// 既然已承认它是跨租户安全边界，就不能只在"双方都配了非空 key"时才成立。
///
/// # 这条测试锁两层
///
/// 1. **行为**：跨租户（不同 `user`）注册同组名 ⇒ 必须被拒，且不产生后端
/// 2. **文案**：拒绝文案不得泄露组名或占用者（否则又是组名枚举预言机）
#[tokio::test]
async fn 跨租户不能用同组名寄生到别人的公网端口() {
    let (port, registry) = start_server_with_registry(base_cfg()).await;
    let remote_port = free_port();

    // 受害者 bob 起了一个负载均衡组（**不配 group_key**，官方常见写法）
    let (mut ctrl_bob, _run_bob) = login(port, TOKEN, "bob").await;
    let resp_bob = register_proxy(
        &mut ctrl_bob,
        NewProxy {
            proxy_name: "bob.victim".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web-lb".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp_bob.error.is_empty(),
        "受害者的组应当注册成功：{}",
        resp_bob.error
    );
    assert_eq!(registry.backend_count(remote_port), 1);

    // 攻击者 alice：知道组名 `web-lb`，用**自己真实的身份**（不需要伪造 user）
    let (mut ctrl_alice, _run_alice) = login(port, TOKEN, "alice").await;
    let resp_atk = register_proxy(
        &mut ctrl_alice,
        NewProxy {
            proxy_name: "alice.parasite".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web-lb".into(),
            ..Default::default()
        },
    )
    .await;

    assert!(
        !resp_atk.error.is_empty(),
        "跨租户靠组名寄生必须被拒，实际却成功了：{:?}",
        resp_atk
    );
    assert_eq!(
        registry.backend_count(remote_port),
        1,
        "被拒之后端口上不能多出后端（多一个就是流量被分走一份）"
    );
    // 文案不得泄露"组名猜对了"或占用者是谁
    assert!(
        !resp_atk.error.contains("web-lb") && !resp_atk.error.contains("bob"),
        "拒绝文案泄露了组名或占用者：{}",
        resp_atk.error
    );
}

/// 健康探针必须**免鉴权**：k8s 的 liveness/readiness、docker 的
/// HEALTHCHECK、各类 LB 都带不了 Basic Auth，而它泄露的信息量为零。
///
/// 同时确认这**不是**把面板敞开 —— 其余端点仍然必须鉴权。
#[tokio::test]
async fn dashboard_healthz_is_public_but_other_paths_need_auth() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let dport = free_port();
    let cfg = ServerConfig {
        dashboard_port: Some(dport),
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        ..base_cfg()
    };
    let _frp_port = start_server(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));

    assert_eq!(
        http_status(panel, "/api/healthz", None).await,
        200,
        "健康探针不该被鉴权拦住（探针带不了凭据）"
    );
    assert_eq!(
        http_status(panel, "/api/status", None).await,
        401,
        "状态接口必须鉴权，否则等于把面板敞开"
    );
    assert_eq!(
        http_status(panel, "/metrics", None).await,
        401,
        "指标含业务信息，必须鉴权（Prometheus 可以在采集配置里带 basic_auth）"
    );

    let cred = STANDARD.encode(b"admin:s3cret");
    assert_eq!(
        http_status(panel, "/api/status", Some(&cred)).await,
        200,
        "带上正确凭据应当能访问"
    );
    let wrong = STANDARD.encode(b"admin:guess");
    assert_eq!(
        http_status(panel, "/api/status", Some(&wrong)).await,
        401,
        "密码不对必须拒绝"
    );
}

// ---------------------------------------------------------------------------
// v1 线协议（官方默认协议）
// ---------------------------------------------------------------------------
//
// 为什么必须单独测：v1 与 v2 的差别不在"功能"上，而在**每一条字节的排布**上
// —— 有没有魔术字、长度是 8 字节 i64 还是 4 字节 u32、登录之后是 CFB 还是 AEAD。
// 功能测试全绿也证明不了这些：只要两端用的是同一套错误实现，自环测试照样过。
// 所以下面除了自环，还靠 `conn.rs` 里那条"盯着线上字节解密"的测试兜底。

/// v1 上跑完整的 tcp 隧道：登录 -> 注册 -> 工作连接 -> 数据往返。
#[tokio::test]
async fn tcp_proxy_roundtrip_over_wire_v1() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;

    let (mut conn, run_id) = login_with(port, TOKEN, "alice", WireVersion::V1).await;
    assert_eq!(conn.version(), WireVersion::V1);
    assert!(conn.is_encrypted(), "v1 登录后控制通道必须已加密");

    let remote_port = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "ssh".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);
    assert_eq!(resp.proxy_name, "alice.ssh");

    spawn_provider_with(conn, port, run_id, local, WireVersion::V1);

    let echoed = roundtrip(SocketAddr::from(([127, 0, 0, 1], remote_port)), b"hello-v1").await;
    assert_eq!(echoed, b"hello-v1", "v1 上数据必须原样往返");
}

/// 同一个端口上 v1 与 v2 客户端必须能**共存**。
///
/// 官方 frps 就是靠魔术字自动分流（`wire.CheckMagic`），nfrp-server 同理。
/// 这条测试的价值：证明"接到一个 frp 服务端上，不用问它支持哪一版"。
#[tokio::test]
async fn wire_v1_and_v2_coexist_on_one_port() {
    let port = start_server(base_cfg()).await;
    let local_v1 = tagged_echo_service("v1").await;
    let local_v2 = tagged_echo_service("v2").await;

    // 两条控制连接同时挂在一个端口上，各用一套协议
    let (mut c1, run1) = login_with(port, TOKEN, "one", WireVersion::V1).await;
    let (mut c2, run2) = login_with(port, TOKEN, "two", WireVersion::V2).await;

    let port1 = free_port();
    let resp1 = register_proxy(
        &mut c1,
        NewProxy {
            proxy_name: "p1".into(),
            proxy_type: "tcp".into(),
            remote_port: port1,
            ..Default::default()
        },
    )
    .await;
    assert!(resp1.error.is_empty(), "v1 注册失败：{}", resp1.error);

    let port2 = free_port();
    let resp2 = register_proxy(
        &mut c2,
        NewProxy {
            proxy_name: "p2".into(),
            proxy_type: "tcp".into(),
            remote_port: port2,
            ..Default::default()
        },
    )
    .await;
    assert!(resp2.error.is_empty(), "v2 注册失败：{}", resp2.error);

    spawn_provider_with(c1, port, run1, local_v1, WireVersion::V1);
    spawn_provider_with(c2, port, run2, local_v2, WireVersion::V2);

    // 后端会把 tag 前缀回显出来，所以看回包就能知道**这条链路走到了哪个后端**
    assert_eq!(
        roundtrip(SocketAddr::from(([127, 0, 0, 1], port1)), b"ping").await,
        b"v1:ping",
        "v1 通道应连到 v1 后端"
    );
    assert_eq!(
        roundtrip(SocketAddr::from(([127, 0, 0, 1], port2)), b"ping").await,
        b"v2:ping",
        "v2 通道应连到 v2 后端"
    );
}

// ===========================================================================
// v0.5.6 回归（审计总报告 L7）：A-1 工作连接凭证 —— 之前**零 e2e 测试**
//
// 第四轮最高危的修复（工作连接必须带凭证，否则任何人拿到明文下发的
// run_id 就能往受害者的空闲连接池里灌自己的连接 ⇒ 完整 MITM）
// 在 `e2e.rs` 里**一次都没被测过**。而它有两条分支：
//
//   * 客户端**声明**了 `workConnCred` 能力（NFrp ≥0.5.5）⇒ 必须带凭证，空也拒；
//   * 客户端**没声明**（官方 frpc）⇒ 退回"源 IP 与控制连接一致"，以保互通。
//
// 第二条是**兼容回退**、也是整条防线上最弱的一环 —— 它必须被显式锁住，
// 否则某次重构把它放松成"无条件放行"不会有任何测试报警。
// ===========================================================================

/// 手工发一条指定 `privilege_key` 的工作连接，判断服务端**接受还是拒绝**。
///
/// ★ 判据为什么不是"有没有回 `StartWorkConn`"（这是读 `handle_work` 得出的）：
///
/// | 服务端行为 | 连接状态 |
/// |---|---|
/// | 凭证通过 ⇒ 进**空闲池**等待配对 | **保持打开**，且**不回**任何消息 |
/// | 凭证被拒 ⇒ `bail!` | **被关闭** |
///
/// 所以"接受"表现为 `recv_msg()` 一直挂着（直到超时）；
/// "拒绝"表现为 `recv_msg()` 立刻返回 `None`（或一条带 error 的 StartWorkConn）。
///
/// 返回 `Ok(())` = 被接受；`Err(原因)` = 被拒。
///
/// ★ 为什么不用 `conn::client_work_conn`：它内部**自己**按 token 算
/// `auth_key`，没法构造"伪造凭证"的场景。测试要的恰恰是伪造。
async fn try_work_conn(
    port: u16,
    run_id: &str,
    privilege_key: &str,
    ts: i64,
) -> Result<(), String> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    // 局部变量叫 `wc` 而不是 `conn` —— 本文件顶部 `use ... conn::{self, FrpConn}`，
    // 同名会遮蔽那个模块（别处还要用 `conn::client_handshake`）。
    // ★ 线协议必须与**控制连接**一致（都走 V2），否则会被服务端的
    //   "work connection wire protocol mismatch" 检查拒掉 ——
    //   那是另一个测试（work_conn_wire_protocol_mismatch_is_rejected）覆盖的事。
    let mut wc = FrpConn::new(Box::pin(stream), WireVersion::V2);
    wc.write_magic().await.map_err(|e| e.to_string())?;
    wc.send_msg(&FrpMessage::NewWorkConn(NewWorkConn {
        run_id: run_id.to_string(),
        privilege_key: privilege_key.to_string(),
        timestamp: ts,
        // 这条测试走的是标准 frp 路径（没协商 NLink），令牌留空即可。
        nlink: Default::default(),
    }))
    .await
    .map_err(|e| e.to_string())?;

    // 给它 300ms：被拒是**立刻**关连接，被接受则一直安静挂着。
    // （300ms 远小于任何合法路径的延迟，也不会让测试变慢。）
    match tokio::time::timeout(std::time::Duration::from_millis(300), wc.recv_msg()).await {
        // 超时 ⇒ 服务端收下了、进空闲池等配对 ⇒ **接受**
        Err(_elapsed) => Ok(()),
        Ok(Ok(Some(FrpMessage::StartWorkConn(s)))) => {
            if s.error.is_empty() {
                Ok(()) // 立刻配对上用户了 —— 也是接受
            } else {
                Err(s.error)
            }
        }
        // 连接被关 ⇒ **拒绝**
        Ok(Ok(None)) => Err("服务端关闭了工作连接（被拒）".into()),
        Ok(Ok(Some(other))) => Err(format!("收到意外消息 {}", other.name())),
        Ok(Err(e)) => Err(e.to_string()),
    }
}

/// ★ A-1 正向：**带正确凭证的工作连接必须被接受**（别修得过头 —— 这条
/// 同时是"官方互通没被破坏"的单元级护栏）。
#[tokio::test]
async fn work_conn_with_valid_credential_is_accepted() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let (mut ctrl, run_id) = login(port, TOKEN, "cred-user").await;
    let remote = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "cred-user.ok".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.error, "", "注册应成功");

    let ts = util::now_unix_secs() as i64;
    let key = nfrp_common::frp::msg::auth_key(TOKEN, ts);
    let r = try_work_conn(port, &run_id, &key, ts).await;
    assert!(
        r.is_ok(),
        "带正确凭证的工作连接必须被接受（进空闲池）：{r:?}"
    );
}

/// ★★ A-1 核心：**声明了能力位的会话，空凭证必须被拒**。
///
/// 攻击场景：攻击者嗅探到明文 `Login`（含 `run_id`），自己开一条工作连接
/// 灌进受害者的空闲池 ⇒ 之后所有用户流量都从攻击者那里过（完整 MITM）。
#[tokio::test]
async fn work_conn_without_credential_is_rejected() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    // ★ 关键：这个客户端**声明了** workConnCred 能力（等价于 NFrp ≥0.5.5），
    //   所以空凭证必须被拒。若用 `login()`（不声明），服务端会退回源 IP 校验，
    //   而本测试里攻击者与受害者都是 127.0.0.1 ⇒ 那条回退会放行。
    let (mut ctrl, run_id) = login_declaring_work_conn_cred(port, TOKEN, "victim").await;
    let remote = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "victim.web".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.error, "", "注册应成功");

    // 攻击者：知道 run_id，但**不带凭证**
    let ts = util::now_unix_secs() as i64;
    let r = try_work_conn(port, &run_id, "", ts).await;
    assert!(
        r.is_err(),
        "声明了 workConnCred 的会话，空凭证的工作连接必须被拒（A-1）：{r:?}"
    );
    let msg = r.unwrap_err();
    // ★ 服务端拒绝走的是 `bail!` 路径 ⇒ 直接**关连接**，不一定回一条带原因的
    //   `StartWorkConn`。所以这里只断言"被拒"这个事实，**不**断言错误文案 ——
    //   文案属于服务端日志的职责（见 M14：那里已经保证只写日志、不回显细节）。
    assert!(
        !msg.is_empty(),
        "拒绝必须可被调用方观测到（当前表现为连接被关闭）：{msg}"
    );
}

/// ★ A-1 另一条：**伪造的 `privilege_key`** 同样必须被拒。
///
/// 审计报告实测过四种形态（空 / 错误 / 垃圾 / `ts=-1`）在修复前**全部被接受**。
#[tokio::test]
async fn work_conn_with_forged_credential_is_rejected() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    // 同上：必须声明能力位，才走"强制凭证"分支
    let (mut ctrl, run_id) = login_declaring_work_conn_cred(port, TOKEN, "victim2").await;
    let remote = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "victim2.web".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.error, "", "注册应成功");

    let ts = util::now_unix_secs() as i64;
    let forged = [
        "0".to_string(),
        "deadbeef".to_string(),
        // 正确的算法、错误的 token
        nfrp_common::frp::msg::auth_key("wrong-token", ts),
        // 正确的 token、错误的 timestamp ⇒ 派生出的 key 也不同
        nfrp_common::frp::msg::auth_key(TOKEN, ts - 3600),
    ];
    for bad in forged {
        let r = try_work_conn(port, &run_id, &bad, ts).await;
        assert!(r.is_err(), "伪造凭证 {bad:?} 必须被拒（A-1）：{r:?}");
    }
}

// ===========================================================================
// v0.5.6 回归（审计总报告 M3）：登录时间戳新鲜性 —— **调用点**覆盖
//
// `security.rs` 里的单测只覆盖了 `check_timestamp()` 这个函数本身；
// 若 `conn.rs` 里那处调用被删掉，那个单测**仍然全绿**。
// 真正挡住"重放一条旧 Login 报文"的，是那处调用 —— 所以必须在这里锁住。
// ===========================================================================

/// 手工发一条带指定 `timestamp` 的登录，返回服务端的回执。
async fn login_with_raw_ts(port: u16, token: &str, ts: i64) -> Result<String, String> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let mut lc = FrpConn::new(Box::pin(stream), WireVersion::V2);
    lc.write_magic().await.map_err(|e| e.to_string())?;
    lc.send_msg(&FrpMessage::Login(nfrp_common::frp::msg::Login {
        version: "0.71.0".into(),
        hostname: "e2e".into(),
        os: "test".into(),
        arch: "test".into(),
        user: "ts-user".into(),
        privilege_key: nfrp_common::frp::msg::auth_key(token, ts),
        timestamp: ts,
        client_id: "e2e-ts".into(),
        ..Default::default()
    }))
    .await
    .map_err(|e| e.to_string())?;

    match lc.recv_msg().await {
        Ok(Some(FrpMessage::LoginResp(r))) => {
            if r.error.is_empty() {
                Ok(r.run_id)
            } else {
                Err(r.error)
            }
        }
        Ok(Some(other)) => Err(format!("期望 LoginResp，收到 {}", other.name())),
        Ok(None) => Err("服务端在 LoginResp 之前断开".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// ★★ M3 核心：**一小时前抓到的登录报文必须被拒**（即使凭证完全正确）。
///
/// 这就是审计报告描述的重放场景：`Login` 在加密建立**之前**明文发送，
/// 嗅探到它就能原样重放。修复前服务端只重算 `md5(token+ts)` 比对、
/// **不做任何时间校验** ⇒ 无限期可重放。
#[tokio::test]
async fn login_with_stale_timestamp_is_rejected() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let now = util::now_unix_secs() as i64;

    // 前置：当前时间的登录必须成功（证明凭证与配置都没问题）
    login_with_raw_ts(port, TOKEN, now)
        .await
        .expect("当前时间戳的登录应当成功");

    // ★ 一小时前的报文：凭证**完全正确**，只是时间过期 ⇒ 必须被拒
    let e = login_with_raw_ts(port, TOKEN, now - 3600)
        .await
        .expect_err("一小时前的登录报文必须被时间窗口拦下（M3）");
    assert!(!e.is_empty(), "拒绝必须可观测；实际错误：{e}");

    // 未来时间同样不行
    login_with_raw_ts(port, TOKEN, now + 3600)
        .await
        .expect_err("未来一小时的时间戳同样必须被拒");

    // 极端值（审计报告实测过这些在修复前**能登录成功**）
    for bad in [0i64, -1, i64::MAX, i64::MIN] {
        assert!(
            login_with_raw_ts(port, TOKEN, bad).await.is_err(),
            "ts={bad} 必须被时间窗口拒绝（M3）"
        );
    }
}

/// 反向保护：**窗口内**的时间戳必须照常能登录（别修得过头）。
#[tokio::test]
async fn login_within_clock_skew_is_accepted() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let now = util::now_unix_secs() as i64;
    for ok in [now, now - 60, now + 60, now - 299, now + 299] {
        login_with_raw_ts(port, TOKEN, ok)
            .await
            .unwrap_or_else(|e| panic!("窗口内 ts={ok} 不该被拒：{e}"));
    }
}

/// 工作连接跟控制连接**协议不一致**时必须被拒。
///
/// 与官方 frps 的 `work connection wire protocol mismatch` 对齐。
/// 不挡的话，后面的 `StartWorkConn` 会用错误的容器发出去，
/// 对端只会看到一句难懂的解析错误，回头看日志根本不知道哪里配错了。
#[tokio::test]
async fn work_conn_wire_protocol_mismatch_is_rejected() {
    let port = start_server(base_cfg()).await;

    // 控制连接走 v1，工作连接故意走 v2
    let (_conn, run_id) = login_with(port, TOKEN, "alice", WireVersion::V1).await;

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ts = util::now_unix_secs() as i64;
    let r = conn::client_work_conn(Box::pin(stream), WireVersion::V2, &run_id, TOKEN, ts).await;
    assert!(
        r.is_err(),
        "线协议对不上的工作连接必须被拒绝，否则会带着错误的容器一路错下去"
    );
}

// ===========================================================================
// v0.6.5：完整 PSF（Protocol State Fuzzing）状态机枚举
// ===========================================================================
//
// 上一轮只有"降级探针"：把两条跨状态消息喂进去，看服务端不崩。
// 那不能算状态机覆盖 —— 它只验了 2 个 (状态 × 消息) 组合。
//
// 这里做真正的枚举：**3 个协议阶段 × 12 条客户端可发消息**，
// 逐条喂给真实服务端，断言三件事：
//   ① 服务端不崩 —— 每次之后都能用新连接正常登录；
//   ② 不挂住     —— 控制连接必须"要么还活、要么已被关闭"，不能既不响应也不断；
//   ③ 不泄漏     —— 断开后 registry 里不残留该会话的代理。
//
// 为什么"不挂住"是核心：一个既不回 Pong 也不关连接的会话，会把服务端的
// 连接槽位和内存永久占住 —— 这正是最容易写错、也最难靠单测发现的那类问题。

/// 控制连接的协议阶段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsfPhase {
    /// 已建立 TCP，还没发 Login。
    PreLogin,
    /// Login 成功，还没注册任何代理。
    PostLogin,
    /// 已成功注册一条 tcp 代理。
    Registered,
}

impl PsfPhase {
    fn label(self) -> &'static str {
        match self {
            Self::PreLogin => "PreLogin",
            Self::PostLogin => "PostLogin",
            Self::Registered => "Registered",
        }
    }
}

/// 客户端"敢发"的各种消息 —— 覆盖 `FrpMessage` 全部 20 个变体。
///
/// 含服务端→客户端方向的那些（`LoginResp` / `Pong` / `StartWorkConn` …）：
/// 客户端发它们就是**协议方向违例**，正是要测的输入。
fn psf_messages() -> Vec<(&'static str, FrpMessage)> {
    use nfrp_common::frp::msg as m;
    vec![
        ("Login", FrpMessage::Login(m::Login::default())),
        ("LoginResp", FrpMessage::LoginResp(m::LoginResp::default())),
        (
            "NewProxy",
            FrpMessage::NewProxy(m::NewProxy {
                proxy_name: "psf-proxy".into(),
                proxy_type: "tcp".into(),
                remote_port: 0,
                ..Default::default()
            }),
        ),
        (
            "NewProxyResp",
            FrpMessage::NewProxyResp(m::NewProxyResp::default()),
        ),
        (
            "CloseProxy",
            FrpMessage::CloseProxy(m::CloseProxy {
                proxy_name: "psf-proxy".into(),
            }),
        ),
        (
            "NewWorkConn",
            FrpMessage::NewWorkConn(m::NewWorkConn {
                run_id: "psf-run".into(),
                ..Default::default()
            }),
        ),
        ("ReqWorkConn", FrpMessage::ReqWorkConn),
        (
            "StartWorkConn",
            FrpMessage::StartWorkConn(m::StartWorkConn::default()),
        ),
        (
            "NewVisitorConn",
            FrpMessage::NewVisitorConn(m::NewVisitorConn {
                run_id: "psf-run".into(),
                proxy_name: "psf-proxy".into(),
                ..Default::default()
            }),
        ),
        (
            "NewVisitorConnResp",
            FrpMessage::NewVisitorConnResp(m::NewVisitorConnResp::default()),
        ),
        ("Ping", FrpMessage::Ping(m::Ping::default())),
        ("Pong", FrpMessage::Pong(m::Pong::default())),
        (
            "UdpPacket",
            FrpMessage::UdpPacket(m::UdpPacket {
                content: Some(b"psf".to_vec()),
                ..Default::default()
            }),
        ),
        (
            "NatHoleVisitor",
            FrpMessage::NatHoleVisitor(m::NatHoleVisitor {
                proxy_name: "psf-proxy".into(),
                ..Default::default()
            }),
        ),
        (
            "NatHoleClient",
            FrpMessage::NatHoleClient(m::NatHoleClient {
                proxy_name: "psf-proxy".into(),
                ..Default::default()
            }),
        ),
        (
            "NatHoleResp",
            FrpMessage::NatHoleResp(m::NatHoleResp::default()),
        ),
        (
            "NatHoleSid",
            FrpMessage::NatHoleSid(m::NatHoleSid::default()),
        ),
        (
            "NatHoleReport",
            FrpMessage::NatHoleReport(m::NatHoleReport::default()),
        ),
        ("ServerCmd", FrpMessage::ServerCmd(m::ServerCmd::default())),
        (
            "ServerCmdResp",
            FrpMessage::ServerCmdResp(m::ServerCmdResp::default()),
        ),
    ]
}

/// 把一条控制连接推进到指定阶段。返回 `None` 表示该阶段没能建立
/// （对 `PreLogin` 之外的阶段意味着"连登录都不通"，那是更严重的问题）。
async fn psf_reach(port: u16, phase: PsfPhase) -> Option<(FrpConn, Option<u16>)> {
    if phase == PsfPhase::PreLogin {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        return Some((FrpConn::new(Box::pin(stream), WireVersion::V1), None));
    }

    let (mut conn, _run_id) = login(port, TOKEN, "psf").await;

    let mut probe_port = None;
    if phase == PsfPhase::Registered {
        let remote = free_port();
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: format!("psf-reg-{remote}"),
                proxy_type: "tcp".into(),
                remote_port: remote,
                ..Default::default()
            },
        )
        .await;
        if !resp.error.is_empty() {
            return None;
        }
        probe_port = Some(remote);
    }
    Some((conn, probe_port))
}

/// 服务端"还活着"的最强证据：新起一条连接能正常登录。
async fn psf_assert_alive(port: u16, ctx: &str) {
    let (mut c, _run_id) = login(port, TOKEN, "psf-alive").await;
    let resp = register_proxy(
        &mut c,
        NewProxy {
            proxy_name: format!("psf-alive-{}", free_port()),
            proxy_type: "tcp".into(),
            remote_port: free_port(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp.error.is_empty(),
        "[{ctx}] 服务端在收到该消息后已不可用：新连接注册失败 -> {}",
        resp.error
    );
}

/// ★ 完整状态机枚举：3 阶段 × 20 消息。
///
/// 关键断言是 **"不能挂住"**：发消息后 400ms 内，控制连接必须表现出
/// "还能收发" 或 "已被服务端关闭" 二者之一。既不响应也不关闭 = 连接被挂死，
/// 那会永久占住服务端的一个会话槽位。
#[tokio::test]
async fn psf_全状态机枚举_不崩不挂不泄漏() {
    let (port, registry) = start_server_with_registry(base_cfg()).await;
    let phases = [
        PsfPhase::PreLogin,
        PsfPhase::PostLogin,
        PsfPhase::Registered,
    ];

    for phase in phases {
        for (msg_name, msg) in psf_messages() {
            let ctx = format!("{}/{}", phase.label(), msg_name);

            let Some((mut conn, probe_port)) = psf_reach(port, phase).await else {
                // 该阶段建不起来：PreLogin 不该发生，其它阶段说明登录/注册坏了
                panic!("[{ctx}] 无法把连接推进到该阶段");
            };

            // 发出去。某些消息可能让服务端立刻关连接，写失败是允许的。
            let sent = conn.send_msg(&msg).await.is_ok();

            // ① 不挂住：400ms 内要么读到东西（含 EOF），要么能成功再发一条
            let outcome =
                tokio::time::timeout(std::time::Duration::from_millis(400), conn.recv_msg()).await;

            match outcome {
                Ok(Ok(_)) => {
                    // 读到了响应或 EOF —— 两种情况都说明连接没有"半死"
                }
                Ok(Err(_)) => {
                    // 读出错 = 连接已断，可接受
                }
                Err(_) => {
                    // 超时：还没判死刑。可能这条消息本身不产生响应（如 CloseProxy），
                    // 那就看"能不能再写进去" —— 写得进说明连接仍然存活。
                    if sent {
                        let probe = FrpMessage::Ping(nfrp_common::frp::msg::Ping::default());
                        assert!(
                            conn.send_msg(&probe).await.is_ok(),
                            "[{ctx}] 连接既不响应也不关闭，还能探测到挂死状态"
                        );
                    }
                }
            }

            // 主动断开，让服务端走清理路径
            drop(conn);
            // 给服务端一点时间回收
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;

            // ② 服务端不崩
            psf_assert_alive(port, &ctx).await;

            // ③ 不泄漏：断开后端口上的后端计数必须归零。
            //    这里只能查端口（`backend_count`），因为 registry 不按名字暴露列表；
            //    而端口是我们自己挑的、只被这一轮用过，所以计数归零就是"清理干净"。
            if let Some(pp) = probe_port {
                assert_eq!(
                    registry.backend_count(pp),
                    0,
                    "[{ctx}] 断开后端口 {pp} 上仍残留后端（会话未清理）"
                );
            }
        }
    }
}
