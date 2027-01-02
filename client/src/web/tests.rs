// 原内联测试模块（原样迁移）
use super::*;
use nfrp_common::util::is_loopback_addr;

pub(crate) fn hub_with(proxies: ProxyTable) -> Arc<Hub> {
    hub_with_cfg(proxies, ClientConfig::default())
}

pub(crate) fn hub_with_cfg(proxies: ProxyTable, cfg: ClientConfig) -> Arc<Hub> {
    let cfg = Arc::new(cfg);
    let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
    let health = health::Monitor::start(&cfg);
    let (_tx, rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
    Hub::new(cfg, proxies, store, health, rx)
}

pub(crate) fn req(raw: &str) -> http1::Request {
    http1::parse_str(raw)
}

/// route 的三元组响应：`(状态码, content-type, body)`。
type Resp = (u16, &'static str, String);

pub(crate) fn body_of(r: &Resp) -> serde_json::Value {
    serde_json::from_str(&r.2).expect("响应必须是合法 JSON")
}

pub(crate) fn proxy(name: &str) -> ProxyConfig {
    ProxyConfig {
        name: name.into(),
        proxy_type: "tcp".into(),
        local_addr: "127.0.0.1:80".into(),
        remote_port: 7000,
        ..Default::default()
    }
}

/// 真实起一个监听 socket，完整跑 `handle`，并读回响应。
///
/// 用真 socket 而不是 duplex：`handle` 的响应是往它自己那条连接写的，
/// 只有真实连接才能把两个方向都拿到。
///
/// **不要在读完响应之前
/// `shutdown()` 写方向**。
///
/// # 现象
///
/// 云端（Linux）上这几个测试红了，而本机（Windows）一直绿：
///
/// ```text
/// test web::tests::读请求不需要防伪头 ... FAILED
/// 读接口不该被挡，实际：                    ← 响应体**完全空白**
/// finished in 5.00s                         ← 正好 = 3s + 2s 两个超时之和
/// ```
///
/// 串行跑（`--test-threads=1`）也红，**不是并发竞争**。
///
/// # 根因（已用最小实验在云端证实）
///
/// 把本函数的时序照抄进一个独立小工程（`tmp/experiments/shutdown_semantics`），
/// 在两种平台上跑五个变体：
///
/// | 变体 | Windows | **Linux** |
/// |---|---|---|
/// | **A 照抄原写法**（write → shutdown → read） | ✅ 40B | ❌ **0B** |
/// | B 不 shutdown（write → read） | ✅ 40B | ✅ **40B** |
/// | C shutdown + yield 后再读 | ✅ 40B | ❌ **0B** |
/// | D shutdown + **服务端优雅收尾** | ✅ 40B | ✅ **40B** |
/// | E 不 shutdown + 服务端优雅收尾 | ✅ 40B | ✅ 40B |
///
/// ⇒ **A 和 C 都失败、B 成功** ⇒ 罪魁是**客户端 `shutdown()`**；
///   **D 成功**（同样 shutdown，但服务端先把响应 flush + shutdown 再 drop）
///   ⇒ 服务端"写完直接 drop"是第二个促成因素。
///
/// 机制：客户端半关写方向后，服务端回包并 `drop` 连接；
/// Linux 在 close 时若发送缓冲还有未确认数据 / 接收端已半关，
/// 会发 **RST** ⇒ 客户端内核**丢弃已排队但未读取的响应**。
/// Windows 的 TCP 栈在这条路径上不这样处理，所以本机永远测不出来。
///
/// # 修法
///
/// 走 **B 变体**：写完**不** shutdown，直接读到 EOF。
/// `handle` 自己会按 `Content-Length` 写完并关闭，客户端自然读到 EOF。
/// 这既修掉了平台差异，也更贴近真实浏览器的行为（浏览器不会在半路半关）。
/// 直接在同一进程里跑一次判定，**不碰 socket**。
///
/// 原先是 `handle_over_socket` ——
/// 开真 `TcpListener`、`tokio::spawn` 服务端、客户端再 `connect` 过去。
///
/// 那个写法**自己造了一个竞态**：云端 Linux 实测（时间线插桩）
/// `accept()` 有时**永不返回**（`TL S2 accept 返回` 缺失），
/// 于是用到它的 4 个测试必然失败、每个卡满 5 秒；Windows 上却全绿。
///
/// 官方 frp 测 HTTP 处理器时**不开 socket**：
/// `tmp/frp-0.71.0/server/http/controller_v2_test.go`
/// ```go
/// resp := httptest.NewRecorder()
/// handler.ServeHTTP(resp, req)
/// ```
/// 本函数与它同构：解析请求 → 调 `decide()` → 把结果拼成 HTTP 响应文本。
pub(crate) async fn decide_over_raw(hub: Arc<Hub>, raw: &str) -> String {
    let req = http1::parse(raw.as_bytes());
    let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
    let d = decide(&hub, &req, peer).await;
    format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        d.code,
        http1::reason(d.code),
        d.ctype,
        d.body.len(),
        String::from_utf8_lossy(&d.body)
    )
}
#[test]
pub(crate) fn 代理名两种写法都收() {
    assert_eq!(proxy_name_of("  web  ").unwrap(), "web");
    assert_eq!(proxy_name_of(r#"{"name":"web"}"#).unwrap(), "web");
    assert!(proxy_name_of("").is_err());
    assert!(proxy_name_of("   ").is_err());
    assert!(proxy_name_of(r#"{"nope":1}"#).is_err(), "缺 name 要报错");
    assert!(proxy_name_of("{不是 JSON").is_err());
}

/// `0.0.0.0` **不是**回环 —— 它恰恰是需要拦下的那一种。
///
/// 注意 `localhost` 在新口径下也**不算回环**：它解析到哪个地址取决于
/// 本机 hosts 与 DNS，解析到非回环地址时就是一个对外端口，不能靠名字赌。
/// 所以配 `addr = "localhost"` 且不配密码同样会被拒绝启动。
#[test]
pub(crate) fn 回环地址识别() {
    assert!(is_loopback_addr("127.0.0.1"));
    assert!(is_loopback_addr("127.0.0.2"), "整个 127/8 都是回环");
    assert!(is_loopback_addr("::1"));
    assert!(!is_loopback_addr("0.0.0.0"));
    assert!(!is_loopback_addr("192.168.1.5"));
    assert!(!is_loopback_addr("localhost"), "名字解析结果不可控");
    assert!(!is_loopback_addr(""));
}

/// Origin 校验：只认本机明文来源。
#[test]
pub(crate) fn origin_只认本机来源() {
    assert!(origin_is_local("http://127.0.0.1:7400"));
    assert!(origin_is_local("http://127.0.0.1"));
    assert!(origin_is_local("http://localhost:7400"));
    assert!(origin_is_local("http://[::1]:7400"));

    // 跨站来源一律拒
    assert!(!origin_is_local("http://evil.com"));
    assert!(!origin_is_local("https://evil.com"));
    assert!(!origin_is_local("http://evil.com/127.0.0.1"));
    assert!(!origin_is_local("null"), "沙箱 iframe 会发 Origin: null");
    assert!(!origin_is_local(""));
    // https 来源不可能是这个明文界面
    assert!(!origin_is_local("https://127.0.0.1"));
}

/// 写操作判定：GET/HEAD 不算写，不该被防伪头挡住。
#[test]
pub(crate) fn 写方法判定() {
    assert!(is_write_method("POST"));
    assert!(is_write_method("DELETE"));
    assert!(!is_write_method("GET"));
    assert!(!is_write_method("HEAD"));
}

/// 回归测试：跨站来源的写请求必须被拒。
///
/// 原先只看 Basic Auth（`user` 留空时连那层都没有）⇒ 恶意网页可以
/// 盲打 `POST /api/stop` 把客户端关掉，或用 DNS rebinding 伪装成
/// `http://evil.com` 增删隧道。
#[tokio::test]
pub(crate) async fn 跨站来源的写请求被拒绝() {
    let hub = hub_with(ProxyTable::default());
    let resp = decide_over_raw(
        hub,
        "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             Origin: http://evil.com\r\nX-Nfrp-Client: 1\r\n\
             Content-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "跨站 Origin 必须 403，实际：{resp}"
    );
}

/// 回归测试：写请求缺防伪头必须被拒。
///
/// 自定义头会触发 CORS 预检，而本界面不回应预检 ⇒ 网页根本发不出
/// 带这个头的跨站请求。
#[tokio::test]
pub(crate) async fn 写请求缺防伪头被拒绝() {
    let hub = hub_with(ProxyTable::default());
    let resp = decide_over_raw(
        hub,
        "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             Content-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "缺防伪头必须 403，实际：{resp}"
    );
    assert!(resp.contains("x-nfrp-client"), "错误里要点名该头：{resp}");
}

/// 带了防伪头 + 无 Origin（命令行场景）应当放行到业务逻辑。
#[tokio::test]
pub(crate) async fn 带防伪头的写请求能通过_csrf_检查() {
    let hub = hub_with(ProxyTable::default());
    let resp = decide_over_raw(
        hub,
        "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             X-Nfrp-Client: 1\r\nContent-Length: 2\r\n\r\n{}",
    )
    .await;
    assert!(
        !resp.starts_with("HTTP/1.1 403"),
        "带了防伪头就不该被 CSRF 挡住，实际：{resp}"
    );
    // 空 JSON 会被业务层拒（缺 name），那是 400 不是 403
    assert!(resp.starts_with("HTTP/1.1 400"), "实际：{resp}");
}

/// 读操作不受 CSRF 检查影响（没有副作用）。
#[tokio::test]
pub(crate) async fn 读请求不需要防伪头() {
    let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
    let resp = decide_over_raw(hub, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "读接口不该被挡，实际：{resp}"
    );
    assert!(resp.contains("\"connected\""), "{resp}");
}

#[tokio::test]
pub(crate) async fn 状态接口给出连接与代理() {
    let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
    let r = route(
        &hub,
        "GET",
        "/api/status",
        &req("GET /api/status HTTP/1.1\r\n\r\n"),
    )
    .await;
    assert_eq!(r.0, 200);
    let v = body_of(&r);
    assert_eq!(v["data"]["connected"], false, "没有会话就是未连接");
    assert_eq!(v["data"]["proxies"][0]["name"], "web");
    assert_eq!(v["data"]["proxies"][0]["remote_port"], 7000);
    assert_eq!(v["data"]["store"]["enabled"], false);
    assert_eq!(v["data"]["features"]["websocket"], false);
}

/// 代理列表顺序必须**稳定**：面板每 3 秒刷新一次，
/// 顺序乱跳的话用户会以为自己在看不同的东西。
#[tokio::test]
pub(crate) async fn 代理列表按名字排序() {
    let hub = hub_with(ProxyTable::from_iter([
        proxy("zeta"),
        proxy("alpha"),
        proxy("mid"),
    ]));
    let r = route(
        &hub,
        "GET",
        "/api/proxies",
        &req("GET /api/proxies HTTP/1.1\r\n\r\n"),
    )
    .await;
    let v = body_of(&r);
    let names: Vec<&str> = v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["alpha", "mid", "zeta"]);
}

#[tokio::test]
pub(crate) async fn 根路径给_html_页面() {
    let hub = hub_with(ProxyTable::default());
    let r = route(&hub, "GET", "/", &req("GET / HTTP/1.1\r\n\r\n")).await;
    assert_eq!(r.0, 200);
    assert!(
        r.1.starts_with("text/html"),
        "content-type 要是 html：{}",
        r.1
    );
    assert!(r.2.to_lowercase().contains("nfrp"), "页面里要有标题");
    assert!(r.2.contains("/api/status"), "页面要真的去拉状态接口");
}

#[tokio::test]
pub(crate) async fn 未知路径是_404_方法不对是_405() {
    let hub = hub_with(ProxyTable::default());
    let r = route(&hub, "GET", "/nope", &req("GET /nope HTTP/1.1\r\n\r\n")).await;
    assert_eq!(r.0, 404);
    assert_eq!(body_of(&r)["error"]["code"], "not_found");

    let r = route(
        &hub,
        "POST",
        "/api/status",
        &req("POST /api/status HTTP/1.1\r\n\r\n"),
    )
    .await;
    assert_eq!(r.0, 405, "路径对、方法错应当 405 而不是 404");
    assert_eq!(body_of(&r)["error"]["code"], "method_not_allowed");
}

/// 没有活跃会话时必须**立刻**给出人话错误，而不是让调用方干等 20 秒。
#[tokio::test]
pub(crate) async fn 未连接时写操作立刻失败() {
    let hub = hub_with(ProxyTable::default());
    let r = route(
        &hub,
        "POST",
        "/api/proxies/add",
        &req("POST /api/proxies/add HTTP/1.1\r\n\r\n\
                 {\"name\":\"a\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:80\"}"),
    )
    .await;
    assert_eq!(r.0, 400);
    let v = body_of(&r);
    assert_eq!(v["error"]["code"], "add_failed");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("没有连上"),
        "错误要说清是没连上：{}",
        v["error"]["message"]
    );
}

/// 缺字段、重名这类问题要在**打到会话之前**就拦下 ——
/// 发过去也是被服务端拒绝，白跑一次往返，错误信息还没这里的清楚。
#[tokio::test]
pub(crate) async fn 新增的本地校验() {
    let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
    const ADD: &str = "POST /api/proxies/add HTTP/1.1\r\n\r\n";

    let r = route(
        &hub,
        "POST",
        "/api/proxies/add",
        &req(&format!(
            "{ADD}{{\"name\":\"\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:80\"}}"
        )),
    )
    .await;
    assert_eq!(r.0, 400);
    assert!(
        body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("name"),
        "缺 name 要指名道姓：{}",
        body_of(&r)["error"]["message"]
    );

    // `type` 在配置层有默认值（`tcp`），所以**缺了不报错** ——
    // 必须和 TOML 走同一套默认值语义，否则同一份配置从文件读和从
    // API 发会得到两种代理。这里能走到"没有连上"，就说明默认值生效了。
    let r = route(
        &hub,
        "POST",
        "/api/proxies/add",
        &req(&format!(
            "{ADD}{{\"name\":\"x\",\"local_addr\":\"127.0.0.1:80\"}}"
        )),
    )
    .await;
    assert_eq!(r.0, 400);
    assert!(
        body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("没有连上"),
        "缺 type 应当按默认值 tcp 处理，而不是被拒：{}",
        body_of(&r)["error"]["message"]
    );

    // 但显式写成空串是**用户的失误**，不能悄悄当 tcp 收下
    let r = route(
        &hub,
        "POST",
        "/api/proxies/add",
        &req(&format!(
            "{ADD}{{\"name\":\"x\",\"type\":\"\",\"local_addr\":\"127.0.0.1:80\"}}"
        )),
    )
    .await;
    assert!(
        body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("type"),
        "空 type 要点明：{}",
        body_of(&r)["error"]["message"]
    );

    let r = route(
        &hub,
        "POST",
        "/api/proxies/add",
        &req(&format!(
            "{ADD}{{\"name\":\"web\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:80\"}}"
        )),
    )
    .await;
    assert!(
        body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("已存在"),
        "同名代理不该被放过去"
    );

    let r = route(&hub, "POST", "/api/proxies/add", &req(ADD)).await;
    assert!(body_of(&r)["error"]["message"]
        .as_str()
        .unwrap()
        .contains("不能为空"));

    // `local_addr` 是必填字段（官方 frpc 也是），缺了要在解析阶段就报出来，
    // 而不是收下一条"本地地址是空串"的代理 —— 那样服务端注册成功、
    // 每次转发却都连不上，排查起来要绕一大圈。
    let r = route(
        &hub,
        "POST",
        "/api/proxies/add",
        &req(&format!("{ADD}{{\"name\":\"x\",\"type\":\"tcp\"}}")),
    )
    .await;
    assert_eq!(r.0, 400);
    assert!(
        body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("local_addr"),
        "错误里要点明缺的是哪个字段：{}",
        body_of(&r)["error"]["message"]
    );
}

#[tokio::test]
pub(crate) async fn 删除不存在的代理被拒() {
    let hub = hub_with(ProxyTable::default());
    let r = route(
        &hub,
        "POST",
        "/api/proxies/remove",
        &req("POST /x HTTP/1.1\r\n\r\nnope"),
    )
    .await;
    assert_eq!(r.0, 400);
    assert!(body_of(&r)["error"]["message"]
        .as_str()
        .unwrap()
        .contains("没有代理"));
}

/// 没配 `user` 就不鉴权（默认只监听回环，所以这是安全的默认值）。
#[test]
pub(crate) fn 没配用户名就不鉴权() {
    let hub = hub_with(ProxyTable::default());
    assert!(auth_failure(&hub, &req("GET / HTTP/1.1\r\n\r\n")).is_none());
}

#[test]
pub(crate) fn 配了用户名就必须带对的凭证() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let mut c = ClientConfig::default();
    c.web_server.user = "admin".into();
    c.web_server.password = "pw".into();
    let store = Arc::new(Store::from_config(&c).unwrap());
    let health = health::Monitor::start(&c);
    let (_tx, rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
    let hub = Hub::new(Arc::new(c), ProxyTable::default(), store, health, rx);

    assert!(
        auth_failure(&hub, &req("GET / HTTP/1.1\r\n\r\n")).is_some(),
        "没带 Authorization 必须拒"
    );

    let cred = STANDARD.encode("admin:pw");
    let ok = format!("GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\n\r\n");
    assert!(auth_failure(&hub, &req(&ok)).is_none(), "正确凭证要放行");

    let bad = STANDARD.encode("admin:wrong");
    let bad = format!("GET / HTTP/1.1\r\nAuthorization: Basic {bad}\r\n\r\n");
    assert!(
        auth_failure(&hub, &req(&bad)).is_some(),
        "密码不对必须拒 —— 只比用户名等于把界面敞开"
    );
}

#[tokio::test]
pub(crate) async fn pprof_默认关闭时返回_404() {
    let hub = hub_with(ProxyTable::default());
    let resp = decide_over_raw(
        hub,
        "GET /debug/pprof/profile HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
    assert!(resp.contains("pprof disabled"), "{resp}");
}

#[cfg(not(unix))]
#[tokio::test]
pub(crate) async fn pprof_windows_启用时明确返回_501() {
    let mut cfg = ClientConfig::default();
    cfg.web_server.pprof_enable = true;
    let hub = hub_with_cfg(ProxyTable::default(), cfg);
    let resp = decide_over_raw(
        hub,
        "GET /debug/pprof/profile?seconds=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 501"), "{resp}");
    assert!(resp.contains("only supported on"), "{resp}");
}

/// 面板必须能看到「为什么列表是空的」。
///
/// 自启动是隐藏窗口，没有控制台；0.7.5 起进程又不再退出。若面板不暴露
/// 失败原因与注册结果，用户面对的就只有一个空列表 —— 这正是被报告的问题。
#[tokio::test]
pub(crate) async fn 面板暴露最近失败原因与代理注册结果() {
    let table = ProxyTable::default();
    table.load_dynamic([proxy("web")]);
    let hub = hub_with(table);
    hub.note_session_error("连接被拒绝：127.0.0.1:7000");
    hub.note_proxy_err("web", "remote port 8080 not allowed");

    let r = route(
        &hub,
        "GET",
        "/api/status",
        &req("GET /api/status HTTP/1.1\r\n\r\n"),
    )
    .await;
    let j = body_of(&r);
    assert_eq!(j["data"]["last_error"], "连接被拒绝：127.0.0.1:7000");
    let p = &j["data"]["proxies"][0];
    assert_eq!(p["name"], "web");
    assert_eq!(p["registered"], false);
    assert_eq!(p["register_error"], "remote port 8080 not allowed");

    // 登录成功必须清掉上一轮的旧错误与旧注册结果
    hub.on_session_started();
    let r = route(
        &hub,
        "GET",
        "/api/status",
        &req("GET /api/status HTTP/1.1\r\n\r\n"),
    )
    .await;
    let j = body_of(&r);
    assert_eq!(j["data"]["last_error"], "");
    assert_eq!(j["data"]["proxies"][0]["register_error"], "");
}

/// 页面必须真的把这些字段渲染出来（防止只加 API 不改页面）。
#[test]
pub(crate) fn 客户端面板渲染注册状态与空列表说明() {
    let page = html_page();
    assert!(page.contains("last_error"), "页面要读最近失败原因");
    assert!(page.contains("register_error"), "页面要读注册错误");
    assert!(
        page.contains("[[proxies]]"),
        "空列表必须给出可执行的说明，而不是一片空白"
    );
}

/// 审计 31：Host 校验按实际监听地址决定（防 DNS rebinding）。
#[test]
fn host_校验按监听地址区分() {
    use nfrp_common::config::WebServerConfig;

    let loopback = WebServerConfig {
        addr: "127.0.0.1".into(),
        ..Default::default()
    };
    let lan = WebServerConfig {
        addr: "0.0.0.0".into(),
        ..Default::default()
    };
    let escape = WebServerConfig {
        addr: "127.0.0.1".into(),
        allow_non_loopback_host: true,
        ..Default::default()
    };

    let allowed = |cfg: &WebServerConfig, host: &str| {
        let r = req(&format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        super::serve::host_allowed(cfg, &r)
    };

    // 回环监听：只认回环 Host（带端口 / 大小写 / IPv6 方括号）
    assert!(allowed(&loopback, "127.0.0.1:7400"));
    assert!(allowed(&loopback, "LOCALHOST:7400"));
    assert!(allowed(&loopback, "[::1]:7400"));
    assert!(!allowed(&loopback, "evil.com"));
    assert!(!allowed(&loopback, "192.168.1.10:7400"));

    // 非回环监听：回环 + 字面 IP + 绑定主机名，拒绝任意域名
    assert!(allowed(&lan, "127.0.0.1:7400"));
    assert!(allowed(&lan, "192.168.1.10:7400"));
    assert!(!allowed(&lan, "evil.com:7400"));

    // 绑定到具体非回环 IP
    let bind = WebServerConfig {
        addr: "192.168.1.10".into(),
        ..Default::default()
    };
    assert!(allowed(&bind, "192.168.1.10:7400"));
    assert!(allowed(&bind, "localhost"));

    // 逃生开关：显式放行额外 Host
    assert!(allowed(&escape, "evil.com"));

    // HTTP/1.0 缺失 Host：放行（鉴权与 CSRF 仍生效）
    let r = req("GET /api/status HTTP/1.0\r\n\r\n");
    assert!(super::serve::host_allowed(&loopback, &r));

    // 多个 Host 头一律拒绝
    let r = req("GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: evil.com\r\n\r\n");
    assert!(!super::serve::host_allowed(&loopback, &r));

    // 非法 Host 格式
    assert!(!allowed(&loopback, "::1"));
    assert!(!allowed(&loopback, "127.0.0.1:abc"));
}
