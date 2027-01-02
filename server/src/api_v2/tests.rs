// 原内联测试模块（原样迁移）
use super::*;
use crate::vhost::VhostTable;

fn reg() -> Arc<Registry> {
    Arc::new(Registry::unlimited())
}

fn cfg() -> Arc<ServerConfig> {
    Arc::new(ServerConfig::default())
}

fn body_of(r: &Response) -> serde_json::Value {
    serde_json::from_str(&r.body).expect("v2 的响应必须是合法 JSON")
}

/// v1 的路径必须原样放行 —— 这是"v1 零行为变化"的底线。
#[tokio::test]
async fn 非_v2_路径返回_none() {
    for p in [
        "/api/status",
        "/api/status.json",
        "/metrics",
        "/",
        "/api/proxies/add",
        "/api/healthz",
    ] {
        let r = route(&reg(), &cfg(), "GET", p, "", "").await;
        assert!(r.is_none(), "{p} 不该被 v2 拦下");
    }
}

#[tokio::test]
async fn 版本信息带_api_与线协议() {
    let r = route(&reg(), &cfg(), "GET", "/api/v2/version", "", "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 200);
    let v = body_of(&r);
    assert_eq!(v["api"], "v2");
    assert_eq!(v["data"]["api"], "v2");
    assert!(v["data"]["server"].is_string());
    assert_eq!(v["data"]["wire_protocols"][0], "v1");
    assert_eq!(v["data"]["wire_protocols"][1], "v2");
}

/// 列表接口没数据时也要给出完整的分页元信息。
#[tokio::test]
async fn 空列表也有分页元信息() {
    // 全量枚举现在要显式 ?all=1
    let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", "?all=1", "")
        .await
        .expect("v2 路径");
    let v = body_of(&r);
    assert_eq!(v["data"].as_array().unwrap().len(), 0);
    assert_eq!(v["pagination"]["page"], 1);
    assert_eq!(v["pagination"]["page_size"], DEFAULT_PAGE_SIZE);
    assert_eq!(v["pagination"]["total"], 0);
    assert_eq!(v["pagination"]["total_pages"], 1, "空集合也算 1 页");
}

#[tokio::test]
async fn 未知路径是_404_且带错误码() {
    let r = route(&reg(), &cfg(), "GET", "/api/v2/nope", "", "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 404);
    let v = body_of(&r);
    assert_eq!(v["error"]["code"], code::NOT_FOUND);
    assert!(
        v["error"]["message"].as_str().unwrap().contains("clients"),
        "错误里要列可用路径：{}",
        v["error"]["message"]
    );
}

/// 路径对、方法错 → 405（不是 404）。
#[tokio::test]
async fn 方法不对是_405() {
    let r = route(&reg(), &cfg(), "DELETE", "/api/v2/clients", "", "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 405);
    assert_eq!(body_of(&r)["error"]["code"], code::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn 分页参数非法要报错而不是静默用默认值() {
    for bad in ["?page=0", "?page=abc", "?page_size=0", "?page_size=abc"] {
        let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", bad, "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 400, "{bad} 应当被拒");
        assert_eq!(body_of(&r)["error"]["code"], code::BAD_REQUEST);
    }
}

#[tokio::test]
async fn page_size_超上限被拒() {
    let r = route(
        &reg(),
        &cfg(),
        "GET",
        "/api/v2/clients",
        &format!("?all=1&page_size={}", MAX_PAGE_SIZE + 1),
        "",
    )
    .await
    .expect("v2 路径");
    assert_eq!(r.status, 400);
    assert!(body_of(&r)["error"]["message"]
        .as_str()
        .unwrap()
        .contains(&MAX_PAGE_SIZE.to_string()));
}

/// 驼峰写法也要认（前端习惯）。
#[test]
fn page_size_驼峰也能解析() {
    assert_eq!(
        Page::from_query(&parse_query("pageSize=5")).unwrap().size,
        5
    );
    assert_eq!(
        Page::from_query(&parse_query("page_size=5")).unwrap().size,
        5
    );
}

#[test]
fn 分页偏移与总页数() {
    let p = Page { page: 3, size: 20 };
    assert_eq!(p.offset(), 40);
    assert_eq!(p.total_pages(0), 1);
    assert_eq!(p.total_pages(1), 1);
    assert_eq!(p.total_pages(20), 1);
    assert_eq!(p.total_pages(21), 2);
    assert_eq!(p.total_pages(120), 6);
    // page=1 的 offset 必须是 0，否则第一页会凭空少几条
    assert_eq!(Page { page: 1, size: 20 }.offset(), 0);
}

#[test]
fn query_解析与百分号解码() {
    let q = parse_query("user=%E5%BC%A0%E4%B8%89&q=a+b&empty=&flag");
    assert_eq!(q.get("user").unwrap(), "张三");
    assert_eq!(q.get("q").unwrap(), "a b", "`+` 要当空格");
    assert_eq!(q.get("empty").unwrap(), "");
    assert_eq!(q.get("flag").unwrap(), "", "没有 = 的键当作空值");
}

/// 非法百分号序列不能被静默吃掉 —— 宁可原样保留，也别改用户的数据。
/// 非法百分号序列不能被静默吃掉 —— 这条规则现在住在 `common::http1`，
/// 两个面板共用同一份实现，这里只确认引用接对了。
#[test]
fn 非法百分号序列原样保留() {
    use nfrp_common::http1::percent_decode;
    assert_eq!(percent_decode("a%zzb"), "a%zzb");
    assert_eq!(percent_decode("100%"), "100%");
    assert_eq!(percent_decode("%4"), "%4");
}

#[tokio::test]
async fn 写接口缺字段给出带_hint_的_400() {
    let r = route(
        &reg(),
        &cfg(),
        "POST",
        "/api/v2/proxies/add",
        "",
        r#"{"proxy":{"name":"x","type":"tcp"}}"#,
    )
    .await
    .expect("v2 路径");
    assert_eq!(r.status, 400);
    let v = body_of(&r);
    assert_eq!(v["error"]["code"], code::BAD_REQUEST);
    assert!(
        v["error"]["details"]["hint"].is_string(),
        "要给出怎么拿到 run_id"
    );
}

#[tokio::test]
async fn 请求体不是_json_是_400() {
    let r = route(&reg(), &cfg(), "POST", "/api/v2/clients/kick", "", "{不是")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 400);
    assert_eq!(body_of(&r)["error"]["code"], code::BAD_REQUEST);
}

/// 客户端不在线 → 404（资源不存在），不是 400。
#[tokio::test]
async fn 客户端不在线归类为_404() {
    let r = route(
        &reg(),
        &cfg(),
        "POST",
        "/api/v2/clients/kick",
        "",
        r#"{"run_id":"nope"}"#,
    )
    .await
    .expect("v2 路径");
    assert_eq!(r.status, 404);
    assert_eq!(body_of(&r)["error"]["code"], code::NOT_FOUND);
}

#[tokio::test]
async fn 状态里带出特性开关() {
    let reg = reg();
    let r = route(&reg, &cfg(), "GET", "/api/v2/status", "", "")
        .await
        .expect("v2 路径");
    let v = body_of(&r);
    assert!(v["data"]["metrics"]["uptime_secs"].is_number());
    assert_eq!(v["data"]["counts"]["clients"], 0);
    assert_eq!(v["data"]["features"]["p2p"], false);
    assert_eq!(v["data"]["features"]["vnet"], false);
    // 审计默认关闭 —— 面板要靠这个字段决定显不显示那一栏
    assert_eq!(v["data"]["features"]["audit"], false);
    assert_eq!(v["data"]["audit"]["enabled"], false);

    // 挂上 vhost 表之后 features 要跟着变
    reg.attach_vhosts(Arc::new(VhostTable::default()));
    let r = route(&reg, &cfg(), "GET", "/api/v2/status", "", "")
        .await
        .expect("v2 路径");
    assert_eq!(body_of(&r)["data"]["features"]["vhost"], true);
}

/// 审计默认关闭时，接口不该回一个"空错误"让人以为坏了。
#[tokio::test]
async fn 审计关闭时给出说明() {
    // 审计日志含全部租户信息，全量枚举要显式确认
    let r = route(&reg(), &cfg(), "GET", "/api/v2/audit", "?all=1", "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 200);
    let v = body_of(&r);
    assert!(v["notice"].as_str().unwrap().contains("audit"));
    assert_eq!(v["data"].as_array().unwrap().len(), 0);
}

// ------------------------------------------------------------------
// 读接口不得默认全量枚举
// ------------------------------------------------------------------

/// 不带过滤条件时必须要求显式 `?all=1`。
///
/// 原先 `user` 为空即返回全平台数据，而 `run_id` / 代理名正是
/// `POST /clients/kick` 与 `/proxies/remove` 的**主键** ——
/// 读接口直接喂出了写接口所需的全部标识。
#[tokio::test]
async fn 读接口不得默认全量枚举() {
    for (path, filter) in [
        ("/api/v2/clients", "?user=alice"),
        ("/api/v2/proxies", "?user=alice"),
        ("/api/v2/visitors", "?q=web"),
        ("/api/v2/audit", "?user=alice"),
        ("/api/v2/ports", "?user=alice"),
    ] {
        // 不带任何参数 ⇒ 必须 400，并告诉调用方怎么显式确认
        let r = route(&reg(), &cfg(), "GET", path, "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 400, "{path} 不带参数时应要求显式确认");
        let msg = body_of(&r)["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(msg.contains("all=1"), "{path} 的提示要点明 ?all=1：{msg}");

        // 显式 ?all=1 ⇒ 放行
        let r = route(&reg(), &cfg(), "GET", path, "?all=1", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200, "{path} 带 ?all=1 时应放行");

        // 该端点真正生效的过滤条件 ⇒ 放行（不需要 all）
        let r = route(&reg(), &cfg(), "GET", path, filter, "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200, "{path} 带 {filter} 时应放行");

        // 空值不算过滤条件（`?user=` 与不传等价）
        let empty = filter.split('=').next().unwrap_or("");
        let r = route(&reg(), &cfg(), "GET", path, &format!("{empty}="), "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 400, "{path} 的 {empty}= 为空时仍需显式确认");
    }

    // `/status` 与 `/version` 只回聚合计数 ⇒ **不适用**该门槛
    for path in ["/api/v2/status", "/api/v2/version"] {
        let r = route(&reg(), &cfg(), "GET", path, "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200, "{path} 不含租户标识，不该被门槛挡住");
    }
}

/// `?all=` 的取值容错：1/true/yes 都认，大小写不敏感。
#[tokio::test]
async fn all_参数的取值容错() {
    for v in ["1", "true", "TRUE", "True", "yes", "YES", " 1 "] {
        let r = route(
            &reg(),
            &cfg(),
            "GET",
            "/api/v2/clients",
            &format!("?all={v}"),
            "",
        )
        .await
        .expect("v2 路径");
        assert_eq!(r.status, 200, "all={v:?} 应被认作确认");
    }
    for v in ["0", "false", "no", "", "x"] {
        let r = route(
            &reg(),
            &cfg(),
            "GET",
            "/api/v2/clients",
            &format!("?all={v}"),
            "",
        )
        .await
        .expect("v2 路径");
        assert_eq!(r.status, 400, "all={v:?} 不该被认作确认");
    }
}

// ------------------------------------------------------------------
// v2 错误文案必须可脱敏
// ------------------------------------------------------------------

/// 关掉详细错误后，错误文案里**不得含任何租户标识**。
///
/// 同一个错误在 `serve.rs` 的客户端路径上套了 `cfg.error_to_client()`，
/// 面板这条路径原先**没套** —— 于是"域名 x 已被代理 alice.web 占用"
/// 这类**别人的代理名**会被回显给调用方。
#[tokio::test]
async fn 关掉详细错误后_v2_不回显租户信息() {
    // 造一个必然报错的请求：页大小超上限
    let q = format!("?all=1&page_size={}", MAX_PAGE_SIZE + 1);

    // (1) 默认 true ⇒ 逐字不变（与官方一致，不能改行为）
    let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", &q, "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 400);
    let detailed = body_of(&r)["error"]["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        detailed.contains(&MAX_PAGE_SIZE.to_string()),
        "detailedErrorsToClient = true 时应回详细原因：{detailed}"
    );

    // (2) 关掉 ⇒ 只回通用文案，不含具体数值
    let mut c = (*cfg()).clone();
    c.detailed_errors_to_client = false;
    let c = Arc::new(c);
    let r = route(&reg(), &c, "GET", "/api/v2/clients", &q, "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 400, "状态码不变 —— 调用方仍能区分错误类别");
    let v = body_of(&r);
    let redacted = v["error"]["message"].as_str().unwrap();
    assert!(
        !redacted.contains(&MAX_PAGE_SIZE.to_string()),
        "脱敏后不得再含具体配置值：{redacted}"
    );
    // 错误码必须保留（调用方编程依赖它，且它不含租户信息）
    assert_eq!(
        v["error"]["code"].as_str(),
        Some("bad_request"),
        "错误码要保留，否则关掉详细错误的部署无法自动化"
    );
    assert!(v["error"]["details"].is_null(), "details 整个去掉");
}

/// 脱敏开关对**成功响应**零影响（别修得过头）。
#[tokio::test]
async fn 脱敏开关不影响成功响应() {
    let mut c = (*cfg()).clone();
    c.detailed_errors_to_client = false;
    let r = route(&reg(), &cfg(), "GET", "/api/v2/version", "", "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 200);
    assert_eq!(body_of(&r)["data"]["api"], "v2");
}

#[tokio::test]
async fn 端口列表可枚举() {
    // 审计 22：/ports 的 backends 带租户代理名 ⇒ 同样受枚举闸约束
    let r = route(&reg(), &cfg(), "GET", "/api/v2/ports", "?all=1", "")
        .await
        .expect("v2 路径");
    assert_eq!(r.status, 200);
    let v = body_of(&r);
    assert!(v["data"].is_array());
}

/// 审计 21：只有端点**真正使用**的过滤键才算"有过滤条件"，
/// 传一个会被忽略的键（如给 /audit 传 `?q=`）不得绕过枚举闸。
#[tokio::test]
async fn 被忽略的过滤键不得绕过枚举闸() {
    for (path, ignored) in [
        ("/api/v2/audit", "?q=whatever"),
        ("/api/v2/audit", "?client=whatever"),
        ("/api/v2/visitors", "?user=alice"),
        ("/api/v2/clients", "?kind=login"),
        ("/api/v2/ports", "?q=x"),
    ] {
        let r = route(&reg(), &cfg(), "GET", path, ignored, "")
            .await
            .expect("v2 路径");
        assert_eq!(
            r.status, 400,
            "{path}{ignored} 用了被忽略的键，必须仍需显式确认"
        );
    }
    // 真正生效的过滤键仍放行
    for (path, ok) in [
        ("/api/v2/audit", "?kind=login"),
        ("/api/v2/visitors", "?q=web"),
        ("/api/v2/clients", "?user=alice"),
        ("/api/v2/ports", "?user=alice"),
    ] {
        let r = route(&reg(), &cfg(), "GET", path, ok, "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200, "{path}{ok} 是生效过滤键，应放行");
    }
}

#[test]
fn 错误信封结构固定() {
    let e = ApiError::bad_request("坏了").with_details(serde_json::json!({"k": 1}));
    let v: serde_json::Value = serde_json::from_str(&e.to_json()).unwrap();
    assert_eq!(v["api"], "v2");
    assert_eq!(v["error"]["code"], "bad_request");
    assert_eq!(v["error"]["message"], "坏了");
    assert_eq!(v["error"]["details"]["k"], 1);
    // 没有 details 时不该出现 null 字段（前端 `if (d)` 判断会误判）
    let bare: serde_json::Value =
        serde_json::from_str(&ApiError::not_found("x").to_json()).unwrap();
    assert!(bare["error"].get("details").is_none());
}
