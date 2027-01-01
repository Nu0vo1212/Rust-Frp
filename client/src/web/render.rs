use super::*;

pub(crate) fn ok_body(message: &str) -> String {
    serde_json::json!({ "data": { "message": message } }).to_string()
}

pub(crate) fn err_body(code: &str, message: &str) -> String {
    serde_json::json!({ "error": { "code": code, "message": message } }).to_string()
}

pub(crate) fn status_json(hub: &Arc<Hub>) -> String {
    let sess = hub.session.borrow().clone();
    let (connected, run_id, wire) = match &sess {
        Some(s) => (true, s.run_id.to_string(), s.link.wire.to_string()),
        None => (false, String::new(), String::new()),
    };
    let proxies: Vec<serde_json::Value> = hub
        .proxies
        .list()
        .iter()
        .map(|p| proxy_json(hub, p))
        .collect();
    serde_json::json!({
        "data": {
            "client_id": hub.cfg.client_id,
            "user": hub.cfg.user,
            "server": format!("{}:{}", hub.cfg.server_addr, hub.cfg.server_port),
            "connected": connected,
            "run_id": run_id,
            "wire_protocol": wire,
            "proxies": proxies,
            "visitor_count": hub.cfg.visitors.len(),
            // 最近一次失败原因。自启动（隐藏窗口）时这是唯一能看到
            // "为什么列表是空的"的地方。
            "last_error": hub
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            "store": {
                "enabled": hub.store.is_enabled(),
                "path": hub
                    .store
                    .path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                "dynamic": hub.store.dynamic_names(),
            },
            "features": {
                "websocket": hub.cfg.websocket_enable,
                "virtual_net": hub.cfg.virtual_net.is_enabled(),
                "p2p": hub.cfg.p2p_port.is_some(),
            },
        }
    })
    .to_string()
}

pub(crate) fn proxies_json(hub: &Arc<Hub>) -> String {
    let items: Vec<serde_json::Value> = hub
        .proxies
        .list()
        .iter()
        .map(|p| {
            let mut v = proxy_json(hub, p);
            // `dynamic` 改用**代理表自己的来源标记**，
            // 而不是从 store 的名字列表间接推断。
            //
            // 原先写的是 `hub.store.dynamic_names().contains(&p.name)`：
            // store 没配（`[store] path` 留空，默认）时它恒为空 ⇒
            // 界面上"从面板加的代理"也会显示成非动态，用户据此以为删不掉。
            // 现在直接问表里那条记录属于谁 —— 与"面板能不能删它"用的是
            // **同一份事实**，不会再出现界面与实际能力不一致。
            v["dynamic"] = serde_json::Value::Bool(
                hub.proxies.origin_of(&p.name) == Some(crate::registry::ProxyOrigin::Dynamic),
            );
            v
        })
        .collect();
    serde_json::json!({ "data": items }).to_string()
}

pub(crate) fn proxy_json(hub: &Hub, p: &ProxyConfig) -> serde_json::Value {
    let reg = hub
        .reg_states
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&p.name)
        .cloned();
    serde_json::json!({
        "name": p.name,
        "type": p.proxy_type,
        "local_addr": p.local_addr,
        "remote_port": p.remote_port,
        "custom_domains": p.custom_domains,
        "healthy": hub.health.is_healthy(&p.name),
        // 注册结果。`registered = false && error 空` 表示"还没收到
        // 服务端回应"（注册中 / 控制连接刚断），面板据此区分三种状态。
        "registered": reg.as_ref().map(|r| r.registered).unwrap_or(false),
        "register_error": reg.as_ref().map(|r| r.error.clone()).unwrap_or_default(),
    })
}

pub(crate) fn html_page() -> String {
    r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NFrp 客户端</title>
<style>
  :root { color-scheme: light; }
  body { margin:0; font:14px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#f6f7f9; color:#1f2328; }
  header { background:#0f6e56; color:#fff; padding:14px 22px; font-size:16px; }
  main { max-width: 1000px; margin: 22px auto; padding: 0 18px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }
  .card { background:#fff; border:1px solid #d8dee4; border-radius:8px; padding:14px 16px; }
  .card .k { font-size:12px; color:#6e7781; }
  .card .v { font-size:18px; font-weight:600; margin-top:4px; word-break:break-all; }
  section { margin-top: 26px; }
  h2 { font-size:15px; margin:0 0 10px; padding-bottom:6px; border-bottom:1px solid #d8dee4; }
  table { width:100%; border-collapse:collapse; background:#fff;
          border:1px solid #d8dee4; border-radius:8px; overflow:hidden; }
  th,td { text-align:left; padding:8px 12px; border-bottom:1px solid #eaeef2; font-size:13px; }
  th { background:#f6f8fa; color:#57606a; font-weight:600; }
  tr:last-child td { border-bottom:none; }
  .empty { color:#6e7781; padding:12px; background:#fff; border:1px dashed #d8dee4; border-radius:8px; }
  .tag { display:inline-block; padding:1px 7px; border-radius:10px; font-size:11px; }
  .on { background:#e1f5ee; color:#0f6e56; }
  .off { background:#f1efe8; color:#5f5e5a; }
  .bad { background:#fcebeb; color:#a32d2d; }
  .notice { margin:12px 0 0; padding:10px 12px; background:#fff4e5; color:#7a4b00;
            border:1px solid #f0c48a; border-radius:8px; font-size:13px;
            white-space:pre-wrap; word-break:break-word; }
  code { background:#eff1f3; padding:1px 5px; border-radius:4px; }
</style>
</head>
<body>
<header>NFrp 客户端管理</header>
<main>
  <div class="cards" id="cards"></div>
  <div id="notice"></div>
  <section>
    <h2>代理</h2>
    <div id="proxies"></div>
  </section>
  <section>
    <h2>接口</h2>
    <div class="empty">
      <code>GET /api/status</code> 状态 ·
      <code>GET /api/proxies</code> 代理表 ·
      <code>POST /api/proxies/add</code> 新增（body 是代理的 JSON）·
      <code>POST /api/proxies/remove</code> 移除（body 是代理名）
    </div>
  </section>
</main>
<script>
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c];
  });
}
function card(k, v) {
  return '<div class="card"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + '</div></div>';
}
function refresh() {
  fetch('api/status').then(function (r) { return r.json(); }).then(function (res) {
    var d = res.data || {};
    document.getElementById('cards').innerHTML =
      card('连接状态', d.connected ? '已连接' : '未连接') +
      card('服务端', d.server) +
      card('线协议', d.wire_protocol || '-') +
      card('run_id', d.run_id || '-') +
      card('代理数', (d.proxies || []).length) +
      card('Store', d.store && d.store.enabled ? '已启用' : '未启用');
    var err = d.last_error || '';
    document.getElementById('notice').innerHTML =
      err ? '<div class="notice">最近一次会话失败：' + esc(err) + '</div>' : '';
    var rows = (d.proxies || []).map(function (p) {
      var h = p.healthy === false
        ? '<span class="tag bad">不健康</span>'
        : '<span class="tag on">正常</span>';
      var reg = p.register_error
        ? '<span class="tag bad">注册失败</span><br>' + esc(p.register_error)
        : p.registered
          ? '<span class="tag on">已注册</span>'
          : (d.connected
              ? '<span class="tag off">注册中</span>'
              : '<span class="tag off">未连接</span>');
      return '<tr><td>' + esc(p.name) + '</td><td>' + esc(p.type) + '</td><td>' +
        esc(p.local_addr) + '</td><td>' + esc(p.remote_port || '-') + '</td><td>' +
        esc((p.custom_domains || []).join(', ')) + '</td><td>' + reg + '</td><td>' + h + '</td></tr>';
    }).join('');
    document.getElementById('proxies').innerHTML = rows
      ? '<table><tr><th>名字</th><th>类型</th><th>本地地址</th><th>远程端口</th><th>域名</th><th>注册</th><th>健康</th></tr>' + rows + '</table>'
      : '<div class="empty">配置里没有任何代理（<code>[[proxies]]</code>）。' +
        '在 <code>frpc.toml</code> 里添加后重启 frpc，或用 ' +
        '<code>POST /api/proxies/add</code> 在线新增；' +
        '当前服务端 ' + esc(d.server) + (d.connected ? '（已连接）' : '（未连接）') + '。</div>';
  }).catch(function (e) {
    document.getElementById('cards').innerHTML =
      '<div class="card"><div class="k">错误</div><div class="v">' + esc(e) + '</div></div>';
  });
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"#
    .to_string()
}
