//! 内置可观测面板：`/metrics`（Prometheus）、`/api/status`（JSON）、`/`（HTML 面板）。
//!
//! 之前这个项目**完全黑盒**：想知道有几个客户端在线、转发有没有成功、
//! 流量走了多少，只能靠看日志猜。这里把进程内的原子指标直接暴露出来，
//! 不引入 Prometheus client crate —— 指标只有十几个时序，手写导出器更省体积。

pub(crate) fn html_page() -> String {
    r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NFrp 面板</title>
<style>
  :root { color-scheme: light; }
  body { margin:0; font:14px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#f6f7f9; color:#1f2328; }
  header { background:#24292f; color:#fff; padding:14px 22px; font-size:16px; }
  main { max-width: 1080px; margin: 22px auto; padding: 0 18px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; }
  .card { background:#fff; border:1px solid #d8dee4; border-radius:8px; padding:14px 16px; }
  .card .k { font-size:12px; color:#6e7781; }
  .card .v { font-size:22px; font-weight:600; margin-top:4px; }
  section { margin-top: 26px; }
  h2 { font-size:15px; margin:0 0 10px; padding-bottom:6px; border-bottom:1px solid #d8dee4; }
  table { width:100%; border-collapse:collapse; background:#fff;
          border:1px solid #d8dee4; border-radius:8px; overflow:hidden; }
  th,td { text-align:left; padding:8px 12px; border-bottom:1px solid #eaeef2; font-size:13px; }
  th { background:#f6f8fa; color:#57606a; font-weight:600; }
  tr:last-child td { border-bottom:none; }
  .empty { color:#6e7781; padding:12px; background:#fff; border:1px dashed #d8dee4; border-radius:8px; }
  code { background:#eff1f3; padding:1px 5px; border-radius:4px; }
  .admin { background:#fff; border:1px solid #d8dee4; border-radius:8px; padding:14px 16px; }
  .admin .row { display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:10px; }
  .admin label { font-size:12px; color:#57606a; display:flex; gap:6px; align-items:center; }
  .admin input, .admin select { font:inherit; padding:5px 8px; border:1px solid #d0d7de;
          border-radius:6px; background:#fff; color:#1f2328; }
  button { font:inherit; padding:5px 12px; border:1px solid #d0d7de; border-radius:6px;
           background:#f6f8fa; color:#1f2328; cursor:pointer; }
  button:hover { background:#eef1f4; }
  button.danger { border-color:#f0c0c0; color:#a40e26; }
  pre#outcome { margin:8px 0 0; padding:10px 12px; border-radius:6px; background:#f6f8fa;
                color:#1f2328; font-size:12px; white-space:pre-wrap; min-height:1.4em; }
  footer { color:#6e7781; font-size:12px; text-align:center; padding:26px 0; }
</style>
</head>
<body>
<header>NFrp 面板</header>
<main>
  <div class="cards" id="cards"></div>
  <section>
    <h2>在线客户端</h2>
    <div id="clients"></div>
  </section>
  <section>
    <h2>stcp / xtcp 代理</h2>
    <div id="visitors"></div>
  </section>
  <section>
    <h2>管理操作</h2>
    <div class="admin">
      <div class="row">
        <label>目标客户端 <select id="target"></select></label>
      </div>
      <div class="row">
        <label>代理名 <input id="p_name" placeholder="web"></label>
        <label>类型 <select id="p_type">
          <option value="tcp">tcp</option><option value="udp">udp</option>
          <option value="http">http</option><option value="https">https</option>
          <option value="tcpmux">tcpmux</option>
          <option value="stcp">stcp</option><option value="sudp">sudp</option><option value="xtcp">xtcp</option>
        </select></label>
        <label>公网端口 <input id="p_port" type="number" placeholder="7000"></label>
        <label>内网地址 <input id="p_local" placeholder="127.0.0.1:8080"></label>
      </div>
      <div class="row">
        <button id="btn_add">新增代理</button>
        <button id="btn_del" class="danger">移除代理（按上面的名字）</button>
      </div>
      <pre id="outcome"></pre>
    </div>
  </section>
  <footer>Prometheus 指标：<code>GET /metrics</code> · 状态接口：<code>GET /api/status</code>
    · 管理接口：<code>POST /api/proxies/add</code> / <code>/api/proxies/remove</code> / <code>/api/clients/kick</code></footer>
</main>
<script>
const KB = 1024, MB = 1024*1024, GB = 1024*1024*1024;
function bytes(n){ if(n>=GB) return (n/GB).toFixed(2)+' GB'; if(n>=MB) return (n/MB).toFixed(2)+' MB';
  if(n>=KB) return (n/KB).toFixed(1)+' KB'; return n+' B'; }
function card(k,v){ return `<div class="card"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>`; }
//   `table()` 原先**直接插值单元格**，而单元格里装着攻击者可控的字符串 ——
//   低权限客户端注册一个名字为 `<img src=x onerror=...>` 的代理，
//   管理员一打开面板就在**管理员会话**里执行攻击者的脚本
//   ⇒ 越权调用 /api/*（踢人、增删代理、开公网端口）。
//
//   数据来源全部可控（`/api/status`）：
//     clients[].client_id / user / proxies[]（代理名）
//     visitors[].proxy_name / type / provider_user / allow_users
//
//   `esc()` 本来就存在、也在这同一个文件里被正确用过（`c.run_id`、
//   下拉框的每个字段）—— **唯独 `table()` 这条路径漏了**。
//   客户端 `web.rs` 的实现一直是对的（`card()` 辅助函数内部自己转义），
//   这里照它的模式改。
//
//   需要嵌入 HTML 的（"踢出"按钮）用 `raw()` **显式**标记，
//   避免二次转义把按钮变成文本。
function raw(html){ return {__raw: String(html)}; }
function cell(c){
  return (c && typeof c === 'object' && '__raw' in c) ? c.__raw : esc(c);
}
function table(headers, rows){
  if(!rows.length) return '<div class="empty">暂无数据</div>';
  return `<table><thead><tr>${headers.map(h=>`<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>`
    + rows.map(r=>`<tr>${r.map(c=>`<td>${cell(c)}</td>`).join('')}</tr>`).join('') + '</tbody></table>';
}
async function refresh(){
  try {
    const r = await fetch('/api/status'); const s = await r.json();
    const st = s.status || {};
    document.getElementById('cards').innerHTML = [
      card('在线客户端', st.clients_active ?? 0),
      card('生效代理', st.proxies_active ?? 0),
      card('活跃转发连接', st.conns_active ?? 0),
      card('上行流量', bytes(st.bytes_up ?? 0)),
      card('下行流量', bytes(st.bytes_down ?? 0)),
      card('被拒连接', st.conns_rejected ?? 0),
    ].join('');
    window.__clients = s.clients||[];
    document.getElementById('clients').innerHTML = table(
      ['客户端', 'user', '代理', '排队', '空闲', '管理'],
      (s.clients||[]).map(c=>[c.client_id, c.user||'-', (c.proxies||[]).join(', ')||'-',
        c.backlog, c.idle_work_conns,
        // 这是**唯一**需要嵌 HTML 的单元格 ⇒ 用 raw() 显式标记，
        //   否则会被 esc() 转义成文本、按钮显示不出来。
        //   注意里面的 run_id 仍然要 esc()（它进了 HTML 属性）。
        raw('<button data-kick="'+esc(c.run_id)+'">踢出</button>')]));
    // 客户端下拉框（新增代理要选一个客户端）
    const sel = document.getElementById('target');
    if (sel) {
      const keep = sel.value;
      sel.innerHTML = (s.clients||[]).map(c =>
        '<option value="'+esc(c.run_id)+'">'+esc(c.client_id)+' / '+esc(c.user||'-')+'</option>').join('');
      if (keep) sel.value = keep;
    }
    document.getElementById('visitors').innerHTML = table(
      ['代理名', '类型', 'provider 用户', 'allow_users'],
      (s.visitors||[]).map(v=>[v.proxy_name, v.type, v.provider_user||'-', (v.allow_users||[]).join(', ')||'同 user']));
  } catch(e) {
    // `e` 也要过 `esc()`。
    //
    // 修了 `table()` / `card()` 的转义，**唯独漏了这条 catch 分支**
    // —— 又是"防线没铺满"那个模式。
    //
    // # 今天为什么不可利用（如实记录）
    //
    // `e` 是本地 JS 的 `Error` 对象（来自 `fetch` 或 `JSON.parse` 失败），
    // **不是服务端返回的文本**，内容由浏览器生成、攻击者控制不了。
    //
    // # 为什么仍然要改
    //
    // ① 它违反了本文件"所有动态内容一律过 `esc()`"的约定；
    // ② 它的安全性依赖"`e` 永远不含远端文本"这个**隐含假设**——
    //    将来谁在这里改成先 `await r.text()` 再 catch，就立刻变成存储型 XSS；
    // ③ 转义一次的成本为零。
    document.getElementById('cards').innerHTML = '<div class="empty">读取状态失败：'+esc(e)+'</div>';
  }
}
function esc(s){ return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
function val(id){ return (document.getElementById(id)||{}).value || ''; }
async function call(path, payload){
  const out = document.getElementById('outcome');
  out.textContent = '请求中…';
  try {
    const r = await fetch(path, {method:'POST', headers:{'Content-Type':'application/json'},
                                 body: JSON.stringify(payload)});
    const j = await r.json();
    out.textContent = j.ok ? ('成功：'+j.message) : ('失败：'+j.error);
    out.style.background = j.ok ? '#eaf6ec' : '#fdecec';
    refresh();
  } catch(e) { out.textContent = '请求失败：'+e; out.style.background = '#fdecec'; }
}
document.addEventListener('click', async ev => {
  const runId = ev.target.getAttribute && ev.target.getAttribute('data-kick');
  if (runId) {
    if (!confirm('确定踢出这个客户端？它的所有代理会立刻失效。')) return;
    await call('/api/clients/kick', {run_id: runId, reason: '面板操作'});
  }
});
const addBtn = document.getElementById('btn_add');
if (addBtn) addBtn.onclick = async () => {
  const port = parseInt(val('p_port'), 10);
  const proxy = {name: val('p_name'), type: val('p_type'), local_addr: val('p_local')};
  if (!isNaN(port)) proxy.remote_port = port;
  if (!proxy.name) { document.getElementById('outcome').textContent = '请先填代理名'; return; }
  await call('/api/proxies/add', {run_id: val('target'), proxy: proxy});
};
const delBtn = document.getElementById('btn_del');
if (delBtn) delBtn.onclick = async () => {
  if (!val('p_name')) { document.getElementById('outcome').textContent = '请先填代理名'; return; }
  await call('/api/proxies/remove', {run_id: val('target'), name: val('p_name')});
};
refresh(); setInterval(refresh, 3000);
</script>
</body>
</html>
"#
    .to_string()
}
