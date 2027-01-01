use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn add_live(
    conn: &mut FrpConn,
    link: &Arc<ServerLink>,
    run_id: &Arc<String>,
    proxies: &ProxyTable,
    store: &Store,
    health: &Arc<health::Monitor>,
    cfg: &ClientConfig,
    p: ProxyConfig,
) -> Result<String, String> {
    if proxies.get(&p.name).is_some() {
        return Err(format!("已存在同名代理 [{}]", p.name));
    }
    let wire = NewProxy::from_config(&p, &cfg.user);

    // 本地表**先认下这条代理**。
    //
    // 顺序不能反：服务端随时可能为它发 `ReqWorkConn`，而工作连接要拿代理名
    // 查本地表，查不到就只能打一句"未知代理"然后把连接断掉 —— 用户看到的是
    // "添加成功但访问一直 503"。
    proxies.insert(p.clone());

    if let Err(e) = conn.send_msg(&FrpMessage::NewProxy(wire)).await {
        proxies.remove(&p.name);
        return Err(format!("向服务端发送 NewProxy 失败：{e:#}"));
    }

    let deadline = Instant::now() + REGISTER_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            proxies.remove(&p.name);
            return Err(format!(
                "{} 秒内没等到服务端的回应（已撤回本地改动）",
                REGISTER_TIMEOUT.as_secs()
            ));
        }
        let msg = match tokio::time::timeout(left, conn.recv_msg()).await {
            Err(_) => {
                proxies.remove(&p.name);
                return Err(format!(
                    "{} 秒内没等到服务端的回应（已撤回本地改动）",
                    REGISTER_TIMEOUT.as_secs()
                ));
            }
            Ok(Err(e)) => {
                proxies.remove(&p.name);
                return Err(format!("控制连接出错：{e:#}"));
            }
            Ok(Ok(None)) => {
                proxies.remove(&p.name);
                return Err("服务端关闭了控制连接".to_string());
            }
            Ok(Ok(Some(m))) => m,
        };

        match msg {
            FrpMessage::NewProxyResp(r) => {
                if !r.error.is_empty() {
                    proxies.remove(&p.name);
                    return Err(format!("服务端拒绝：{}", r.error));
                }
                // 落盘：重启后它还认得回来（没配 `[store] path` 时是空操作）
                if let Err(e) = store.put(&p) {
                    warn!(proxy = %p.name, error = %e, "写入 store 失败：重启后这条代理会丢失");
                }
                info!(proxy = %p.name, remote = %r.remote_addr, "管理界面新增代理成功");
                return Ok(format!("代理 [{}] 已生效：{}", p.name, r.remote_addr));
            }
            FrpMessage::ReqWorkConn => {
                // **必须处理**：服务端正在等工作连接，这里不去建，
                // 它就会认为本端掉线，把刚注册的代理收回去。
                crate::spawn_work_conn(
                    link.clone(),
                    run_id.clone(),
                    proxies.clone(),
                    health.clone(),
                    crate::nlink::current(),
                );
            }
            FrpMessage::Pong(pong) => {
                if !pong.error.is_empty() {
                    warn!("服务端 Pong 返回错误：{}", pong.error);
                }
            }
            other => debug!("等待 NewProxyResp 期间收到 {}，忽略", other.name()),
        }
    }
}

pub(crate) async fn remove_live(
    conn: &mut FrpConn,
    proxies: &ProxyTable,
    store: &Store,
    cfg: &ClientConfig,
    name: &str,
) -> Result<String, String> {
    let Some(p) = proxies.remove(name) else {
        return Err(format!("本地没有代理 [{name}]"));
    };
    // 通知服务端把端口 / 域名收回去。用的是**线上全名**（带 `{user}.` 前缀）。
    let wire_name = util::add_user_prefix(&cfg.user, name);
    if let Err(e) = conn
        .send_msg(&FrpMessage::CloseProxy(CloseProxy {
            proxy_name: wire_name,
        }))
        .await
    {
        // 本地已经摘掉了，服务端那边最多多留一会儿；下次心跳复核也会清掉
        warn!(proxy = %name, error = %e, "通知服务端关闭代理失败（本地已移除）");
    }
    if let Err(e) = store.remove(name) {
        warn!(proxy = %name, error = %e, "从 store 删除失败（内存里已移除）");
    }
    info!(proxy = %name, r#type = %p.proxy_type, "管理界面移除代理");
    Ok(format!("代理 [{name}] 已移除"))
}

// ---------------------------------------------------------------------------
// 内容生成
// ---------------------------------------------------------------------------
