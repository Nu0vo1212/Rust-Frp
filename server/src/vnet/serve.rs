use super::*;

/// 在 `vnet_port` 上接受连接，直到进程退出。
///
/// 取 [`SecurityContext`] 走 `registry` 而不是启动时捕获一份：配置热重载会
/// **整体换掉**它（改 ACL / 改 token 不该要求重启），捕获一份就等于把热重载废了。
pub async fn run(listener: TcpListener, hub: Arc<VnetHub>, registry: Arc<Registry>) {
    // 审计项：vnet_port 原先无并发上限，未认证连接可无限占 task/fd。
    const MAX_VNET_CONNS: usize = 256;
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_VNET_CONNS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    debug!(%peer, "VirtualNet 连接数已满，拒绝");
                    continue;
                };
                let hub = hub.clone();
                let sec = registry.security();
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = serve_conn(stream, peer, hub, sec).await {
                        debug!(%peer, "VirtualNet 连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("VirtualNet accept 失败：{e}");
                // accept 错误（EMFILE 之类）不能转死循环打日志
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

/// 一条 VirtualNet 客户端连接的完整生命周期。
pub(crate) async fn serve_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    hub: Arc<VnetHub>,
    sec: Arc<SecurityContext>,
) -> Result<()> {
    stream.set_nodelay(true).ok();

    // ① IP 白/黑名单：与普通控制连接同一套，顺序也一样（最便宜的放前面）
    if let Err(reason) = sec.check_ip(peer.ip()) {
        warn!(%peer, "VirtualNet: IP 访问控制拒绝：{reason}");
        return Ok(());
    }

    // ② 读一行 JSON 注册报文
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let line = tokio::time::timeout(
        REGISTER_TIMEOUT,
        vnet::read_json_line(&mut stream, &mut buf, MAX_REGISTER_LINE),
    )
    .await
    .map_err(|_| anyhow::anyhow!("等待注册报文超时"))?
    .context("读取注册报文失败")?;
    let reg: VnetRegister = match VnetRegister::from_line(&line) {
        Ok(r) => r,
        Err(e) => {
            // 尽量把错误回给对方，否则客户端只能看到"连接被重置"
            let _ = write_resp(&mut stream, &VnetRegisterResp::denied(format!("{e:#}"))).await;
            anyhow::bail!("{e:#}");
        }
    };
    if reg.client.trim().is_empty() {
        let _ = write_resp(&mut stream, &VnetRegisterResp::denied("client 不能为空")).await;
        anyhow::bail!("注册报文缺少 client");
    }

    // ③ 认证：与普通控制连接**同一套凭证**（token / OIDC 都走这里）
    //
    // 这里把 OIDC 的 subject 绑定到 `reg.client`（VirtualNet 的会话标识），
    //   与普通控制连接绑定到 run_id 是同一个道理 —— 不能让"曾在别处登录过的
    //   subject"给本次注册背书。
    if let Err(e) = sec.verify_login(&reg.token, reg.timestamp, &reg.client) {
        let _ = write_resp(&mut stream, &VnetRegisterResp::denied("认证失败")).await;
        // 审计里只写"失败"，不回显凭证，也不给攻击者更多信息
        sec.audit.record(
            crate::audit::AuditEvent::new(crate::audit::kind::VNET_JOIN, false)
                .client(reg.client.clone())
                .ip(peer.ip().to_string())
                .detail(format!("{e:#}")),
        );
        anyhow::bail!("VirtualNet 认证失败：{e:#}");
    }

    // ④ 分配地址并登记路由
    let want: Option<Ipv4Addr> = if reg.address.trim().is_empty() {
        None
    } else {
        let bare = reg.address.split('/').next().unwrap_or("").trim();
        match bare.parse::<Ipv4Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                let _ = write_resp(
                    &mut stream,
                    &VnetRegisterResp::denied(format!("地址非法：{}", reg.address)),
                )
                .await;
                anyhow::bail!("注册地址非法：{}", reg.address);
            }
        }
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(PEER_QUEUE);
    // **身份键不再用客户端自报的字符串**。
    //
    // # 问题
    //
    // `reg.client` 是**客户端自报**的任意非空字符串（上面只查了非空），
    // 而它被当作 `Hub` 的**唯一身份键**：
    //
    // * `Hub::join` 的第一件事就是 —— 如果这个键已存在，
    //   **先把旧的踢掉**（`leave_locked`，注释写着"同一个 client_id 重连"）；
    // * 它同时是 IP 池的 `claim` / `acquire` 的键、`routes` 的键、`sinks` 的键。
    //
    // ⇒ 攻击者只要用**别人的 client 名**注册，就能：
    //   ① 把对方**踢下线**（其 `sinks` 被移除、路由被撤）；
    //   ② 顶替对方的虚拟 IP（`routes.register` 会把旧路由顶掉并 warn）。
    //
    // # 为什么这仍然是 Low（如实说明，不夸大）
    //
    // 上面那道 `sec.verify_login(&reg.token, reg.timestamp, &reg.client)`
    // **要求通过认证**（token / OIDC）—— 未持凭据者进不来。
    // 所以这是"**已认证租户之间**可以互相打断"，
    // 在默认配置（无 RBAC、单一共享 token）下等价于"同一个信任域内的成员互扰"。
    // 定 Low 合适；但它确实是全仓**唯一**用客户端自报字段当身份键的地方
    // （其余身份键都绑定了连接身份或服务端生成值）。
    //
    // # 修法：会话键 = 服务端生成的随机值，`reg.client` 降级为**显示名**
    //
    // 这样"同名"不再等于"同一个身份"：两个客户端可以都叫 `laptop`，
    // 但它们拿到各自独立的会话键、各自独立的 IP，谁也踢不掉谁。
    //
    // 兼容性：`reg.client` 仍然照原样用于**日志与审计**，
    //   客户端侧看不到任何变化（响应里从来不含这个键）。
    //   代价是"同名重连时自动顶掉旧连接"这个便利没了 ——
    //   但那正是漏洞本身，去掉是对的；旧连接会由 `JoinGuard` / 读写超时回收。
    // 会话键用项目自己的随机 ID 生成器（`OsRng` 支撑，16 字节十六进制）。
    //   不引新依赖 —— `util::new_run_id()` 就是为这类场景写的。
    // 改用 [`SessionKey`] 类型。
    //   以前是裸 `String`，于是转发路径**误传了显示名**而编译器毫无反应
    //   ⇒ 每个包都被判成冒充。现在两者是不同类型，传错**编译不过**。
    let session_key = SessionKey::new_for(&reg.client);
    let joined = match hub.join(&session_key, want, tx) {
        Ok(j) => j,
        Err(e) => {
            let _ = write_resp(&mut stream, &VnetRegisterResp::denied(format!("{e:#}"))).await;
            anyhow::bail!("VirtualNet 加入失败：{e:#}");
        }
    };

    // 五元组之外还要记 `_guard`：它 drop 时把路由与地址一起收回，
    // 无论下面是从正常路径返回还是 panic/取消，都不会漏。
    let _guard = JoinGuard {
        hub: hub.clone(),
        client: session_key.clone(),
        generation: joined.generation,
    };

    let resp = VnetRegisterResp {
        ok: true,
        error: String::new(),
        address: joined.ip.to_string(),
        subnet: joined.subnet.to_string(),
        gateway: joined.gateway.to_string(),
        mtu: joined.mtu,
    };
    write_resp(&mut stream, &resp).await?;
    info!(
        client = %reg.client,
        %peer,
        ip = %joined.ip,
        network = %reg.network,
        "VirtualNet 客户端已加入"
    );
    sec.audit.record(
        crate::audit::AuditEvent::new(crate::audit::kind::VNET_JOIN, true)
            .client(reg.client.clone())
            .ip(peer.ip().to_string())
            .detail(format!("ip={} network={}", joined.ip, reg.network)),
    );

    // ⑤ 转发主循环：一个任务同时管收发。
    //
    // 收：从 socket 读 → 拆帧 → 按目的地址转发。
    // 发：自己的队列 → 封帧 → 写 socket。
    //
    // 只用一个任务（而不是读/写各一个）是为了让"写"永远是顺序的 ——
    // IP 报文之间没有顺序依赖，但少一个 `Arc<Mutex<TcpStream>>` 就少一处死锁。
    let mut write_buf: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        // 先把待发队列里已经攒好的包一次性写出去
        while let Ok(pkt) = rx.try_recv() {
            write_buf.extend_from_slice(&encode_frame(&pkt)?);
        }
        if !write_buf.is_empty() {
            stream.write_all(&write_buf).await?;
            stream.flush().await?;
            write_buf.clear();
        }

        tokio::select! {
            maybe = rx.recv() => {
                let Some(pkt) = maybe else { break };
                write_buf.extend_from_slice(&encode_frame(&pkt)?);
            }
            n = stream.read(&mut chunk) => {
                let n = n?;
                if n == 0 {
                    debug!(client = %reg.client, "VirtualNet 对端关闭");
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                while let Some(pkt) = take_frame(&mut buf)? {
                    // 这里原先传的是
                    //    `&reg.client`（**显示名**），而身份建立时用的是
                    //    `session_key`（`"{client}-{run_id}"`，见上面 `:510`）。
                    //
                    // # 后果（实测，C 组 `tmp/audit7/c/c03_vnet_key.py`）
                    //
                    // `route()` 的第一步是**源地址校验**（本文件 `:266`）：
                    //
                    // ```ignore
                    // if !g.routes.ips_of(&g.network, from).contains(&h.src) {
                    //     g.dropped_spoofed += 1;   // 计入"防冒充"
                    //     return false;             // 丢弃
                    // }
                    // ```
                    //
                    // 而 `ips_of` 是**精确匹配**（`common/src/vnet.rs:532`：
                    // `o.as_str() == client`）—— owner 是 `"laptop-3f2a…"`，
                    // 传进去的是 `"laptop"` ⇒ 恒不匹配 ⇒ `ips_of` 恒空
                    // ⇒ **每一个包都被判成冒充并丢弃**。
                    //
                    // 实测日志原文（连它**自己**的地址都被判成冒充）：
                    // ```text
                    // 虚拟网络源地址不属于发送者，丢弃（防冒充）
                    //   from=laptop src=100.64.0.254
                    // ```
                    //
                    // # 两重影响
                    //
                    // 1. **功能面**：广播 / 网关 ICMP / 单播 A→B **全部不可达**
                    //    —— VNet 转发整条失效。
                    // 2. **可观测性面**：`dropped_spoofed` 是 F4 之后
                    //    "有人在冒充"的**唯一信号**，现在对**每个合法包**都自增
                    //    ⇒ 真实的冒充告警被噪音淹没，指标**失去判别力**。
                    //
                    // # 为什么前几轮没发现
                    //
                    // `session_key` 是修 F4（同名客户端互相踢掉）时引入的，
                    // 但**只改了建立侧**，查找侧（这条转发路径）漏改了。
                    // ⇒ "引入一个新的键"时必须把它**所有**使用点一起改，
                    //   否则就会出现这种"一半新键、一半旧名"的错配。
                    //
                    // 安全姿态：这是 **fail-closed**（拒绝一切），不是放行，
                    //   所以不构成越权；主要损失是可用性与告警可信度。
                    // 入站帧不得大于一个合法 IP 报文：否则 1 MiB 的帧会被
                    // 原样放大广播给虚拟网内所有 peer（审计项）。
                    if pkt.len() > nfrp_common::vnet::MAX_IP_PACKET {
                        debug!(
                            client = %session_key,
                            len = pkt.len(),
                            "VirtualNet 入站 IP 报文超过上限，丢弃"
                        );
                        continue;
                    }
                    hub.route(&session_key, &pkt);
                }
            }
        }
    }
    Ok(())
}
