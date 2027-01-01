use super::*;

/// visitor 的第一条消息只是 `pre_check`：官方 frpc 用它确认
/// “provider 在不在、我这个 user 能不能访问”，此时还没有 NAT 地址。
///
/// 成功后必须回 `error` 为空的响应；失败要回明确的错误，官方客户端
/// 才会按 `fallbackTo = "stcp"` 回退。
pub fn precheck(entry: &VisitorEntry, visitor_user: &str) -> Result<(), String> {
    if !entry.check_user(visitor_user) {
        return Err(format!(
            "xtcp visitor user [{}] not allowed for [{}]",
            visitor_user, entry.proxy_name
        ));
    }
    Ok(())
}

/// 收到带 `mapped_addrs` 的官方 `NatHoleVisitor` 后开一条会话。
///
/// 调用方（[`crate::p2p::handle_nat_hole_visitor`]）已完成 provider 存在性、
/// 签名、用户白名单校验；这里只负责配对和超时。
pub fn start_session(
    visitor_client: &Arc<ClientState>,
    entry: &Arc<VisitorEntry>,
    m: &NatHoleVisitor,
) -> Result<(), String> {
    if m.mapped_addrs.is_empty() {
        return Err("nat hole visitor has no mapped_addrs".to_string());
    }

    let sid = format!(
        "{}{}",
        nfrp_common::util::now_unix_secs(),
        nfrp_common::util::new_run_id()
    );
    let provider_client = entry.client.clone();
    let session = Session {
        sid: sid.clone(),
        proxy_name: entry.proxy_name.clone(),
        visitor_client: visitor_client.clone(),
        provider_client: provider_client.clone(),
        visitor_txn: m.transaction_id.clone(),
        visitor_protocol: m.protocol.clone(),
        visitor_mapped: m.mapped_addrs.clone(),
        visitor_assisted: m.assisted_addrs.clone(),
        created: Instant::now(),
    };

    {
        let mut g = lock_sessions();
        g.retain(|_, s| s.created.elapsed() < WAIT_CLIENT);
        if g.len() >= MAX_SESSIONS {
            return Err("too many pending nat hole sessions".to_string());
        }
        g.insert(sid.clone(), session);
    }
    // 官方 `natholeAnalysisDataReserveHours`：每次配对尝试都留一条记录，
    // 保留期到期后在下一次写入时清理。当前 mode0 不用它挑选行为，但这条
    // 数据是真实产生/过期的，不是一个只解析不生效的配置。
    record_analysis(
        &analysis_key(visitor_client, &provider_client, &entry.proxy_name),
        false,
    );

    // 官方 frps 的 xtcp 并不是把 `NatHoleClient` 发在 provider 的控制连接上，
    // 而是先向 provider 要一条工作连接，在这条连接上写 `NatHoleSid`，然后
    // provider 才用控制连接回 `NatHoleClient{sid, mapped_addrs}`。
    //
    // 先前这里直接把 `NatHoleClient` 投递到控制连接，官方 frpc 的 xtcp
    // 处理器根本不会读它（它在等 `StartWorkConn`），表现为 visitor 5 秒后
    // `context deadline exceeded`、服务端 10 秒后报“等 provider 超时”。
    // 真实 0.71 frpc e2e 暴露了这一点，因此按官方 `server/proxy/xtcp.go`
    // 的 `writeNatHoleSid` 流程补上。
    //
    // 不能在这里 await：本函数跑在 visitor 的控制连接循环里，等 provider
    // 交工作连接会一起阻塞 visitor 的响应。用独立任务做，失败就把明确错误
    // 投递回 visitor 的控制通道。
    let sid_for_work = sid.clone();
    let provider_for_work = provider_client.clone();
    let visitor_for_work = visitor_client.clone();
    let txn_for_work = m.transaction_id.clone();
    let proxy_for_work = entry.proxy_name.clone();
    tokio::spawn(async move {
        let work = provider_for_work
            .acquire_work_conn_within(Duration::from_secs(5))
            .await;
        let Some(work) = work else {
            let removed = lock_sessions().remove(&sid_for_work);
            if removed.is_some() {
                warn!(sid = %sid_for_work, "provider 未在 5 秒内交出 NatHole 工作连接");
                send_error(
                    &visitor_for_work,
                    &txn_for_work,
                    "provider did not provide a work connection for nat hole",
                );
            }
            return;
        };
        let mut work_conn = work.conn;
        // 官方 `GetWorkConnFromPool` 在拿到工作连接后**立即**写一条
        // `StartWorkConn`，frpc 的 `handleReqWorkConn` 靠它决定把这条连接
        // 交给哪个代理。直接写 `NatHoleSid` 会让 frpc 用错误的类型读
        // StartWorkConn，随后按空代理名分发失败，工作连接被丢弃。
        let err = match work_conn
            .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: proxy_for_work,
                ..Default::default()
            }))
            .await
        {
            Err(e) => Some(format!("failed to send StartWorkConn: {e:#}")),
            Ok(()) => match work_conn
                .send_msg(&FrpMessage::NatHoleSid(NatHoleSid {
                    sid: sid_for_work.clone(),
                    ..Default::default()
                }))
                .await
            {
                Err(e) => Some(format!("failed to send NatHoleSid: {e:#}")),
                Ok(()) => None,
            },
        };
        if let Some(err) = err {
            let removed = lock_sessions().remove(&sid_for_work);
            if removed.is_some() {
                warn!(sid = %sid_for_work, "向 provider 发送 NatHole 工作连接消息失败：{err}");
                send_error(&visitor_for_work, &txn_for_work, err);
            }
        }
        // 官方写完 Sid 就关闭工作连接；provider 的数据面走 UDP。
        drop(work_conn);
    });

    // 独立超时任务，只把错误投递回控制通道。
    let sid_for_timeout = sid.clone();
    let txn = m.transaction_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(WAIT_CLIENT).await;
        let removed = lock_sessions().remove(&sid_for_timeout);
        if let Some(s) = removed {
            warn!(
                sid = %sid_for_timeout,
                proxy = %s.proxy_name,
                "等待 provider 的 NatHoleClient 超时"
            );
            s.visitor_client
                .forward_to_client(FrpMessage::NatHoleResp(NatHoleResp {
                    transaction_id: txn,
                    error: "wait for provider NatHoleClient timeout".to_string(),
                    ..Default::default()
                }));
        }
    });

    debug!(
        %sid, proxy = %entry.proxy_name, txn = %m.transaction_id,
        "已创建官方 NatHole 会话，等待 provider 回 NatHoleClient"
    );
    Ok(())
}

/// 处理 provider 回来的 `NatHoleClient`：配对成功后分别给双方回
/// `NatHoleResp`。返回 `true` 表示确实消费了一条已知会话。
pub fn handle_client(provider_client: &Arc<ClientState>, m: &NatHoleClient) -> bool {
    if m.sid.is_empty() {
        return false;
    }

    // 先确认 sid 存在且确实是这个 provider 的会话，再摘除；否则一个
    // 认证过的其他客户端只要猜到 sid 就能把别人的会话顶掉。
    let session = {
        let mut g = lock_sessions();
        match g.get(&m.sid) {
            Some(s) if Arc::ptr_eq(&s.provider_client, provider_client) => g.remove(&m.sid),
            _ => None,
        }
    };
    let Some(s) = session else {
        return false;
    };

    if s.proxy_name != m.proxy_name {
        warn!(
            sid = %m.sid,
            expected = %s.proxy_name,
            got = %m.proxy_name,
            "NatHoleClient 的代理名不匹配，丢弃"
        );
        send_error(
            &s.visitor_client,
            &s.visitor_txn,
            "NatHoleClient proxy_name mismatch",
        );
        return true;
    }

    if m.mapped_addrs.is_empty() {
        send_error(
            &s.visitor_client,
            &s.visitor_txn,
            "provider NatHoleClient has no mapped_addrs",
        );
        send_error(
            provider_client,
            &m.transaction_id,
            "provider NatHoleClient has no mapped_addrs",
        );
        return true;
    }

    let protocol = if s.visitor_protocol.is_empty() {
        // 官方 0.71 的 visitor 会带 `quic`；没带时按官方默认走 quic。
        "quic"
    } else {
        &s.visitor_protocol
    };

    let c_feature = match classify_nat_feature(&m.mapped_addrs, &parse_ips(&m.assisted_addrs)) {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("classify provider nat feature error: {e}");
            send_error(&s.visitor_client, &s.visitor_txn, msg.clone());
            send_error(provider_client, &m.transaction_id, msg);
            return true;
        }
    };
    let v_feature = match classify_nat_feature(&s.visitor_mapped, &parse_ips(&s.visitor_assisted)) {
        Ok(f) => f,
        Err(e) => {
            let msg = format!("classify visitor nat feature error: {e}");
            send_error(&s.visitor_client, &s.visitor_txn, msg.clone());
            send_error(provider_client, &m.transaction_id, msg);
            return true;
        }
    };

    let key = fingerprint_key(&c_feature, &v_feature, &m.mapped_addrs, &s.visitor_mapped);
    let (mode, index, c_behavior, v_behavior) =
        get_recommand_behaviors(&key, &c_feature, &v_feature);

    // 官方 `analysis()` 的 read timeout：两端最大 send delay + 5s；任一端
    // 使用随机监听端口时再留 30s 扫描窗口。
    let mut timeout_ms = c_behavior.send_delay_ms.max(v_behavior.send_delay_ms) + 5_000;
    if c_behavior.listen_random_ports > 0 || v_behavior.listen_random_ports > 0 {
        timeout_ms += 30_000;
    }

    let v_read_timeout = timeout_ms - v_behavior.send_delay_ms;
    let c_read_timeout = timeout_ms - c_behavior.send_delay_ms;
    let visitor_resp = build_response(
        &s.visitor_txn,
        &s.sid,
        protocol,
        &m.mapped_addrs,
        &m.assisted_addrs,
        detect_behavior(
            mode,
            v_behavior,
            v_read_timeout,
            c_feature.ports_difference,
            &m.mapped_addrs,
        ),
    );
    let provider_resp = build_response(
        &m.transaction_id,
        &s.sid,
        protocol,
        &s.visitor_mapped,
        &s.visitor_assisted,
        detect_behavior(
            mode,
            c_behavior,
            c_read_timeout,
            v_feature.ports_difference,
            &s.visitor_mapped,
        ),
    );

    {
        let mut g = report_infos().lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, r| r.created.elapsed() < Duration::from_secs(60));
        g.insert(
            s.sid.clone(),
            ReportInfo {
                key,
                mode,
                index,
                created: Instant::now(),
            },
        );
    }

    record_analysis(
        &analysis_key(&s.visitor_client, provider_client, &s.proxy_name),
        true,
    );
    info!(
        sid = %s.sid,
        proxy = %s.proxy_name,
        mode,
        index,
        provider_nat = ?c_feature,
        visitor_nat = ?v_feature,
        provider_role = c_behavior.role,
        visitor_role = v_behavior.role,
        "官方 NatHole 配对成功，已按 NAT 分类下发 mode {mode} index {index}"
    );
    s.visitor_client
        .forward_to_client(FrpMessage::NatHoleResp(visitor_resp));
    provider_client.forward_to_client(FrpMessage::NatHoleResp(provider_resp));
    true
}

pub(crate) fn build_response(
    transaction_id: &str,
    sid: &str,
    protocol: &str,
    candidate_addrs: &[String],
    assisted_addrs: &[String],
    detect_behavior: NatHoleDetectBehavior,
) -> NatHoleResp {
    // 官方 `newNatHoleResponse` 用 `slices.Compact` 去掉**相邻**重复地址。
    let mut candidates = candidate_addrs.to_vec();
    candidates.dedup();
    let mut assisted = assisted_addrs.to_vec();
    assisted.dedup();
    NatHoleResp {
        transaction_id: transaction_id.to_string(),
        sid: sid.to_string(),
        protocol: protocol.to_string(),
        candidate_addrs: candidates,
        assisted_addrs: assisted,
        detect_behavior,
        ..Default::default()
    }
}

pub(crate) fn detect_behavior(
    mode: i64,
    behavior: RecommandBehavior,
    read_timeout_ms: i64,
    ports_difference: i64,
    candidate_addrs: &[String],
) -> NatHoleDetectBehavior {
    NatHoleDetectBehavior {
        role: behavior.role.to_string(),
        mode,
        ttl: behavior.ttl,
        send_delay_ms: behavior.send_delay_ms,
        read_timeout_ms,
        candidate_ports: get_range_ports(
            candidate_addrs,
            ports_difference,
            behavior.ports_range_number,
        ),
        send_random_ports: behavior.ports_random_number,
        listen_random_ports: behavior.listen_random_ports,
    }
}

pub(crate) fn send_error(client: &ClientState, txn: &str, err: impl Into<String>) {
    client.forward_to_client(FrpMessage::NatHoleResp(NatHoleResp {
        transaction_id: txn.to_string(),
        error: err.into(),
        ..Default::default()
    }));
}
