use super::*;

// ---------------------------------------------------------------------------
// HTTP：解析请求 → 路由 → 转发 → 按帧回复
// ---------------------------------------------------------------------------
/// 对 `visitor` 泛型化**只是为了测试**：生产路径传的是 `TcpStream`，测试里传
/// `tokio::io::duplex` 的内存管道，就能不起真实端口地验证超时 / 404 这些分支。
/// 泛型是零成本的（编译期单态化），没有引入任何动态分发。
pub(crate) async fn handle_http<S>(
    visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    _port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut io = HttpIo::new(visitor);

    loop {
        let Some(lines) = io.read_head().await? else {
            return Ok(());
        };
        let mut req = HeadParts::parse(&lines)?;

        // ---- `Expect: 100-continue` ----
        //
        // 客户端发了这个头就会**先等一个 100 才肯发请求体**。原先这里完全没处理：
        // 不回应就直接去取工作连接、转发头，然后 `read_n` 等请求体 —— 而客户端
        // 还在等 100。双方互等，一直挂到 `vhostHTTPTimeout`（默认 60 秒）。
        //
        // 单条请求就能占住一条工作连接 60 秒，是个很划算的放大 DoS。
        //
        // 处理方式与客户端 `plugin_bridge.rs` 一致：**自己回一个 100**，
        // 不把中间态转发给上游（那要处理"响应先于请求体"的重排序，不值得）。
        // 回完把这个头删掉，免得上游又多等一次。
        if req
            .get("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            io.stream
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .context("回 100-continue 失败")?;
            io.stream.flush().await?;
            req.remove("expect");
        }

        let method = req
            .start_line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let is_connect = method.eq_ignore_ascii_case("CONNECT");
        // CONNECT 的请求行是 authority-form（`host:port`），不是路径。
        // 路由时把它当成 `/`，域名取 authority；否则 `locations = ["/"]`
        // 的普通 HTTP 代理会匹配不到，客户端只会看到 405。
        let path = if is_connect {
            "/".to_string()
        } else {
            req.start_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_string()
        };
        // `Host` 头里可能带端口，也可能写成 IPv6 的 `[::1]:8080`。
        // 原先直接 `split(':').next()` —— 对 IPv6 会切出一个孤零零的 `[`，
        // 对 `a.example.com:8080` 倒是对，但口径与 tcpmux/CONNECT 那条路径
        // 用的 `canonical_host` 不一致。统一走同一个函数，顺带把
        // 尾点和大小写也规范化了（与官方 `util.CanonicalHost` 对齐）。
        //
        // CONNECT 优先用请求行里的 authority（Go 的 `req.Host` 对它也是这么取
        // 的），`Host` 头只作兜底。
        let host_header = if is_connect {
            let authority = canonical_host(req.start_token(1).unwrap_or(""));
            if authority.is_empty() {
                req.get("host").map(canonical_host).unwrap_or_default()
            } else {
                authority
            }
        } else {
            req.get("host").map(canonical_host).unwrap_or_default()
        };
        let auth_user = basic_auth_user(&req);
        let visitor_keep_alive = wants_keep_alive(&req);

        // 带 dot-segment 的路径直接拒绝。
        //
        // `locations` 是前缀匹配，而后端会做归一化：
        // `/public/../admin` 会命中 `/public` 但到后端变成 `/admin`。
        // 不拒掉等于把 `locations` 当访问控制用的人一直在被绕过。
        if has_dot_segment(&path) {
            warn!(%peer, path = %path, "请求路径含 dot-segment，已拒绝");
            io.stream
                .write_all(&simple_response("400 Bad Request", "非法路径\n"))
                .await?;
            return Ok(());
        }

        // ---- 路由 ----
        let Some((route, _loc)) =
            table.lookup(&host_header, &path, auth_user.as_deref(), VhostKind::Http)
        else {
            debug!(%peer, host = %nfrp_common::util::LogSafe(&host_header), path = %path, "没有匹配的 http 代理");
            if is_connect {
                io.stream
                    .write_all(&simple_response(
                        "405 Method Not Allowed",
                        "不支持 CONNECT\n",
                    ))
                    .await?;
            } else {
                io.stream.write_all(&not_found_response(&opts)).await?;
            }
            return Ok(());
        };

        // ---- Basic Auth ----
        //
        // 用常量时间比较，与面板 / visitor 密钥那几处保持一致。
        // 这里是**用户自配的** HTTP 代理访问密码（不是服务端凭证），
        // 风险等级低，但没有理由留一处 `==` 比密钥的路径 ——
        // 逐字节比较会通过响应耗时泄露前缀，攻击者可据此逐位猜。
        if !route.http_user.is_empty() {
            let ok = match (&auth_user, route.http_pwd.is_empty()) {
                (Some(u), true) => constant_time_eq(u, &route.http_user),
                (Some(u), false) => {
                    // 用户名 + 密码都校验
                    let raw = req.get("authorization").unwrap_or("");
                    let expect = format!("{}:{}", route.http_user, route.http_pwd);
                    use base64::{engine::general_purpose::STANDARD, Engine as _};
                    let given = raw
                        .split_once(' ')
                        .and_then(|(_, v)| STANDARD.decode(v.trim().as_bytes()).ok())
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default();
                    constant_time_eq(u, &route.http_user) && constant_time_eq(&given, &expect)
                }
                (None, _) => false,
            };
            if !ok {
                io.stream
                    .write_all(
                        "HTTP/1.1 401 Unauthorized\r\n\
                         WWW-Authenticate: Basic realm=\"frp\"\r\n\
                         Content-Length: 0\r\n\
                         Connection: close\r\n\r\n"
                            .as_bytes(),
                    )
                    .await?;
                return Ok(());
            }
        }

        // ---- CONNECT：先校验帧，后面走裸字节隧道 ----
        //
        // CONNECT 的语义是"请求头之后立刻就是隧道数据"，没有 HTTP 请求体。
        // 官方 v0.71.1 的 `connectHandler` 明确拒绝带正 `Content-Length` 或
        // `Transfer-Encoding` 的 CONNECT（400）—— 这两种头会让"头后的字节"
        // 到底是隧道数据还是请求体产生歧义，正是请求走私/截断的入口。
        //
        // `Content-Length: 0` 仍然允许（很多客户端会顺手带上），但转发前要摘掉，
        // 否则上游可能按 HTTP 请求而不是隧道处理。
        if is_connect {
            let cl_count = req.count("content-length");
            let bad_cl = match cl_count {
                0 => false,
                1 => match req.content_length_strict() {
                    Ok(0) => false,
                    Ok(_) | Err(_) => true,
                },
                _ => true,
            };
            if bad_cl || req.get("transfer-encoding").is_some() {
                debug!(
                    %peer,
                    cl = ?req.get_all("content-length"),
                    te = ?req.get("transfer-encoding"),
                    "CONNECT 带请求体框架，按歧义直接拒绝"
                );
                io.stream
                    .write_all(&simple_response(
                        "400 Bad Request",
                        "CONNECT 请求不能带请求体\n",
                    ))
                    .await?;
                return Ok(());
            }
            req.remove("content-length");
            req.remove("transfer-encoding");
            req.remove("trailer");
        }

        // ---- 读请求体（原样保留编码）----
        //
        // `Transfer-Encoding` 与 `Content-Length` **同时出现时必须拒绝**
        // （RFC 7230 §3.3.3：这种情况要么按 TE 处理并移除 CL，要么直接 400）。
        //
        // 原先的写法是"有 TE 就按 chunked 读，否则看 CL"—— 读的方向没错，
        // 但**两个头都原样转发**给了上游。于是：NFrp 按 chunked 解读完请求，
        // 上游若按 `Content-Length` 去解读同一串字节，双方对"第一个请求到哪
        // 结束"的认知就不一样了 —— 这就是经典的 CL.TE 请求走私，攻击者能借此
        // 让本请求的尾巴被上游当成**下一个请求**（可以是别人的请求）来处理。
        //
        // 直接 400 最省事也最安全：合法客户端不会同时发这两个头。
        let has_te = req.get("transfer-encoding").is_some();
        // `get()` 只返回**第一个**同名头，而 `to_bytes()` 会把
        //   `headers` 里的**所有**同名头都转发出去 —— "读一个、写两个"正是
        //   CL.CL 请求走私的成因。所以这里用 `count()` 判"有没有/有几个"，
        //   而不是 `get().is_some()`。
        let cl_count = req.count("content-length");
        let has_cl = cl_count > 0;
        if has_te && has_cl {
            debug!(%peer, "同时带 Transfer-Encoding 与 Content-Length，按走私风险直接拒绝");
            io.stream
                .write_all(&simple_response(
                    "400 Bad Request",
                    "Transfer-Encoding 与 Content-Length 不能同时出现\n",
                ))
                .await?;
            return Ok(());
        }
        // **重复的 Content-Length 一律拒绝**。
        //
        // 哪怕两个值完全相同也拒绝 —— 不同实现对此合并策略不一致
        // （取第一个 / 取最后一个 / 报错），而"只读第一个、转发全部"的组合同样
        // 构成 CL.CL 走私面。RFC 7230 §3.3.2 允许值相同时合并，但拒绝更安全，
        // 且合法客户端不会重复发这个头。
        if cl_count > 1 {
            debug!(%peer, cl_count, "重复的 Content-Length，按走私风险直接拒绝");
            io.stream
                .write_all(&simple_response(
                    "400 Bad Request",
                    "重复的 Content-Length 头\n",
                ))
                .await?;
            return Ok(());
        }

        // **只接受"唯一的 chunked"**。
        //
        // H2 修的是 CL 侧，**TE 侧没修** —— 这是同一个教训的又一次复现。
        // 原先判定用 `contains("chunked")`（"只要出现就按 chunked 解帧"），
        // 而 RFC 7230 §3.3.3 规定传输编码看**最后一个** token，且转发时
        // `Transfer-Encoding` 是**原样**搬给上游的 ⇒ 两边口径不一致 = 走私：
        //
        //   `chunked, identity` / `xchunked` / `chunked, gzip`
        //   ⇒ NFrp 按 chunked 读完，上游（按 RFC）认为不是 chunked
        //   ⇒ 剩余字节被上游当成**下一个请求**。
        //
        // 修法与 CL 侧同款：**双方口径必须完全一致**，做不到就 400。
        // 未知编码我们本来就处理不了（没有解码器），拒绝而不是猜。
        if nfrp_common::http_relay::transfer_encoding_is_unsupported(&req) {
            debug!(%peer, te = ?req.get("transfer-encoding"),
                   "不支持的 Transfer-Encoding 形态，按走私风险直接拒绝");
            io.stream
                .write_all(&simple_response(
                    "400 Bad Request",
                    "Transfer-Encoding 只支持唯一的 chunked\n",
                ))
                .await?;
            return Ok(());
        }

        let body = if is_connect {
            // CONNECT 没有 HTTP 请求体；头后的字节是隧道预读数据，留给下面
            // `take_buffered()` 显式补到上游。
            Vec::new()
        } else if let Some(te) = req.get("transfer-encoding") {
            // 复用公共判定（与转发侧同一个口径），不要再写一遍 contains
            if nfrp_common::http_relay::is_chunked(&req) {
                io.read_chunked().await?
            } else {
                // 走到这里说明通过了上面的检查，理论上不可能；
                // 但留一条明确的日志，别静默把 body 丢掉。
                debug!(%peer, te = %te, "既不是 chunked 又通过了校验，按无体处理");
                Vec::new()
            }
        } else if has_cl {
            // 严格解析。原先是 `cl.trim().parse().unwrap_or(0)`
            //   —— **垃圾值静默变 0**（`Content-Length: abc` 被当成"没有请求体"，
            //   而同一个头又原样转发给上游）。现在非法值一律 400。
            let n = match req.content_length_strict() {
                Ok(n) => n as usize,
                Err(e) => {
                    debug!(%peer, "Content-Length 非法：{e:#}");
                    io.stream
                        .write_all(&simple_response(
                            "400 Bad Request",
                            "非法的 Content-Length\n",
                        ))
                        .await?;
                    return Ok(());
                }
            };
            if n > 0 {
                io.read_n(n).await?
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        // ---- 改写请求头 ----
        //
        // 先摘掉逐跳头（`Connection` / `Keep-Alive` / `Upgrade` / `TE` /
        // `Trailer` / `Proxy-*`，以及 `Connection: xxx` 里点名的那几个）。
        //
        // 这些头**只对当前这一段连接有意义**，原样转给内网服务是有害的：
        // 比如 `Connection: keep-alive, X-Secret` 会让上游把 `X-Secret`
        // 也当逐跳头处理；`Upgrade: h2c` + `Connection: Upgrade` 则可能让
        // 上游切到 h2c，绕开我们假定的 HTTP/1.1 语义。
        //
        // 工具在 `common::http_relay` 里本来就有（`HOP_BY_HOP` /
        // `connection_tokens`），客户端 `plugin_bridge` 一直在用，只有这条
        // 服务端路径漏了。服务端不支持 WebSocket 升级，所以可以整批摘掉。
        let mut hop: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
        hop.extend(connection_tokens(&req));
        for k in hop {
            req.remove(&k);
        }

        // **同名头去重**。
        //
        // 上面已经对重复的 Content-Length 直接 400 了，这一步是"即便将来某个
        // 环节漏了检查，也不会把重复头原样送到下游"。它保证一个不变量：
        // **转发出去的头，每个名字最多出现一次**（少数列表型头除外）。
        // `set-cookie` 之类必须逐个保留，交由 `dedup_headers` 内部白名单处理。
        let dropped = req.dedup_headers();
        if dropped > 0 {
            debug!(%peer, dropped, "转发前剥掉了重复的同名请求头");
        }

        if !route.rewrite_host.is_empty() {
            req.set("host", &route.rewrite_host);
        }
        let forwarded = match req.get("x-forwarded-for") {
            Some(prev) => format!("{prev}, {}", peer.ip()),
            None => peer.ip().to_string(),
        };
        req.set("x-forwarded-for", &forwarded);
        req.set("x-real-ip", &peer.ip().to_string());
        let mut removed: Vec<String> = Vec::new();
        for (k, v) in &route.req_headers {
            if v.is_empty() {
                removed.push(k.clone());
            } else {
                req.set(k, v);
            }
        }
        for k in removed {
            req.remove(&k);
        }

        // ---- 取工作连接并转发 ----
        // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定。
        let work = match route.client.acquire_work_conn().await {
            Some(w) => w,
            None => {
                io.stream
                    .write_all(&simple_response("502 Bad Gateway", "等待工作连接超时\n"))
                    .await?;
                return Ok(());
            }
        };
        let mut work_conn: FrpConn = work.conn;
        // dst_addr 留给 PROXY protocol 用，普通转发不能下发（见 HTTPS 分支的说明）
        work_conn
            .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: route.proxy_name.clone(),
                src_addr: peer.ip().to_string(),
                src_port: peer.port(),
                ..Default::default()
            }))
            .await
            .context("发送 StartWorkConn 失败")?;

        registry.metrics().http_requests.inc();
        let _guard = ConnGuard::new(&registry);

        if is_connect {
            // CONNECT 不是"转发一条 HTTP 请求再读回响应"，而是把两端直接对接。
            // 官方 `connectHandler` 用 Hijack 后的 `buffered.Reader` 和远端做
            // `libio.Join`；这里对应的是 `HttpIo` 的预读缓冲 + `PrefixedStream`
            // （工作连接握手时可能已经预读到上游的早期字节）。
            //
            // 关键：`read_head()` 只消费到 `\r\n\r\n`，客户端如果没等 200 就发了
            // 隧道数据，那些字节正躺在 `io` 的缓冲里。不 `take_buffered()` 就会
            // 永久丢失 —— 这正是官方 v0.71.1 修的 early-data loss。
            let (stream, leftover) = work_conn.into_stream();
            let mut upstream = wrap_work_stream(
                stream,
                leftover,
                route.client.proxy_flags(&route.proxy_name),
                registry.security().auth_cfg.token.as_str(),
            );
            upstream.write_all(&req.to_bytes()).await?;
            let prefetched = io.take_buffered();
            if !prefetched.is_empty() {
                debug!(%peer, bytes = prefetched.len(), "CONNECT 有预读数据，补发给上游");
                upstream.write_all(&prefetched).await?;
            }
            upstream.flush().await?;

            let mut visitor = io.stream;
            let r = nfrp_common::util::relay_between(&mut visitor, &mut upstream).await;
            record_bytes(&registry, &r);
            if let Err(e) = r {
                debug!(%peer, "HTTP CONNECT 隧道中断：{e}");
            }
            return Ok(());
        }

        let (stream, leftover) = work_conn.into_stream();
        let mut upstream = wrap_work_stream(
            stream,
            leftover,
            route.client.proxy_flags(&route.proxy_name),
            registry.security().auth_cfg.token.as_str(),
        );
        upstream.write_all(&req.to_bytes()).await?;
        if !body.is_empty() {
            upstream.write_all(&body).await?;
        }
        upstream.flush().await?;

        // 把 `leftover` 喂回预读缓冲，**不要丢掉**。
        //
        // `leftover` 是工作连接上已经读进缓冲区、但还没被消费的字节。
        // 原先是 `let _ = leftover;` 直接扔了 —— 若内网服务在握手后立刻
        // 吐了响应（或预读时顺带读到了响应开头），这部分字节就永久丢失，
        // 表现为**响应体被截断**。
        //
        // `leftover` 已经由 `wrap_work_stream` 挂成流的**读前缀**，
        // 这里传空缓冲即可 —— 再传一次会重复消费。
        let mut up = HttpIo::with_prefill(upstream, Vec::new());

        // ---- 读响应头 ----
        //
        // `vhostHTTPTimeout` 卡的就是这一步：内网服务**连上了却不回响应头**
        // （进程卡死、在处理里死循环）时，不能把用户连接和这条工作连接
        // 无限期挂住。超时回 502，与 Go `httputil.ReverseProxy` 默认错误处理器
        // 对 `ResponseHeaderTimeout` 的处理一致（也是 502，不是 504）。
        let head = match opts.http_timeout {
            Some(t) => match tokio::time::timeout(t, up.read_head()).await {
                Ok(r) => r?,
                Err(_) => {
                    debug!(%peer, "等待内网服务响应头超时（{} 秒）", t.as_secs());
                    io.stream
                        .write_all(&simple_response("502 Bad Gateway", "内网服务响应超时\n"))
                        .await?;
                    return Ok(());
                }
            },
            None => up.read_head().await?,
        };
        let Some(resp_lines) = head else {
            io.stream
                .write_all(&simple_response("502 Bad Gateway", "内网服务没有响应\n"))
                .await?;
            return Ok(());
        };
        let mut resp = HeadParts::parse(&resp_lines)?;

        // **响应侧的 framing 校验**。
        //
        // 请求侧早有 `validate_request_framing`（TE+CL / 重复 CL / 不支持的 TE
        // 三项全 400），而响应侧**一项都没有** —— 内网服务回什么就转发什么。
        //
        // 这与 D7-1 是同一条链路上的两个洞：
        // * D7-1 = 响应侧的**判定口径**与请求侧不一致（`contains` vs RFC）；
        // * D7-2 = 响应侧**根本没有校验**。
        //
        // 两者都会导致下游连接去同步（不同实现取不同的响应边界）⇒ 走私/投毒。
        // 修法一致：**失败关闭**，回 502 而不是猜。
        //
        // 注意顺序：必须在**剥逐跳头之前**校验 —— 因为 `Connection` 里点名的
        // 头会被剥掉，而 framing 判定要看到原始报头。
        if let Err(why) = nfrp_common::http_relay::validate_response_framing(&resp) {
            warn!(%peer, proxy = %route.proxy_name, "响应 framing 不合法，拒绝转发：{why}");
            io.stream
                .write_all(&simple_response(
                    "502 Bad Gateway",
                    "内网服务返回的响应报头不合法（framing 走私风险）\n",
                ))
                .await?;
            return Ok(());
        }

        // **响应侧也要剥逐跳头**。
        //
        // 原先只有请求侧剥了（见上面那段加入 `HOP_BY_HOP` 的注释），
        // 响应侧原样转发 ⇒ 内网服务回的 `Connection: keep-alive, X-Secret`
        // 会让**客户端**把 `X-Secret` 也当逐跳头处理；`Upgrade` / `Proxy-*`
        // 同理。逐跳头的语义就是"只对当前这一段连接有意义"，
        // 跨过代理转发本身就是错的 —— 两个方向都得剥。
        //
        // 顺序：**先剥再设置**我们自己的 `Connection`，否则会把刚写的那条也剥掉。
        {
            let mut hop: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
            hop.extend(connection_tokens(&resp));
            for k in hop {
                resp.remove(&k);
            }
        }

        if let Some(start) = resp.start_line.split_whitespace().nth(1) {
            let code: u32 = start.parse().unwrap_or(200);
            let no_body =
                (100..200).contains(&code) || code == 204 || code == 304 || method == "HEAD";

            // **响应侧必须用与请求侧同一套
            //    RFC 口径判 `Transfer-Encoding`。**
            //
            // # 原先为什么错了
            //
            // 这里（以及下面转发响应体那处）用的是
            // `te.to_ascii_lowercase().contains("chunked")` —— 而**同一个文件**的
            // 请求侧（`:1061`/`:1075`）早就改成了 RFC 口径的
            // [`http_relay::is_chunked`] / [`http_relay::transfer_encoding_is_unsupported`]，
            // `client/src/plugin_bridge.rs` 也用 `is_chunked`。
            // `http_relay.rs:500-522` 的注释里**明确写着** `contains("chunked")`
            // 正是此前修掉的走私写法。
            //
            // ⇒ 请求侧修了、响应侧没修。**这是"防线没铺满"的教科书案例**，
            //   也是本项目连续多轮出现的同一个模式。
            //
            // # 后果（实测，`tmp/audit7/d_independent/repro_d71_smuggle.py`）
            //
            // 后端对 `/alice` 回 `Transfer-Encoding: chunked, identity`：
            // * NFrp（`contains`）认为"是 chunked" ⇒ 按 chunked 方式转发；
            // * RFC 7230 §3.3.3 的严格下游看**最后一个 token**（是 `identity`）
            //   ⇒ 认为**不是** chunked ⇒ 读到连接关闭为止。
            //
            // 口径分歧 = 走私。实测下游只解析出 **1 条**响应，body 里混进了
            // 下一个访客的响应：
            //
            // ```text
            // HTTP/1.1 200 OK / TE: chunked, identity / connection: keep-alive
            // d\r\nALICE-SECRET!\r\n0\r\n\r\n
            // HTTP/1.1 200 OK / Content-Length: 11 / connection: keep-alive
            // BOB-PRIVATE
            // ```
            // ⇒ RFC 下游的 body = `...ALICE-SECRET!\r\n0\r\n\r\nHTTP/1.1 200 OK...BOB-PRIVATE`
            // ⇒ **Bob 的响应被当成 Alice 的响应体**（跨访客响应走私）。
            //
            // 对照（都通过，排除探针问题）：`Content-Length` 正常分离；
            // 合法 `chunked`（唯一 token）正确分离、**未误伤**。
            //
            // # 修法
            //
            // 与请求侧**共用同一个判定函数**，而不是在这里再手写一遍 ——
            // 手写就会再次漂移。`is_chunked` 的口径是"最后一个 token 是 chunked
            // 且前面只有 identity"，`identity, chunked` 这种 RFC 合法形态仍被接受
            let resp_te_chunked = nfrp_common::http_relay::is_chunked(&resp);
            // 审计 8：上游响应 Content-Length 必须是合法非负整数。
            // 此前 `parse().unwrap_or(0)` 把 `Content-Length: abc` 静默当成 0，
            // 同时 `framed` 仍为 true（keep-alive）⇒ 访客把后续响应体错当成
            // 本条响应，形成跨访客响应走私。
            // 现在：不发响应体、关闭访客连接、关闭上游工作连接、记 debug 日志。
            let resp_cl = resp
                .get("content-length")
                .map(|v| v.trim().parse::<usize>());
            let invalid_cl = matches!(resp_cl, Some(Err(_)));
            if invalid_cl {
                debug!(
                    %peer,
                    proxy = %route.proxy_name,
                    cl = ?resp.get("content-length"),
                    "上游响应 Content-Length 非法，不转发响应体并关闭双端"
                );
            }
            let framed = if no_body {
                true
            } else if invalid_cl {
                false
            } else if resp.get("transfer-encoding").is_some() {
                // 不支持的 TE 形态（如 `chunked, gzip`）⇒ 无法安全定界
                // ⇒ 当作"未分帧"，让调用方走 `Connection: close` 读完即断，
                //    而不是按自己以为的方式去读（那正是走私的成因）。
                resp_te_chunked
            } else {
                resp.get("content-length").is_some()
            };

            let keep_alive = visitor_keep_alive && framed;
            resp.set(
                "connection",
                if keep_alive { "keep-alive" } else { "close" },
            );
            for (k, v) in &route.resp_headers {
                if !v.is_empty() {
                    resp.set(k, v);
                }
            }
            io.stream.write_all(&resp.to_bytes()).await?;

            // ---- 转发响应体 ----
            //
            // 与上面 `framed` 用**同一个**
            //    判定（`resp_te_chunked`），而不是再写一次 `contains("chunked")`。
            //
            // 两处必须完全一致，否则"判 keep-alive 用一个口径、读 body 用另一个口径"
            // 又是一次口径分歧 —— 这正是走私的通用成因。
            if !no_body {
                if invalid_cl {
                    // 不读、不转发任何响应体；关闭上游工作连接 + 访客连接
                    let _ = up.stream.shutdown().await;
                    io.stream.flush().await?;
                    return Ok(());
                }
                if resp.get("transfer-encoding").is_some() {
                    if resp_te_chunked {
                        let raw = up.read_chunked().await?;
                        io.stream.write_all(&raw).await?;
                    } else if let Some(cl) = resp.get("content-length") {
                        let n: usize = cl.trim().parse().expect("非法 CL 已在上面短路");
                        relay_fixed(&mut up, &mut io.stream, n).await?;
                    } else {
                        // 不支持的 TE 且没有 CL ⇒ 只能读到 EOF；连接必须关
                        relay_until_eof(&mut up, &mut io.stream).await?;
                        io.stream.flush().await?;
                        return Ok(());
                    }
                } else if let Some(cl) = resp.get("content-length") {
                    let n: usize = cl.trim().parse().expect("非法 CL 已在上面短路");
                    relay_fixed(&mut up, &mut io.stream, n).await?;
                } else {
                    // 既没有 Content-Length 也不是 chunked：读到 EOF 为止，访客连接必须关
                    relay_until_eof(&mut up, &mut io.stream).await?;
                    io.stream.flush().await?;
                    return Ok(());
                }
            }
            io.stream.flush().await?;
            if !keep_alive {
                return Ok(());
            }
            // 上游工作连接用完即弃（frp 每个请求都要新工作连接）
        } else {
            return Ok(());
        }
    }
}
