//! HTTP 桥接插件：`http2http` / `http2https` / `https2http` / `https2https` / `tls2raw`。
//!
//! 官方 frp 这 5 个插件的实现（`pkg/plugin/client/http_common.go` 等）走的是
//! Go 标准库那套：把工作连接塞进一个假 listener，挂一个 `http.Server`，
//! 再用 `httputil.ReverseProxy` 转发。NFrp 没有现成的 HTTP 服务端框架，
//! 这里按同样的语义手写：**读一条请求 → 改写头 → 转发到上游 → 把响应搬回来**。
//!
//! # 五个插件的差别只有三个开关
//!
//! | 插件 | 入站 TLS | 出站 TLS | 备注 |
//! |---|---|---|---|
//! | `http2http`  | 否 | 否 | |
//! | `http2https` | 否 | 是 | 上游证书不校验（官方 `InsecureSkipVerify`） |
//! | `https2http` | 是 | 否 | frpc 侧终止 TLS，需要 `crtPath` / `keyPath` |
//! | `https2https`| 是 | 是 | 同上 |
//! | `tls2raw`    | 是 | —  | **不解析 HTTP**，握手完直接裸对流拷 |
//!
//! 注意 `https2*` 与 **https 代理**是两码事：https 代理在服务端只嗅探 SNI、
//! 不终止 TLS、证书由内网服务自己出；而 `https2http` 是 frpc 自己当 TLS 服务端，
//! 所以证书得用户给。
//!
//! # 三条踩上去很难查的坑（都在下面代码里落实了）
//!
//! 1. **`X-Forwarded-*` 不能瞎补**。官方 `http2http` 是**删掉**它（Go 的
//!    `Rewrite` 语义：防伪造），`http2https` 是**原样透传**客户端那几行，
//!    只有 `https2*` 才调 `SetXForwarded()` 补上。而且它补的时候，
//!    `X-Forwarded-For` 追加的必须是**真实客户端 IP**（来自服务端下发的
//!    `StartWorkConn.src_addr`），不是工作连接的对端 —— 那是 frps 自己，
//!    填进去会让后端看到一屋子 `127.0.0.1`，按 IP 做的风控全部失效。
//! 2. **请求体没有"读到 EOF"这一说**（用 [`relay_request_body`]）。请求既没有
//!    `Content-Length` 也没有 chunked，就是没有体；当成读到 EOF 会死等客户端关连接，
//!    而客户端正等响应 —— 直接死锁。
//! 3. **响应没有框架信息时必须回 `Connection: close`**。否则客户端不知道响应体
//!    到哪结束，只能一直等。
//! 4. **收尾要发 `close_notify`**。`https2*` / `tls2raw` 是 frpc 自己当 TLS 服务端，
//!    处理完直接 drop 只发 FIN、不发 `close_notify`；严格一点的客户端会把它判成
//!    "连接被截断"。所以走 [`Bridge::run`]，无论成败都显式 `shutdown`。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use nfrp_common::frp::stream::{BoxStream, PrefixedStream};
use nfrp_common::frp::tls::{client_config, server_config_from_pem};
use nfrp_common::http_relay::{
    body_length, connection_tokens, has_no_body, is_chunked, relay_body, relay_request_body,
    wants_keep_alive, wants_upgrade, HeadParts, HttpIo, HOP_BY_HOP,
};
use nfrp_common::util;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, warn};

use crate::plugin::Ctx;

/// 连接上游 / 与上游做 TLS 握手的超时。
///
/// 原先这两个 `await` 都没有
/// 时限 —— 上游 accept 后保持沉默时，`https2https` 会**永久**卡在上游 TLS
/// 握手上（实测：后端收了 216B ClientHello 后再无动静，frpc 侧 ESTABLISHED
/// 永不释放，每轮访问留一条、无上界）。
///
/// 注意：**"等响应头"阶段故意不加超时** —— 长轮询 / SSE / WebSocket 的上游
/// 合法地可能几分钟才出第一个字节，人为上限会伤到正常业务；那一段的收尾由
/// `wait_upstream` 盯着访问侧负责（访问方撤离 → 立刻放弃）。
#[cfg(not(test))]
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// 测试用小值：用例不必真的等 10 秒（超时机制本身照样走同一段代码）。
#[cfg(test)]
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_millis(800);

/// 5 个桥接插件共用的实现。
pub struct Bridge {
    /// 入站是否终止 TLS。`Some` 表示 `https2http` / `https2https` / `tls2raw`。
    in_tls: Option<Arc<rustls::ServerConfig>>,
    /// 出站是否走 TLS（`http2https` / `https2https`）。
    out_tls: bool,
    /// `tls2raw`：入站 TLS 终止后不做 HTTP 解析，直接对拷。
    raw: bool,
    /// 上游地址（官方 `plugin.localAddr`）。
    local_addr: String,
    /// 回源时改写的 `Host`；留空 = 透传客户端原值（与官方一致）。
    host_rewrite: String,
    /// 回源时额外设置/覆盖的请求头（官方 `requestHeaders.set`）。
    extra_headers: BTreeMap<String, String>,
    /// 是否按官方的 `SetXForwarded` 补 `X-Forwarded-*`（只有 `https2*` 会）。
    set_x_forwarded: bool,
}

/// 插件通用配置：从 `ProxyConfig` 里取，构造时校验一次。
pub struct BridgeConfig {
    pub local_addr: String,
    pub host_rewrite: String,
    pub extra_headers: BTreeMap<String, String>,
    pub crt_path: String,
    pub key_path: String,
}

impl Bridge {
    /// `http2http`：明文进、明文出。
    pub fn http2http(c: BridgeConfig) -> Result<Self> {
        Ok(Self::plain(c, false, false))
    }

    /// `http2https`：明文进、TLS 出。
    pub fn http2https(c: BridgeConfig) -> Result<Self> {
        Ok(Self::plain(c, false, true))
    }

    /// `https2http`：TLS 进（本端终止）、明文出。
    pub fn https2http(c: BridgeConfig) -> Result<Self> {
        let tls = load_inbound_tls("https2http", &c)?;
        Ok(Self {
            in_tls: Some(tls),
            ..Self::plain(c, true, false)
        })
    }

    /// `https2https`：TLS 进、TLS 出。
    pub fn https2https(c: BridgeConfig) -> Result<Self> {
        let tls = load_inbound_tls("https2https", &c)?;
        Ok(Self {
            in_tls: Some(tls),
            ..Self::plain(c, true, true)
        })
    }

    /// `tls2raw`：TLS 进，握手完把**明文**原样交给上游（不解析 HTTP）。
    pub fn tls2raw(c: BridgeConfig) -> Result<Self> {
        let tls = load_inbound_tls("tls2raw", &c)?;
        Ok(Self {
            in_tls: Some(tls),
            raw: true,
            set_x_forwarded: false,
            ..Self::plain(c, true, false)
        })
    }

    fn plain(c: BridgeConfig, x_forwarded: bool, out_tls: bool) -> Self {
        Self {
            in_tls: None,
            out_tls,
            raw: false,
            local_addr: c.local_addr,
            host_rewrite: c.host_rewrite,
            extra_headers: c.extra_headers,
            set_x_forwarded: x_forwarded,
        }
    }

    /// 跑一条工作连接。
    pub async fn serve(self, stream: BoxStream, leftover: Vec<u8>, ctx: &Ctx<'_>) -> Result<()> {
        if self.local_addr.trim().is_empty() {
            bail!("插件必须配置 localAddr（要转发的上游地址）");
        }
        // 握手时可能已经把紧随其后的数据读进了缓冲区（`leftover`）：
        // 对 `https2*` / `tls2raw` 来说那是 TLS ClientHello 的开头，
        // 丢了握手必然失败；对 `http2*` 来说是 HTTP 请求的开头。
        // 所以统一**先塞回去**，再决定要不要终止 TLS。
        let stream: BoxStream = if leftover.is_empty() {
            stream
        } else {
            Box::pin(PrefixedStream::new(leftover, stream))
        };
        match self.in_tls.clone() {
            None => self.run(stream, ctx).await,
            Some(cfg) => {
                let accepted = TlsAcceptor::from(cfg)
                    .accept(stream)
                    .await
                    .with_context(|| {
                        format!(
                            "代理 [{}] 的入站 TLS 握手失败（客户端是不是没按 TLS 连？）",
                            ctx.proxy_name
                        )
                    })?;
                self.run(accepted, ctx).await
            }
        }
    }

    /// 跑一条"底层已经就绪"的连接（TLS 已终止，或本来就没有 TLS），收尾补优雅关闭。
    ///
    /// **收尾必须显式 `shutdown`**：`https2*` / `tls2raw` 是 frpc 自己当 TLS 服务端，
    /// 处理完直接 drop 掉 rustls 流只会发一个 FIN —— **close_notify 永远发不出去**。
    /// 严格一点的客户端（rustls、Go、node 的 undici）会把这种"没有 close_notify 的
    /// EOF"判成连接被截断，报 `peer closed connection without sending TLS close_notify`；
    /// 用户看到的就是"这个 https 代理时好时坏"。官方 frpc 走 Go 的 `http.Server` +
    /// `tls.Conn`，`Close()` 是带 close_notify 的，行为必须对齐。
    async fn run<S>(self, mut stream: S, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let r = if self.raw {
            self.serve_raw(&mut stream, ctx).await
        } else {
            self.serve_http(&mut stream, ctx).await
        };
        // 失败也要关：让对端拿到明确的结束信号，而不是一条半截连接。
        let _ = stream.shutdown().await;
        r
    }

    /// 等一个"上游侧"的步骤完成，同时盯着访问侧是否撤离。
    ///
    /// 返回 `Ok(None)` = 访问侧读到 EOF/出错（访问方走了，别再替它等）；
    /// 返回 `Ok(Some(t))` = 步骤正常完成；步骤自身的错误照常 `Err` 上抛。
    ///
    /// 上游 accept 后保持沉默时，
    /// 原实现只读上游、不感知访问侧 —— 访问方连上来、把请求发完就撤离
    /// （TCP FIN + TLS close_notify）也会被无视，插件替一个已经离开的访问者
    /// 继续等，上游连接**永不释放**；任何能访问该 `remote_port` 的人都可以
    /// "连接 → 发请求 → 撤离"反复放大（每轮留 1 条 ESTABLISHED，上游永久
    /// 沉默则无上界）。官方 frpc 基于 Go `http.Server` —— 客户端连接关闭会
    /// 取消请求上下文、中止上游请求；这里对齐该语义。
    ///
    /// 访问侧在此期间读到的字节由 `HttpIo::watch_closed` 存入缓冲，不会丢
    /// （管道化的下一条请求照常处理）；被 `select!` 取消的那支是取消安全的。
    ///
    /// 这里修好了此前记录的那个 Linux 竞态
    ///
    /// 实测：同一测试在 Linux 上 10 次跑出 **5 通过 / 5 次超时**，
    /// 超时表现为"插件收到连接却从未把请求转给上游"。根因是 `watch_closed`
    /// 用 `read(&mut chunk)` 读进局部数组，被 `select!` 取消时那批字节消失，
    /// 丢的正是请求体开头。
    ///
    /// 两次失败尝试的共同点：都在"每一次 `select!` 都有一路立刻就绪"上翻车
    /// ⇒ 100% CPU 忙等（云端 4 进程各烧 20 分钟 CPU）。
    ///
    /// 现在的写法（两处一起改）：
    /// 1. `HttpIo::watch_closed` 内部走 `read_buf` 写进 `self.buf`，取消不丢字节；
    /// 2. **本函数在进 `select!` 之前**先看 `io.available()`：缓冲里已有数据就
    ///    直接 `fut.await`，根本不再进 `select!`。
    ///
    /// 于是 `select!` 的两路都只会在真正"没事可做"时挂起 —— 没有一路是
    /// 永远就绪的。回归测试：`wait_upstream_不许忙等`（数 poll 次数，不是看时间）。
    ///
    /// 影响面：仅 Linux 上 `http2*` / `https2*` 插件的端到端用例会间歇失败；
    /// Windows 上 21/21 稳定通过。
    async fn wait_upstream<T, S>(
        io: &mut HttpIo<&mut S>,
        fut: impl std::future::Future<Output = Result<T>>,
    ) -> Result<Option<T>>
    where
        S: AsyncRead + Unpin,
    {
        let mut fut = std::pin::pin!(fut);
        loop {
            // 关键顺序：先看缓冲，再进 select!。
            //   缓冲里有数据说明对端活着、且那批字节已经安全落在 io.buf 里，
            //   继续 select! 只会让 watch_closed 立刻返回 ⇒ 忙等。
            if io.available() > 0 {
                return Ok(Some(fut.await?));
            }
            tokio::select! {
                r = &mut fut => return Ok(Some(r?)),
                closed = io.watch_closed() => {
                    if closed? {
                        return Ok(None);
                    }
                    // 读到了数据：已在 io.buf 里，下一轮走上面那个分支。
                }
            }
        }
    }

    /// `tls2raw`：TLS 已经终止，剩下的是明文裸字节，直接和上游对拷。
    async fn serve_raw<S>(&self, stream: &mut S, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut up = self.dial_upstream().await?;
        debug!(proxy = %ctx.proxy_name, upstream = %self.local_addr, "tls2raw：TLS 已终止，开始裸对流拷");
        util::relay_between(stream, &mut up).await?;
        Ok(())
    }

    /// 读一条请求 → 改写 → 转发 → 把响应搬回来，直到任一端要求关闭。
    async fn serve_http<S>(&self, stream: &mut S, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut io: HttpIo<&mut S> = HttpIo::new(stream);
        loop {
            let Some(lines) = io.read_head().await? else {
                // 对端干净地关了连接
                return Ok(());
            };
            let mut req = HeadParts::parse(&lines)?;
            let client_keep = wants_keep_alive(&req);
            let upgrading = wants_upgrade(&req);

            // **请求侧 framing 校验**。
            //
            // 服务端 `vhost.rs` 早就做了这三项（TE+CL 并存 / 重复 CL /
            // 不支持的 TE），而客户端这条路径**一项都没有** ——
            // "同一语义写了两遍、只加固了一遍"的典型。
            //
            // 危害：`relay_request_body` 用的是弱判据 `body_length()`
            // （此前的 H2 已经把它判定为不够用：只取第一个同名头、
            // 垃圾值静默变 None）⇒ 客户端与上游对"请求体到哪结束"的认知可能
            // 不一致 ⇒ **请求走私**。
            //
            // ⚠️ 可利用性前提（如实说明，不夸大）：服务端**不解析** plugin 路径的
            //    HTTP（plugin 类型走 TCP 透传），所以服务端不会替这里把关；
            //   但要触发它，本机用户得**主动**配 `plugin = "http_proxy"` 之类。
            //   定级因此是 Medium 而非 High。
            if let Err(e) = nfrp_common::http_relay::validate_request_framing(&req) {
                debug!(proxy = %ctx.proxy_name, "请求 framing 非法，按走私风险直接拒绝：{e}");
                let body = format!("{e}\n");
                io.stream
                    .write_all(
                        format!(
                            "HTTP/1.1 400 Bad Request\r\n\
                             Content-Type: text/plain; charset=utf-8\r\n\
                             Content-Length: {}\r\n\
                             Connection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                io.stream.flush().await?;
                return Ok(());
            }

            // 客户端在等 100-continue 才肯发请求体。上游那边我们不做中间态转发
            // （那要处理"响应先于请求体"的重排序），直接自己回一个 100 ——
            // 这是各家代理的通行做法，语义上也说得通：我们确实继续了。
            if req
                .get("expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
            {
                io.stream
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await?;
                io.stream.flush().await?;
                req.remove("expect");
            }

            let head = self.rewrite_request(&mut req, ctx, upgrading);
            // 连上游、等上游响应这两段
            //   都**同时盯着访问侧**（见 `wait_upstream` 的说明）——上游悬挂时
            //   访问方撤离，插件必须立刻收尾，而不是替已经离开的访问者继续等。
            let Some(up) = Self::wait_upstream(&mut io, self.dial_upstream()).await? else {
                debug!(proxy = %ctx.proxy_name, "访问方已撤离，放弃连接上游");
                return Ok(());
            };
            let mut up = HttpIo::new(up);
            up.stream.write_all(&head).await?;
            relay_request_body(&mut io, &mut up.stream, &req).await?;
            up.stream.flush().await?;

            let Some(resp_head) = Self::wait_upstream(&mut io, up.read_head()).await? else {
                debug!(
                    proxy = %ctx.proxy_name,
                    "访问方已撤离，释放上游连接（不再替它等响应）"
                );
                return Ok(());
            };
            let Some(resp_lines) = resp_head else {
                bail!("上游 {} 在返回任何响应之前就关闭了连接", self.local_addr);
            };
            let mut resp = HeadParts::parse(&resp_lines)?;

            // 升级（WebSocket 之类）：101 之后这条连接就是**裸字节**，
            // 不再是 HTTP 了，后面只需双向对拷。
            let switched = upgrading && resp.start_token(1) == Some("101");

            // 响应既没有 Content-Length、也不是 chunked、也不是 1xx/204/304 时，
            // 只能靠关连接来表示"体到这儿结束"。必须**在写响应头之前**告诉客户端。
            let framed =
                has_no_body(&resp) || is_chunked(&resp) || body_length(&resp).is_some() || switched;
            let keep = client_keep && wants_keep_alive(&resp) && framed;

            // **响应侧剥逐跳头**。
            //
            // 原先这里只在两个分支里分别 `set("Connection","close")` /
            // `remove("connection")` —— **只处理了 `Connection` 这一个头**。
            // 而 `Connection: keep-alive, X-Secret` 里点名的字段、
            // 以及 `Upgrade` / `Keep-Alive` / `Proxy-*` 等常驻逐跳头
            // 全都**原样泄漏给公网访客**（已实测复现）。
            //
            // 服务端 `vhost.rs` 的响应侧早就用 `HOP_BY_HOP + connection_tokens`
            // 全量剥过了 —— 这又是"两条路径只加固了一条"。
            //
            // 顺序：**先剥、再写我们自己的 `Connection`**（否则刚写的会被剥掉）。
            nfrp_common::http_relay::strip_hop_by_hop(&mut resp);
            if !keep {
                resp.set("Connection", "close");
            }

            io.stream.write_all(&resp.to_bytes()).await?;
            io.stream.flush().await?;

            if switched {
                debug!(proxy = %ctx.proxy_name, "协议升级成功，转入裸流对拷");
                util::relay_between(&mut io.stream, &mut up.stream).await?;
                return Ok(());
            }

            relay_body(&mut up, &mut io.stream, &resp).await?;
            io.stream.flush().await?;

            if !keep {
                return Ok(());
            }
        }
    }

    /// 连上游：明文或 TLS（不校验证书，对齐官方的 `InsecureSkipVerify: true`）。
    ///
    /// 连接与**上游 TLS 握手**都套
    /// `UPSTREAM_DIAL_TIMEOUT` —— 悬挂的上游不能把插件永久卡在这里（访问侧
    /// 撤离的即时收尾另由 `wait_upstream` 负责，两道防线互补）。
    async fn dial_upstream(&self) -> Result<BoxStream> {
        let tcp = tokio::time::timeout(
            UPSTREAM_DIAL_TIMEOUT,
            TcpStream::connect(self.local_addr.trim()),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "连接上游 {} 超时（{:?}）—— 对端不可达或未响应",
                self.local_addr,
                UPSTREAM_DIAL_TIMEOUT
            )
        })?
        .with_context(|| format!("连接上游 {} 失败（localAddr 配错了？）", self.local_addr))?;
        tcp.set_nodelay(true).ok();
        if !self.out_tls {
            return Ok(Box::pin(tcp));
        }
        let host = host_part(&self.local_addr);
        let name = rustls::pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| anyhow!("上游地址 {host} 不能用作 TLS 名字：{e}"))?;
        let conn = tokio::time::timeout(
            UPSTREAM_DIAL_TIMEOUT,
            TlsConnector::from(client_config()?).connect(name, tcp),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "与上游 {} 做 TLS 握手超时（{:?}）—— 对端 accept 后没有完成握手",
                self.local_addr,
                UPSTREAM_DIAL_TIMEOUT
            )
        })?
        .with_context(|| format!("与上游 {} 做 TLS 握手失败", self.local_addr))?;
        Ok(Box::pin(conn))
    }

    /// 把客户端发来的请求改写成"发给上游"的样子，返回序列化后的头字节。
    fn rewrite_request(&self, req: &mut HeadParts, ctx: &Ctx<'_>, upgrading: bool) -> Vec<u8> {
        // ---- 1. 请求行：绝对形式 → 原始形式 ----
        // 代理可能按 `GET http://host/path HTTP/1.1` 的绝对形式发过来，
        // 但转发给上游（一个普通源站）必须还原成 `GET /path HTTP/1.1`。
        if let Some(target) = req.start_token(1).map(str::to_string) {
            if let Some(path) = origin_form(&target) {
                let method = req.start_token(0).unwrap_or("GET").to_string();
                let ver = req.start_token(2).unwrap_or("HTTP/1.1").to_string();
                req.start_line = format!("{method} {path} {ver}");
            }
        }

        // ---- 2. X-Forwarded-* ----
        // 先按官方 `httputil.ReverseProxy` 的 `Rewrite` 语义处理：设了 Rewrite
        // 就会先删掉这三个头（防客户端伪造）。
        let client_ip = ctx.src.map(|s| s.ip().to_string());
        if self.set_x_forwarded {
            // https2*：保留客户端传来的 X-Forwarded-For 作为 `prior`，
            // 再把真实客户端 IP 追加进去；Host / Proto 由我们重建。
            let prior: Vec<String> = req
                .get("x-forwarded-for")
                .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();
            match client_ip {
                Some(ip) => {
                    let mut chain = prior;
                    chain.push(ip);
                    req.set("X-Forwarded-For", &chain.join(", "));
                }
                None => req.remove("x-forwarded-for"),
            }
            let inbound_host = req.get("host").unwrap_or("").to_string();
            req.set("X-Forwarded-Host", &inbound_host);
            req.set("X-Forwarded-Proto", "https");
        } else if self.in_tls.is_some() {
            // 理论上到不了（https2* 都走上面那个分支），留个兜底免得以后加插件时漏掉。
            req.set("X-Forwarded-Proto", "https");
        } else if self.out_tls {
            // http2https：官方是**原样透传**客户端那几行，不做增删。
        } else {
            // http2http：官方不补，等于删掉。
            //
            // **补上 `Forwarded`**。
            //
            // # 归因校正（我先前的理解与 E 组的说法都过于笼统）
            //
            // E 组报的是"只剥离 3 个 `X-Forwarded-*`，另外 9 个客户端 IP 头原样透传"。
            // 我去查了**本机权威副本** `tmp/frp-0.71.0/pkg/plugin/client/http_common.go:36-51`，
            // 发现官方 `rewriteHTTPPluginRequest` **自己一个头都没删**：
            //
            // ```go
            // func rewriteHTTPPluginRequest(req *http.Request, scheme string, localAddr string, ...) {
            //     req.URL.Scheme = scheme
            //     req.URL.Host = localAddr
            //     if hostHeaderRewrite != "" { req.Host = hostHeaderRewrite }
            //     for k, v := range requestHeaders.Set { req.Header.Set(k, v) }
            // }
            // ```
            //
            // 真正删头的是 Go 的 `httputil.ReverseProxy` —— 它在**调用 `Rewrite` 之前**
            // 就把这些头从 `Out` 移掉了。Go 官方文档原文（pkg.go.dev/net/http/httputil）：
            //
            // > The **Forwarded, X-Forwarded, X-Forwarded-Host, and X-Forwarded-Proto**
            // > headers are removed from the outbound request before Rewrite is called.
            //
            // ⇒ **官方删的是 4 个，不是 3 个**，NFrp 漏的**只有 `Forwarded`**。
            //
            // # 实测（`tmp/audit7/e_independent/repro_e3_forwarded.py`，6/6）
            //
            // 上游实际收到（其余全被正确删除）：
            // ```text
            // forwarded            ← ❌ 未删除（与官方不一致）
            // x-forwarded-for      ← ✅ 已删除
            // x-forwarded-host     ← ✅ 已删除
            // x-forwarded-proto    ← ✅ 已删除
            // ```
            //
            // # 为什么**只**补这一个（不补那 8 个）
            //
            // `X-Real-IP` / `X-Client-IP` / `X-Originating-IP` / `X-Remote-IP` /
            // `X-Remote-Addr` / `True-Client-IP` / `CF-Connecting-IP` / `X-ProxyUser-Ip`
            // —— 这 8 个**官方也不删**（它们不在 Go 的那份清单里）。
            // 删它们会**偏离官方语义**：用户的后端/中间件可能正依赖这些头，
            // 而官方 frp 会把它们透传过去。**那是"修得过头"** ——
            // 已经因为"修得过头把合法的也拒了"返工过一次，不再犯。
            //
            // ⇒ 判据是"**与官方一致**"，而不是"我觉得该删哪些"。
            req.remove("forwarded");
            req.remove("x-forwarded-for");
            req.remove("x-forwarded-host");
            req.remove("x-forwarded-proto");
        }

        // ---- 3. 逐跳头 ----
        // 升级请求要留着 `Connection` / `Upgrade`，否则上游不会给我们 101。
        let extra = connection_tokens(req);
        let drop_it = |k: &str| {
            HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(k))
                || extra.iter().any(|t| t.eq_ignore_ascii_case(k))
        };
        if !upgrading {
            req.headers.retain(|(k, _)| !drop_it(k));
            // 进出的 `Connection` 语义由我们自己决定：这是一条**全新的**上游连接，
            // 不复用，所以告诉上游可以关（响应边界因此更明确）。
            req.set("Connection", "close");
        }

        // ---- 4. Host 与自定义头 ----
        if !self.host_rewrite.trim().is_empty() {
            req.set("Host", self.host_rewrite.trim());
        }
        for (k, v) in &self.extra_headers {
            req.set(k, v);
        }

        let _ = ctx;
        req.to_bytes()
    }
}

/// 从 `ProxyConfig` 里构造桥接插件（`plugin::Plugin::from_proxy` 用）。
pub fn build(kind: &str, p: &nfrp_common::config::ProxyConfig) -> Result<Bridge> {
    let c = BridgeConfig {
        local_addr: p.plugin_local_addr.clone(),
        host_rewrite: p.plugin_host_header_rewrite.clone(),
        extra_headers: p.plugin_request_headers.clone(),
        crt_path: p.plugin_crt_path.clone(),
        key_path: p.plugin_key_path.clone(),
    };
    match kind {
        "http2http" => Bridge::http2http(c),
        "http2https" => Bridge::http2https(c),
        "https2http" => Bridge::https2http(c),
        "https2https" => Bridge::https2https(c),
        "tls2raw" => Bridge::tls2raw(c),
        other => bail!("不是 HTTP 桥接插件：{other}"),
    }
}

/// 这三个插件要在 frpc 侧终止 TLS，所以证书是**必须**的。
///
/// 不提前拦的话，用户忘了配 `crtPath` 会看到"读取 PEM 文件失败"（路径是空的），
/// 完全猜不到是缺配置。
fn load_inbound_tls(kind: &str, c: &BridgeConfig) -> Result<Arc<rustls::ServerConfig>> {
    if c.crt_path.trim().is_empty() || c.key_path.trim().is_empty() {
        bail!(
            "插件 {kind} 要在 frpc 这一侧终止 TLS，必须同时配置 crtPath 和 keyPath\
             （证书与私钥是本地服务用的，不是 frps 的）"
        );
    }
    server_config_from_pem(c.crt_path.trim(), c.key_path.trim())
}

/// 从 `host:port` 里取出主机名（IPv6 的方括号也要剥掉）。
fn host_part(addr: &str) -> &str {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    a.rsplit_once(':').map(|(h, _)| h).unwrap_or(a)
}

/// 绝对形式的请求目标 → 原始形式（`http://h/p?q` → `/p?q`）。
///
/// 不是绝对形式就返回 `None`（绝大多数情况）。
fn origin_form(target: &str) -> Option<String> {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))?;
    match rest.find('/') {
        Some(i) => Some(rest[i..].to_string()),
        None => Some("/".to_string()),
    }
}

/// 一条 `warn!` 的收尾：把插件名和上游写全，方便排查。
pub fn log_failure(proxy_name: &str, e: &anyhow::Error) {
    warn!(proxy = %proxy_name, "插件处理工作连接失败：{e:#}");
}

#[cfg(test)]
mod tests;
