use super::*;

/// 单条请求头 / 响应头允许的最大字节数。
pub const MAX_HEAD: usize = 64 * 1024;
/// 报文体在内存里中转的上限（超过则拒绝，避免大文件把内存打爆）。
pub const MAX_BODY: usize = 32 * 1024 * 1024;

/// 带缓冲的 HTTP 读写器（over 任意 AsyncRead/AsyncWrite）。
pub struct HttpIo<S> {
    /// 底层流。**故意公开**：调用方要直接写响应头、或拿它做 TLS 握手。
    pub stream: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> HttpIo<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// 用一段**已经读出来的**字节做缓冲前缀。
    ///
    /// 用途：工作连接握手后可能已经把紧随其后的业务数据读进了自己的缓冲区
    /// （`leftover`），丢掉它就会让第一条请求神秘地少一截。
    pub fn with_prefill(stream: S, prefill: Vec<u8>) -> Self {
        Self {
            stream,
            buf: prefill,
            pos: 0,
        }
    }

    /// 缓冲区里还没被取走的字节数。
    pub fn available(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// 取走 n 字节（调用方保证 `n <= available()`）。
    pub fn take(&mut self, n: usize) -> Vec<u8> {
        let end = self.pos + n;
        let out = self.buf[self.pos..end].to_vec();
        self.pos = end;
        self.compact();
        out
    }

    pub(crate) fn compact(&mut self) {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// 再读一段进缓冲，返回读到的字节数（0 = 对端关闭）。
    ///
    /// # 取消安全
    ///
    /// 用 [`AsyncReadExt::read_buf`] **直接读进 `self.buf`**，而不是
    /// `read(&mut 局部数组)` 再 `extend_from_slice`。区别在于：
    ///
    /// * 局部数组版：`poll_read` 已经把字节取走、`extend` 还没执行时 future 被
    ///   `select!` 取消 ⇒ **这批字节凭空消失**；
    /// * `read_buf` 版：字节落在**属于 `self` 的缓冲**里，future 被取消也还在。
    ///
    /// 这正是 `plugin_bridge` 那个"Linux 上 5/10 超时、请求从未转给上游"
    /// 的根因。现在补上。
    pub async fn fill(&mut self) -> Result<usize> {
        // 预留一次读取的空间：`read_buf` 只在**预留容量**里写，不会无限膨胀。
        self.buf.reserve(16 * 1024);
        let n = self.stream.read_buf(&mut self.buf).await?;
        Ok(n)
    }

    /// 边等别的事边盯着**本端是否已被对端关闭**：读到 EOF 返回 `Ok(true)`。
    ///
    /// 读到数据时存进缓冲（返回 `Ok(false)`）—— 管道化/续传的字节不会丢，
    /// 后续 `read_head` / `read_n` 会照常消费它们；读出错则照常 `Err` 上抛
    /// （调用方一律在收尾路径里释放资源，等价于"对端没了"）。
    ///
    /// 用途：等待上游（响应头、上游 TLS 握手）时用 `tokio::select!` 同时轮询
    /// 这里 —— 对端撤离后立刻结束等待，别替一个已经离开的访问者继续等
    /// （`https2*` 悬挂上游 + 访问方撤离，
    /// 上游连接原先永不释放）。
    ///
    /// # 取消安全
    ///
    /// 实测：同一测试在 Linux 上 10 次里 5 次 5 秒超时，表现是
    /// "插件收到连接却从未把请求转给上游"。根因是旧实现 `read(&mut chunk)`
    /// 读进**局部数组**，future 被 `select!` 取消时那批字节随局部变量一起消失。
    ///
    /// 旧的两版修法都不对（都引入 100% CPU 忙等）：
    /// 1. `read_buf` + "缓冲非空就立即返回 `Ok(false)`" ⇒ 调用方
    ///    `loop { select! }` 每轮都被立刻叫醒 ⇒ 忙等；
    /// 2. 在循环里加 `if io.available() > 0 { return Ok(fut.await) }` 只治了
    ///    一半 —— 判断放在了 `watch_closed` **返回之后**，那一轮已经空转了。
    ///
    /// 的修法（两处一起改才成立）：
    /// * 本函数改用 [`Self::fill`]（`read_buf` 写进 `self.buf`）⇒ 取消不丢字节；
    /// * **调用方**在 `select!` **之前**先看 `available()`：缓冲里有字节就直接
    ///   `fut.await`，不再进 `select!` ⇒ 没有任何一路会"永远就绪"。
    ///
    /// 使用约束（别写回旧形状）：本函数在缓冲非空时会**立即**返回
    ///   `Ok(false)`。调用方必须保证"返回 false 之后不会再次立刻调用它"，
    ///   否则就是忙等。`wait_upstream` 已按这个约束写，并有
    ///   `wait_upstream_不许忙等` 回归测试盯着。
    pub async fn watch_closed(&mut self) -> Result<bool> {
        if self.available() > 0 {
            // 缓冲里已经有数据 ⇒ 对端至少到那时还活着；并且"关闭"要靠下一次
            // read 才能观测，而这里不能读（读了就丢进缓冲、又不敢保证调用方消费）。
            return Ok(false);
        }
        Ok(self.fill().await? == 0)
    }

    /// 读出一个 `\r\n\r\n` 结尾的头部块，返回行列表（不含结尾空行）。
    ///
    /// `Ok(None)` 表示还没读到任何字节对端就关了（干净的连接结束），
    /// 调用方据此安静收尾而不是报错。
    pub async fn read_head(&mut self) -> Result<Option<Vec<String>>> {
        Ok(self.read_head_raw().await?.map(|(_, lines)| lines))
    }

    /// 与 [`Self::read_head`] 相同，但**连原始字节一起给出来**。
    ///
    /// 需要原始字节的场合：tcpmux 的 `tcpmuxPassthrough` 要把 CONNECT 请求
    /// **原样**转给内网服务（由内网服务自己回应答）。用解析后的结构重新序列化
    /// 过一遍虽然语义等价，但会改掉头字段的原始间距 —— 对一个"我自己就是 HTTP
    /// 代理"的后端来说，没必要冒这个险。
    /// 读出**原始**头部字节与行列表（到 `\r\n\r\n` 为止，含空行）。
    ///
    /// **上限必须真的生效**。
    ///
    /// 原先的检查顺序是：
    ///
    /// ```ignore
    /// loop {
    ///     if let Some(idx) = find_subslice(...) { return Ok(...); }  // ← 先找结束符
    ///     if self.available() > MAX_HEAD { bail!(...); }             // ← 再查大小
    ///     if self.fill().await? == 0 { return Ok(None); }
    /// }
    /// ```
    ///
    /// 两个问题叠在一起：
    ///
    /// 1. **找到结束符就直接返回**，尺寸检查只在"没找到"时才执行 ——
    ///    于是只要结束符出现在某一批数据里，那批数据就绕过了检查；
    /// 2. `>` 是**严格大于**，`available == MAX_HEAD`（正好 65536）**恰好通过**，
    ///    再 `fill()` 一次（每次最多 16 KiB）就能到约 80 KiB。
    ///
    /// 实测（C 组）：**70048 字节的请求头被完整转发**，与注释声称的 64 KiB 不符。
    /// 内存没被吃穿（`MAX_BODY` 兜着），但"声称的限制"没落实本身就是缺陷 ——
    /// 而且它是按 `Content-Length` 之外的路径进来的，会算错缓冲预算。
    ///
    /// 修法：在**返回分支**里按实际头部长度判定（`end - self.pos`），
    /// 这样无论数据是一次到齐还是分多次到，上限都严格成立。
    pub async fn read_head_raw(&mut self) -> Result<Option<(Vec<u8>, Vec<String>)>> {
        loop {
            if let Some(idx) = find_subslice(&self.buf[self.pos..], b"\r\n\r\n") {
                let end = self.pos + idx + 4;
                // 真正的上限判定：**这一段头的长度**（不是缓冲区大小）。
                let head_len = end - self.pos;
                if head_len > MAX_HEAD {
                    bail!("HTTP 头部 {head_len} 字节，超过上限 {MAX_HEAD}");
                }
                let raw = self.buf[self.pos..end].to_vec();
                self.pos = end;
                self.compact();
                let text = String::from_utf8_lossy(&raw).to_string();
                let lines: Vec<String> = text
                    .split("\r\n")
                    .filter(|l| !l.is_empty())
                    .map(|l| l.to_string())
                    .collect();
                return Ok(Some((raw, lines)));
            }
            // 没找到结束符：缓冲区已经超限 ⇒ 不可能再凑出一个合法的头了。
            // 用 `>=` 而不是 `>`：正好等于上限时再多一个字节就越界，
            //   而 `fill()` 一次至少读 1 字节。
            if self.available() >= MAX_HEAD {
                bail!("HTTP 头部超过 {MAX_HEAD} 字节（未见到结束符）");
            }
            if self.fill().await? == 0 {
                return Ok(None);
            }
        }
    }

    /// 取走缓冲里**剩下的全部**字节并清空缓冲。
    ///
    /// 用途：中继阶段要直接对着底层流做双向对拷（那里不会再经过本缓冲），
    /// 所以之前预读进来的字节必须**显式**交给上游，否则第一条报文会缺开头。
    pub fn take_buffered(&mut self) -> Vec<u8> {
        let n = self.available();
        if n == 0 {
            return Vec::new();
        }
        self.take(n)
    }

    /// 精确读取 n 字节。
    pub async fn read_n(&mut self, n: usize) -> Result<Vec<u8>> {
        if n > MAX_BODY {
            bail!("请求体过大：{n} 字节");
        }
        while self.available() < n {
            if self.fill().await? == 0 {
                bail!(
                    "连接在读取 {} 字节时提前结束（已有 {}）",
                    n,
                    self.available()
                );
            }
        }
        Ok(self.take(n))
    }

    /// 按 chunked 编码读取完整报文体（**保留原始分块格式**，便于原样转发）。
    ///
    /// 保留原始格式很重要：自己重新分块就得处理 trailer 和分块扩展，
    /// 而下游服务对分块边界的假设五花八门。原样搬最安全。
    pub async fn read_chunked(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunks = 0usize;
        loop {
            // 单条请求的分块数也要有上界：每块哪怕只有 "0\r\n\r\n" 级别，
            // 攻击者也能靠海量 1 字节分块把 CPU/输出缓冲拖爆。
            chunks += 1;
            if chunks > 16_384 {
                bail!("chunked 分块数超过上限");
            }
            let line = self.read_line().await?;
            let size_str = line.split(';').next().unwrap_or("").trim().to_string();
            let size = usize::from_str_radix(&size_str, 16)
                .map_err(|_| anyhow!("chunk 长度非法：{size_str:?}"))?;
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
            if size == 0 {
                // 结尾的 trailer（可能为空行）：同样要限数量与总长度，
                // 否则无限 trailer 行可以绕过 MAX_BODY 的 chunk 数据检查。
                let mut trailer_bytes = 0usize;
                loop {
                    let trailer = self.read_line().await?;
                    trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                    if trailer_bytes > MAX_HEAD {
                        bail!("chunked trailer 超过 {MAX_HEAD} 字节");
                    }
                    out.extend_from_slice(trailer.as_bytes());
                    out.extend_from_slice(b"\r\n");
                    if trailer.is_empty() {
                        break;
                    }
                }
                if out.len() > MAX_BODY {
                    bail!("chunked 报文超过 {MAX_BODY} 字节");
                }
                return Ok(out);
            }
            // 必须用 `saturating_add`。
            //
            // `out.len() + size` 里 `size` 是**攻击者可控**的：它直接来自报文中的
            // chunk 长度（十六进制解析，最大可达 `usize::MAX`）。release profile
            // 没开 `overflow-checks`（见 Cargo.toml 的 `[profile.release]`），
            // 裸 `+` 会**静默回绕**成一个很小的值，于是这条 32 MiB 的 ACL 被判为
            // "通过"。后面 `read_n(size)` 里还有一道独立 ACL 兜着（所以实际不是
            // 无限内存增长），但纵深防御不该指望下游 —— 这里当场判死。
            if out.len().saturating_add(size) > MAX_BODY {
                bail!("chunked 报文超过 {MAX_BODY} 字节");
            }
            let data = self.read_n(size).await?;
            out.extend_from_slice(&data);
            let crlf = self.read_n(2).await?;
            out.extend_from_slice(&crlf);
        }
    }

    /// 读一行（不含 `\r\n`）。
    pub async fn read_line(&mut self) -> Result<String> {
        loop {
            if let Some(idx) = find_subslice(&self.buf[self.pos..], b"\r\n") {
                let end = self.pos + idx;
                let line = String::from_utf8_lossy(&self.buf[self.pos..end]).to_string();
                self.pos = end + 2;
                self.compact();
                return Ok(line);
            }
            if self.available() > MAX_HEAD {
                bail!("HTTP 行超长");
            }
            if self.fill().await? == 0 {
                bail!("连接在读取行时结束");
            }
        }
    }
}
