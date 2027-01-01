use super::*;

/// 在 `hay` 里找 `needle` 第一次出现的位置。
pub fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 解析后的请求 / 响应头。
pub struct HeadParts {
    /// 起始行（请求行或状态行）。
    pub start_line: String,
    /// 头字段，**保留原有顺序**（顺序不敏感但保序能让 diff 好看、也少一层意外）。
    pub headers: Vec<(String, String)>,
}

impl HeadParts {
    pub fn parse(lines: &[String]) -> Result<Self> {
        let mut it = lines.iter();
        let start_line = it.next().cloned().ok_or_else(|| anyhow!("空头部"))?;
        let mut headers = Vec::new();
        for line in it {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Ok(Self {
            start_line,
            headers,
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// 取同名头的**全部**值（保序）。
    ///
    /// 为什么必须有它：`get()` 只返回**第一个**，
    /// 而 `to_bytes()` 会把 `headers` 里的**所有**同名头都序列化出去 ——
    /// "读只读第一个、写却写出去两个"正是 CL.CL 请求走私的温床。
    /// 任何需要判断"这个头出现了几次"的地方都要用它，不要用 `get().is_some()`。
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// 同名头出现了几次（大小写不敏感）。用于重复头检测。
    pub fn count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .count()
    }

    /// 写一个头（同名则替换）。
    ///
    /// 名字和值里的 **CR / LF 会被就地剥掉**。
    ///
    /// 这不是洁癖：`plugin_request_headers`（插件自定义请求头）能由**服务端
    /// 经 `ServerCmd` 下发**，`set()` 又直接 `push_str` 到报文里 —— 值里塞一个
    /// `"\r\nX-Admin: 1"` 就能往用户**内网服务**的请求里插任意头，甚至借
    /// `Content-Length` 做请求走私。配置文件的路径上这是用户自己的输入，
    /// 但远程下发之后就变成不可信数据了。
    ///
    /// 剥掉而不是报错：调用方遍布转发热路径，逐处处理 `Result` 不值得；
    /// 而且 HTTP 头的名字/值本来就不允许含 CRLF，剥掉等于"按规范收敛"。
    /// 严格解析 `Content-Length`。
    ///
    /// 返回 `Ok(0)` 表示"没有这个头"（合法，等价于没有请求体）。
    ///
    /// 拒绝的情况：
    /// * **出现多次** —— 哪怕是两个相同的值也拒绝。RFC 7230 §3.3.2 允许
    ///   "值完全相同则合并"，但真正安全的做法是拒绝：不同实现合并策略不一致，
    ///   而"读一个、转发两个"正是 CL.CL 走私的成因。
    /// * 含非纯数字字符 —— 包括 `+5` / `-1` / 前后夹杂空白。`usize::from_str`
    ///   会接受 `+5` 这种带符号写法，那属于"解析成功但语义可疑"。
    /// * 数字溢出 `u64`。
    ///
    /// 早先的写法是 `cl.trim().parse().unwrap_or(0)` —— **垃圾值静默变 0**，
    /// 于是 `Content-Length: abc` 会被当成"没有请求体"，而同一个头又被原样
    /// 转发给上游（上游可能按 abc 报错、也可能按别的规则解读）。
    pub fn content_length_strict(&self) -> Result<u64> {
        let vals = self.get_all("content-length");
        if vals.is_empty() {
            return Ok(0);
        }
        if vals.len() > 1 {
            bail!(
                "重复的 Content-Length 头（出现 {} 次）：按 RFC 7230 §3.3.2 拒绝，\
                 避免读写口径不一致造成请求走私",
                vals.len()
            );
        }
        let s = vals[0].trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            bail!("非法的 Content-Length: {:?}（只接受纯十进制数字）", vals[0]);
        }
        s.parse::<u64>()
            .map_err(|_| anyhow!("Content-Length 数值溢出: {s:?}"))
    }

    /// 同名头去重。
    ///
    /// 调用点：转发前。确保"读到的"与"写出去的"永远一致 ——
    /// 即便上游某个环节漏了检查，也不会把重复头原样送到下游。
    ///
    /// 策略：**除少数允许重复的头外，同名头只保留第一个**。
    /// 允许重复的是 RFC 明确可合并的列表型头（`set-cookie` 不能合并，
    /// 但它本来就要全部保留；其余列表型的 `,` 合并语义由下游处理）。
    pub fn dedup_headers(&mut self) -> usize {
        // 这些头**允许多次出现**（语义上就是列表，或必须逐个保留）
        const ALLOW_MULTI: &[&str] = &[
            "set-cookie",
            "www-authenticate",
            "proxy-authenticate",
            "warning",
        ];
        let mut seen: Vec<String> = Vec::new();
        let before = self.headers.len();
        self.headers.retain(|(k, _)| {
            let lk = k.to_ascii_lowercase();
            if ALLOW_MULTI.contains(&lk.as_str()) {
                return true;
            }
            if seen.contains(&lk) {
                return false; // 重复：丢掉后来的
            }
            seen.push(lk);
            true
        });
        before - self.headers.len()
    }

    /// 写一个头（同名则替换）。
    ///
    /// 名字和值里的 **CR / LF 会被就地剥掉**。
    ///
    /// 这不是洁癖：`plugin_request_headers`（插件自定义请求头）能由**服务端
    /// 经 `ServerCmd` 下发**，`set()` 又直接 `push_str` 到报文里 —— 值里塞一个
    /// `"\r\nX-Admin: 1"` 就能往用户**内网服务**的请求里插任意头，甚至借
    /// `Content-Length` 做请求走私。配置文件的路径上这是用户自己的输入，
    /// 但远程下发之后就变成不可信数据了。
    ///
    /// 剥掉而不是报错：调用方遍布转发热路径，逐处处理 `Result` 不值得；
    /// 而且 HTTP 头的名字/值本来就不允许含 CRLF，剥掉等于"按规范收敛"。
    pub fn set(&mut self, name: &str, value: &str) {
        let name = strip_crlf(name);
        let value = strip_crlf(value);
        for (k, v) in self.headers.iter_mut() {
            if k.eq_ignore_ascii_case(&name) {
                *v = value;
                return;
            }
        }
        self.headers.push((name, value));
    }

    pub fn remove(&mut self, name: &str) {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }

    /// 起始行按空格切出来的第 n 段（请求行是 `方法 目标 版本`）。
    pub fn start_token(&self, n: usize) -> Option<&str> {
        self.start_line.split_whitespace().nth(n)
    }

    /// 序列化回字节（保留原有头顺序）。
    ///
    /// 这里是**最后一道防线**：即便某个头绕过了 [`Self::set`] 直接塞进
    /// `headers`（比如 `HeadParts::parse` 从线路上读进来的畸形行），
    /// 序列化时也会把 CRLF 剥掉，绝不让报文结构被撑开。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut s = String::with_capacity(256);
        s.push_str(&strip_crlf(&self.start_line));
        s.push_str("\r\n");
        for (k, v) in &self.headers {
            s.push_str(&strip_crlf(k));
            s.push_str(": ");
            s.push_str(&strip_crlf(v));
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        s.into_bytes()
    }
}

/// 去掉 CR / LF / NUL。
///
/// HTTP 头的名字与值都不允许出现这些字符；放进去就等于能伪造报文边界
/// （头注入 / 请求走私）。见 [`HeadParts::set`] 的说明。
pub(crate) fn strip_crlf(s: &str) -> String {
    if !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return s.to_string();
    }
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

/// 这条请求/响应还打算复用连接吗（HTTP/1.1 默认复用，1.0 要显式 `keep-alive`）。
pub fn wants_keep_alive(parts: &HeadParts) -> bool {
    let conn = parts
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    if conn.split(',').any(|t| t.trim() == "close") {
        return false;
    }
    if parts.start_line.to_ascii_uppercase().contains("HTTP/1.0") {
        return conn.split(',').any(|t| t.trim() == "keep-alive");
    }
    true
}

/// 报文体长度。
///
/// * `Some(n)` —— 有 `Content-Length`，正好 n 字节；
/// * `None` —— 没有长度信息（读法由调用方按 chunked / 读到 EOF 决定）。
pub fn body_length(parts: &HeadParts) -> Option<usize> {
    parts.get("content-length")?.trim().parse().ok()
}

/// 这条报文用的是 chunked 传输编码吗。
///
/// 按 **RFC 7230 §3.3.3** 判定 ——
/// 传输编码是一串**按顺序应用**的编码，`chunked` 必须是**最后一个**令牌
/// 才算"按 chunked 分帧"。
///
/// 原先的实现是 `to_ascii_lowercase().contains("chunked")` ——
/// **只要串里出现 `chunked` 就按 chunked 解帧**。而转发时
/// `Transfer-Encoding` 又**原样**搬给后端，两边口径不一致 ⇒ 请求走私：
///
/// | 报头 | NFrp（旧） | RFC 正确的后端 | 结果 |
/// |---|---|---|---|
/// | `chunked` | chunked | chunked | 一致 |
/// | `identity, chunked` | chunked | chunked | 一致 |
/// | **`chunked, identity`** | chunked | **不是**（看最后一个 token） | **走私** |
/// | **`xchunked`** | chunked | 不是 | **走私** |
/// | **`chunked, gzip`** | chunked | 不是 | **走私** |
///
/// 实弹（`tmp/c6_desync_proof.py`）：`chunked, identity` 下发后，RFC 正确的
/// 后端解析出 **2 个**请求，第二个是攻击者注入的。
///
/// ⇒ 现在按 RFC 判定：**最后一个 token 必须是 `chunked`**，
/// 且它之前的 token 只允许 `identity`（等价于"没有额外编码"，RFC 7230
/// 也把它视为可忽略）。其余形态（未知编码、`chunked` 后面还有别的编码、
/// 多个 `chunked`）一律返回 `false`，由调用方**拒绝**
/// （见 [`transfer_encoding_is_unsupported`]）—— 与"读一个口径、写另一个口径"
/// 这类走私的通用修法一致：**双方口径必须完全一致**。
///
/// 第一版修得过头了：要求"恰好一个 `chunked`"，把 RFC 合法的
///   `identity, chunked` 也 400 了（C 组脚本里的对照组立刻变红）。
///   合法的东西不能被拒 —— 那会把"修漏洞"变成"制造不兼容"。
pub fn is_chunked(parts: &HeadParts) -> bool {
    match transfer_encoding_tokens(parts) {
        Some(t) => {
            // 最后一个必须是 chunked，且前面只能有 identity
            t.last().map(|s| s == "chunked").unwrap_or(false)
                && t[..t.len() - 1].iter().all(|s| s == "identity")
        }
        None => false,
    }
}

/// 把 `Transfer-Encoding` 拆成规范化的小写 token 列表（按 `,` 拆分并 trim）。
///
/// 返回 `None` 表示"没有这个头或全空"。
pub fn transfer_encoding_tokens(parts: &HeadParts) -> Option<Vec<String>> {
    let raw = parts.get("transfer-encoding")?;
    let toks: Vec<String> = raw
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if toks.is_empty() {
        None
    } else {
        Some(toks)
    }
}

/// `Transfer-Encoding` 里有 NFrp **不支持**的形态吗（有则必须 400）。
///
/// 为什么要拒绝而不是"尽力处理"：只要两边对同一个报头的理解有分歧，
/// 就是走私。NFrp 支持的形态只有一种：**末尾是 `chunked`，且前面只出现
/// `identity`**（后者等价于"无额外编码"）。其余（未知编码、`chunked`
/// 之后还有编码、重复 `chunked`）一律拒绝 —— 而不是猜，**猜错就是漏洞**。
pub fn transfer_encoding_is_unsupported(parts: &HeadParts) -> bool {
    match transfer_encoding_tokens(parts) {
        None => false, // 没有这个头，不关它的事
        Some(toks) => {
            let last_is_chunked = toks.last().map(|s| s == "chunked").unwrap_or(false);
            let prefix_ok = toks[..toks.len() - 1].iter().all(|s| s == "identity");
            !(last_is_chunked && prefix_ok)
        }
    }
}

/// 这个状态码/方法**不允许**有报文体（即使有 `Content-Length` 也不能读）。
///
/// 判错会怎样：`204` 后面跟的是下一条响应，把它当正文读走 = 整个连接错位。
pub fn has_no_body(parts: &HeadParts) -> bool {
    let line = parts.start_line.to_ascii_uppercase();
    if line.starts_with("HTTP/") {
        // 响应：1xx / 204 / 304 无正文
        let code = parts.start_token(1).and_then(|c| c.parse::<u16>().ok());
        return matches!(code, Some(c) if (100..200).contains(&c) || c == 204 || c == 304);
    }
    false
}
