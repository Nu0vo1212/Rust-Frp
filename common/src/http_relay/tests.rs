// 原内联测试模块（原样迁移）
use super::*;
use std::time::Duration;
use tokio::io::duplex;

fn lines(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn 头部解析保留顺序并能读写字段() {
    let mut h = HeadParts::parse(&lines(&["GET /a HTTP/1.1", "Host: old", "X-A: 1"])).unwrap();
    assert_eq!(h.get("host"), Some("old"));
    h.set("Host", "new");
    assert_eq!(h.get("HOST"), Some("new"));
    h.set("X-B", "2");
    h.remove("x-a");
    let text = String::from_utf8(h.to_bytes()).unwrap();
    assert_eq!(text, "GET /a HTTP/1.1\r\nHost: new\r\nX-B: 2\r\n\r\n");
}

/// 回归测试：头的名字/值里塞 CRLF 必须被剥掉，不能让报文被撑开。
///
/// `plugin_request_headers` 能被**服务端经 `ServerCmd` 下发**，而 `set()`
/// 直接拼进报文 —— 值里一个 `"\r\nX-Admin: 1"` 就能往用户内网服务的请求里
/// 插任意头，甚至借 `Content-Length` 做请求走私。
#[test]
fn 头注入的_crlf_必须被剥掉() {
    let mut h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: a"])).unwrap();

    // 值里注入一个头（经典手法）
    h.set("X-Evil", "1\r\nX-Admin: 1");
    let text = String::from_utf8(h.to_bytes()).unwrap();

    // 判据不是"不含 X-Admin 字面量"—— CRLF 被剥掉后那几个字符会留在**同一个
    // 值**里，作为普通文本完全无害。真正的判据是**报文结构**：
    // 注入失败时 `X-Admin: 1` 会自成一行；这里它必须还粘在 X-Evil 的值里。
    assert!(
        text.contains("X-Evil: 1X-Admin: 1"),
        "CRLF 该被剥掉、内容并入同一个值：{text:?}"
    );
    assert!(
        !text.contains("\r\nX-Admin"),
        "不该多出一行 X-Admin 头：{text:?}"
    );
    // 起始行 1 个 + 两个头各 1 个 + 结尾空行 1 个 = 4
    assert_eq!(text.matches("\r\n").count(), 4, "头数量不能变多：{text:?}");

    // 名字里注入
    let mut h2 = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
    h2.set("X-A\r\nX-B", "v");
    let text2 = String::from_utf8(h2.to_bytes()).unwrap();
    assert!(
        !text2.contains("\r\nX-B: v"),
        "名字里的注入也要挡住：{text2:?}"
    );

    // 裸 LF 同样挡（有些服务端只按 LF 断行）
    let mut h3 = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
    h3.set("X-C", "a\nX-D: b");
    let text3 = String::from_utf8(h3.to_bytes()).unwrap();
    assert!(!text3.contains("\nX-D"), "裸 LF 注入也要挡住：{text3:?}");

    // 正常值不受影响
    let mut h4 = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
    h4.set("X-Ok", "normal-value");
    assert_eq!(h4.get("x-ok"), Some("normal-value"));
}

#[test]
fn 起始行的第_n_段() {
    let h = HeadParts::parse(&lines(&["POST /x?y=1 HTTP/1.1", "Host: a"])).unwrap();
    assert_eq!(h.start_token(0), Some("POST"));
    assert_eq!(h.start_token(1), Some("/x?y=1"));
    assert_eq!(h.start_token(2), Some("HTTP/1.1"));
    assert_eq!(h.start_token(9), None);
}

// ------------------------------------------------------------------
// H2：重复 Content-Length / 同名头去重
// ------------------------------------------------------------------

/// `get_all` / `count` 必须能看到**全部**同名头 —— 这是 H2 的地基。
///
/// `get()` 只看第一个，而 `to_bytes()` 会把所有同名头都写出去。
/// 如果只有 `get()`，"读一个、写两个"的走私面就无法被检测。
#[test]
fn 同名头必须能被完整枚举() {
    let h = HeadParts::parse(&lines(&[
        "POST / HTTP/1.1",
        "Content-Length: 5",
        "Content-Length: 6",
        "X-Other: 1",
    ]))
    .unwrap();

    assert_eq!(h.get("content-length"), Some("5"), "get 只返回第一个");
    assert_eq!(h.get_all("content-length"), vec!["5", "6"]);
    assert_eq!(h.count("content-length"), 2);
    assert_eq!(h.count("CONTENT-LENGTH"), 2, "大小写不敏感");
    assert_eq!(h.count("x-missing"), 0);

    // 序列化时两个都会出去 —— 这正是必须在上游拦住的理由
    let bytes = String::from_utf8(h.to_bytes()).unwrap();
    assert_eq!(
        bytes.matches("Content-Length").count(),
        2,
        "to_bytes 会写出全部同名头"
    );
}

/// 严格解析 Content-Length。
#[test]
fn content_length_严格解析() {
    let p = |v: &[&str]| HeadParts::parse(&lines(v)).unwrap();

    // 正常
    assert_eq!(
        p(&["POST / HTTP/1.1", "Content-Length: 0"])
            .content_length_strict()
            .unwrap(),
        0
    );
    assert_eq!(
        p(&["POST / HTTP/1.1", "Content-Length: 42"])
            .content_length_strict()
            .unwrap(),
        42
    );
    assert_eq!(
        p(&["POST / HTTP/1.1", "Content-Length:  7  "])
            .content_length_strict()
            .unwrap(),
        7
    );
    // 没有这个头 ⇒ 0
    assert_eq!(p(&["POST / HTTP/1.1"]).content_length_strict().unwrap(), 0);

    // 重复 —— 哪怕值相同也拒绝（CL.CL 走私面）
    let dup_same = p(&["POST / HTTP/1.1", "Content-Length: 5", "Content-Length: 5"]);
    assert!(
        dup_same.content_length_strict().is_err(),
        "重复且值相同也要拒绝"
    );
    let dup_diff = p(&["POST / HTTP/1.1", "Content-Length: 5", "Content-Length: 6"]);
    let e = dup_diff.content_length_strict().unwrap_err().to_string();
    assert!(e.contains("重复"), "{e}");

    // 带符号 / 非数字 —— 旧实现 `unwrap_or(0)` 会静默当成 0
    for bad in ["+5", "-1", "abc", "5x", "", "0x10", "1 2"] {
        let h = p(&["POST / HTTP/1.1", &format!("Content-Length: {bad}")]);
        assert!(
            h.content_length_strict().is_err(),
            "Content-Length: {bad:?} 必须被拒绝，而不是当成 0"
        );
    }

    // 溢出
    let huge = p(&[
        "POST / HTTP/1.1",
        "Content-Length: 99999999999999999999999999",
    ]);
    assert!(huge.content_length_strict().is_err());
}

/// H2 第三层：转发前同名头去重（纵深防御）。
#[test]
fn 转发前同名头去重() {
    let mut h = HeadParts::parse(&lines(&[
        "POST / HTTP/1.1",
        "X-Dup: a",
        "X-Dup: b",
        "x-dup: c",
        "Content-Length: 1",
        "Content-Length: 2",
        "Set-Cookie: s1=1",
        "Set-Cookie: s2=2",
    ]))
    .unwrap();

    let dropped = h.dedup_headers();
    assert_eq!(dropped, 3, "X-Dup 两个 + Content-Length 一个应被丢掉");

    // 普通头只留第一个
    assert_eq!(h.get_all("x-dup"), vec!["a"]);
    assert_eq!(h.count("content-length"), 1);
    // set-cookie 必须逐个保留（合并会破坏语义）
    assert_eq!(
        h.get_all("set-cookie"),
        vec!["s1=1", "s2=2"],
        "set-cookie 不能去重"
    );
}

#[test]
fn keep_alive_的判定() {
    let ka = |v: &[&str]| HeadParts::parse(&lines(v)).unwrap();
    assert!(wants_keep_alive(&ka(&["GET / HTTP/1.1"])));
    assert!(!wants_keep_alive(&ka(&[
        "GET / HTTP/1.1",
        "Connection: close"
    ])));
    // 1.0 默认不复用
    assert!(!wants_keep_alive(&ka(&["GET / HTTP/1.0"])));
    assert!(wants_keep_alive(&ka(&[
        "GET / HTTP/1.0",
        "Connection: keep-alive"
    ])));
    // 大小写与逗号列表都要认
    assert!(!wants_keep_alive(&ka(&[
        "GET / HTTP/1.1",
        "Connection: TE, CLOSE"
    ])));
}

#[test]
fn 无正文的状态码不能当有正文读() {
    let p = |s: &str| HeadParts::parse(&lines(&[s])).unwrap();
    assert!(has_no_body(&p("HTTP/1.1 100 Continue")));
    assert!(has_no_body(&p("HTTP/1.1 204 No Content")));
    assert!(has_no_body(&p("HTTP/1.1 304 Not Modified")));
    assert!(!has_no_body(&p("HTTP/1.1 200 OK")));
    // 请求行不该被误判成响应
    assert!(!has_no_body(&p("GET / HTTP/1.1")));
}

#[test]
fn 体长与_chunked_的识别() {
    let p = HeadParts::parse(&lines(&[
        "POST / HTTP/1.1",
        "Content-Length: 12",
        "Transfer-Encoding: chunked",
    ]))
    .unwrap();
    assert_eq!(body_length(&p), Some(12));
    assert!(is_chunked(&p));
    assert_eq!(
        body_length(&HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap()),
        None
    );
}

#[tokio::test]
async fn read_head_在空行处收手() {
    let (mut a, b) = duplex(256);
    a.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\nBODY")
        .await
        .unwrap();
    let mut io = HttpIo::new(b);
    let head = io.read_head().await.unwrap().unwrap();
    assert_eq!(head, lines(&["GET / HTTP/1.1", "Host: x"]));
    // 空行之后的字节必须留在缓冲里，不能被吃掉
    assert_eq!(io.available(), 4);
    assert_eq!(io.take(4), b"BODY".to_vec());
}

#[tokio::test]
async fn read_head_对端直接关闭返回_none() {
    let (a, b) = duplex(64);
    drop(a);
    let mut io = HttpIo::new(b);
    assert!(io.read_head().await.unwrap().is_none());
}

/// 配套：`watch_closed` 要能识别 EOF，
/// 且**读到的字节不会丢**（存进缓冲，后续照常消费）。
///
/// 语义补一条：**缓冲里还有数据时返回 `Ok(false)`** ——
/// 不读就无法观测 EOF，硬读又会把字节藏进缓冲。调用方契约是
/// "先看 `available()`、有数据就先消费"，`wait_upstream` 已按此写。
///
/// 这一调用必须**立刻**返回：老实现（无条件 `read`）在缓冲非空时仍会去读，
/// 而对端此时沉默 ⇒ 永久挂起。用 `timeout` 兜住，让这种回退**快速失败**
/// 而不是把整个测试进程挂死（挂死看起来只是"CI 超时"，查不出原因）。
#[tokio::test]
async fn watch_closed_识别_eof_且不丢字节() {
    let (mut a, b) = duplex(64);
    let mut io = HttpIo::new(b);
    // 先来一段数据：不能算"关闭"，且字节要留在缓冲里
    a.write_all(b"hello").await.unwrap();
    assert!(!io.watch_closed().await.unwrap(), "收到数据不算关闭");
    let again = tokio::time::timeout(Duration::from_millis(500), io.watch_closed()).await;
    assert!(
        again.is_ok(),
        "缓冲非空时必须立刻返回 false，不许再去 read（会永久挂起）"
    );
    assert!(!again.unwrap().unwrap(), "缓冲非空时保守返回 false");
    assert_eq!(io.available(), 5, "返回 false 不能顺手把字节消费掉");
    assert_eq!(
        io.read_n(5).await.unwrap(),
        b"hello".to_vec(),
        "之前读到的 5 字节一个都不能少"
    );
    // 对端关闭：必须识别为关闭
    drop(a);
    assert!(io.watch_closed().await.unwrap(), "EOF 必须被识别");
}

/// `watch_closed` 被 `select!` 取消后，字节必须还在。
///
/// 锁住的不变式：读取结果落在 **`self.buf`**（`read_buf`）而不是某个局部
/// 数组里，所以 future 被 drop 不会带走数据。
///
/// 如实标注这条测试的边界：它**证明不了**那个 Linux 竞态已经消失
/// —— 那是时序相关的，Windows 上 21/21 都复现不出来。这里能做的是
/// "取消一次 → 字节一个不少 → 之后再读还能读全"这条确定性检查；
/// 真正盯住 Linux 的闸门是 CI 上 `http2*` / `https2*` 用例连跑，
/// 以及同一文件里的 `wait_upstream_不许忙等`（防第三次忙等回滚）。
#[tokio::test]
async fn watch_closed_被取消时不丢字节() {
    let (mut a, b) = duplex(4096);
    let mut io = HttpIo::new(b);

    // 第一阶段：对端还没发数据，watch_closed 必然挂起；这里把它取消掉。
    {
        let fut = io.watch_closed();
        tokio::pin!(fut);
        tokio::select! {
            r = &mut fut => panic!("对端沉默时 watch_closed 不该就绪：{r:?}"),
            _ = tokio::task::yield_now() => {}
        }
    }
    assert_eq!(io.available(), 0, "取消之后缓冲里不该凭空多出字节");

    // 第二阶段：数据到了，照常读全 —— 一个字节都不能少。
    a.write_all(b"hello").await.unwrap();
    assert_eq!(
        io.read_n(5).await.unwrap(),
        b"hello".to_vec(),
        "取消过一次 watch_closed 之后，后续读取仍然必须拿到完整字节"
    );

    // 第三阶段：再来一轮"数据在途 + 与另一支一起 select"，模拟管道化请求。
    a.write_all(b"world").await.unwrap();
    for _ in 0..64 {
        tokio::select! {
            _ = io.watch_closed() => {}
            _ = tokio::task::yield_now() => {}
        }
        if io.available() > 0 {
            break;
        }
    }
    assert_eq!(
        io.take_buffered(),
        b"world".to_vec(),
        "watch_closed 被取消时不能吃掉字节"
    );
}

#[tokio::test]
async fn chunked_原样保留分块与_trailer() {
    let (mut a, b) = duplex(256);
    let raw = b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: 1\r\n\r\n";
    a.write_all(raw).await.unwrap();
    let mut io = HttpIo::new(b);
    assert_eq!(io.read_chunked().await.unwrap(), raw.to_vec());
}

/// chunk 长度大到能让 `len + size` **算术回绕**时，
/// ACL 必须照常拒绝（而不是因为回绕成小值而"通过"）。
///
/// release profile 没开 `overflow-checks`，裸 `+` 会静默回绕 ——
/// 这是本轮审计抓到的真实缺陷（虽然下游 `read_n` 还有一道 ACL 兜着）。
#[tokio::test]
async fn chunked_长度回绕不能绕过体积上限() {
    // 先塞入接近 MAX_BODY 的数据不现实（32 MiB），所以直接用一个
    // "只要发生回绕就必然变成小值"的巨大 chunk 长度来验判据本身。
    // usize::MAX 会让 out.len() + size 回绕成 out.len() - 1（小值），
    // 于是旧代码会放行。
    let (mut a, b) = duplex(1024);
    let huge = format!("{:x}", usize::MAX);
    a.write_all(format!("{huge}\r\n").as_bytes()).await.unwrap();
    let mut io = HttpIo::new(b);
    let r = io.read_chunked().await;
    assert!(
        r.is_err(),
        "usize::MAX 的 chunk 长度必须被拒绝，实际拿到 {:?}",
        r.map(|v| v.len())
    );
}

#[tokio::test]
async fn with_prefill_不会丢掉握手后残留的字节() {
    let (mut a, b) = duplex(256);
    a.write_all(b"Host: x\r\n\r\n").await.unwrap();
    let mut io = HttpIo::with_prefill(b, b"GET / HTTP/1.1\r\n".to_vec());
    let head = io.read_head().await.unwrap().unwrap();
    assert_eq!(head, lines(&["GET / HTTP/1.1", "Host: x"]));
}

#[tokio::test]
async fn relay_body_按_content_length_精确搬运() {
    let (mut a, b) = duplex(256);
    a.write_all(b"hello worldNEXT").await.unwrap();
    let (mut out, mut sink) = duplex(256);
    let head = HeadParts::parse(&lines(&["POST / HTTP/1.1", "Content-Length: 11"])).unwrap();
    let mut up = HttpIo::new(b);
    relay_body(&mut up, &mut sink, &head).await.unwrap();
    drop(sink);
    let mut got = Vec::new();
    out.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hello world".to_vec(), "不能多搬 NEXT");
}

#[tokio::test]
async fn relay_body_遇到_204_一个字节都不读() {
    let (mut a, b) = duplex(256);
    a.write_all(b"garbage").await.unwrap();
    let (mut out, mut sink) = duplex(256);
    let head = HeadParts::parse(&lines(&["HTTP/1.1 204 No Content"])).unwrap();
    let mut up = HttpIo::new(b);
    relay_body(&mut up, &mut sink, &head).await.unwrap();
    drop(sink);
    let mut got = Vec::new();
    out.read_to_end(&mut got).await.unwrap();
    assert!(got.is_empty(), "204 不能有正文");
    // 关键：后面的字节必须**原封不动留在流里** —— 当成正文读走会让整个连接错位，
    // 表现是"204 之后的下一条响应神秘消失"，极难排查。
    let mut rest = [0u8; 7];
    up.stream.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"garbage");
}

/// **响应侧也要做 framing 校验**。
///
/// # 原先的洞
///
/// 请求侧早有 `validate_request_framing`（TE+CL / 重复 CL / 不支持的 TE
/// 三项全 400），而**响应侧一项都没有** —— 内网服务回什么就转发什么。
/// 实测（D 组 `d2_resp_framing.py`）：重复 CL、CL+TE、`xchunked` 全部原样透传。
///
/// # 为什么必须失败关闭
///
/// 响应侧的 framing 分歧同样会让下游**去同步**：
/// 不同实现取不同的响应边界 ⇒ 一个访客读到另一个访客的响应（跨用户投毒）。
/// 与请求侧采取同一策略：**拒绝**，而不是猜。
#[test]
fn 响应侧_framing_校验必须与请求侧同样严格() {
    let resp = |v: &[&str]| HeadParts::parse(&lines(v)).expect("合法响应头");

    // ---- 必须**拒绝**的形态 ----
    // ① 重复 Content-Length：下游取哪一个都可能与 NFrp 不同
    assert!(
        validate_response_framing(&resp(&[
            "HTTP/1.1 200 OK",
            "Content-Length: 5",
            "Content-Length: 6"
        ]))
        .is_err(),
        "响应带重复 Content-Length 必须被拒绝（走私风险）"
    );
    // ② TE 与 CL 并存：RFC 7230 §3.3.3 说以 TE 为准并忽略 CL，
    //    但只要有一方按 CL 读，边界就分叉
    assert!(
        validate_response_framing(&resp(&[
            "HTTP/1.1 200 OK",
            "Content-Length: 5",
            "Transfer-Encoding: chunked"
        ]))
        .is_err(),
        "响应同时带 TE 与 CL 必须被拒绝（走私风险）"
    );
    // ③ 不支持的 TE 形态
    for te in ["xchunked", "chunked, gzip", "chunked, chunked"] {
        assert!(
            validate_response_framing(&resp(&[
                "HTTP/1.1 200 OK",
                &format!("Transfer-Encoding: {te}")
            ]))
            .is_err(),
            "响应的 Transfer-Encoding: {te} 必须被拒绝"
        );
    }

    // ---- 必须**放行**的形态（不能修得过头）----
    assert!(
        validate_response_framing(&resp(&["HTTP/1.1 200 OK", "Content-Length: 5"])).is_ok(),
        "普通的 Content-Length 响应必须放行"
    );
    assert!(
        validate_response_framing(&resp(&["HTTP/1.1 200 OK", "Transfer-Encoding: chunked"]))
            .is_ok(),
        "唯一 chunked 是 RFC 支持形态，必须放行"
    );
    assert!(
        validate_response_framing(&resp(&[
            "HTTP/1.1 200 OK",
            "Transfer-Encoding: identity, chunked"
        ]))
        .is_ok(),
        "`identity, chunked` 是 RFC 合法形态，不能被拒 —— \
             第四轮修过'修得过头把合法的也拒了'，别再犯"
    );
    // 无正文的响应不受 framing 约束（RFC：1xx/204/304 不带 body）
    assert!(
        validate_response_framing(&resp(&[
            "HTTP/1.1 204 No Content",
            "Content-Length: 0",
            "Content-Length: 0"
        ]))
        .is_ok(),
        "204 无正文，重复 CL 不应影响（RFC 明确它不带 body）"
    );
}
