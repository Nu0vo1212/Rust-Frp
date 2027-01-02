//! 带宽限流（对应 frp 的 `transport.bandwidthLimit`）。
//!
//! 为什么要限：一个不限速的代理能把整条上行链路吃满，
//! 于是同机器上的其它代理一起变慢。限流让带宽变成**可分配**的资源。
//!
//! 实现是令牌桶：
//!
//! ```text
//! 令牌以 rate 的速度持续生成，最多攒 1 秒的量（burst）；
//! 转发 n 字节要先拿到 n 个令牌，不够就睡到够为止。
//! ```
//!
//! 攒 1 秒的量意味着**允许短时突发到两倍速率**——这是刻意的：
//! 网页这类小响应不该被限速拖慢，真正被压住的是持续的大流量。

use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::util::RELAY_BUF;

/// 令牌桶限流器；速率为 0 表示不限。
#[derive(Debug, Clone)]
pub struct Limiter {
    /// 每秒字节数；0 = 不限。
    rate: u64,
    /// 当前令牌数（字节）。
    tokens: f64,
    /// 上次补充令牌的时刻。
    last: Option<Instant>,
}

impl Limiter {
    /// 不限速。
    pub const fn unlimited() -> Self {
        Self {
            rate: 0,
            tokens: 0.0,
            last: None,
        }
    }

    /// 按每秒字节数构造。
    pub const fn new(bytes_per_sec: u64) -> Self {
        Self {
            rate: bytes_per_sec,
            tokens: 0.0,
            last: None,
        }
    }

    const fn enabled(&self) -> bool {
        self.rate > 0
    }

    /// 取 `n` 个字节的令牌；不够就等到够。
    pub async fn take(&mut self, n: u64) {
        if !self.enabled() || n == 0 {
            return;
        }
        let now = Instant::now();
        let last = self.last.unwrap_or(now);
        // 补充这一段时间产生的令牌
        let elapsed = now.saturating_duration_since(last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate as f64).min(self.rate as f64);
        self.last = Some(now);

        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            return;
        }
        // 还差多少就睡多久：睡醒后令牌刚好够
        let missing = n as f64 - self.tokens;
        let wait = Duration::from_secs_f64((missing / self.rate as f64).max(0.0));
        self.tokens = 0.0;
        if wait > Duration::from_micros(200) {
            tokio::time::sleep(wait).await;
            // 睡过之后时钟已经推进了，下回再补令牌
            self.last = Some(Instant::now());
        }
    }
}

/// 把 `bandwidthLimit` 之类的字符串解析成"每秒字节数"。
///
/// 支持 `100KB` / `2MB` / `500K` / `1MB` / 纯数字（按字节/秒）。
/// 单位换算沿用 frp 的习惯：`KB = 1000`、`KiB = 1024`、`MB = 1000*1000`。
pub fn parse_bandwidth(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() || t == "0" {
        return None;
    }
    let (digits, unit) = {
        let i = t
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(t.len());
        let (d, u) = t.split_at(i);
        (d.trim().to_string(), u.trim().to_ascii_lowercase())
    };
    let value: f64 = digits.parse().ok()?;
    if value <= 0.0 {
        return None;
    }
    let mul: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1_000.0,
        "kib" => 1_024.0,
        "m" | "mb" => 1_000_000.0,
        "mib" => 1_024.0 * 1_024.0,
        "g" | "gb" => 1_000_000_000.0,
        _ => return None,
    };
    Some((value * mul) as u64)
}

/// 单向拷贝并限速，返回搬运的字节数。
async fn copy_one<R, W>(mut r: R, mut w: W, limit: u64) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = vec![0u8; RELAY_BUF];
    let mut limiter = Limiter::new(limit);
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        limiter.take(n as u64).await;
        w.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    // 让对端看到 EOF，否则 HTTP/1.1 keep-alive 这类协议会一直等
    let _ = w.shutdown().await;
    Ok(total)
}

/// 双向转发，两个方向各自限流（`0` = 不限）。
///
/// 不限速时行为与 [`crate::util::relay_between`] 完全一致（走同一条拷贝路径），
/// 所以调用方可以无条件使用这个函数。
///
/// 半关闭后的收尾宽限（审计 20）：**只在某一方结束（EOF / 出错）之后**才给
/// 另一个方向开这个倒计时 —— 它不是每个方向的总时长上限，长连接（跑多久
/// 都行）不受影响。
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(10);

pub async fn relay_throttled<A, B>(a: A, b: B, up: u64, down: u64) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    relay_throttled_with_grace(a, b, up, down, HALF_CLOSE_GRACE).await
}

/// 同 [`relay_throttled`]，但宽限可调（测试用，避免等 10 秒）。
async fn relay_throttled_with_grace<A, B>(
    a: A,
    b: B,
    up: u64,
    down: u64,
    grace: Duration,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);

    let mut t1 = tokio::spawn(copy_one(ar, bw, up));
    let mut t2 = tokio::spawn(copy_one(br, aw, down));

    // 审计 20：**不设总时长上限** —— 隧道可以跑任意久（带宽限速是热路径；
    // 第一版给 t1 加的是从连接建立开始算的绝对超时，会把所有跑超过 10 秒的
    // 隧道砍掉，这是错的）。只有一方结束（EOF / 出错）之后，才给另一方
    // 开 `grace` 倒计时。
    //
    // 审计 19：超时 / 出错路径上另一个 copy task 一律 `abort()` 掉 ——
    // 原先被 detach，仍持有半条连接（socket + fd 泄漏）。
    let (first_result, first_is_up) = tokio::select! {
        r = &mut t1 => (r, true),
        r = &mut t2 => (r, false),
    };

    let (first_bytes, second) = match first_result {
        Ok(Ok(n)) => (n, if first_is_up { &mut t2 } else { &mut t1 }),
        Ok(Err(e)) => {
            t1.abort();
            t2.abort();
            return Err(e);
        }
        Err(e) => {
            t1.abort();
            t2.abort();
            return Err(std::io::Error::other(e));
        }
    };

    // 一方已经结束：给另一方开宽限倒计时；超时就取消它（返回 0 字节）
    let second_bytes = match tokio::time::timeout(grace, &mut *second).await {
        Ok(Ok(Ok(n))) => n,
        Ok(Ok(Err(e))) => return Err(e),
        Ok(Err(e)) => return Err(std::io::Error::other(e)),
        Err(_) => {
            second.abort();
            0
        }
    };

    Ok(if first_is_up {
        (first_bytes, second_bytes)
    } else {
        (second_bytes, first_bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bandwidth_strings() {
        assert_eq!(parse_bandwidth("100KB"), Some(100_000));
        assert_eq!(parse_bandwidth("1MB"), Some(1_000_000));
        assert_eq!(parse_bandwidth("500"), Some(500));
        assert_eq!(parse_bandwidth("2 MiB"), Some(2 * 1024 * 1024));
        assert_eq!(parse_bandwidth("0"), None, "0 表示不限");
        assert_eq!(parse_bandwidth(""), None);
        assert_eq!(parse_bandwidth("abc"), None, "非法输入要返回 None 而不是崩");
        assert_eq!(parse_bandwidth("1XB"), None, "未知单位不认");
    }

    #[tokio::test]
    async fn unlimited_never_waits() {
        let mut l = Limiter::unlimited();
        let t0 = Instant::now();
        // 就算一次取 1GB 也不该等
        l.take(1_000_000_000).await;
        assert!(t0.elapsed() < Duration::from_millis(50), "不限速时不能阻塞");
    }

    /// 限速的核心是"睡多久"要算对：10 KB/s 下搬 10 KB 至少得 1 秒。
    #[tokio::test]
    async fn small_rate_slows_down_large_transfers() {
        let mut l = Limiter::new(10_000);
        let t0 = Instant::now();
        // 第一次取：桶是空的，要等
        l.take(10_000).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(500),
            "10KB/s 下取 10KB 至少要等接近 1 秒，实际 {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn burst_is_allowed_up_to_one_second() {
        let mut l = Limiter::new(1_000_000);
        // 先让它攒一会儿，然后一次取走 —— 攒下的令牌不该被浪费
        tokio::time::sleep(Duration::from_millis(100)).await;
        let t0 = Instant::now();
        l.take(50_000).await;
        assert!(
            t0.elapsed() < Duration::from_millis(80),
            "攒够令牌后不该再等：{:?}",
            t0.elapsed()
        );
    }

    /// 端到端：走一遍限流拷贝，数据必须一个字节不少。
    #[tokio::test]
    async fn throttled_copy_keeps_every_byte() {
        let payload = vec![0xABu8; 64 * 1024];
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let (_r, w) = tokio::io::split(client);

        let p2 = payload.clone();
        let writer = tokio::spawn(async move {
            // Cursor 包住 owned Vec 才能送进 spawn（借用活不过 'static）
            copy_one(std::io::Cursor::new(p2), w, 400_000).await
        });

        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut server, &mut got)
            .await
            .expect("读到 EOF");
        let n = writer.await.expect("任务").expect("拷贝");
        assert_eq!(n, payload.len() as u64, "拷贝计数要准");
        assert_eq!(got.len(), payload.len(), "限速不能丢字节");
        assert!(got.iter().all(|b| *b == 0xAB), "内容不能被改写");
    }

    /// 限速到 400KB/s 传 64KB 至少要有可感知的等待，否则说明限流根本没生效。
    #[tokio::test]
    async fn throttled_copy_actually_waits() {
        let payload = vec![0u8; 200 * 1024];
        let (client, mut server) = tokio::io::duplex(1024 * 1024);
        let (_r, w) = tokio::io::split(client);

        let p2 = payload.clone();
        let t0 = Instant::now();
        let writer =
            tokio::spawn(async move { copy_one(std::io::Cursor::new(p2), w, 200_000).await });
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut server, &mut got)
            .await
            .expect("读到 EOF");
        writer.await.unwrap().unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got.len(), payload.len());
        assert!(
            elapsed >= Duration::from_millis(300),
            "200KB/s 传 200KB 至少要 0.3 秒以上，实际 {elapsed:?} —— 限流没生效？"
        );
    }
    /// 永不就绪的流（读挂起），Drop 时计数（审计 19/20 用）。
    struct Stuck(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl Drop for Stuck {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    impl AsyncRead for Stuck {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for Stuck {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// 审计 19/20：一方结束后给另一方开宽限；宽限超时必须返回并 abort
    /// 另一方向（不能 detach 泄漏半条连接），两个流都要被释放。
    #[tokio::test]
    async fn 一方结束后宽限超时必须取消另一方向() {
        let drops = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // a 立即 EOF（空 Cursor）；b 永不就绪 ⇒ t1 立刻完成，t2 挂住
        let a = std::io::Cursor::new(Vec::new());
        let b = Stuck(drops.clone());
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            relay_throttled_with_grace(a, b, 0, 0, Duration::from_millis(30)),
        )
        .await
        .expect("宽限超时后 relay 必须自己返回，不能永久挂起");
        assert!(r.is_ok(), "宽限超时应正常收尾：{r:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            drops.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "被 abort 方向的流必须被释放（原先被 detach 泄漏）"
        );
    }

    /// 审计 20 复核：宽限是"半关闭后的宽限"，不是每方向的总时长上限 ——
    /// 跑得比宽限久得多的长连接必须能正常双向转发。
    #[tokio::test]
    async fn 长连接不受宽限影响() {
        let (mut c1, s1) = tokio::io::duplex(1024);
        let (mut c2, s2) = tokio::io::duplex(1024);
        // 宽限只有 80ms，但下面转发持续 5 × 60ms = 300ms
        let grace = Duration::from_millis(80);
        let h = tokio::spawn(relay_throttled_with_grace(s1, s2, 0, 0, grace));

        for i in 0..5u8 {
            c1.write_all(&[b'a' + i]).await.unwrap();
            let mut buf = [0u8; 1];
            tokio::io::AsyncReadExt::read_exact(&mut c2, &mut buf)
                .await
                .unwrap();
            assert_eq!(buf[0], b'a' + i);
            tokio::time::sleep(Duration::from_millis(60)).await;

            c2.write_all(&[b'A' + i]).await.unwrap();
            tokio::io::AsyncReadExt::read_exact(&mut c1, &mut buf)
                .await
                .unwrap();
            assert_eq!(buf[0], b'A' + i);
        }
        assert!(!h.is_finished(), "长连接不应被宽限砍掉");

        drop(c1);
        drop(c2);
        let r = tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .expect("收尾应返回")
            .unwrap();
        assert!(r.is_ok(), "收尾应正常返回：{r:?}");
    }
}
