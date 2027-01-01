use super::*;

/// 从 `up` 精确搬 n 字节到 `down`。
pub async fn relay_fixed<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    n: usize,
) -> Result<()> {
    let mut remaining = n;
    while remaining > 0 {
        let want = remaining.min(64 * 1024);
        if up.available() == 0 && up.fill().await? == 0 {
            bail!("上游提前结束（还差 {remaining} 字节）");
        }
        let take = up.available().min(want);
        let chunk = up.take(take);
        down.write_all(&chunk).await?;
        remaining -= chunk.len();
    }
    Ok(())
}

/// 把 `up` 一直搬到 EOF。
pub async fn relay_until_eof<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
) -> Result<()> {
    loop {
        if up.available() > 0 {
            let chunk = up.take(up.available());
            down.write_all(&chunk).await?;
            continue;
        }
        if up.fill().await? == 0 {
            return Ok(());
        }
    }
}

/// 把一条报文（请求或响应）的**体**按它的框架从 `up` 搬到 `down`。
///
/// 三种读法都在这里收口，省得每个调用方各写一遍、各漏一种：
/// 无正文（1xx/204/304）→ chunked → 定长 → 读到 EOF。
///
/// 只适合**响应**。请求请用 [`relay_request_body`] —— 两者在"没有框架信息"
/// 时的语义**相反**，混用会死锁。
pub async fn relay_body<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    head: &HeadParts,
) -> Result<()> {
    if has_no_body(head) {
        return Ok(());
    }
    if is_chunked(head) {
        let raw = up.read_chunked().await?;
        down.write_all(&raw).await?;
        return Ok(());
    }
    if let Some(n) = body_length(head) {
        if n > 0 {
            relay_fixed(up, down, n).await?;
        }
        return Ok(());
    }
    // 既没长度也不是 chunked：按"读到对端关闭"处理（HTTP/1.0 的老写法）。
    relay_until_eof(up, down).await
}

/// 转发**请求**体。
///
/// 与 [`relay_body`] 的唯一区别，也是必须分开的原因：请求没有
/// "读到 EOF" 这种形态。一个请求既没有 `Content-Length` 也没有
/// `Transfer-Encoding: chunked`，就是**没有请求体**。
///
/// 如果这里误用 [`relay_body`] 的 EOF 分支，就会变成"等客户端把连接关了"，
/// 而客户端正等着我们的响应 —— 双方各等各的，直接死锁。
/// 这类 bug 的表现是"某些请求永远挂住"，加了 `Content-Length` 又好了，
/// 排查起来非常费劲。
pub async fn relay_request_body<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    head: &HeadParts,
) -> Result<()> {
    if is_chunked(head) {
        let raw = up.read_chunked().await?;
        down.write_all(&raw).await?;
        return Ok(());
    }
    if let Some(n) = body_length(head) {
        if n > 0 {
            relay_fixed(up, down, n).await?;
        }
    }
    Ok(())
}
