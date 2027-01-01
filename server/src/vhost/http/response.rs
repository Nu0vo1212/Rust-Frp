use super::*;

// ---------------------------------------------------------------------------
// 几种虚拟主机共用的解析 / 应答小工具
// ---------------------------------------------------------------------------
pub(crate) fn basic_auth_user(parts: &HeadParts) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let raw = parts.get("authorization")?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(value.trim().as_bytes()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    Some(text.split(':').next().unwrap_or("").to_string())
}

pub(crate) fn simple_response(status: &str, body: &str) -> Vec<u8> {
    custom_response(status, "text/plain; charset=utf-8", body.as_bytes())
}

/// 带状态行 + 指定 `Content-Type` 的应答。
///
/// 单独抽出来是因为自定义 404 页面可能是**任意字节**（HTML 里混着别的编码），
/// 不能再走 `format!` 把 body 拼进模板字符串。
pub(crate) fn custom_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// 没有代理能匹配时给用户看的东西。
///
/// * 配了 `custom404Page` → 把该文件的**原文**当 404 响应体（官方
///   `vhost.NotFoundPagePath` 的语义），`Content-Type: text/html`；
/// * 没配 → 保持 NFrp 原有的纯文本提示。
///
/// 默认值**有意**不照抄官方那段 "The server is powered by frp" HTML：
///   排障时"找不到对应的 frp 代理"比一张品牌页有用得多，而官方对
///   "默认页长什么样"并没有任何协议层面的约束。
pub(crate) fn not_found_response(opts: &VhostOpts) -> Vec<u8> {
    match &opts.not_found_page {
        Some(page) => custom_response("404 Not Found", "text/html", page),
        None => simple_response("404 Not Found", "找不到对应的 frp 代理\n"),
    }
}
