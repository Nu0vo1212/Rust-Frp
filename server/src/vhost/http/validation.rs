// ---------------------------------------------------------------------------
// 路径校验
// ---------------------------------------------------------------------------
/// 请求目标里是否含 `.` / `..` 段（含 `%2e` 编码）。
///
/// # 为什么要拒绝它
///
/// `locations` 是**前缀匹配**，而很多后端（nginx / IIS / Apache）
/// 会把路径做 dot-segment 归一化。于是
/// `/public/../admin` 在 NFrp 这边命中 `/public`、到后端变成 `/admin`，
/// “只暴露 /public”的设想直接被绕过。
///
/// 官方 frp 也是前缀匹配（`strings.HasPrefix`），所以这不是 NFrp 引入的问题；
/// 但我们选择比上游更严：直接拒绝，而不是猜客户端意图。
///
/// 只解码一层且只处理 `%2e`（`.` 的唯一合法编码）：
/// 多层编码如 `%252e` 到后端解码一次也只是 `%2e`，不会变成 `.`。
pub(crate) fn has_dot_segment(path: &str) -> bool {
    // 审计 9：`%2f` / `%5c` 是编码后的路径分隔符，必须先还原再分段，
    // 否则 `/public%2f..%2fadmin` 会整段当成一个普通 segment 放过去，
    // 到后端解码后变成 `/public/../admin`。
    // 只解码一次（不做多重解码），避免把 `%252e` 误判成 `.`。
    let decoded = percent_decode_path(path);
    for seg in decoded.split(['/', '\\', '?', '#']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return true;
        }
    }
    false
}

/// 单次百分号解码（`%XX` → 字节）；非法序列原样保留。
fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
