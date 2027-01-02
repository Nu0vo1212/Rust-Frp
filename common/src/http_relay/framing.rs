use super::*;

/// 这条请求是不是在请求协议升级（WebSocket 等）。
///
/// `Upgrade: xxx` 必须配 `Connection: upgrade` 才作数 —— 只看 `Upgrade`
/// 会被随手的 `Upgrade` 头带偏。
pub fn wants_upgrade(parts: &HeadParts) -> bool {
    if parts.get("upgrade").is_none() {
        return false;
    }
    parts
        .get("connection")
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
        .unwrap_or(false)
}

/// 逐跳（hop-by-hop）头：只对**这一段连接**有意义，转发时必须摘掉。
///
/// `Transfer-Encoding` **不在此列**。转发时我们是把 chunked 的分块格式
/// 原样搬过去的，摘掉它下游就不知道该怎么解帧了。
///
/// 加入 `proxy-connection`。
///
/// 它**不在** RFC 7230 的逐跳头清单里 —— 那是 Netscape 时代的老写法，
/// 但现实里大量反代（nginx 的部分配置、老 IIS、各类中间盒）**仍在收发它**。
/// 语义上它就是一个 `Connection` 的变体（"这一跳的连接怎么处理"），
/// 跨段转发本身就是错的；更实际的风险是它与 `Connection` **同时出现且取值不同**时，
/// 不同实现会挑不同的那一个 ⇒ 又一处"两方口径分歧"（走私的通用成因）。
///
/// 实测（D 组）：其余 6 个头（含 `Connection` 里点名的）都正确剥掉了，
/// **只有它被原样透传**。
pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// `Connection: a, b` 里额外点名的字段同样是逐跳的。
pub fn connection_tokens(parts: &HeadParts) -> Vec<String> {
    parts
        .get("connection")
        .map(|v| {
            v.split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// **请求 framing 校验**。
///
/// 服务端 `vhost.rs` 早就做了这三项检查，客户端 `plugin_bridge.rs`
/// **一项都没有** —— 于是"同一语义写了两遍、只加固了一遍"。
/// 现在抽到这里，服务端与客户端**共用同一份判据**。
///
/// 三项检查（都是请求走私的经典入口）：
///
/// 1. `Transfer-Encoding` 与 `Content-Length` **同时出现** ⇒ 拒绝
///    （RFC 7230 §3.3.3 要求二选一，两边解读不一致就是走私）；
/// 2. **重复的 `Content-Length`** ⇒ 拒绝（不同实现合并策略不一致）；
/// 3. `Transfer-Encoding` 不是"末尾唯一的 chunked" ⇒ 拒绝
///    （见 [`transfer_encoding_is_unsupported`]）。
///
/// 返回 `Err(原因)`，调用方负责回 400。
pub fn validate_request_framing(req: &HeadParts) -> Result<(), String> {
    if req.count("transfer-encoding") > 1 {
        return Err("重复的 Transfer-Encoding 头（走私风险）".to_string());
    }
    let has_te = req.get("transfer-encoding").is_some();
    let cl_count = req.count("content-length");
    if has_te && cl_count > 0 {
        return Err("Transfer-Encoding 与 Content-Length 不能同时出现".to_string());
    }
    if cl_count > 1 {
        return Err("重复的 Content-Length 头".to_string());
    }
    if transfer_encoding_is_unsupported(req) {
        return Err("Transfer-Encoding 只支持唯一的 chunked".to_string());
    }
    Ok(())
}

/// **响应侧的 framing 校验**。
///
/// # 为什么需要它
///
/// 请求侧早就有 [`validate_request_framing`]（三项：TE+CL 并存 / 重复 CL /
/// 不支持的 TE），而**响应侧一项都没有** —— 内网服务（或一个被攻陷的后端）
/// 回什么 framing，NFrp 就原样转发给公网访客。
///
/// 这正是同一条链路上的第二个洞：
/// D7-1 修的是"响应侧**判定口径**与请求侧不一致"，
/// 这一条修的是"响应侧**根本没有校验**"。
///
/// 实测（D 组 `d2_resp_framing.py`，主审已复核其口径）：
/// 重复 `Content-Length`、`CL + TE`、`xchunked` 全部**原样透传**。
///
/// # 为什么"透传"是危险的
///
/// 响应侧的 framing 分歧同样会**去同步**下游连接：
/// * 重复 CL ⇒ 下游取哪一个？与 NFrp 取的那个不同就是走私；
/// * CL + TE ⇒ RFC 7230 §3.3.3 规定应以 TE 为准并**忽略 CL**，
///   而 NFrp 若按 CL 读、下游按 TE 读，两者对"响应边界"的判断就分叉；
/// * 不支持的 TE ⇒ 谁也不知道边界在哪。
///
/// ⇒ 与请求侧采取**同一策略：失败关闭**（回 502，而不是猜）。
///
/// # 与 D7-1 修复的关系
///
/// D7-1 让"不支持的 TE"不再被误判成 chunked（`is_chunked` 返回 false），
/// 从而走 `Connection: close` 安全失败。本函数把它**提前**成显式拒绝，
/// 并把"重复 CL / CL+TE"这两项也纳入 —— 两者的口径完全一致，不冲突。
pub fn validate_response_framing(resp: &HeadParts) -> Result<(), String> {
    // 无正文的响应（1xx/204/304）不看 framing：RFC 明确它们不带 body。
    // HEAD 请求的响应由调用方另行处理，这里只管报头本身的自洽性。
    if has_no_body(resp) {
        return Ok(());
    }
    if resp.count("transfer-encoding") > 1 {
        return Err("响应带重复的 Transfer-Encoding 头（走私风险）".to_string());
    }
    let has_te = resp.get("transfer-encoding").is_some();
    let cl_count = resp.count("content-length");
    if has_te && cl_count > 0 {
        return Err("响应同时带 Transfer-Encoding 与 Content-Length（走私风险）".to_string());
    }
    if cl_count > 1 {
        return Err("响应带重复的 Content-Length 头（走私风险）".to_string());
    }
    if transfer_encoding_is_unsupported(resp) {
        return Err(
            "响应的 Transfer-Encoding 不是受支持的形态（只支持唯一的 chunked）".to_string(),
        );
    }
    Ok(())
}

/// **剥掉逐跳头**。
///
/// 常驻的 [`HOP_BY_HOP`] 加上 `Connection` 里点名的那批。
/// 服务端 `vhost.rs` 的请求侧与响应侧都做了，客户端 `plugin_bridge.rs`
/// **只在响应侧处理了 `connection` 单个头** ⇒ 内网服务回的
/// `Connection: keep-alive, X-Secret` 会让 `X-Secret`、`Upgrade`、
/// `Keep-Alive` 等**原样泄漏给公网访客**（已实测复现）。
///
/// 调用顺序要紧：**先剥再写自己的 `Connection`**，
///   否则刚写的那条会被自己剥掉。
pub fn strip_hop_by_hop(head: &mut HeadParts) {
    let mut hop: Vec<String> = HOP_BY_HOP.iter().map(|s| (*s).to_string()).collect();
    hop.extend(connection_tokens(head));
    for k in hop {
        head.remove(&k);
    }
}
