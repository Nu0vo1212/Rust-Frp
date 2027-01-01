use super::*;

/// 所有 v2 路径的前缀。
pub const PREFIX: &str = "/api/v2";

/// 响应顶层回显的 API 版本号。
pub(crate) const API_VERSION: &str = "v2";

/// 单页默认条数。
pub const DEFAULT_PAGE_SIZE: usize = 20;

/// 单页条数上限。
///
/// 设上限是**为了保护服务端**：`?page_size=100000000` 这种请求会让
/// 我们先把全部记录 clone 进一个 Vec 再截断，等于给对方一个免费的
/// 内存放大器。500 对任何面板页面都够用。
pub const MAX_PAGE_SIZE: usize = 500;

/// 机器可读的错误码。
///
/// 这些字符串是**接口契约的一部分**，客户端会拿它们做分支，
/// 因此不能随手改；要改就得开 v3。
pub mod code {
    /// 请求本身有问题（缺字段、类型不对、分页参数非法）。
    pub const BAD_REQUEST: &str = "bad_request";
    /// 资源不存在（比如要操作的客户端不在线）。
    pub const NOT_FOUND: &str = "not_found";
    /// 路径存在，但用的 HTTP 方法不对。
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
    /// 请求合法，但操作没能完成（客户端拒绝、超时…）。
    pub const ADMIN_FAILED: &str = "admin_failed";
    /// 服务端内部问题。
    pub const INTERNAL: &str = "internal";
}

/// 一次 v2 请求的响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    pub(crate) fn json(status: u16, body: String) -> Self {
        Self { status, body }
    }
}

/// v2 的错误类型。::to_json 产出的就是统一信封。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    pub(crate) fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, code::BAD_REQUEST, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, code::NOT_FOUND, message)
    }

    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self::new(405, code::METHOD_NOT_ALLOWED, message)
    }

    /// 管理操作没做成：请求没错，是**下游**（客户端）不配合。
    ///
    /// 用 502 而不是 400 是要让调用方能一眼区分"我发错了"和
    /// "对端没干成"—— 前者重试没用，后者值得重试。
    pub fn admin_failed(message: impl Into<String>) -> Self {
        Self::new(502, code::ADMIN_FAILED, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, code::INTERNAL, message)
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// 统一错误信封。
    pub(crate) fn to_json(&self) -> String {
        let mut err = serde_json::json!({
            "code": self.code,
            "message": self.message,
        });
        if let Some(d) = &self.details {
            err["details"] = d.clone();
        }
        serde_json::json!({ "api": API_VERSION, "error": err }).to_string()
    }

    /// 按 `detailedErrorsToClient` 决定是否脱敏。
    ///
    /// * `detailed_errors_to_client = true`（默认，与官方一致）⇒ **逐字不变**
    ///   （仍走 [`Self::to_json`]）；
    /// * `false` ⇒ 只回**状态码 + 错误码**，`message` 换成一句通用文案，
    ///   `details` 整个去掉。
    ///
    /// # 为什么保留错误码
    ///
    /// 错误码（`bad_request` / `not_found` / `admin_failed` …）是**调用方编程用**的，
    /// 不含任何租户信息；去掉它会让关掉详细错误的部署完全无法自动化。
    /// 真正需要脱敏的是 `message` 与 `details` —— 它们才含
    /// "域名已被代理 alice.web 占用"这类**别人的代理名**。
    pub(crate) fn to_json_redacted(&self, cfg: &ServerConfig) -> String {
        if cfg.detailed_errors_to_client {
            return self.to_json();
        }
        serde_json::json!({
            "api": API_VERSION,
            "error": {
                "code": self.code,
                "message": "request failed（detailedErrorsToClient = false，详情见服务端日志）",
            }
        })
        .to_string()
    }
}

/// 解析后的 query string。
pub type Query = BTreeMap<String, String>;

/// 分页参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// 从 **1** 开始（不是 0）—— 面板 URL 上写 `?page=0` 会让人以为出错。
    pub page: usize,
    pub size: usize,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            page: 1,
            size: DEFAULT_PAGE_SIZE,
        }
    }
}

impl Page {
    pub fn offset(&self) -> usize {
        self.page.saturating_sub(1).saturating_mul(self.size)
    }

    /// 总页数。空集合也算 1 页（`total_pages: 0` 会让前端的分页器算出 0/0）。
    pub fn total_pages(&self, total: usize) -> usize {
        if self.size == 0 {
            return 1;
        }
        total.div_ceil(self.size).max(1)
    }

    /// 从 query 解析。
    ///
    /// 非法值**直接报错**而不是悄悄退回默认值：面板上写错 `page_size=abc`
    /// 却拿到"看起来正常"的第一页，用户会以为自己翻页成功了。
    pub fn from_query(q: &Query) -> Result<Self, ApiError> {
        let mut p = Self::default();
        if let Some(v) = q.get("page") {
            let t = v.trim();
            if !t.is_empty() {
                let n: usize = t
                    .parse()
                    .map_err(|_| ApiError::bad_request(format!("page 必须是正整数，收到 {t:?}")))?;
                if n == 0 {
                    return Err(ApiError::bad_request("page 从 1 开始"));
                }
                p.page = n;
            }
        }
        // 两种写法都收：下划线是 URL 惯例，驼峰是前端习惯
        if let Some(v) = q.get("page_size").or_else(|| q.get("pageSize")) {
            let t = v.trim();
            if !t.is_empty() {
                let n: usize = t.parse().map_err(|_| {
                    ApiError::bad_request(format!("page_size 必须是正整数，收到 {t:?}"))
                })?;
                if n == 0 {
                    return Err(ApiError::bad_request("page_size 必须大于 0"));
                }
                if n > MAX_PAGE_SIZE {
                    return Err(ApiError::bad_request(format!(
                        "page_size 最大 {MAX_PAGE_SIZE}，收到 {n}"
                    )));
                }
                p.size = n;
            }
        }
        Ok(p)
    }
}

/// 把 `a=1&b=2` 拆成键值对（键与值都做百分号解码）。
///
/// 实现放在 `common::http1` 里，客户端的管理面板用同一份 ——
/// 解析规则各写一遍，迟早会在"`+` 算不算空格"这种细节上漂移。
pub fn parse_query(raw: &str) -> Query {
    nfrp_common::http1::parse_query(raw)
}
