//! 审计日志：把"谁在什么时候做了什么"记下来。
//!
//! # 为什么要它
//!
//! 出事后最常见的三个问题是「谁连上来的」「他加了什么代理」「谁把隧道删了」。
//! 没有审计日志时，这些只能靠翻普通日志里零散的 `info`，而普通日志：
//! - 会按 `log_level` 被关掉（`warn` 级别下登录成功什么都不打）；
//! - 是自由文本，`grep` 出来对不上格式，更没法喂给 SIEM；
//! - 会被轮转冲掉，且**能被改**（谁都能 `sed -i` 一句日志）。
//!
//! 所以这里做两件事：**结构化**（JSONL，一行一个事件）+ **独立留存**
//! （单独文件，不受 `log_level` 影响）。
//!
//! # 两种留存方式，都不启用时零开销
//!
//! - 内存环形缓冲：面板 `/api/audit` 可查最近 N 条，重启即失；
//! - JSONL 文件：`[audit] path = "/var/log/nfrp/audit.jsonl"`，
//!   追加写、每行一个 JSON，直接 `jq` / Filebeat 就能吃。
//!
//! `enable = false`（默认）时**连事件对象都不构造**，与老版本零差异。
//!
//! # 轮转
//!
//! 文件到达 `[audit] maxFileMB`（默认 64）就整体改名到 `<path>.1`
//! （**只保留上一份**备份，磁盘占用上界 ≈ 2×），再新建继续写。
//!
//! 原先只有内存环形上限，文件**无上界** ——
//! 实测 ~1000 行/s 可持续增长（约 37 MB/h），这是一条可被利用的
//! 磁盘耗尽路径；有了默认上限后占用可预期。`maxFileMB = 0` 关闭轮转。
//!
//! # 写失败怎么办
//!
//! 磁盘满、权限错、目录被删 —— 这些都不该让服务端挂掉或者拒绝服务，
//! 但也**绝不能静默**：第一次失败打一条 `error` 并置位，之后不再刷屏
//! （否则磁盘满会把日志也撑爆，形成二次故障）。

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use portable_atomic::AtomicU64;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// 事件类型。用短字符串而不是 enum：JSONL 要能被人直接读懂，
/// 也要能在新增类型时不破坏老的解析方。
pub mod kind {
    pub const LOGIN: &str = "login";
    pub const LOGIN_DENIED: &str = "login_denied";
    pub const LOGOUT: &str = "logout";
    pub const PROXY_ADD: &str = "proxy_add";
    pub const PROXY_REMOVE: &str = "proxy_remove";
    pub const PROXY_REJECTED: &str = "proxy_rejected";
    pub const ADMIN_ACTION: &str = "admin_action";
    pub const CONFIG_RELOAD: &str = "config_reload";
    pub const VNET_JOIN: &str = "vnet_join";
    pub const VNET_LEAVE: &str = "vnet_leave";
}

/// 单个审计字段的最大字节数（审计 36：防止单条事件体积无界）。
const MAX_AUDIT_FIELD_BYTES: usize = 512;

/// 清洗审计字段：截断到 [`MAX_AUDIT_FIELD_BYTES`]（按字符边界），
/// 控制字符（`\n` / `\r` / `\0` / 其它 C0）一律换成空格。
fn sanitize_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_AUDIT_FIELD_BYTES));
    for c in s.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_AUDIT_FIELD_BYTES {
            break;
        }
        out.push(c);
    }
    out
}

/// 一条审计事件。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unix 秒。
    pub ts: i64,
    /// 事件类型，见 [`kind`]。
    pub kind: String,
    /// 是否成功。**失败同样要记** —— 只有成功的记录，等于看不见攻击。
    pub ok: bool,
    /// 客户端 `run_id`（能定位到具体某一次连接）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client: String,
    /// 客户端声明的用户名。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// 来源 IP。代理场景下是直连的对端地址。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ip: String,
    /// 操作对象（代理名 / 面板路径 / 虚拟网络名…）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// 人话说明。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

impl AuditEvent {
    pub fn new(kind: &str, ok: bool) -> Self {
        Self {
            ts: now_secs(),
            kind: kind.to_string(),
            ok,
            client: String::new(),
            user: String::new(),
            ip: String::new(),
            target: String::new(),
            detail: String::new(),
        }
    }

    pub fn client(mut self, v: impl Into<String>) -> Self {
        self.client = v.into();
        self
    }
    pub fn user(mut self, v: impl Into<String>) -> Self {
        self.user = v.into();
        self
    }
    pub fn ip(mut self, v: impl Into<String>) -> Self {
        self.ip = v.into();
        self
    }
    pub fn target(mut self, v: impl Into<String>) -> Self {
        self.target = v.into();
        self
    }
    pub fn detail(mut self, v: impl Into<String>) -> Self {
        self.detail = v.into();
        self
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 审计日志本体。
#[derive(Debug)]
pub struct AuditLog {
    enabled: bool,
    /// 内存里保留多少条。
    cap: usize,
    buf: Mutex<VecDeque<AuditEvent>>,
    /// 落盘文件；`None` 表示只留内存。
    file: Mutex<Option<File>>,
    /// 落盘路径（回显给面板用）。
    path: Option<PathBuf>,
    /// 是否已经为"写失败"告过警 —— 防止磁盘满时把日志刷爆。
    warned: AtomicBool,
    /// 累计写入条数（含因缓冲上限被挤掉的）。
    total: AtomicU64,
    /// 轮转阈值（字节）；`0` = 不轮转（`maxFileMB = 0`）。
    max_bytes: u64,
    /// 当前文件累计写入字节数（打开时的既有大小也算）。
    written: AtomicU64,
}

/// 打开（或新建）审计文件；含目录创建与 0600 权限口径。
fn open_audit_file(p: &std::path::Path) -> anyhow::Result<File> {
    if let Some(dir) = p.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)
                .map_err(|e| anyhow::anyhow!("创建审计日志目录 {} 失败：{e}", dir.display()))?;
        }
    }
    // 审计日志落盘用 0600（新建时），与 `logfile.rs` 口径一致。
    //
    // 这份文件里是**谁在什么时候做什么**的完整时间线（含用户名、
    // 来源 IP、被拒绝的原因），默认 umask 通常是 0644 ——
    // 同机其他用户可以直接读走整条审计轨迹。
    // `logfile.rs` 早就按 0600 落盘了，这里一直漏了。
    let mut opt = OpenOptions::new();
    opt.create(true).append(true);
    #[cfg(unix)]
    {
        // 两个 trait 都要：`OpenOptionsExt` 提供 `.mode()`，
        // `PermissionsExt` 提供 `permissions().mode()`。
        // 少后者只有 **Linux** 报 E0599（Windows 上整块被 cfg 掉）。
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        // 文件已存在时沿用它的权限（别把用户显式改过的改回去）
        let mode = std::fs::metadata(p).map(|m| m.permissions().mode()).ok();
        opt.mode(mode.unwrap_or(0o600));
    }
    opt.open(p)
        .map_err(|e| anyhow::anyhow!("打开审计日志 {} 失败：{e}", p.display()))
}

impl AuditLog {
    /// 构造。`enable = false` 时返回一个**空操作**实例，调用方不用到处判空。
    pub fn from_config(cfg: &nfrp_common::security::AuditConfig) -> anyhow::Result<Self> {
        Self::from_config_with_max(cfg, cfg.max_file_mb.saturating_mul(1024 * 1024))
    }

    /// [`from_config`] 的实现本体；阈值换算成字节传入是为了让测试能用
    /// 小阈值（如几百字节）直接验证轮转。
    fn from_config_with_max(
        cfg: &nfrp_common::security::AuditConfig,
        max_bytes: u64,
    ) -> anyhow::Result<Self> {
        if !cfg.enable {
            return Ok(Self::disabled());
        }
        let path = if cfg.path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(cfg.path.trim()))
        };
        let (file, written) = match &path {
            Some(p) => {
                let f = open_audit_file(p)?;
                // 追加写既有文件：已有大小计入本轮的阈值累计，
                // 否则"重启后接着写"会绕过轮转。
                let written = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                (Some(f), written)
            }
            None => (None, 0),
        };
        Ok(Self {
            enabled: true,
            cap: cfg.max_entries.max(1),
            buf: Mutex::new(VecDeque::new()),
            file: Mutex::new(file),
            path,
            warned: AtomicBool::new(false),
            total: AtomicU64::new(0),
            max_bytes,
            written: AtomicU64::new(written),
        })
    }

    /// 完全关闭的实例（不分配、不落盘）。
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            cap: 1,
            buf: Mutex::new(VecDeque::new()),
            file: Mutex::new(None),
            path: None,
            warned: AtomicBool::new(true),
            total: AtomicU64::new(0),
            max_bytes: 0,
            written: AtomicU64::new(0),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }

    /// 记一条。**从不返回错误** —— 审计写不进去不该让业务失败。
    pub fn record(&self, mut ev: AuditEvent) {
        if !self.enabled {
            return;
        }
        // 审计 36：客户端可控字段（user / 代理名 / detail…）原样落盘
        // ⇒ 单条事件体积无界，控制字符还能在文本查看器里伪造行。
        // 统一截断 + 去控制字符后再进内存与文件。
        ev.kind = sanitize_field(&ev.kind);
        ev.client = sanitize_field(&ev.client);
        ev.user = sanitize_field(&ev.user);
        ev.ip = sanitize_field(&ev.ip);
        ev.target = sanitize_field(&ev.target);
        ev.detail = sanitize_field(&ev.detail);
        self.total.fetch_add(1, Ordering::Relaxed);

        // 1) 内存环形缓冲
        {
            let mut buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
            if buf.len() >= self.cap {
                buf.pop_front();
            }
            buf.push_back(ev.clone());
        }

        // 2) 落盘
        let line = match serde_json::to_string(&ev) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "审计事件序列化失败，已跳过落盘");
                return;
            }
        };
        let mut need_rotate = false;
        {
            let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(f) = guard.as_mut() {
                // JSONL：一行一条，且**一次 write 写完**（避免多进程下交错半行）
                let mut rec = line.into_bytes();
                rec.push(b'\n');
                match f.write_all(&rec) {
                    Ok(()) => {
                        let total = self.written.fetch_add(rec.len() as u64, Ordering::Relaxed)
                            + rec.len() as u64;
                        if self.max_bytes > 0 && total >= self.max_bytes {
                            need_rotate = true;
                        }
                    }
                    Err(e) => {
                        if !self.warned.swap(true, Ordering::Relaxed) {
                            tracing::error!(
                                error = %e,
                                path = ?self.path,
                                "写审计日志失败（后续同类错误不再刷屏）；\
                                 审计记录仍在内存里，面板可查"
                            );
                        }
                    }
                }
            }
        }
        if need_rotate {
            self.rotate();
        }
    }

    /// 轮转审计文件：`<path>` → `<path>.1`（覆盖旧备份），再新建 `<path>`。
    ///
    /// 只保留**上一份**备份 ⇒ 磁盘占用上界 ≈ 2 × `maxFileMB`。
    ///
    /// 原先文件无上界（实测 ~1000 行/s、
    /// 约 37 MB/h 可持续增长），这条路径可被未认证流量利用来耗尽磁盘。
    /// 轮转失败不致命：改名失败就继续写原文件（下一轮再试），
    /// 重新打开失败则退化成"只留内存"，与写失败的处理口径一致。
    fn rotate(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        // 先关文件再改名：Windows 上打开中的文件不能改名。
        *guard = None;
        let backup = {
            let mut s = path.as_os_str().to_os_string();
            s.push(".1");
            PathBuf::from(s)
        };
        let _ = std::fs::remove_file(&backup);
        if let Err(e) = std::fs::rename(path, &backup) {
            tracing::warn!(error = %e, path = ?path, "审计日志轮转改名失败，继续写原文件");
        }
        match open_audit_file(path) {
            Ok(f) => {
                *guard = Some(f);
                self.written.store(0, Ordering::Relaxed);
                tracing::info!(path = ?path, backup = ?backup, "审计日志已轮转");
            }
            Err(e) => {
                *guard = None;
                self.written.store(0, Ordering::Relaxed);
                tracing::error!(
                    error = %e,
                    path = ?path,
                    "审计日志轮转后重新打开失败，审计将只留内存"
                );
            }
        }
    }

    /// 最近 `n` 条（按时间正序返回，最新的在最后）。
    pub fn recent(&self, n: usize) -> Vec<AuditEvent> {
        let buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let skip = buf.len().saturating_sub(n);
        buf.iter().skip(skip).cloned().collect()
    }

    /// 按条件过滤 + 分页（面板 v2 用）。
    pub fn query(&self, filter: &AuditFilter) -> (usize, Vec<AuditEvent>) {
        let buf = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        let matched: Vec<AuditEvent> = buf.iter().filter(|e| filter.matches(e)).cloned().collect();
        let total = matched.len();
        let page: Vec<AuditEvent> = matched
            .into_iter()
            .skip(filter.offset)
            .take(filter.limit.min(1000))
            .collect();
        (total, page)
    }

    pub fn len(&self) -> usize {
        self.buf.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }
}

/// 审计查询条件。
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub kind: Option<String>,
    pub user: Option<String>,
    pub ok: Option<bool>,
    pub offset: usize,
    /// 单页条数，默认 100、上限 1000（由 [`Self::from_query`] 兜底）。
    pub limit: usize,
}

impl AuditFilter {
    pub fn matches(&self, e: &AuditEvent) -> bool {
        if let Some(k) = &self.kind {
            if !k.is_empty() && &e.kind != k {
                return false;
            }
        }
        if let Some(u) = &self.user {
            if !u.is_empty() && &e.user != u {
                return false;
            }
        }
        if let Some(ok) = self.ok {
            if e.ok != ok {
                return false;
            }
        }
        true
    }

    /// 从查询串里解析（面板用）。
    pub fn from_query(q: &str) -> Self {
        let mut f = Self {
            limit: 100,
            ..Default::default()
        };
        for pair in q.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let v = url_decode(v);
            match k {
                "kind" if !v.is_empty() => f.kind = Some(v),
                "user" if !v.is_empty() => f.user = Some(v),
                "ok" => f.ok = Some(v == "true" || v == "1"),
                "offset" => f.offset = v.parse().unwrap_or(0),
                "limit" => {
                    if let Ok(n) = v.parse::<usize>() {
                        f.limit = n.clamp(1, 1000);
                    }
                }
                _ => {}
            }
        }
        f
    }
}

/// 极简的 percent-decode（只处理 `%XX` 与 `+`，够查询串用）。
fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    /// 审计 36：超长字段必须被截断，控制字符必须被替换（防日志伪造 / 体积无界）。
    #[test]
    fn 审计字段超长与控制字符被清洗() {
        let long = "a".repeat(10_000);
        let got = sanitize_field(&long);
        assert_eq!(got.len(), MAX_AUDIT_FIELD_BYTES, "超长字段必须被截断");

        let forged = sanitize_field("evil\nuser\r\n[2027-01-01] login ok");
        assert!(
            !forged.contains('\n') && !forged.contains('\r'),
            "{forged:?}"
        );
        assert!(forged.starts_with("evil user"), "{forged:?}");

        // 多字节字符不能截在中间（必须仍是合法 UTF-8 且不超过上限）
        let zh = "中".repeat(1_000);
        let got = sanitize_field(&zh);
        assert!(got.len() <= MAX_AUDIT_FIELD_BYTES);
        assert_eq!(got.chars().count(), MAX_AUDIT_FIELD_BYTES / 3);
    }

    use super::*;
    use nfrp_common::security::AuditConfig;

    fn tmp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "nfrp-audit-test-{}-{}.jsonl",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn 关闭时不记录任何东西() {
        let log = AuditLog::from_config(&AuditConfig::default()).unwrap();
        assert!(!log.is_enabled());
        log.record(AuditEvent::new(kind::LOGIN, true));
        assert_eq!(log.len(), 0);
        assert_eq!(log.total(), 0);
        assert!(log.recent(10).is_empty());
    }

    #[test]
    fn 内存环形缓冲按上限淘汰() {
        let mut cfg = AuditConfig {
            enable: true,
            ..Default::default()
        };
        cfg.max_entries = 3;
        let log = AuditLog::from_config(&cfg).unwrap();
        for i in 0..5 {
            log.record(AuditEvent::new(kind::LOGIN, true).target(format!("c{i}")));
        }
        assert_eq!(log.len(), 3, "内存里只该留 3 条");
        assert_eq!(log.total(), 5, "累计条数要如实统计");
        let r = log.recent(10);
        // 留下的是最后 3 条（c2/c3/c4），顺序为时间正序
        assert_eq!(r[0].target, "c2");
        assert_eq!(r[2].target, "c4");
    }

    #[test]
    fn 落盘是_jsonl_且能读回() {
        let path = tmp_path("jsonl");
        let cfg = AuditConfig {
            enable: true,
            path: path.to_string_lossy().to_string(),
            max_entries: 100,
            max_file_mb: 0, // 本用例不涉及轮转
        };
        let log = AuditLog::from_config(&cfg).unwrap();
        log.record(
            AuditEvent::new(kind::LOGIN, true)
                .user("alice")
                .ip("1.2.3.4"),
        );
        log.record(
            AuditEvent::new(kind::LOGIN_DENIED, false)
                .user("mallory")
                .detail("token 不匹配"),
        );

        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "一行一个事件");
        // 每行都必须是**独立的**合法 JSON（能被 jq 直接消费）
        let first: AuditEvent = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first.kind, "login");
        assert_eq!(first.user, "alice");
        assert!(first.ok);
        let second: AuditEvent = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second.kind, "login_denied");
        assert!(!second.ok, "失败事件必须真的记下来");
        // 空字段不该出现在报文里（日志小一点）
        assert!(!lines[0].contains("\"detail\""), "{}", lines[0]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn 追加写不会覆盖历史() {
        let path = tmp_path("append");
        let cfg = AuditConfig {
            enable: true,
            path: path.to_string_lossy().to_string(),
            max_entries: 10,
            max_file_mb: 0, // 本用例不涉及轮转
        };
        {
            let log = AuditLog::from_config(&cfg).unwrap();
            log.record(AuditEvent::new(kind::LOGIN, true).user("first"));
        }
        // 进程"重启"：重新打开同一个文件
        let log2 = AuditLog::from_config(&cfg).unwrap();
        log2.record(AuditEvent::new(kind::LOGOUT, true).user("second"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "重启后必须接着写而不是截断");
        assert!(text.contains("first") && text.contains("second"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn 过滤与分页() {
        let mut cfg = AuditConfig {
            enable: true,
            ..Default::default()
        };
        cfg.max_entries = 100;
        let log = AuditLog::from_config(&cfg).unwrap();
        for _ in 0..5 {
            log.record(AuditEvent::new(kind::LOGIN, true).user("alice"));
        }
        for _ in 0..3 {
            log.record(AuditEvent::new(kind::LOGIN_DENIED, false).user("bob"));
        }

        let f = AuditFilter {
            user: Some("alice".into()),
            limit: 100,
            ..Default::default()
        };
        let (total, page) = log.query(&f);
        assert_eq!(total, 5);
        assert_eq!(page.len(), 5);

        // 只看失败的
        let f = AuditFilter {
            ok: Some(false),
            limit: 100,
            ..Default::default()
        };
        assert_eq!(log.query(&f).0, 3);

        // 分页
        let f = AuditFilter {
            limit: 2,
            offset: 4,
            ..Default::default()
        };
        let (total, page) = log.query(&f);
        assert_eq!(total, 8, "total 是过滤后的总数，不受分页影响");
        assert_eq!(page.len(), 2);
    }

    #[test]
    fn 查询串解析() {
        let f = AuditFilter::from_query("kind=login&user=a%20b&ok=false&limit=50&offset=10");
        assert_eq!(f.kind.as_deref(), Some("login"));
        assert_eq!(f.user.as_deref(), Some("a b"), "percent-decode 要生效");
        assert_eq!(f.ok, Some(false));
        assert_eq!(f.limit, 50);
        assert_eq!(f.offset, 10);
        // 默认值与上限
        let d = AuditFilter::from_query("");
        assert_eq!(d.limit, 100);
        assert!(AuditFilter::from_query("limit=99999").limit <= 1000);
        // 无关参数不影响
        let x = AuditFilter::from_query("foo=bar");
        assert!(x.kind.is_none());
    }

    /// 目录不存在时要**自动创建** —— 否则用户得先 mkdir 一遍才能开审计，
    /// 而失败又发生在启动阶段，很容易让人以为"功能坏了"。
    #[test]
    fn 自动创建父目录() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("nfrp-audit-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut path = dir.clone();
        path.push("sub");
        path.push("audit.jsonl");
        let cfg = AuditConfig {
            enable: true,
            path: path.to_string_lossy().to_string(),
            max_entries: 10,
            max_file_mb: 0, // 本用例不涉及轮转
        };
        let log = AuditLog::from_config(&cfg).expect("应当自动建目录");
        log.record(AuditEvent::new(kind::LOGIN, true));
        assert!(path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 到达阈值后**轮转** ——
    /// 主文件有上界、旧内容进 `<path>.1`、新文件继续可写、备份只留一份。
    #[test]
    fn 到达阈值后轮转到备份文件() {
        let path = tmp_path("rotate");
        let cfg = AuditConfig {
            enable: true,
            path: path.to_string_lossy().to_string(),
            max_entries: 100,
            max_file_mb: 0, // 本用例用内部构造传"字节阈值"，不走 MB 换算
        };
        let log = AuditLog::from_config_with_max(&cfg, 512).expect("打开审计文件");

        let backup = {
            let mut s = path.as_os_str().to_os_string();
            s.push(".1");
            PathBuf::from(s)
        };
        let _ = std::fs::remove_file(&backup);

        // 每条 ~250B（detail 200 字符）⇒ 512B 阈值下几轮内必触发。
        for _ in 0..50 {
            if backup.exists() {
                break;
            }
            log.record(AuditEvent::new(kind::LOGIN, true).detail("x".repeat(200)));
        }
        assert!(backup.exists(), "到达阈值后必须出现备份文件");

        // 轮转后主文件继续可写，且新记录进主文件、不进备份。
        log.record(AuditEvent::new(kind::LOGOUT, true).detail("after-rotate"));
        let main = std::fs::read_to_string(&path).expect("主文件可读");
        let bak = std::fs::read_to_string(&backup).expect("备份可读");
        assert!(main.contains("after-rotate"), "轮转后主文件应继续写");
        assert!(!bak.contains("after-rotate"), "备份是轮转前的旧内容");

        // 每一行仍是独立合法 JSON（轮转不破坏 JSONL 结构）。
        for line in bak.lines().chain(main.lines()) {
            let ev: AuditEvent = serde_json::from_str(line).expect("每行应能解析");
            assert!(
                ev.kind == "login" || ev.kind == "logout",
                "不该出现别的 kind：{}",
                ev.kind
            );
        }

        // 占用有上界：单份 ≤ 阈值 + 单条最大；两份合计 < 4×阈值。
        let total =
            std::fs::metadata(&path).unwrap().len() + std::fs::metadata(&backup).unwrap().len();
        assert!(total < 4 * 512, "轮转后总占用应受控，实际 {total} 字节");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);
    }
}
