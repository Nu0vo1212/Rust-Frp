use super::*;

/// 等 provider 回 `NatHoleClient` 的时间，对齐官方 `NatHoleTimeout`（10 秒）。
pub(crate) const WAIT_CLIENT: Duration = Duration::from_secs(10);

/// 最多同时保留多少条未配对会话。每条只存几个地址字符串，但仍要防
/// 已认证客户端无限建会话；超过就把新的挡回去，让它回退中继。
pub(crate) const MAX_SESSIONS: usize = 2048;

pub(crate) struct Session {
    pub(crate) sid: String,
    pub(crate) proxy_name: String,
    pub(crate) visitor_client: Arc<ClientState>,
    pub(crate) provider_client: Arc<ClientState>,
    pub(crate) visitor_txn: String,
    pub(crate) visitor_protocol: String,
    pub(crate) visitor_mapped: Vec<String>,
    pub(crate) visitor_assisted: Vec<String>,
    pub(crate) created: Instant,
}

pub(crate) fn sessions() -> &'static Mutex<HashMap<String, Session>> {
    static SESSIONS: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn lock_sessions() -> std::sync::MutexGuard<'static, HashMap<String, Session>> {
    sessions().lock().unwrap_or_else(|e| e.into_inner())
}

/// 官方 `natholeAnalysisDataReserveHours` 的默认值（168 小时）。
pub(crate) const DEFAULT_ANALYSIS_RESERVE_HOURS: u64 = 168;
/// 分析记录上限：保留期再长也不能让内存无限增长。
/// 每条只有两三个 `String`，8192 条约几 MB，足够覆盖一台 frps 的常见规模。
pub(crate) const MAX_ANALYSIS_RECORDS: usize = 8192;

#[derive(Debug, Clone)]
pub(crate) struct AnalysisRecord {
    pub(crate) last_seen: Instant,
    pub(crate) attempts: u64,
    pub(crate) successes: u64,
}

pub(crate) fn analysis() -> &'static Mutex<HashMap<String, AnalysisRecord>> {
    static ANALYSIS: OnceLock<Mutex<HashMap<String, AnalysisRecord>>> = OnceLock::new();
    ANALYSIS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn analysis_reserve() -> &'static Mutex<Duration> {
    static RESERVE: OnceLock<Mutex<Duration>> = OnceLock::new();
    RESERVE.get_or_init(|| Mutex::new(Duration::from_secs(DEFAULT_ANALYSIS_RESERVE_HOURS * 3600)))
}

/// 安装官方 `natholeAnalysisDataReserveHours`。
///
/// 0 按官方语义处理为“不保留历史记录”（配置仍合法；不把 0 当 168，
/// 否则用户明确写 0 想关掉分析缓存却关不掉）。
pub fn configure_analysis_reserve(hours: u64) {
    let secs = hours.saturating_mul(3600);
    *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner()) = Duration::from_secs(secs);
    if hours == 0 {
        analysis().lock().unwrap_or_else(|e| e.into_inner()).clear();
        hole_records()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        report_infos()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

pub(crate) fn analysis_key(visitor: &ClientState, provider: &ClientState, proxy: &str) -> String {
    format!("{}|{}|{}", visitor.peer_ip(), provider.peer_ip(), proxy)
}

/// 记录一次尝试，并按保留期清理过期项。
pub(crate) fn record_analysis(key: &str, success: bool) {
    let reserve = *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner());
    let mut g = analysis().lock().unwrap_or_else(|e| e.into_inner());
    if reserve.is_zero() {
        g.clear();
        return;
    }
    g.retain(|_, r| r.last_seen.elapsed() < reserve);
    let entry = g.entry(key.to_string()).or_insert(AnalysisRecord {
        last_seen: Instant::now(),
        attempts: 0,
        successes: 0,
    });
    entry.last_seen = Instant::now();
    entry.attempts += 1;
    if success {
        entry.successes += 1;
    }
    // 上限保护：超过后按最久未使用淘汰，保持 O(n log n) 的极低频清理。
    if g.len() > MAX_ANALYSIS_RECORDS {
        let mut items: Vec<(String, Instant)> =
            g.iter().map(|(k, r)| (k.clone(), r.last_seen)).collect();
        items.sort_by_key(|(_, at)| *at);
        for (k, _) in items.into_iter().take(g.len() - MAX_ANALYSIS_RECORDS) {
            g.remove(&k);
        }
    }
}
