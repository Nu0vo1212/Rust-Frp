use super::*;

#[derive(Debug, Clone)]
pub(crate) struct BehaviorScore {
    pub(crate) mode: i64,
    pub(crate) index: usize,
    pub(crate) score: i32,
}

#[derive(Debug)]
pub(crate) struct HoleRecords {
    pub(crate) scores: Vec<BehaviorScore>,
    pub(crate) last_update: Instant,
}

pub(crate) fn scores_by_mode(mode: i64, default: i32) -> Vec<BehaviorScore> {
    behaviors_by_mode(mode)
        .iter()
        .enumerate()
        .map(|(index, _)| BehaviorScore {
            mode,
            index,
            score: default,
        })
        .collect()
}

pub(crate) fn scores_by_mode2(
    mode: i64,
    sender_score: i32,
    receiver_score: i32,
) -> Vec<BehaviorScore> {
    behaviors_by_mode(mode)
        .iter()
        .enumerate()
        .map(|(index, (a, _))| BehaviorScore {
            mode,
            index,
            score: if a.role == SENDER {
                sender_score
            } else {
                receiver_score
            },
        })
        .collect()
}

impl HoleRecords {
    fn new(c: &NatFeature, v: &NatFeature) -> Self {
        let mut scores = Vec::new();
        let (easy, hard, regular) = classify_feature_count(&[c, v]);
        let append_mode0 = |scores: &mut Vec<BehaviorScore>| {
            if c.public_network {
                // client 是公网：让 client 当 sender 会失败，官方把 client
                // 的 sender 分数压到 0、receiver 分数设为 1。
                scores.extend(scores_by_mode2(0, 0, 1));
            } else if v.public_network {
                scores.extend(scores_by_mode2(0, 1, 0));
            } else {
                scores.extend(scores_by_mode(0, 0));
            }
        };

        if easy == 2 {
            append_mode0(&mut scores);
        } else if hard == 1 && regular == 1 {
            scores.extend(scores_by_mode(1, 0));
            scores.extend(scores_by_mode(2, 0));
            append_mode0(&mut scores);
        } else if hard == 1 && regular == 0 {
            scores.extend(scores_by_mode(2, 0));
            scores.extend(scores_by_mode(1, 0));
            append_mode0(&mut scores);
        } else if hard == 2 && regular == 2 {
            scores.extend(scores_by_mode(3, 0));
            scores.extend(scores_by_mode(4, 0));
        } else if hard == 2 && regular == 1 {
            scores.extend(scores_by_mode(4, 0));
        } else {
            scores.extend(scores_by_mode(0, 1));
            scores.extend(scores_by_mode(1, 1));
            scores.extend(scores_by_mode(3, 1));
        }
        Self {
            scores,
            last_update: Instant::now(),
        }
    }

    fn recommend(&mut self) -> (i64, usize) {
        if self.scores.is_empty() {
            return (0, 0);
        }
        // 官方 `slices.MaxFunc` 在并列时保留**第一个**，Rust 的 max_by_key
        // 会保留最后一个，因此这里手写循环。
        let mut best = 0usize;
        for i in 1..self.scores.len() {
            if self.scores[i].score > self.scores[best].score {
                best = i;
            }
        }
        let mode = self.scores[best].mode;
        let index = self.scores[best].index;
        self.scores[best].score -= 1;
        self.last_update = Instant::now();
        (mode, index)
    }

    fn report_success(&mut self, mode: i64, index: usize) {
        self.last_update = Instant::now();
        if let Some(s) = self
            .scores
            .iter_mut()
            .find(|s| s.mode == mode && s.index == index)
        {
            s.score = (s.score + 2).min(10);
        }
    }
}

pub(crate) fn hole_records() -> &'static Mutex<HashMap<String, HoleRecords>> {
    static RECORDS: OnceLock<Mutex<HashMap<String, HoleRecords>>> = OnceLock::new();
    RECORDS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn fingerprint_key(
    c: &NatFeature,
    v: &NatFeature,
    c_addrs: &[String],
    v_addrs: &[String],
) -> String {
    // 官方用 MD5 拼接同样的字段；这里直接保留可读串，语义完全一致，
    // 而且不需要为一个内部缓存键额外引入 md5 依赖。
    let v_ip = parse_ips(v_addrs).into_iter().next().unwrap_or_default();
    let c_ip = parse_ips(c_addrs).into_iter().next().unwrap_or_default();
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        v_ip,
        v.nat_type,
        v.behavior,
        v.regular_ports_change,
        c_ip,
        c.nat_type,
        c.behavior,
        c.regular_ports_change
    )
}

/// 官方 `Analyzer.GetRecommandBehaviors`：选 mode/index，并按方向交换行为。
pub(crate) fn get_recommand_behaviors(
    key: &str,
    c: &NatFeature,
    v: &NatFeature,
) -> (i64, usize, RecommandBehavior, RecommandBehavior) {
    let mut g = hole_records().lock().unwrap_or_else(|e| e.into_inner());
    let reserve = *analysis_reserve().lock().unwrap_or_else(|e| e.into_inner());
    g.retain(|_, r| reserve.is_zero() || r.last_update.elapsed() < reserve);
    let records = g
        .entry(key.to_string())
        .or_insert_with(|| HoleRecords::new(c, v));
    let (mode, index) = records.recommend();
    let behaviors = behaviors_by_mode(mode);
    let (mut c_behavior, mut v_behavior) = behaviors
        .get(index)
        .copied()
        .unwrap_or((RecommandBehavior::default(), RecommandBehavior::default()));
    match mode {
        1 => {
            // HardNAT 永远是 sender。
            if c.nat_type == "EasyNAT" {
                std::mem::swap(&mut c_behavior, &mut v_behavior);
            }
        }
        2 => {
            // HardNAT 永远是 receiver。
            if c.nat_type == "HardNAT" {
                std::mem::swap(&mut c_behavior, &mut v_behavior);
            }
        }
        // 规律端口变化的一侧是 sender。
        4 if !c.regular_ports_change => {
            std::mem::swap(&mut c_behavior, &mut v_behavior);
        }
        4 => {}
        _ => {}
    }
    (mode, index, c_behavior, v_behavior)
}

pub(crate) fn report_success(key: &str, mode: i64, index: usize) {
    let mut g = hole_records().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(r) = g.get_mut(key) {
        r.report_success(mode, index);
    }
}

/// sid -> (analysis key, mode, index)，供 `NatHoleReport` 回写成功率。
pub(crate) struct ReportInfo {
    pub(crate) key: String,
    pub(crate) mode: i64,
    pub(crate) index: usize,
    pub(crate) created: Instant,
}

pub(crate) fn report_infos() -> &'static Mutex<HashMap<String, ReportInfo>> {
    static REPORTS: OnceLock<Mutex<HashMap<String, ReportInfo>>> = OnceLock::new();
    REPORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 官方 `Controller.HandleReport`：只有 `success = true` 才加分。
pub fn handle_report(m: &NatHoleReport) {
    if m.sid.is_empty() {
        return;
    }
    let info = {
        let mut g = report_infos().lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, r| r.created.elapsed() < Duration::from_secs(60));
        g.remove(&m.sid)
    };
    if let Some(info) = info {
        if m.success {
            report_success(&info.key, info.mode, info.index);
        }
        info!(
            sid = %m.sid,
            success = m.success,
            mode = info.mode,
            index = info.index,
            "官方 NatHole 打洞结果回报"
        );
    } else {
        debug!(sid = %m.sid, success = m.success, "NatHoleReport 对应会话已过期");
    }
}

pub(crate) fn get_range_ports(
    addrs: &[String],
    difference: i64,
    max_number: i64,
) -> Vec<PortsRange> {
    if max_number <= 0 {
        return Vec::new();
    }
    let Some(addr) = addrs.last() else {
        return Vec::new();
    };
    let Ok((_, port)) = split_host_port(addr) else {
        return Vec::new();
    };
    let Ok(port) = port.parse::<i64>() else {
        return Vec::new();
    };
    vec![PortsRange {
        from: (port - difference - 5).max(port - max_number).max(1),
        to: (port + difference + 5).min(port + max_number).min(65535),
    }]
}
