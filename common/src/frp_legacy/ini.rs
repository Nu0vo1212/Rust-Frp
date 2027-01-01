// ---------------------------------------------------------------------------
// 极简 INI 解析器
// ---------------------------------------------------------------------------

/// 一个 INI 文件（保序）。
///
/// 只实现 `gopkg.in/ini.v1` 在 frp 这条链路里**真正用到**的行为，不追求全兼容：
///
/// * `Insensitive: false` —— 键名与段名**大小写敏感**；
/// * `IgnoreInlineComment: true` —— **不**剥行内注释（`a = b # c` 的值就是 `b # c`）；
/// * 段前的裸键归 `DEFAULT` 段（对齐 ini.v1），而 `DEFAULT` 段会被当成"不是代理"跳过；
/// * 同名段/键重复出现时**合并/覆盖**（取最后一个），与 ini.v1 的 `KeysHash()` 一致。
#[derive(Debug, Clone, Default)]
pub struct Ini {
    sections: Vec<IniSection>,
}

/// INI 里的一个 `[section]`。
#[derive(Debug, Clone)]
pub struct IniSection {
    /// 段名（不含方括号）。
    pub name: String,
    /// `(键, 值)`，保序；值已 trim。
    keys: Vec<(String, String)>,
}

impl IniSection {
    /// 取键值（不存在返回 `None`）。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.keys
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// 取**非空**键值 —— frp 里大量出现 `if v == "" 就当没配` 的判断，
    /// 统一走这里，免得每处都写一遍 `filter(|s| !s.is_empty())`。
    pub(crate) fn non_empty(&self, key: &str) -> Option<&str> {
        self.get(key).map(str::trim).filter(|s| !s.is_empty())
    }

    /// 写/改一个键（`range:` 模板展开用）。
    pub(crate) fn set(&mut self, key: &str, value: String) {
        if let Some(slot) = self.keys.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        } else {
            self.keys.push((key.to_string(), value));
        }
    }

    /// 所有以 `prefix` 开头的键，返回**去掉前缀**后的 `(键, 值)`。
    ///
    /// 对应 frp 的 `GetMapWithoutPrefix` / `GetMapByPrefix`（`meta_xxx`、`plugin_xxx`）。
    pub(crate) fn with_prefix(&self, prefix: &str) -> Vec<(String, String)> {
        self.keys
            .iter()
            .filter_map(|(k, v)| {
                k.strip_prefix(prefix)
                    .filter(|rest| !rest.is_empty())
                    .map(|rest| (rest.to_string(), v.clone()))
            })
            .collect()
    }
}

impl Ini {
    /// 取段。
    pub fn section(&self, name: &str) -> Option<&IniSection> {
        self.sections.iter().find(|s| s.name == name)
    }

    /// 全部段（保序）。
    pub fn sections(&self) -> &[IniSection] {
        &self.sections
    }
}

/// 拆 `key = value` 或 `key : value`（以先出现的那个分隔符为准）。
///
/// 值**不做行内注释剥离** —— frp 用的是 `IgnoreInlineComment: true`。
pub(crate) fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let eq = line.find('=');
    let colon = line.find(':');
    let pos = match (eq, colon) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return None,
    };
    let (k, v) = line.split_at(pos);
    Some((k.trim(), v[1..].trim()))
}

// ---------------------------------------------------------------------------
// 内容嗅探
// ---------------------------------------------------------------------------

/// 这份文本是不是原版 frp 的 legacy INI 配置。
///
/// 判定规则与 `pkg/config/load.go: DetectLegacyINIFormat` **完全一致**：
/// 能被 INI 解析，且存在 `[common]` 段。
///
/// 注意官方是**先嗅探 INI、再考虑 TOML**（`LoadClientConfigResult` 里第一个分支
/// 就是它），所以一份"恰好有 `[common]` 段"的 TOML 也会被当成 INI —— 我们保持
/// 同样的顺序，不做"更聪明"的判断，否则两边行为会分叉。
pub fn is_legacy_ini(text: &str) -> bool {
    parse_ini(text)
        .map(|i| i.section("common").is_some())
        .unwrap_or(false)
}

/// 解析 INI（内部入口，带游标实现）。
pub fn parse_ini(text: &str) -> Option<Ini> {
    let mut sections: Vec<IniSection> = Vec::new();
    let mut cur: Option<usize> = None;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }

        if let Some(rest) = line.strip_prefix('[') {
            let name = rest.rsplit_once(']')?.0.trim().to_string();
            if name.is_empty() {
                return None;
            }
            // **段名统一小写**。
            //
            // 官方 frp 用 `go-ini` 解析，它把段名与键名都做了 `strings.ToLower`
            // （见 `ini.LoadSources` 的 `strings.ToLower(k)`）。而这里原先
            // **严格区分大小写** ⇒ `[Common]`、`[RDP]` 这类写法在官方能用、
            // 在 NFrp 会"段找不到"。
            //
            // 对安全的影响不是"报错"，而是**静默失效**：
            // 段名匹配不上时那条代理**整个不被加载**，用户以为隧道开着。
            let name = name.to_ascii_lowercase();
            cur = Some(match sections.iter().position(|s| s.name == name) {
                Some(i) => i,
                None => {
                    sections.push(IniSection {
                        name,
                        keys: Vec::new(),
                    });
                    sections.len() - 1
                }
            });
            continue;
        }

        let (key, value) = split_key_value(line)?;
        if key.is_empty() {
            return None;
        }

        // **键名统一小写**。
        //
        // 同段名那条：官方 `go-ini` 对键名也做 `strings.ToLower`。
        // 而这里原先严格区分大小写，于是 `admin_addr` / `Admin_Addr` /
        // `ADMIN_ADDR` 只有一种写法能生效。
        //
        // 特别注意**安全键**：`authentication_method`、`privilege_token`、
        //   `tls_enable` 这些键名写错大小写时，取值返回 `None` ⇒
        //   落到各自的默认值 ⇒ **安全配置静默失效**，而配置看起来"配了"。
        //   这与 TOML 路径的 `deny_unknown_fields`（拼错就报错）
        //   形成鲜明对比 —— INI 路径既大小写敏感、又不报未知键，
        //   两个特性叠加就成了"静默失效"的温床。
        //
        // 段名与键名现在都小写；`.truncate` 前的 `key` 已由
        //   `split_key_value` 做过 trim。这里再做一次 `to_ascii_lowercase`
        //   是幂等的，对已是小写的输入零影响。
        let key = key.to_ascii_lowercase();

        // 段前内容归 DEFAULT 段（ini.v1 语义），它不会被当作代理
        let idx = match cur {
            Some(i) => i,
            None => {
                let i = sections.len();
                sections.push(IniSection {
                    name: "default".to_string(),
                    keys: Vec::new(),
                });
                cur = Some(i);
                i
            }
        };
        let sec = &mut sections[idx];
        if let Some(slot) = sec.keys.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value.to_string(); // 键重复 → 取最后一个
        } else {
            sec.keys.push((key, value.to_string()));
        }
    }

    Some(Ini { sections })
}
