use super::*;

// ---------------------------------------------------------------------------
// range: 模板
// ---------------------------------------------------------------------------

/// 解析端口区间串：`6000`、`6000-6005`、`6000-6005,7000`。
///
/// 迁移自 `pkg/util/util.ParseRangeNumbers`，行为逐条对齐：
/// 以 `,` 分段、每段再以 `-` 切 1 或 2 个数、区间为闭区间、`max < min` 视为非法。
pub fn parse_range_numbers(range_str: &str) -> Result<Vec<i64>> {
    let mut numbers = Vec::new();
    for num_range in range_str.trim().split(',') {
        let parts: Vec<&str> = num_range.split('-').collect();
        match parts.len() {
            1 => {
                let n: i64 = parts[0]
                    .trim()
                    .parse()
                    .map_err(|_| Error::Protocol(format!("端口区间非法：{num_range:?}")))?;
                numbers.push(n);
            }
            2 => {
                let min: i64 = parts[0]
                    .trim()
                    .parse()
                    .map_err(|_| Error::Protocol(format!("端口区间非法：{num_range:?}")))?;
                let max: i64 = parts[1]
                    .trim()
                    .parse()
                    .map_err(|_| Error::Protocol(format!("端口区间非法：{num_range:?}")))?;
                if max < min {
                    return Err(Error::Protocol(format!(
                        "端口区间非法（上界小于下界）：{num_range:?}"
                    )));
                }
                numbers.extend(min..=max);
            }
            _ => {
                return Err(Error::Protocol(format!("端口区间非法：{num_range:?}")));
            }
        }
    }
    Ok(numbers)
}

/// 展开 `[range:名字]` 模板段。
///
/// 迁移自 `legacy.renderRangeProxyTemplates`：把 `local_port` / `remote_port`
/// 的区间**按位配对**，生成 `名字_0`、`名字_1`… 这些新段（追加在文件末尾，
/// 与官方的 `f.NewSection` 一致），原 `range:` 段本身不参与后续遍历。
pub(crate) fn expand_range_sections(ini: &Ini) -> Result<Vec<IniSection>> {
    let mut out: Vec<IniSection> = ini.sections().to_vec();

    for sec in ini
        .sections()
        .iter()
        .filter(|s| s.name.starts_with("range:"))
    {
        let local_raw = sec.non_empty("local_port").unwrap_or("");
        let remote_raw = sec.non_empty("remote_port").unwrap_or("");
        if local_raw.is_empty() || remote_raw.is_empty() {
            return Err(Error::Protocol(format!(
                "[{}] 的 local_port 或 remote_port 为空，range 模板必须两个都给",
                sec.name
            )));
        }

        let locals = parse_range_numbers(local_raw)?;
        let remotes = parse_range_numbers(remote_raw)?;
        if locals.len() != remotes.len() {
            return Err(Error::Protocol(format!(
                "[{}] 的 local_port 与 remote_port 数量不一致（{} vs {}）",
                sec.name,
                locals.len(),
                remotes.len()
            )));
        }
        if locals.is_empty() {
            return Err(Error::Protocol(format!(
                "[{}] 的 local_port / remote_port 为空区间",
                sec.name
            )));
        }

        let prefix = sec.name.trim_start_matches("range:").trim().to_string();
        for i in 0..locals.len() {
            let mut t = sec.clone();
            t.name = format!("{prefix}_{i}");
            t.set("local_port", locals[i].to_string());
            t.set("remote_port", remotes[i].to_string());
            out.push(t);
        }
    }

    Ok(out)
}
