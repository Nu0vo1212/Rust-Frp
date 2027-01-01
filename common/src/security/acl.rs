use super::*;

/// 一条 CIDR 规则：裸 IP（`1.2.3.4`）、带前缀长度（`10.0.0.0/8`），
/// 或只写前缀长度缺省值（`::1`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    /// 解析一条规则。不带 `/` 时按"精确匹配这一个地址"处理
    /// （`bits` = 全长度），这与 iptables / nginx 的习惯一致。
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (addr_part, bits_part) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let net: IpAddr = addr_part
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("IP 白/黑名单里的地址非法：{addr_part:?}"))?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = match bits_part {
            Some(b) => {
                let v: u8 = b
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("CIDR 前缀长度非法：{b:?}"))?;
                if v > max {
                    anyhow::bail!("CIDR 前缀长度 {v} 超过 {max}（{s}）");
                }
                v
            }
            None => max,
        };
        Ok(Self { net, bits })
    }

    /// 地址是否落在网段内。**IPv4 与 IPv6 之间永远不匹配** ——
    /// 不做 v4-mapped-v6 的隐式转换，否则 `::/0` 会把整个 IPv4 空间也吃掉。
    pub fn contains(&self, ip: IpAddr) -> bool {
        // IPv4 与 IPv6 必须**分开**按各自的位宽比较。
        // 曾经把 v4 也提升到 u128 再统一右移：IPv4 的 32 位落在 u128 的低位，
        // 任何 `/0`～`/96` 的前缀右移后高位全是 0，于是"跟谁都比得中" ——
        // 白名单会静默变成"全放行"，是安全检查里最不能出的错。
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(i)) => {
                if self.bits == 0 {
                    return true;
                }
                let shift = 32 - u32::from(self.bits);
                (u32::from(net) >> shift) == (u32::from(i) >> shift)
            }
            (IpAddr::V6(net), IpAddr::V6(i)) => {
                if self.bits == 0 {
                    return true;
                }
                let shift = 128 - u32::from(self.bits);
                (u128::from(net) >> shift) == (u128::from(i) >> shift)
            }
            // 跨地址族永不匹配（也不做 v4-mapped-v6 的隐式转换）
            _ => false,
        }
    }
}

/// 一张 IP 白 / 黑名单。
///
/// 判定顺序：**deny 优先**。命中 deny 直接拒；deny 没命中时，
/// `allow` 为空表示"放行"，非空则必须命中才放行。
///
/// 加 `deny_unknown_fields`。
///
/// 这不是洁癖 —— 少了它，**一个拼写错误会让整个访问控制静默消失**：
///
/// ```toml
/// [acl]
/// denny = ["203.0.113.0/24"]     # ← 把 deny 拼错了
/// ```
///
/// 整条解析链上没有任何环节能兜住：`unsupported_server_fields` 扫描只比对
/// "官方存在、NFrp 未实现"的**正确名字**清单（`denny` 不在里面），
/// 随后 serde 又不拒绝未知字段 ⇒ `denny` 被**静默丢弃**、`deny` 保持空。
///
/// 净效果分两种情形：
///
/// * **只配黑名单**（后果最重）：`deny` 与 `allow` 都空 ⇒ `check()` 两个分支
///   都不命中 ⇒ **对所有 IP 一律放行**。管理员以为封了一段，实际是完全敞开，
///   而且零告警（`guard.rs` 里那句 `is_empty()` 判定把日志也跳过了）。
/// * **黑白名单同时配**：`deny` 失效但 `allow` 仍在 ⇒ 仍是白名单模式
///   （不会变成完全放行），但被显式排除的那段 IP 若落在 `allow` 内会**意外获得
///   放行** —— "deny 优先"这条被文档与注释反复强调的语义被静默撤销。
///
/// 同文件的 `RoleConfig` 早就这么做了 —— 机制存在，只是没铺到最需要它的地方。
///
/// 为什么这里可以直接加、而顶层的 `ServerConfig` 不能：`[acl]` 是
///   NFrp **自己**的配置段（官方 frp 没有同名的 `[acl]` 表），加严不会
///   影响"官方配置拿来直接用"的场景。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclConfig {
    /// 白名单。留空 = 不按白名单放行（但要经过 deny）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// 黑名单。优先级高于白名单。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
}

impl AclConfig {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// 编译成可复用的规则表（避免每个连接解析一次字符串）。
    pub fn compile(&self) -> anyhow::Result<CompiledAcl> {
        let mut allow = Vec::with_capacity(self.allow.len());
        for s in &self.allow {
            allow.push(Cidr::parse(s)?);
        }
        let mut deny = Vec::with_capacity(self.deny.len());
        for s in &self.deny {
            deny.push(Cidr::parse(s)?);
        }
        Ok(CompiledAcl { allow, deny })
    }
}

/// [`AclConfig`] 编译后的形态。
#[derive(Debug, Clone, Default)]
pub struct CompiledAcl {
    allow: Vec<Cidr>,
    deny: Vec<Cidr>,
}

impl CompiledAcl {
    pub fn is_empty(&self) -> bool {
        self.allow.is_empty() && self.deny.is_empty()
    }

    /// 该地址是否放行。
    pub fn permits(&self, ip: IpAddr) -> bool {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return false;
        }
        if self.allow.is_empty() {
            return true;
        }
        self.allow.iter().any(|c| c.contains(ip))
    }

    /// 放行判定 + 拒绝原因（审计日志要用）。
    pub fn check(&self, ip: IpAddr) -> Result<(), String> {
        if self.deny.iter().any(|c| c.contains(ip)) {
            return Err(format!("{ip} 命中 IP 黑名单"));
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|c| c.contains(ip)) {
            return Err(format!("{ip} 不在 IP 白名单内"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
