use super::*;

// ---------------------------------------------------------------------------
// 网段与地址池
// ---------------------------------------------------------------------------

/// 一个 IPv4 网段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    net: u32,
    prefix: u8,
}

impl Subnet {
    /// 解析 `100.64.0.0/24`；不写 `/` 时按 `/24` 处理（够用且符合直觉）。
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (addr_part, prefix_part) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: Ipv4Addr = addr_part
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("虚拟网段地址非法：{addr_part:?}"))?;
        let prefix: u8 = match prefix_part {
            Some(p) => p
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("虚拟网段前缀长度非法：{p:?}"))?,
            None => 24,
        };
        if prefix > 32 {
            anyhow::bail!("虚拟网段前缀长度 {prefix} 超过 32");
        }
        let raw = u32::from(addr);
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - u32::from(prefix))
        };
        Ok(Self {
            net: raw & mask,
            prefix,
        })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// 网段里可用的地址总数（含网络号与广播地址）。
    pub fn size(&self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        };
        (u32::from(ip) & mask) == self.net
    }

    /// 第 `i` 个地址（从网络号开始数）。
    pub fn nth(&self, i: u64) -> Option<Ipv4Addr> {
        if i >= self.size() {
            return None;
        }
        Some(Ipv4Addr::from((self.net as u64 + i) as u32))
    }

    /// 网络号。
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net)
    }

    /// 广播地址。
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net.wrapping_add((self.size() - 1) as u32))
    }
}

impl std::fmt::Display for Subnet {
    /// 回写成 `100.64.0.0/24`。用于日志与面板 —— 报错时能把网段原样打出来，
    /// 比让用户自己去 `ip a` 里找要省事得多。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}

/// 地址池：给每个客户端分配一个虚拟 IP，断线归还。
///
/// 分配策略：**从高往低**发（`.254`、`.253`…），把低段留给用户手写静态地址
/// 或者网关，避免冲突。
#[derive(Debug, Clone)]
pub struct IpPool {
    subnet: Subnet,
    /// 已分配：owner（客户端 id）→ 地址
    leased: HashMap<String, Ipv4Addr>,
    /// 已被占用的地址集合（含静态登记的）
    taken: std::collections::HashSet<Ipv4Addr>,
    next: u64,
}

impl IpPool {
    pub fn new(subnet: Subnet) -> Self {
        // 保留网络号与广播地址
        Self {
            subnet,
            leased: HashMap::new(),
            taken: std::collections::HashSet::new(),
            next: subnet.size().saturating_sub(2),
        }
    }

    pub fn subnet(&self) -> Subnet {
        self.subnet
    }

    /// 为 `owner` 分配一个地址。已经有分配时直接返回原来那个（幂等）。
    pub fn acquire(&mut self, owner: &str) -> Option<Ipv4Addr> {
        if let Some(ip) = self.leased.get(owner) {
            return Some(*ip);
        }
        // 从高往低扫一圈，找不到就放弃（网段满了）。
        // 索引 0 是网络号、size-1 是广播地址，都不能发出去。
        let hi = self.subnet.size().saturating_sub(2);
        let mut i = self.next.min(hi);
        loop {
            if i == 0 {
                break;
            }
            if let Some(ip) = self.subnet.nth(i) {
                if !self.taken.contains(&ip) {
                    self.leased.insert(owner.to_string(), ip);
                    self.taken.insert(ip);
                    self.next = i - 1;
                    return Some(ip);
                }
            }
            if i == 1 {
                break;
            }
            i -= 1;
        }
        None
    }

    /// 显式占用一个地址（用户手写 / 需要固定 IP 时）。
    pub fn claim(&mut self, owner: &str, ip: Ipv4Addr) -> bool {
        if self.taken.contains(&ip) {
            return false;
        }
        if let Some(old) = self.leased.insert(owner.to_string(), ip) {
            self.taken.remove(&old);
        }
        self.taken.insert(ip);
        true
    }

    /// 归还。
    pub fn release(&mut self, owner: &str) {
        if let Some(ip) = self.leased.remove(owner) {
            self.taken.remove(&ip);
            // 把"下一个分配位置"抬回刚归还的这个地址：否则归还的地址再也
            // 发不出去（分配游标只会往下走），客户端重连后 IP 也会莫名变化，
            // 而用户往往是拿 IP 写死访问规则的。
            let idx = u64::from(u32::from(ip).wrapping_sub(self.subnet.net));
            let hi = self.subnet.size().saturating_sub(2);
            if idx > self.next && idx <= hi {
                self.next = idx;
            }
        }
    }

    pub fn get(&self, owner: &str) -> Option<Ipv4Addr> {
        self.leased.get(owner).copied()
    }

    pub fn leased_count(&self) -> usize {
        self.leased.len()
    }
}

// ---------------------------------------------------------------------------
// 虚拟交换机（服务端路由表）
// ---------------------------------------------------------------------------

/// 服务端的三层转发表：目的 IP → 客户端。
///
/// 做成独立的类型而不是塞在 `HashMap` 里，是为了让"注册/注销"有明确的
/// 顺序语义：注销时**按客户端**整体清理，避免客户端掉线后残留一批
/// 指向死连接的路由（那会让包被黑洞吃掉，比直接丢更难查）。
#[derive(Debug, Default)]
pub struct Switch {
    /// network → (ip → client_id)，不同虚拟网络互不可见
    nets: HashMap<String, HashMap<Ipv4Addr, String>>,
}

impl Switch {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条路由。返回被顶掉的原 owner（如果有）——
    /// 说明两个客户端抢同一个 IP，调用方应当警告。
    pub fn register(&mut self, network: &str, ip: Ipv4Addr, client: &str) -> Option<String> {
        self.nets
            .entry(network.to_string())
            .or_default()
            .insert(ip, client.to_string())
    }

    /// 注销某个客户端的全部路由。
    pub fn unregister(&mut self, network: &str, client: &str) {
        if let Some(m) = self.nets.get_mut(network) {
            m.retain(|_, v| v != client);
        }
    }

    /// 查目的地址归谁。
    pub fn lookup(&self, network: &str, dst: Ipv4Addr) -> Option<&str> {
        self.nets.get(network)?.get(&dst).map(|s| s.as_str())
    }

    pub fn len(&self, network: &str) -> usize {
        self.nets.get(network).map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.nets.values().all(|m| m.is_empty())
    }

    /// 某个客户端登记的地址（面板展示用）。
    pub fn ips_of(&self, network: &str, client: &str) -> Vec<Ipv4Addr> {
        let mut v: Vec<Ipv4Addr> = self
            .nets
            .get(network)
            .map(|m| {
                m.iter()
                    .filter(|(_, o)| o.as_str() == client)
                    .map(|(ip, _)| *ip)
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
}
