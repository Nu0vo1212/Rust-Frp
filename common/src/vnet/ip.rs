use super::*;

// ---------------------------------------------------------------------------
// IP 包解析（只读头，不改包）
// ---------------------------------------------------------------------------

/// 从 IP 报文里读出来的最小信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpHeader {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// 协议号（1 = ICMP、6 = TCP、17 = UDP）。
    pub protocol: u8,
    /// 头部长度（含选项），字节。
    pub header_len: usize,
}

/// 解析 IPv4 头。非 IPv4（版本号不是 4）返回 `None` —— IPv6 目前不转发，
/// 丢掉比误解析强（IPv6 头结构完全不同，按 IPv4 解会得到垃圾地址）。
pub fn parse_ipv4(pkt: &[u8]) -> Option<IpHeader> {
    if pkt.len() < 20 {
        return None;
    }
    if pkt[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(pkt[0] & 0x0f) * 4;
    if header_len < 20 || pkt.len() < header_len {
        return None;
    }
    Some(IpHeader {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        protocol: pkt[9],
        header_len,
    })
}

/// 判断是不是 ICMP Echo Request（ping）。服务端用它决定"要不要替客户端回 ping"。
pub fn is_icmp_echo_request(pkt: &[u8]) -> bool {
    match parse_ipv4(pkt) {
        Some(h) => h.protocol == 1 && pkt.len() > h.header_len && pkt[h.header_len] == 8,
        None => false,
    }
}

/// 把一个 ICMP Echo Request 变成对应的 Echo Reply（源/目的对调、类型 8→0）。
///
/// # 为什么要服务端自己回
///
/// 虚拟网络里的"网关"就是服务端自己 —— 它不是一个真网卡，内核不会替它应答。
/// 不实现这一步，用户进来第一件事 `ping 网关` 就超时，接着会怀疑整条隧道没通，
/// 而实际上隧道一切正常。这不是可有可无的装饰，是**可诊断性**。
///
/// 只处理 ICMP，TCP/UDP 到网关的包直接丢弃（服务端不提供别的服务）——
/// 悄悄回一个 RST 反而会让人以为"有主机但端口关着"。
///
/// 返回 `None` 表示这个包不该由网关应答（不是 IPv4 / 不是 echo / 太短）。
pub fn icmp_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    let h = parse_ipv4(pkt)?;
    if h.protocol != 1 || h.header_len != 20 {
        // 带 IP 选项的 ICMP 极少见，直接不应答，省得把选项抄错
        return None;
    }
    if pkt.len() < h.header_len + 8 || pkt[h.header_len] != 8 {
        return None;
    }

    let mut out = pkt.to_vec();
    // ① IP 头：源/目的互换
    out[12..16].copy_from_slice(&h.dst.octets());
    out[16..20].copy_from_slice(&h.src.octets());
    // ② IP 头校验和
    out[10] = 0;
    out[11] = 0;
    let ip_sum = checksum(&out[..h.header_len]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    // ③ ICMP：类型 8 → 0
    out[h.header_len] = 0;
    // ④ ICMP 校验和（覆盖 ICMP 报文，不含 IP 头）
    let icmp_off = h.header_len;
    out[icmp_off + 2] = 0;
    out[icmp_off + 3] = 0;
    let icmp_sum = checksum(&out[icmp_off..]);
    out[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_sum.to_be_bytes());

    Some(out)
}

/// 标准的 16 位反码求和校验和（RFC 1071）。
///
/// 奇数长度时末尾补一个 0 字节参与计算 —— 少这一步，所有奇数长载荷
/// （ICMP 头 8 字节 + 任意 payload 就经常是奇数）的校验和都会错，
/// 而 ping 只会静静地不回包，非常难查。
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = remainder {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
