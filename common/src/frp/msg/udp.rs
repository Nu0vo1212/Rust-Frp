use super::*;

// ---------------------------------------------------------------------------
// UDP 数据包（UDP 代理专用：走**专用工作连接**，一端一个）
// ---------------------------------------------------------------------------

/// Go `net.UDPAddr` 的 JSON 形态。
///
/// Go 结构体没有 json tag，所以字段名就是 `IP` / `Port` / `Zone`，
/// 且**不带 omitempty**，正常序列化时三个字段都会出现。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpAddr {
    #[serde(rename = "IP", default)]
    pub ip: String,
    #[serde(rename = "Port", default)]
    pub port: u16,
    #[serde(rename = "Zone", default)]
    pub zone: String,
}

impl UdpAddr {
    pub fn from_socket(addr: &std::net::SocketAddr) -> Self {
        match addr {
            std::net::SocketAddr::V4(v4) => Self {
                ip: v4.ip().to_string(),
                port: v4.port(),
                zone: String::new(),
            },
            std::net::SocketAddr::V6(v6) => Self {
                ip: v6.ip().to_string(),
                port: v6.port(),
                zone: v6.scope_id().to_string(),
            },
        }
    }

    pub fn to_socket(&self) -> Option<std::net::SocketAddr> {
        let ip: std::net::IpAddr = self.ip.parse().ok()?;
        Some(std::net::SocketAddr::new(ip, self.port))
    }

    /// 用作会话 map 的 key（与 frp 的 `UDPAddr.String()` 语义一致）。
    ///
    /// **必须消掉 IPv6 的歧义**。
    ///
    /// 原先直接 `format!("{}:{}", self.ip, self.port)`，而 IPv6 地址**自身
    /// 就含冒号** ⇒ 表示不唯一：
    ///
    /// | 地址 | 拼接结果 | 另一组能拼出同一个串的地址 |
    /// |---|---|---|
    /// | `::1` + 8080 | `::1:8080` | `::1:8080`？也可读成 `::1:80` 带端口 `80`… |
    /// | `2001:db8::1` + 443 | `2001:db8::1:443` | `2001:db8::1:443` + 0 等 |
    ///
    /// 两个后果：
    /// * **会话串访客**：两个不同的 (ip, port) 得到同一个 key ⇒
    ///   后者的 UDP 响应被写回前者（`udp_proxy` 按 key 分发）；
    /// * **会话爆炸**：同一个对端因表示差异产生多个 key，
    ///   每个都建独立 socket，`max_conns` 计数被绕过。
    ///
    /// 修法：**IPv6 一律加方括号**（RFC 3986 的写法），并带上 zone ——
    /// 这样 `[::1]:8080` 只有唯一一种解读。IPv4 保持原样
    /// （`1.2.3.4:80` 本就无歧义，且**不改它**才能与既有 map 语义、
    /// 以及官方 frp 的 v4 行为完全一致）。
    pub fn key(&self) -> String {
        // 判据用"解析出来的地址是不是 v6"，而不是"串里有没有冒号" ——
        // 后者对畸形输入会误判。
        let is_v6 = self
            .ip
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_ipv6());
        if is_v6 {
            if self.zone.is_empty() {
                format!("[{}]:{}", self.ip, self.port)
            } else {
                format!("[{}%{}]:{}", self.ip, self.zone, self.port)
            }
        } else {
            format!("{}:{}", self.ip, self.port)
        }
    }
}

impl std::fmt::Display for UdpAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.zone.is_empty() {
            write!(f, "{}:{}", self.ip, self.port)
        } else {
            write!(f, "{}%{}:{}", self.ip, self.zone, self.port)
        }
    }
}

/// frp `msg.UDPPacket`：`Content []byte` + 两个地址。
///
/// Go 侧 `[]byte` 在 JSON 里是 **base64**，这里用自定义 serde 复刻。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPacket {
    /// 负载（JSON 里是 base64 字符串）。
    #[serde(
        rename = "c",
        default,
        with = "b64_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub content: Option<Vec<u8>>,
    /// 本地地址（frp 服务端发往客户端时为 None）。
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<UdpAddr>,
    /// 访客地址：服务端 → 客户端方向用于标识"这条报文属于哪个访客"，
    /// 客户端 → 服务端方向用于告诉服务端把响应写回谁。
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<UdpAddr>,
}

impl UdpPacket {
    pub fn new(payload: &[u8], remote: &std::net::SocketAddr) -> Self {
        Self {
            content: Some(payload.to_vec()),
            local_addr: None,
            remote_addr: Some(UdpAddr::from_socket(remote)),
        }
    }

    pub fn payload(&self) -> &[u8] {
        self.content.as_deref().unwrap_or(&[])
    }
}

// ---------------------------------------------------------------------------
// UDP 报文的二进制编码（v2 协商 codec = binary）
// ---------------------------------------------------------------------------
//
// 帧负载 = `type(2, 固定 19)` + body，body 布局：
//
// ```text
// flags(1)   bit0=带本地地址 bit1=带远端地址（远端必须带）
// [local addr]
// remote addr
// payload 长度(2, 大端)
// payload
//
// addr = family(1: 4 或 6) + ip(4/16) + port(2, 大端) + zoneLen(1) + zone
// ```
//
// 相比 JSON 版省掉了 base64 与 JSON 开销，是官方 frp 当前版本的默认选择。

pub(crate) const UDP_BINARY_FLAG_LOCAL: u8 = 1 << 0;
pub(crate) const UDP_BINARY_FLAG_REMOTE: u8 = 1 << 1;
/// 单个 UDP 载荷上限（Go `MaxUDPPayloadSize`）。
pub const MAX_UDP_PAYLOAD_SIZE: usize = 65507;

/// 编码二进制 UDP 报文体（不含 type 前缀）。
pub fn encode_udp_binary(pkt: &UdpPacket) -> Result<Vec<u8>, crate::error::Error> {
    use crate::error::Error;
    let remote = pkt
        .remote_addr
        .as_ref()
        .ok_or_else(|| Error::Protocol("UDP 报文缺少远端地址".into()))?;
    if pkt.payload().len() > MAX_UDP_PAYLOAD_SIZE {
        return Err(Error::Protocol(format!(
            "UDP 载荷 {} 字节超过上限 {}",
            pkt.payload().len(),
            MAX_UDP_PAYLOAD_SIZE
        )));
    }

    let mut flags = UDP_BINARY_FLAG_REMOTE;
    if pkt.local_addr.is_some() {
        flags |= UDP_BINARY_FLAG_LOCAL;
    }

    let mut body = Vec::with_capacity(8 + pkt.payload().len());
    body.push(flags);
    if let Some(local) = &pkt.local_addr {
        put_udp_addr(&mut body, local)?;
    }
    put_udp_addr(&mut body, remote)?;
    body.extend_from_slice(&(pkt.payload().len() as u16).to_be_bytes());
    body.extend_from_slice(pkt.payload());
    Ok(body)
}

/// 解码二进制 UDP 报文体（不含 type 前缀）。
pub fn decode_udp_binary(body: &[u8]) -> Result<UdpPacket, crate::error::Error> {
    use crate::error::Error;
    if body.len() < 3 {
        return Err(Error::Protocol(format!("UDP 报文体过短：{}", body.len())));
    }
    let flags = body[0];
    if flags & !(UDP_BINARY_FLAG_LOCAL | UDP_BINARY_FLAG_REMOTE) != 0 {
        return Err(Error::Protocol(format!(
            "UDP 保留标志位被置位：0x{flags:02x}"
        )));
    }
    if flags & UDP_BINARY_FLAG_REMOTE == 0 {
        return Err(Error::Protocol("UDP 报文缺少远端地址".into()));
    }

    let mut i = 1;
    let mut pkt = UdpPacket::default();
    if flags & UDP_BINARY_FLAG_LOCAL != 0 {
        pkt.local_addr = Some(take_udp_addr(body, &mut i)?);
    }
    pkt.remote_addr = Some(take_udp_addr(body, &mut i)?);
    if body.len() - i < 2 {
        return Err(Error::Protocol("UDP 载荷长度被截断".into()));
    }
    let len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if len > MAX_UDP_PAYLOAD_SIZE {
        return Err(Error::Protocol(format!("UDP 载荷长度非法：{len}")));
    }
    if body.len() - i != len {
        return Err(Error::Protocol(format!(
            "UDP 载荷长度不符：声明 {len}，实际 {}",
            body.len() - i
        )));
    }
    pkt.content = Some(body[i..].to_vec());
    Ok(pkt)
}

pub(crate) fn put_udp_addr(out: &mut Vec<u8>, addr: &UdpAddr) -> Result<(), crate::error::Error> {
    use crate::error::Error;
    let ip: std::net::IpAddr = addr
        .ip
        .parse()
        .map_err(|_| Error::Protocol(format!("非法 IP：{}", addr.ip)))?;
    match ip {
        std::net::IpAddr::V4(v4) => {
            if !addr.zone.is_empty() {
                return Err(Error::Protocol("IPv4 不允许带 zone".into()));
            }
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            if addr.zone.len() > 255 {
                return Err(Error::Protocol("IPv6 zone 过长".into()));
            }
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port.to_be_bytes());
    out.push(addr.zone.len() as u8);
    out.extend_from_slice(addr.zone.as_bytes());
    Ok(())
}

pub(crate) fn take_udp_addr(body: &[u8], i: &mut usize) -> Result<UdpAddr, crate::error::Error> {
    use crate::error::Error;
    if *i >= body.len() {
        return Err(Error::Protocol("地址族被截断".into()));
    }
    let family = body[*i];
    *i += 1;
    let ip_len = match family {
        4 => 4usize,
        6 => 16usize,
        other => return Err(Error::Protocol(format!("未知地址族：{other}"))),
    };
    if body.len() - *i < ip_len + 3 {
        return Err(Error::Protocol("地址被截断".into()));
    }
    let ip_bytes = &body[*i..*i + ip_len];
    *i += ip_len;
    let port = u16::from_be_bytes([body[*i], body[*i + 1]]);
    *i += 2;
    let zone_len = body[*i] as usize;
    *i += 1;
    if body.len() - *i < zone_len {
        return Err(Error::Protocol("zone 被截断".into()));
    }
    let zone = String::from_utf8_lossy(&body[*i..*i + zone_len]).to_string();
    *i += zone_len;
    let ip = if family == 4 {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            ip_bytes[0],
            ip_bytes[1],
            ip_bytes[2],
            ip_bytes[3],
        ))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(ip_bytes);
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
    };
    Ok(UdpAddr {
        ip: ip.to_string(),
        port,
        zone,
    })
}

/// Go `[]byte` JSON base64（标准字母表 + 填充）。
pub(crate) mod b64_opt {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => s.serialize_str(&STANDARD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        match Option::<String>::deserialize(d)? {
            Some(text) => STANDARD
                .decode(text.as_bytes())
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}
