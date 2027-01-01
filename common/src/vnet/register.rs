use super::*;

// ---------------------------------------------------------------------------
// 注册握手
// ---------------------------------------------------------------------------

/// 客户端连上 `vnet_port` 后发的第一条消息（一行 JSON + `\n`）。
///
/// 用一行 JSON 而不是二进制：这条消息只在建链时发一次，可读性带来的调试
/// 便利远超那几个字节的开销（`tcpdump -A` 就能直接看懂是谁在连）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VnetRegister {
    /// 客户端标识（用 `client_id`，服务端据此把流和路由表对上）。
    pub client: String,
    /// 虚拟网络名。
    #[serde(default = "default_network")]
    pub network: String,
    /// 期望的地址；留空表示让服务端分配。
    #[serde(default)]
    pub address: String,
    /// 认证 token（与普通控制连接同一套）。
    #[serde(default)]
    pub token: String,
    /// 客户端发起时的时间戳，参与 token 校验。
    #[serde(default)]
    pub timestamp: i64,
}

/// 服务端对 [`VnetRegister`] 的应答。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VnetRegisterResp {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// 分配给客户端的地址。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// 虚拟网段。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subnet: String,
    /// 网关（服务端在虚拟网络里的地址）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    /// MTU。
    #[serde(default)]
    pub mtu: u32,
}

/// 注册握手里"一行 JSON"的编解码。
///
/// 放在这里而不是两端各写一遍：这条报文的字段名是**跨进程契约**，
/// 两边各自 `serde_json::to_vec` 看着一样，但只要有一边忘了加 `\n`
/// 或者改了个字段名，症状就是"连上了但立刻断开"，极难定位。
impl VnetRegister {
    /// 编码成"一行 JSON + `\\n`"。
    pub fn to_line(&self) -> anyhow::Result<Vec<u8>> {
        let mut v = serde_json::to_vec(self)?;
        v.push(b'\n');
        Ok(v)
    }

    /// 从一行里解出来。
    pub fn from_line(line: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(line)
            .map_err(|e| anyhow::anyhow!("VirtualNet 注册报文不是合法 JSON：{e}"))
    }
}

impl VnetRegisterResp {
    /// 编码成"一行 JSON + `\\n`"。
    pub fn to_line(&self) -> anyhow::Result<Vec<u8>> {
        let mut v = serde_json::to_vec(self)?;
        v.push(b'\n');
        Ok(v)
    }

    /// 从一行里解出来。
    pub fn from_line(line: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(line)
            .map_err(|e| anyhow::anyhow!("VirtualNet 应答不是合法 JSON：{e}"))
    }

    /// 注册失败时的应答。
    pub fn denied(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: msg.into(),
            address: String::new(),
            subnet: String::new(),
            gateway: String::new(),
            mtu: 0,
        }
    }
}

/// 从流里读到第一个 `\\n` 为止（不含 `\\n`），多余字节**留在 `buf` 里**。
///
/// 多余字节不能丢：它们可能已经是后续帧流的一部分（握手与数据是同一个
/// 连接上的两段，对端完全可能一口气全发过来）。
pub async fn read_json_line<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max: usize,
) -> anyhow::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    loop {
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = buf.drain(..i).collect();
            buf.drain(..1); // 吃掉 \n
            while matches!(line.last(), Some(b'\r')) {
                line.pop();
            }
            return Ok(line);
        }
        if buf.len() > max {
            anyhow::bail!("握手报文的行超过 {max} 字节，拒绝");
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("对端在握手报文发完前断开");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
