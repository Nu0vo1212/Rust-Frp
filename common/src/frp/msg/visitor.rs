use super::*;

// ---------------------------------------------------------------------------
// visitor 连接（stcp / xtcp / sudp 的接入方）
// ---------------------------------------------------------------------------
//
// visitor 与 provider 是**两个不同的 frpc 进程**：
// * provider 注册一条 `stcp` 代理，服务端为它建一个"内部 listener"；
// * visitor 在本地 `bindAddr:bindPort` 监听，每来一个连接就新开一条工作连接，
//   先发 `NewVisitorConn` 表明身份，收到 `NewVisitorConnResp` 成功后
//   **这条连接本身就是裸字节数据通道**（不再有 frp 帧）。

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewVisitorConn {
    /// visitor 自己的控制会话 run_id（服务端据此找到对应控制连接做校验）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    /// 目标代理名（provider 注册时用的 `proxy_name`）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// `hex(md5(secret_key + timestamp))`，与 token 鉴权算法相同。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sign_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_encryption: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_compression: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewVisitorConnResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}
