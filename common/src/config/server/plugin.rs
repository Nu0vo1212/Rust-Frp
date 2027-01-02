use super::*;

// ---------------------------------------------------------------------------
// 服务端配置
// ---------------------------------------------------------------------------

/// 官方 frps 的 `[[httpPlugins]]` 一项。
///
/// 语义与官方 `pkg/plugin/server/http.go` 对齐：每个受支持的 op 都会向
/// `addr + path?version=0.1.0&op=...` 发一个 JSON POST，插件可以拒绝
/// （`reject`）或改写（`unchange = false`）请求内容。
#[derive(Clone, Serialize, Deserialize)]
pub struct HttpPluginConfig {
    /// 插件名，只用于日志与排障。
    #[serde(default)]
    pub name: String,
    /// 插件地址，如 `127.0.0.1:9000`；没写 scheme 时按 `http://` 处理。
    #[serde(default)]
    pub addr: String,
    /// URL 路径，如 `/handler`。
    #[serde(default)]
    pub path: String,
    /// 该插件要接收的 op 列表；空表示一个都不接（与官方一致）。
    #[serde(default)]
    pub ops: Vec<String>,
    /// 是否校验插件 HTTPS 证书。
    ///
    /// 审计 44：官方字段是 `tlsVerify`，官方默认 false = 跳过校验。
    /// 这里把默认改成 **true**（校验）—— 默认跳过校验会让配了 https 插件的
    /// 部署对中间人完全敞开（插件请求里带着登录 / 代理信息）。
    /// 需要旧行为的部署显式写 `tlsVerify = false`。
    #[serde(
        default = "default_plugin_tls_verify",
        rename = "tlsVerify",
        alias = "tls_verify"
    )]
    pub tls_verify: bool,
}

/// `httpPlugins` 未写 `tlsVerify` 时的默认值：校验（见审计 44）。
fn default_plugin_tls_verify() -> bool {
    true
}

impl Default for HttpPluginConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            addr: String::new(),
            path: String::new(),
            ops: Vec::new(),
            // 与 serde 默认保持一致：不写 `tlsVerify` 时校验证书。
            tls_verify: default_plugin_tls_verify(),
        }
    }
}

impl std::fmt::Debug for HttpPluginConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPluginConfig")
            .field("name", &self.name)
            .field("addr", &self.addr)
            .field("path", &self.path)
            .field("ops", &self.ops)
            .field("tls_verify", &self.tls_verify)
            .finish()
    }
}

/// 官方 frps 的 `[sshTunnelGateway]`。
///
/// `bind_port > 0` 才启用；其余字段与官方同名。
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct SshTunnelGatewayConfig {
    #[serde(default, rename = "bindPort", alias = "bind_port")]
    pub bind_port: u16,
    #[serde(default, rename = "privateKeyFile", alias = "private_key_file")]
    pub private_key_file: String,
    #[serde(
        default,
        rename = "autoGenPrivateKeyPath",
        alias = "auto_gen_private_key_path"
    )]
    pub auto_gen_private_key_path: String,
    #[serde(default, rename = "authorizedKeysFile", alias = "authorized_keys_file")]
    pub authorized_keys_file: String,
}

impl std::fmt::Debug for SshTunnelGatewayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshTunnelGatewayConfig")
            .field("bind_port", &self.bind_port)
            .field("private_key_file", &self.private_key_file)
            .field("auto_gen_private_key_path", &self.auto_gen_private_key_path)
            .field("authorized_keys_file", &self.authorized_keys_file)
            .finish()
    }
}

impl SshTunnelGatewayConfig {
    pub fn enabled(&self) -> bool {
        self.bind_port > 0
    }
}
