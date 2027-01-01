use super::*;

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

/// 服务端 OIDC 配置（对应 frp 的 `auth.oidc`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerOidcConfig {
    /// 签发方，用来拉 discovery 文档 / JWKS，并比对 token 里的 `iss`。
    pub issuer: String,
    /// 期望的 audience（通常是 client ID）。留空则跳过 `aud` 校验
    /// （官方 `SkipClientIDCheck` —— 有些 IdP 签的 token 里根本没有 `aud`）。
    pub audience: String,
    /// 跳过有效期检查（只建议在 IdP 时钟严重漂移时临时开）。
    #[serde(rename = "skipExpiryCheck")]
    pub skip_expiry_check: bool,
    /// 跳过签发方检查。
    #[serde(rename = "skipIssuerCheck")]
    pub skip_issuer_check: bool,
    /// 追加的信任 CA（PEM 文件路径）。
    #[serde(rename = "trustedCaFile")]
    pub trusted_ca_file: String,
    /// 跳过 TLS 证书校验（自签 IdP 的常见情况）。
    #[serde(rename = "insecureSkipVerify")]
    pub insecure_skip_verify: bool,
    /// 拉 JWKS 时走的代理。
    #[serde(rename = "proxyURL")]
    pub proxy_url: String,
    /// 允许 `jwks_uri` 使用明文 http。
    ///
    /// 默认 **false**：discovery 文档里的 `jwks_uri` 必须是 `https://`。
    ///
    /// 为什么默认拒明文：JWKS 是**公钥**，走明文被中间人替换就等于
    /// **认证被完全绕过**。开发时对接本地 IdP 可临时置 true。
    #[serde(rename = "allowInsecureIssuer")]
    pub allow_insecure_issuer: bool,
}

/// 客户端 OIDC 配置（对应 frp 的 `auth.oidc`）。
///
/// 手工实现 `Debug`（见下方），`client_secret` 不进日志。
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientOidcConfig {
    /// 官方 frp 的 JSON tag 就是 `clientID`（不是 `clientId`），
    /// 照抄平台的配置时差一个字母都会变成"字段未知"。
    #[serde(rename = "clientID")]
    pub client_id: String,
    #[serde(rename = "clientSecret")]
    pub client_secret: String,
    pub audience: String,
    pub scope: String,
    #[serde(rename = "tokenEndpointURL")]
    pub token_endpoint_url: String,
    /// 追加的 token endpoint 参数（会一并放进 form）。
    #[serde(rename = "additionalEndpointParams")]
    pub additional_endpoint_params: std::collections::HashMap<String, String>,
    #[serde(rename = "trustedCaFile")]
    pub trusted_ca_file: String,
    #[serde(rename = "insecureSkipVerify")]
    pub insecure_skip_verify: bool,
    #[serde(rename = "proxyURL")]
    pub proxy_url: String,
}

impl std::fmt::Debug for ClientOidcConfig {
    /// `client_secret` 永不进日志。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secret = if self.client_secret.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.client_secret.chars().count())
        };
        f.debug_struct("ClientOidcConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &secret)
            .field("audience", &self.audience)
            .field("scope", &self.scope)
            .field("token_endpoint_url", &self.token_endpoint_url)
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field("proxy_url", &self.proxy_url)
            .finish()
    }
}

impl ClientOidcConfig {
    /// 把必填项缺了的情况挡在启动阶段，并给出人话指引。
    pub fn validate(&self) -> Result<()> {
        if self.client_id.trim().is_empty() {
            bail!("OIDC 认证需要 auth.oidc.clientID");
        }
        if self.token_endpoint_url.trim().is_empty() {
            bail!(
                "OIDC 认证需要 auth.oidc.tokenEndpointURL（IdP 的 token 端点，\
                 比如 https://idp.example.com/realms/x/protocol/openid-connect/token）"
            );
        }
        Ok(())
    }

    pub(crate) fn options(&self) -> httpc::Options {
        httpc::Options {
            insecure_skip_verify: self.insecure_skip_verify,
            trusted_ca_file: self.trusted_ca_file.clone(),
            proxy_url: self.proxy_url.clone(),
            timeout_secs: 20,
        }
    }
}
