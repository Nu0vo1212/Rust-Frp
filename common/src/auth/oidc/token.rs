use super::*;

// ---------------------------------------------------------------------------
// 客户端：取 token
// ---------------------------------------------------------------------------

/// 换来的 token 与它的过期时刻。
#[derive(Debug, Clone)]
pub(crate) struct CachedToken {
    pub(crate) access_token: String,
    /// `None` 表示 IdP 没给 `expires_in` —— 那就**每次都重新取**，
    /// 否则会把一个可能已经过期的 token 一直用下去（官方同样处理）。
    pub(crate) expires_at: Option<SystemTime>,
}

/// OIDC token 获取器（客户端侧）。
///
/// 进程内共享一个实例：token 的缓存必须跨连接复用，否则每次重连都打一次 IdP。
pub struct TokenSource {
    cfg: ClientOidcConfig,
    cached: tokio::sync::Mutex<Option<CachedToken>>,
}

impl TokenSource {
    pub fn new(cfg: ClientOidcConfig) -> Result<Arc<Self>> {
        cfg.validate()?;
        Ok(Arc::new(Self {
            cfg,
            cached: tokio::sync::Mutex::new(None),
        }))
    }

    /// 取一个可用的 access token（必要时去 IdP 换一个新的）。
    pub async fn token(&self) -> Result<String> {
        let mut guard = self.cached.lock().await;
        if let Some(t) = guard.as_ref() {
            let fresh = match t.expires_at {
                // 提前 30 秒换，避免"刚发出去就过期"
                Some(at) => SystemTime::now() + Duration::from_secs(30) < at,
                None => false,
            };
            if fresh {
                return Ok(t.access_token.clone());
            }
        }
        let new = self.fetch().await?;
        let token = new.access_token.clone();
        *guard = Some(new);
        Ok(token)
    }

    pub(crate) async fn fetch(&self) -> Result<CachedToken> {
        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "client_credentials"),
            ("client_id", self.cfg.client_id.as_str()),
        ];
        if !self.cfg.client_secret.is_empty() {
            form.push(("client_secret", self.cfg.client_secret.as_str()));
        }
        if !self.cfg.scope.is_empty() {
            form.push(("scope", self.cfg.scope.as_str()));
        }
        if !self.cfg.audience.is_empty() {
            form.push(("audience", self.cfg.audience.as_str()));
        }
        let extra: Vec<(String, String)> = self
            .cfg
            .additional_endpoint_params
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (k, v) in &extra {
            form.push((k.as_str(), v.as_str()));
        }

        let resp = httpc::post_form(
            &self.cfg.token_endpoint_url,
            &form,
            &[],
            &self.cfg.options(),
        )
        .await
        .context("向 OIDC token 端点请求 token 失败")?;
        let body = resp.ensure_success()?;
        let v = body.json().context("token 端点返回的不是 JSON")?;
        let access_token = v
            .get("access_token")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("token 响应里没有 access_token 字段"))?
            .to_string();
        let expires_at = v
            .get("expires_in")
            .and_then(|x| x.as_i64())
            .map(|secs| SystemTime::now() + Duration::from_secs(secs.max(1) as u64));
        Ok(CachedToken {
            access_token,
            expires_at,
        })
    }
}
