use super::*;

// ---------------------------------------------------------------------------
// 服务端：验签
// ---------------------------------------------------------------------------

/// JWKS 里的一把公钥。
#[derive(Debug, Clone, serde::Deserialize)]
pub(crate) struct Jwk {
    #[serde(default)]
    pub(crate) kty: String,
    #[serde(default)]
    pub(crate) kid: String,
    #[serde(default)]
    pub(crate) alg: String,
    /// RSA 模数（base64url）。
    #[serde(default)]
    pub(crate) n: String,
    /// RSA 指数（base64url）。
    #[serde(default)]
    pub(crate) e: String,
    /// EC 曲线名。
    #[serde(default)]
    pub(crate) crv: String,
    #[serde(default)]
    pub(crate) x: String,
    #[serde(default)]
    pub(crate) y: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
pub(crate) struct JwkSet {
    #[serde(default)]
    pub(crate) keys: Vec<Jwk>,
}

/// 验签用的公钥集合，附带一份"什么时候拉的"，便于按需刷新。
pub(crate) struct Jwks {
    pub(crate) set: JwkSet,
    pub(crate) fetched_at: SystemTime,
}

/// OIDC 服务端校验器。
///
/// 持有一份缓存下来的 JWKS：**验签本身是纯 CPU 操作**，所以
/// [`OidcVerifier::verify_token`] 是同步的，不需要在每个心跳里 await 网络。
/// 密钥的获取与刷新由 [`OidcVerifier::refresh`] 负责（启动时先拉一次，
/// 之后遇到不认识的 `kid` 再拉）。
pub struct OidcVerifier {
    pub(crate) cfg: ServerOidcConfig,
    /// JWKS 地址；先从 issuer 拉 discovery 文档得到，拉不到就按 OIDC 惯例
    /// 拼 `<issuer>/.well-known/jwks.json`。
    pub(crate) jwks_uri: RwLock<Option<String>>,
    pub(crate) jwks: RwLock<Option<Arc<Jwks>>>,
    /// 登录成功过的 **subject → run_id** 绑定表。
    ///
    /// 原来这里是一个**只增不减的全局 `HashSet<String>`**（对应官方的
    /// `subjectsFromLogin`），于是 `verify_post_login` 只检查
    /// "这个 sub 曾经**在某个连接上**登录成功过"，完全不看当前的 run_id。
    ///
    /// 攻击形态：恶意客户端用自己的合法 token 登录一次 ⇒ 自己的 sub 进集合 ⇒
    /// 之后拿**同一个 token** 去给**受害者的 run_id** 开工作连接，
    /// `verify_post_login` 照样通过。防线只对"从未登录成功过的人"生效。
    ///
    /// 现在改成 `run_id → sub` 的二维绑定：每个会话只认**自己在登录时**
    /// 用过的那个 subject。并且登出/断开时可以精确移除，不再无限增长。
    pub(crate) subjects: RwLock<std::collections::HashMap<String, String>>,
}

impl OidcVerifier {
    pub fn new(cfg: ServerOidcConfig) -> Result<Arc<Self>> {
        if cfg.issuer.trim().is_empty() {
            bail!("auth.method = \"oidc\" 时必须配置 auth.oidc.issuer");
        }
        Ok(Arc::new(Self {
            cfg,
            jwks_uri: RwLock::new(None),
            jwks: RwLock::new(None),
            subjects: RwLock::new(Default::default()),
        }))
    }

    pub(crate) fn options(&self) -> httpc::Options {
        httpc::Options {
            insecure_skip_verify: self.cfg.insecure_skip_verify,
            trusted_ca_file: self.cfg.trusted_ca_file.clone(),
            proxy_url: self.cfg.proxy_url.clone(),
            timeout_secs: 20,
        }
    }

    /// 启动时调一次：解析 issuer 的 discovery 文档并拉取 JWKS。
    ///
    /// 拉不到**不致命** —— IdP 可能只是暂时不可达，服务端不该因此起不来；
    /// 但要在日志里说清楚"现在没人能登录成功"，否则现象是"所有客户端都登不上，
    /// 而服务端日志一片安静"。
    pub async fn refresh(&self) -> Result<()> {
        let uri = match self.jwks_uri.read() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        };
        let uri = match uri {
            Some(u) => u,
            None => {
                let discovered = self.discover().await?;
                *self.jwks_uri.write().unwrap_or_else(|e| e.into_inner()) =
                    Some(discovered.clone());
                discovered
            }
        };
        let resp = httpc::get(&uri, &[], &self.options())
            .await
            .with_context(|| format!("拉取 JWKS 失败：{uri}"))?;
        let set: JwkSet = serde_json::from_slice(&resp.ensure_success()?.body)
            .context("JWKS 文档不是合法 JSON")?;
        if set.keys.is_empty() {
            bail!("JWKS {uri} 里没有任何密钥");
        }
        let n = set.keys.len();
        *self.jwks.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(Jwks {
            set,
            fetched_at: SystemTime::now(),
        }));
        tracing::info!(keys = n, uri = %uri, "OIDC JWKS 已加载");
        Ok(())
    }

    /// 从 issuer 拉 `.well-known/openid-configuration` 拿 `jwks_uri`。
    pub(crate) async fn discover(&self) -> Result<String> {
        let issuer = self.cfg.issuer.trim_end_matches('/');
        let url = format!("{issuer}/.well-known/openid-configuration");
        match httpc::get(&url, &[], &self.options()).await {
            Ok(r) if (200..300).contains(&r.status) => {
                let v = r.json()?;
                if let Some(u) = v.get("jwks_uri").and_then(|x| x.as_str()) {
                    // `jwks_uri`
                    //   是从**远端文档**里读来的，原先**原样信任、无 scheme 校验**。
                    //
                    // 它是 M9 那条链的"远端可控入口"：被劫持或恶意的 IdP 可以在这里
                    // 塞一个带 CRLF 的 URL，配合 `httpc::Url::parse` 的头注入面
                    // 构造任意请求头（`httpc` 侧已修，这里是第二道）。
                    //
                    // 只接受 `https://`：
                    // * JWKS 是**公钥**，走明文被篡改就等于认证被绕过
                    //   ⇒ 生产环境本就该是 https；
                    // * 明文 `http://` 只允许在**显式开启的调试模式**下，
                    //   免得开发时对接本地 IdP 直接不可用。
                    if !u.starts_with("https://") {
                        if !self.cfg.allow_insecure_issuer {
                            bail!(
                                "discovery 文档里的 jwks_uri 不是 https（{u:?}）—— \
                                 公钥走明文会被中间人替换、从而绕过认证。\
                                 开发环境可显式设 allowInsecureIssuer = true"
                            );
                        }
                        tracing::warn!(
                            jwks_uri = %u,
                            "jwks_uri 不是 https —— 仅因 allowInsecureIssuer = true 才放行，\
                             生产环境请务必改用 https"
                        );
                    }
                    return Ok(u.to_string());
                }
                bail!("discovery 文档 {url} 里没有 jwks_uri");
            }
            Ok(r) => {
                // 有些 IdP（或反向代理）不给 discovery 文档，退回惯例路径。
                // 这不是错误，只是少一步自动发现。
                tracing::debug!(status = r.status, %url, "discovery 文档不可用，改用惯例路径");
            }
            Err(e) => {
                tracing::debug!(error = %e, %url, "discovery 文档不可达，改用惯例路径");
            }
        }
        Ok(format!("{issuer}/.well-known/jwks.json"))
    }

    /// 当前 JWKS 是否需要刷新（怕的是 IdP 轮换了密钥）。
    pub(crate) fn stale(&self, keys: &Jwks) -> bool {
        keys.fetched_at
            .elapsed()
            .map(|d| d > Duration::from_secs(15 * 60))
            .unwrap_or(false)
    }

    /// 验一个 token，返回它的 payload。
    pub fn verify_token(&self, token: &str) -> Result<serde_json::Value> {
        let parsed = parse_jwt(token)?;

        // alg 必须在允许列表里。**先看 alg 再找 key**，且 `none` 直接拒 ——
        // 这两条是 JWT 校验的基本纪律。
        let alg = parsed.header.alg.clone();
        if alg.eq_ignore_ascii_case("none") {
            bail!("拒绝 alg=none 的 token");
        }
        if !SUPPORTED_ALGS.contains(&alg.as_str()) {
            bail!("不支持的 JWT 签名算法 {alg}（支持 {SUPPORTED_ALGS:?}）");
        }

        let keys = match self.jwks.read() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        };
        let keys = keys.ok_or_else(|| {
            anyhow!("JWKS 尚未加载成功，无法校验 token（检查服务端到 IdP 的网络）")
        })?;
        if self.stale(&keys) {
            tracing::debug!("JWKS 已超过 15 分钟，下次验签失败时会自动刷新");
        }

        // 按 kid 选 key；没给 kid 就试所有候选
        let candidates: Vec<&Jwk> = keys
            .set
            .keys
            .iter()
            .filter(|k| {
                if let Some(kid) = &parsed.header.kid {
                    k.kid == *kid
                } else {
                    true
                }
            })
            .collect();
        if candidates.is_empty() {
            bail!(
                "JWKS 里没有 kid={:?} 对应的密钥（IdP 可能刚轮换过密钥，重启服务端或等下一次刷新）",
                parsed.header.kid
            );
        }

        let signed = format!("{}.{}", parsed.header_b64, parsed.payload_b64);
        let sig = parsed.signature.clone();
        let mut last_err: Option<anyhow::Error> = None;
        for k in &candidates {
            // JWK 声明的 alg 与 token 的 alg 不一致时跳过（同一 kid 多算法的情况）
            if !k.alg.is_empty() && !k.alg.eq_ignore_ascii_case(&alg) {
                continue;
            }
            match verify_signature(k, &alg, signed.as_bytes(), &sig) {
                Ok(true) => {
                    self.check_claims(&parsed.payload)?;
                    return Ok(parsed.payload);
                }
                Ok(false) => last_err = Some(anyhow!("签名不匹配")),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("没有可用于校验的密钥")))
    }

    /// 校验 `iss` / `aud` / `exp` / `nbf`。
    ///
    /// 原先时间字段的写法是
    ///
    /// ```ignore
    /// if let Some(exp) = payload.get("exp").and_then(|x| x.as_i64()) {
    ///     if exp < now { bail!(...) }
    /// }
    /// ```
    ///
    /// 这个写法把**"字段不存在"**和**"字段存在但类型不对"**都变成了 `None`，
    /// 于是整个判断被**静默跳过**。实测（`tmp/audit4g/`）以下形态全部**接受**：
    ///
    /// | 用例 | 修复前 | 期望 |
    /// |---|---|---|
    /// | 完全没有 `exp` | 接受（**永不过期**） | 拒绝 |
    /// | `exp` 是字符串 `"1"`（早该过期） | 接受 | 拒绝 |
    /// | `exp` 是 `null` | 接受 | 拒绝 |
    /// | `exp` 是数组 | 接受 | 拒绝 |
    /// | `nbf` 是字符串（未来时间） | 接受 | 拒绝 |
    ///
    /// 这条在 G-2 修好之前**不可达**（验签恒失败），所以它一直是"潜伏"状态 ——
    /// 修 G-2 会**立刻**把它变成可利用的认证绕过（伪造一个不带 exp 的 token
    /// 就能永久有效）。两者必须同时修，这也是把它们放在同一个提交里的原因。
    ///
    /// 修法：**区分"缺失"与"类型不对"** —— OIDC 规定 `exp` 是必填，
    /// 所以缺失即拒；出现但类型不是数值也拒。`nbf` 可选，
    /// 但一旦出现就必须是数值（否则拒绝，而不是静默跳过）。
    pub(crate) fn check_claims(&self, payload: &serde_json::Value) -> Result<()> {
        if !self.cfg.skip_issuer_check {
            let iss = payload
                .get("iss")
                .and_then(|x| x.as_str())
                .ok_or_else(|| anyhow!("token 里没有 iss"))?;
            if iss.trim_end_matches('/') != self.cfg.issuer.trim_end_matches('/') {
                bail!(
                    "token 的 iss={iss} 与配置的 issuer={} 不符",
                    self.cfg.issuer
                );
            }
        }
        if !self.cfg.audience.is_empty() {
            let aud_ok = match payload.get("aud") {
                Some(serde_json::Value::String(s)) => s == &self.cfg.audience,
                Some(serde_json::Value::Array(a)) => a
                    .iter()
                    .any(|x| x.as_str() == Some(self.cfg.audience.as_str())),
                _ => false,
            };
            if !aud_ok {
                bail!("token 的 aud 不匹配（期望 {:?}）", self.cfg.audience);
            }
        }
        if !self.cfg.skip_expiry_check {
            let now = now_unix() as i64;

            // ---- exp：**必须存在且必须是数值** ----
            let exp = match payload.get("exp") {
                // 存在但不是数值（字符串 / null / 数组 / 对象）⇒ 拒绝。
                // 这里绝不能"当作没有" —— 那正是原来的漏洞。
                Some(v) => v.as_i64().ok_or_else(|| {
                    anyhow!(
                        "token 的 exp 不是数值（实际是 {}）—— 无法判断有效期，拒绝",
                        json_type_name(v)
                    )
                })?,
                None => bail!("token 里没有 exp —— 无法判断有效期，拒绝（会永不过期）"),
            };
            if exp < now {
                bail!("token 已过期（exp={exp}，现在 {now}）");
            }

            // ---- nbf：可选，但出现就必须是数值 ----
            if let Some(v) = payload.get("nbf") {
                let nbf = v.as_i64().ok_or_else(|| {
                    anyhow!(
                        "token 的 nbf 不是数值（实际是 {}）—— 拒绝",
                        json_type_name(v)
                    )
                })?;
                // 允许 60 秒时钟漂移
                if nbf > now + 60 {
                    bail!("token 还没生效（nbf={nbf}，现在 {now}）");
                }
            }
        }
        Ok(())
    }

    /// 记住登录过的 subject，并把它**绑定到本次会话的 run_id**。
    ///
    /// 之后该 run_id 上的心跳 / 新工作连接必须用同一个 subject 的 token。
    /// `run_id` 为空时退化为"只验签、不绑定"（调用方在无法提供会话标识时使用）。
    pub fn remember_subject(&self, token: &str, run_id: &str) -> Result<String> {
        let payload = self.verify_token(token)?;
        let sub = payload
            .get("sub")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("token 里没有 sub"))?
            .to_string();
        if !run_id.is_empty() {
            let mut g = self.subjects.write().unwrap_or_else(|e| e.into_inner());
            g.insert(run_id.to_string(), sub.clone());
        }
        Ok(sub)
    }

    /// 会话结束时解除绑定（避免这张表无限增长）。
    pub fn forget_session(&self, run_id: &str) {
        let mut g = self.subjects.write().unwrap_or_else(|e| e.into_inner());
        g.remove(run_id);
    }

    /// **仅测试用** —— 直接往绑定表里塞一条，模拟"该会话登录成功过"。
    ///
    /// `subjects` 是私有字段，而验证"会话退出时绑定被清掉"需要先人为建立绑定。
    /// 走 `verify_token` 造不出一条合法 token（要真的签名 + JWKS），
    /// 所以开这个后门。
    ///
    /// 不加 `#[cfg(test)]`：`server` crate 的测试也要用它
    ///   （验证 `ClientGuard::drop` 确实调了 `forget_session`）。
    ///   名字带 `_for_test` 表明意图，生产代码不该调用。
    pub fn bind_subject_for_test(&self, run_id: &str, sub: &str) {
        let mut g = self.subjects.write().unwrap_or_else(|e| e.into_inner());
        g.insert(run_id.to_string(), sub.to_string());
    }

    /// 校验"登录之后"的 token：必须验签通过，且 subject 与**本会话**
    /// （该 run_id）登录时用过的那个一致。
    ///
    /// 判据从"全局 subject 集合里有没有"改成
    /// "**这个 run_id 绑定的 subject** 是否等于 token 里的 sub"。
    /// 旧写法让"曾在任意连接上登录过的 sub"可以给任何 run_id 开工作连接。
    pub fn verify_post_login(&self, token: &str, what: &str, run_id: &str) -> Result<String> {
        let payload = self.verify_token(token)?;
        let sub = payload
            .get("sub")
            .and_then(|x| x.as_str())
            .ok_or_else(|| anyhow!("token 里没有 sub"))?;

        if run_id.is_empty() {
            // 没有会话标识可绑：只能要求该 sub 至少登录过（旧行为）。
            // 正常路径不会走到这里 —— 调用方都会带上 run_id。
            let g = self.subjects.read().unwrap_or_else(|e| e.into_inner());
            if !g.values().any(|s| s == sub) {
                bail!("{what} 的 token subject [{sub}] 与登录时的不一致");
            }
            return Ok(sub.to_string());
        }

        let g = self.subjects.read().unwrap_or_else(|e| e.into_inner());
        match g.get(run_id) {
            Some(bound) if bound == sub => Ok(sub.to_string()),
            Some(bound) => bail!(
                "{what} 的 token subject [{sub}] 与本会话登录时的 [{bound}] 不一致：\
                 同一个连接上的后续消息必须用同一身份的 token"
            ),
            None => bail!(
                "{what} 的 token subject [{sub}] 没有对应的已登录会话 [{run_id}]：\
                 不能用一个独立登录过的身份来给你自己的连接背书"
            ),
        }
    }

    /// 已绑定会话数（面板展示用）。
    pub fn subject_count(&self) -> usize {
        self.subjects
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

pub(crate) const SUPPORTED_ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384",
];
