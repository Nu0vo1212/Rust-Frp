use super::*;

/// 客户端手里拿的登录凭证。
///
/// 线上要发的 `privilege_key` 在两种方式下**语义完全不同**，这是 OIDC 对接
/// 最容易踩的地方：
/// - token 方式：`hex(md5(secret + timestamp))`，**不是**密钥本身；
/// - OIDC 方式：**原样的 access token**（官方 `OidcAuthProvider.SetLogin`
///   就是 `loginMsg.PrivilegeKey = accessToken`），`timestamp` 发但不用。
///
/// 所以别想着"统一成一个字符串" —— 那必然有一边是错的。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// 共享密钥。
    Token(String),
    /// IdP 签发的 access token。
    Oidc(String),
}

impl Credential {
    /// 生成线上要发的 `privilege_key`。
    pub fn wire_value(&self, ts: i64) -> String {
        match self {
            Self::Token(t) => crate::frp::msg::auth_key(t, ts),
            Self::Oidc(t) => t.clone(),
        }
    }

    /// 原始凭证（不含任何派生）——校验方要用的就是它。
    pub fn raw(&self) -> &str {
        match self {
            Self::Token(t) | Self::Oidc(t) => t,
        }
    }
}

/// 服务端的认证校验器。
#[derive(Clone)]
pub enum AuthProvider {
    /// 共享密钥（默认，零开销）。
    Token(String),
    /// OIDC：用 IdP 公钥验签。
    Oidc(std::sync::Arc<crate::auth::oidc::OidcVerifier>),
    /// OIDC 配置了但验签器还没建起来（IdP 不可达）——
    /// 明确拒绝而不是放行，否则 IdP 一挂就等于服务端裸奔。
    OidcUnavailable(String),
}

impl Default for AuthProvider {
    fn default() -> Self {
        Self::Token(String::new())
    }
}

impl std::fmt::Debug for AuthProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token(t) => f
                .debug_struct("AuthProvider::Token")
                // 密钥绝不进日志
                .field(
                    "token",
                    &if t.is_empty() {
                        "<empty>"
                    } else {
                        "<redacted>"
                    },
                )
                .finish(),
            Self::Oidc(_) => f.write_str("AuthProvider::Oidc"),
            Self::OidcUnavailable(e) => f
                .debug_tuple("AuthProvider::OidcUnavailable")
                .field(e)
                .finish(),
        }
    }
}

// ---------------------------------------------------------------------------

/// 时间戳新鲜性校验的**唯一实现**。
///
/// 抽成自由函数（而不是只放在 `AuthProvider` 上）是为了让
/// "基于 token 的凭证" 与 "基于共享密钥的凭证" 走同一份判据 ——
/// 后者（visitor 签名 / p2p 打洞签名）压根不经过 `AuthProvider`，
/// 而它们此前**完全没有任何新鲜性校验**。
///
/// `what` 只用于错误文案，便于运维分辨是哪条路径出的问题。
///
/// `skew` 为 0 表示**显式关闭**（逃生开关，给时钟严重不准的设备用）。
/// 注意：关闭是"明知故为"的选择，调用方必须显式传 0 —— 没有默认值可以漏。
pub fn check_freshness(ts: i64, skew: u64, what: &str) -> anyhow::Result<()> {
    if skew == 0 {
        return Ok(());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // 用 `saturating_sub` + `saturating_abs` 避免 `now - ts` 在 i64::MIN 上溢出
    // （审计报告实测过：`ts = i64::MIN` 以前是能登录成功的）。
    let diff = now.saturating_sub(ts).saturating_abs();
    if diff > skew as i64 {
        anyhow::bail!(
            "{what}超出允许偏差（ts={ts}，现在={now}，偏差 {diff} 秒 > {skew} 秒）\
             —— 请校准两端时钟，或调大 maxClockSkewSecs"
        );
    }
    Ok(())
}

/// 校验一份**基于共享密钥的凭证证明**：`given` 必须等于 `auth_key(secret, ts)`，
/// **且 `ts` 必须新鲜**。
///
///
/// # 为什么需要它
///
/// visitor 签名（`sign_key`）与 p2p 打洞签名此前各自直接算
/// `auth_key(secret_key, timestamp)` 再比对，**只看内容不看新鲜性** ⇒
/// 嗅探到一条报文即可**无限期重放**（实测一年前的仍然被接受）。
///
/// 现在"比内容"和"查新鲜性"是**同一件事**：想校验这类凭证就必然要提供
/// 时间窗口，没有"只比内容"的入口可误用。
///
/// `skew` 语义与 [`check_freshness`] 一致（0 = 显式关闭）。
pub fn verify_shared_secret_proof(
    secret: &str,
    given: &str,
    ts: i64,
    skew: u64,
    what: &str,
) -> anyhow::Result<()> {
    check_freshness(ts, skew, what)?;
    let expected = crate::frp::msg::auth_key(secret, ts);
    if !crate::frp::msg::constant_time_eq(&expected, given) {
        anyhow::bail!("{what}的密钥证明不匹配");
    }
    Ok(())
}

impl AuthProvider {
    pub fn token(t: impl Into<String>) -> Self {
        Self::Token(t.into())
    }

    pub fn method(&self) -> AuthMethod {
        match self {
            Self::Token(_) => AuthMethod::Token,
            Self::Oidc(_) => AuthMethod::Oidc,
            Self::OidcUnavailable(_) => AuthMethod::Oidc,
        }
    }

    /// 校验登录凭证。`cred` 就是报文里的 `privilege_key` 原文。
    ///
    /// 返回身份标识（token 方式为空串，OIDC 方式为 `sub`）。
    ///
    /// `run_id` 用于把 OIDC 的 subject **绑定到本次会话**。
    ///
    /// token 模式增加 **timestamp 新鲜性窗口**。
    ///
    /// # 问题
    ///
    /// v1 的登录凭证是 `hex(md5(token + timestamp))`，而服务端**只用报文自报的
    /// `timestamp` 重算比对，不做新鲜性校验、无重放检测**；同时 `Login` 报文在
    /// **加密建立之前**明文发送（官方时序如此，有测试锁定）。
    ///
    /// ⇒ 同链路嗅探到一条 `Login` 即可**原样重放**拿到完整会话；
    ///   并且每个候选 token 只需 **1 次 MD5** 就能离线验证
    ///   （PBKDF2 的 64 次迭代只用在加密密钥派生，与登录凭证无关）。
    ///
    /// # 为什么现在可以修（推翻"协议层面没有补救空间"的旧结论）
    ///
    /// 加**时间窗口**不改任何线协议格式：
    /// 官方 frpc 的 `Login.Timestamp` 就是发报文时的 unix 时间
    /// （见官方 `pkg/auth/token.go` 的 `SetLogin`），宽窗口下**零感知**。
    /// ⇒ **"协议格式不能改" ≠ "安全语义不能加强"。**
    ///
    /// # 与本项目 P2P 路径的对照（这才是正确的做法）
    ///
    /// `p2p::handshake_token()` 把口令绑定到 `sid`（一次会话一个值），
    /// 录下来也重放不到下一次 —— 控制通道此前没有这层保护，现在补上了时间维度。
    ///
    /// # 窗口取值
    ///
    /// 默认 **±300 秒**（`max_clock_skew_secs`，0 = 关闭校验，用于兼容时钟
    /// 严重不准的嵌入式设备）。选 300s 的理由：足够容纳常见的时钟漂移与
    /// 网络延迟，同时把重放窗口压到 5 分钟（原先**无限期**）。
    ///
    /// 注意：这**不是**完整的防重放（窗口内仍可重放）。
    ///   完整的做法要维护"已用过的 (run_id, ts)"集合，那要引入一张会增长的
    ///   表并处理过期清理 —— 对登录这种低频事件收益不划算。
    ///   窗口已经把攻击面从"永久"压到"5 分钟"，且**零互通代价**。
    ///
    /// **把新鲜性校验并进来**。
    ///
    /// # 原先为什么错了
    ///
    /// M3 把新鲜性做成了**独立的** [`Self:check_timestamp`]，并在注释里解释了
    /// 理由（"先判时间成本更低 / 让两种失败在日志里分开"）。那个理由本身成立，
    /// 但**代价是调用方可以忘**——而实际就有 4 处忘了：
    ///
    /// | 路径 | 位置 | 当时的状态 |
    /// |---|---|---|
    /// | 主登录 | `conn.rs` | ✅ 唯一调了 `check_timestamp` 的地方 |
    /// | vnet 注册 | `vnet.rs` | ❌ 直接调 `verify_login`，没有时间校验 |
    /// | 工作连接 | `serve.rs` | ❌ 自己手写 `auth_key` 比对，不知道有新鲜性 |
    /// | visitor 签名 | `visitor.rs` | ❌ 同上 |
    /// | p2p 打洞签名 | `p2p.rs` | ❌ 同上 |
    ///
    /// 实测危害：**一年前**的报文仍然被接受，并打通了完整双向 MITM
    /// （`tmp/audit6-g1/mitm_full_poc.py`）。
    ///
    /// # 现在的做法
    ///
    /// 校验新鲜性**成为 `verify_login` 的一部分**（`skew` 是必需参数）：
    /// 想校验凭证就**必须**提供时间窗口，没有"只校验凭证"的入口可以误用。
    /// 两种失败在日志里**仍然分得开**（错误文案不同），所以原设计的收益没丢。
    ///
    /// 同一个教训本轮还出现在另外三处（visitor / p2p 走
    ///   [`verify_shared_secret_proof`]，工作连接改调本函数）——
    ///   **本项目连续六轮的模式：防线写对了，但没铺满它声称保护的所有路径。**
    pub fn verify_login(
        &self,
        cred: &str,
        ts: i64,
        run_id: &str,
        skew: u64,
    ) -> anyhow::Result<String> {
        // 先判时间：成本更低，且让"过期"与"凭证错"在日志里分开
        self.check_timestamp(ts, skew)?;
        match self {
            Self::Token(secret) => {
                if secret.is_empty() {
                    // 与官方 frps 一致：token 为空 = 不做认证。
                    // 这是合法配置（靠网络隔离兜底），但要在启动日志里警告。
                    return Ok(String::new());
                }
                let expected = crate::frp::msg::auth_key(secret, ts);
                if !crate::frp::msg::constant_time_eq(&expected, cred) {
                    anyhow::bail!("token in login doesn't match token from configuration");
                }
                Ok(String::new())
            }
            Self::Oidc(v) => v.remember_subject(cred, run_id),
            Self::OidcUnavailable(e) => {
                anyhow::bail!("OIDC 认证不可用（{e}），拒绝本次登录")
            }
        }
    }

    /// 校验**原始 token**（SSH 网关专用）。
    ///
    /// 为什么不能复用 [`Self::verify_login`]：普通客户端在 `Login` 里发的是
    /// `auth_key(token, ts)` 派生值（带时间戳，防重放）；而 SSH 网关的
    /// `--token` 是用户在命令行里直接输入的**原始 token**，两者不是同一个量。
    ///
    /// 0.7.6 及以前这里直接调了 `verify_login(cmd.token, ...)`，结果
    /// **任何 token 都不可能通过**（派生值 ≠ 原始值），SSH 网关的 token
    /// 认证实际处于「永远失败」状态，只是没人跑过数据面 e2e 所以没暴露。
    pub fn verify_raw_token(&self, raw: &str) -> anyhow::Result<String> {
        match self {
            Self::Token(secret) => {
                if secret.is_empty() {
                    return Ok(String::new());
                }
                if !crate::frp::msg::constant_time_eq(secret, raw) {
                    anyhow::bail!("SSH 网关 token 与 frps 配置不一致");
                }
                Ok(String::new())
            }
            Self::Oidc(_) => anyhow::bail!(
                "SSH 网关不支持 --token 认证（服务端为 OIDC 模式）；\
                 请改用 sshTunnelGateway.authorizedKeysFile 公钥认证"
            ),
            Self::OidcUnavailable(e) => {
                anyhow::bail!("OIDC 认证不可用（{e}），拒绝本次 SSH 隧道")
            }
        }
    }

    /// 登录时间戳的新鲜性校验。
    ///
    /// **已经由 [`Self:verify_login`] 内部调用**，
    ///   不再需要调用方自己记得调。独立保留是为了：
    ///   * 让 [`verify_shared_secret_proof`] 复用同一份实现；
    ///   * 错误文案可区分（"过期" vs "凭证错"），运维能一眼看出是时钟问题还是配置问题。
    ///
    /// `skew` 为 0 表示关闭该校验（逃生开关，给时钟严重不准的设备用）。
    pub fn check_timestamp(&self, ts: i64, skew: u64) -> anyhow::Result<()> {
        check_freshness(ts, skew, "登录时间戳")
    }

    /// 校验登录**之后**的凭证（心跳 / 新工作连接）。
    ///
    /// 为什么需要：登录时校验过就永久信任的模型下，任何能连上控制端口的人
    /// 只要在同一个 `run_id` 上发消息就能搭便车。OIDC 方式下这里要求
    /// **验签通过且 `sub` 与本会话登录时一致**。
    ///
    /// `run_id` 是必需的：旧实现只查一个全局 subject 集合，
    /// 于是"自己登录过一次"就能给**别人的** run_id 背书。
    pub fn verify_followup(&self, cred: &str, what: &str, run_id: &str) -> anyhow::Result<()> {
        match self {
            Self::Token(_) => Ok(()), // 与官方一致：token 方式不复核
            Self::Oidc(v) => {
                v.verify_post_login(cred, what, run_id)?;
                Ok(())
            }
            Self::OidcUnavailable(e) => anyhow::bail!("OIDC 认证不可用（{e}），拒绝{what}"),
        }
    }

    /// 会话结束时解除 subject 绑定（避免绑定表无限增长）。
    pub fn forget_session(&self, run_id: &str) {
        if let Self::Oidc(v) = self {
            v.forget_session(run_id);
        }
    }

    /// 该方式下是否要复核心跳。
    pub fn check_heartbeats(&self, cfg: &ServerAuthConfig) -> bool {
        cfg.check_heartbeats()
    }

    /// 该方式下是否要复核新工作连接。
    pub fn check_new_work_conns(&self, cfg: &ServerAuthConfig) -> bool {
        cfg.check_new_work_conns()
    }

    /// 控制通道加密（v2 的 AEAD / v1 的 CFB）用哪个值派生密钥。
    ///
    /// - token 方式：共享密钥本身（与官方 frps 一致）。
    /// - OIDC 方式：**用本次登录的 access token**。两边都有这个值
    ///   （客户端刚换来的、服务端从 `Login.privilege_key` 读到的），
    ///   而且它自带有效期 —— 比拿一个长期不变的共享密钥派生更稳妥。
    ///
    /// 客户端必须用 [`Credential::raw`] 保持一致，否则就是
    /// "能登录成功但之后每个消息都解不开"。
    pub fn control_key(&self, login_privilege_key: &str) -> String {
        match self {
            Self::Token(secret) => secret.clone(),
            Self::Oidc(_) => login_privilege_key.to_string(),
            Self::OidcUnavailable(_) => login_privilege_key.to_string(),
        }
    }

    /// 共享密钥（只有 token 方式有）。客户端侧握手要用。
    pub fn secret(&self) -> &str {
        match self {
            Self::Token(t) => t,
            _ => "",
        }
    }

    /// 从服务端配置构造。OIDC 的 JWKS 拉取是异步的，所以这里只做**构造**，
    /// 拉取由调用方启动时单独跑一次（失败不该拦住服务端启动）。
    pub fn from_server_config(cfg: &ServerAuthConfig) -> anyhow::Result<(Self, bool)> {
        match cfg.method {
            AuthMethod::Token => Ok((Self::token(cfg.token.clone()), false)),
            AuthMethod::Oidc => {
                let v = crate::auth::oidc::OidcVerifier::new(cfg.oidc.clone())?;
                Ok((Self::Oidc(v), true))
            }
        }
    }
}

// ---------------------------------------------------------------------------
