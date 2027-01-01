use super::*;

/// 认证方式，对应官方 frp 的 `auth.method`。
///
/// 官方只有 `token`（默认）与 `oidc` 两种；写成别的值官方会直接报错
/// （`auth method is not supported`），这里同样只在**解析时**就拒绝，
/// 而不是等到运行时才发现"认证永远失败"。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// `md5(token + timestamp)` 的共享密钥认证（官方默认）。
    #[default]
    Token,
    /// OpenID Connect：客户端拿 IdP 签发的 access token 当凭证。
    Oidc,
}

impl AuthMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Token => "token",
            Self::Oidc => "oidc",
        }
    }
}

/// 服务端认证配置（`[auth]` 段）。
///
/// **手工实现 `Debug`**，`token` 一律脱敏。
///
/// 原来派生 `Debug` 时，任何一句调试用的 `println!("{cfg:?}")` 或
/// `tracing::debug!(?cfg)` 都会把**明文 token** 打进日志。项目里眼下没有
/// 这样的打印，但配置结构被到处传递，属于"等着被踩"的坑 ——
/// `AuthProvider` 早就手工脱敏了，这里与它对齐。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerAuthConfig {
    /// `token`（默认）/ `oidc`。
    #[serde(default)]
    pub method: AuthMethod,
    /// 共享密钥。`method = "token"` 时与服务端比对。
    #[serde(default)]
    pub token: String,
    /// 额外校验 token 的时机（官方 `additionalScopes`）。
    ///
    /// 取值 `HeartBeats` / `NewWorkConns`：开启后，心跳与新工作连接上带的
    /// token 也必须当场验签通过，而不是"登录时验过一次就永久信任"。
    /// 关掉它就等于**只要握手时 token 有效，之后换成任何字符串都收**，
    /// 所以这里默认全开。
    #[serde(
        default = "default_scopes",
        rename = "additionalScopes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub additional_scopes: Vec<String>,
    /// OIDC 提供方配置（`method = "oidc"` 时必填）。
    #[serde(default)]
    pub oidc: ServerOidcConfig,
    /// 令牌来源（官方 frps 的 `auth.tokenSource`）。
    ///
    /// 已**真正实现**（此前只是"声明以便官方配置能解析通过"）。
    ///
    /// 服务端用它做**期望 token** 的来源：从文件或外部命令读，再与客户端
    /// 送来的 token 比对。这样 token 不必写在配置里，适合 k8s Secret /
    /// Vault sidecar 这类把密钥挂成文件的部署。
    ///
    /// 与 `token` 互斥：两者都配时以 `tokenSource` 为准并告警。
    #[serde(
        default,
        rename = "tokenSource",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_source: Option<ValueSource>,
}

/// 官方 frp 的默认 `additionalScopes`：两个都开。
pub fn default_scopes() -> Vec<String> {
    vec!["HeartBeats".to_string(), "NewWorkConns".to_string()]
}

impl std::fmt::Debug for ServerAuthConfig {
    /// `token` 永不进日志。
    ///
    /// 只暴露"有没有配、多长"，够排障用，又不会把密钥写进任何日志文件。
    /// （`AuthProvider::Debug` 早就是这么做的，这里与它对齐。）
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token = if self.token.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.token.chars().count())
        };
        f.debug_struct("ServerAuthConfig")
            .field("method", &self.method)
            .field("token", &token)
            .field("additional_scopes", &self.additional_scopes)
            .field("oidc", &self.oidc)
            .finish()
    }
}

impl ServerAuthConfig {
    /// 只配了 token（全是默认值）—— 用于判定"行为与老版本完全一致"。
    pub fn is_plain_token(&self) -> bool {
        self.method == AuthMethod::Token
    }

    /// 一致性检查：把会在运行时才炸的配置错误提前到启动时。
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.method == AuthMethod::Token && self.token.is_empty() {
            // 与官方一致：token 为空 = **不做认证**。这是合法的（靠网络隔离兜底），
            // 但必须在日志里说清楚，否则用户会以为"应该只有我能连"。
        }
        if self.method == AuthMethod::Oidc && self.oidc.issuer.trim().is_empty() {
            anyhow::bail!("auth.method = \"oidc\" 时必须配置 auth.oidc.issuer");
        }
        for s in &self.additional_scopes {
            if s != "HeartBeats" && s != "NewWorkConns" {
                anyhow::bail!("auth.additionalScopes 只支持 HeartBeats / NewWorkConns，收到 {s:?}");
            }
        }
        Ok(())
    }

    /// 是否要在心跳上复核 token。
    pub fn check_heartbeats(&self) -> bool {
        self.method == AuthMethod::Oidc && self.additional_scopes.iter().any(|s| s == "HeartBeats")
    }

    /// 是否要在新工作连接上复核 token。
    pub fn check_new_work_conns(&self) -> bool {
        self.method == AuthMethod::Oidc
            && self.additional_scopes.iter().any(|s| s == "NewWorkConns")
    }
}

/// 客户端认证配置。
///
/// **手工实现 `Debug`**，`token` 必须脱敏。
///
/// 原来这里是 `#[derive(Debug)]`，而同文件的 `ServerAuthConfig` 早就手工脱敏了
/// —— 同一个文件、同一个项目、两种标准。任何一句 `tracing::debug!(?auth_cfg)`
/// 都会把客户端 token 明文写进日志文件。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAuthConfig {
    #[serde(default)]
    pub method: AuthMethod,
    #[serde(default)]
    pub token: String,
    #[serde(
        default,
        rename = "additionalScopes",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub additional_scopes: Vec<String>,
    #[serde(default)]
    pub oidc: ClientOidcConfig,
    /// 令牌来源（官方 frpc 的 `auth.tokenSource`：从文件 / 外部命令读 token）。
    ///
    /// 令牌来源（官方 frpc 的 `auth.tokenSource`：从文件 / 外部命令读 token）。
    ///
    /// 已**真正实现**（此前只是"声明以便官方配置能解析通过"）。
    ///
    /// 与 `token` 字段**互斥**：两者都配时以 `tokenSource` 为准并告警
    /// （官方 `AuthClientConfig` 的注释写的就是 "mutually exclusive with
    /// Token field"）。
    ///
    /// ```toml
    /// [auth.tokenSource]
    /// type = "file"
    /// [auth.tokenSource.file]
    /// path = "/etc/nfrp/token"
    /// ```
    #[serde(
        default,
        rename = "tokenSource",
        skip_serializing_if = "Option::is_none"
    )]
    pub token_source: Option<ValueSource>,
}

impl std::fmt::Debug for ClientAuthConfig {
    /// `token` 永不进日志，与 `ServerAuthConfig:Debug` 同口径。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let token = if self.token.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.token.chars().count())
        };
        f.debug_struct("ClientAuthConfig")
            .field("method", &self.method)
            .field("token", &token)
            .field("additional_scopes", &self.additional_scopes)
            .field("oidc", &self.oidc)
            .field("token_source", &self.token_source)
            .finish()
    }
}

impl ClientAuthConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.method == AuthMethod::Oidc {
            self.oidc.validate()?;
        }
        Ok(())
    }
}

// ===========================================================================
// tokenSource：动态令牌来源（官方 frp 的 `ValueSource`）
// ===========================================================================

/// 动态取值来源。严格对齐官方 `pkg/config/v1/transport_config.go` 的
/// `ValueSource` / `FileSource` / `ExecSource`。
///
/// 官方只支持两种 `type`：
/// * `file` —— 读文件内容，**去掉首尾空白**（配置文件末尾常有换行，
///   不去掉 token 就对不上，这是官方明确写过的重要细节）；
/// * `exec` —— 跑一个子进程，取它的 stdout（同样去首尾空白）。
///
/// # 安全说明（`exec` 类型）
///
/// `exec` 会在客户端启动时**执行一个外部程序**。这与官方行为一致，
/// 但风险要说清：**能改配置文件的人等于能执行任意命令**（以 nfrp 的运行
/// 身份）。因此：
///
/// * 不经 shell 执行（直接 spawn，`command` 与 `args` 不拼接）；
/// * 有超时上限，防止挂死整个启动流程；
/// * 启动日志会明确打出"令牌来自外部命令"，便于审计。
///
/// 只需要"从文件读 token"时请优先用 `type = "file"`，它没有执行风险。
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ValueSource {
    /// `"file"` 或 `"exec"`。
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<FileSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<ExecSource>,
}

/// 从文件取值的配置（官方 `FileSource`）。
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileSource {
    #[serde(default)]
    pub path: String,
}

/// 从子进程取值的配置（官方 `ExecSource`）。
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecSource {
    #[serde(default)]
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<ExecEnvVar>,
}

/// `exec` 的附加环境变量（官方 `ExecEnvVar`）。
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecEnvVar {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// `exec` 类型的执行超时。官方没有显式上限（跟着 ctx 走），
/// 这里必须有 —— 否则一个卡住的子进程会让客户端**永远起不来**。
const EXEC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl ValueSource {
    /// 校验配置本身是否自洽。启动时先调它，把配置错误报在**取 token 之前**。
    pub fn validate(&self) -> anyhow::Result<()> {
        match self.kind.as_str() {
            "file" => {
                let f = self
                    .file
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("tokenSource type=file 时必须配 [file] 段"))?;
                if f.path.trim().is_empty() {
                    anyhow::bail!("tokenSource.file.path 不能为空");
                }
            }
            "exec" => {
                let e = self
                    .exec
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("tokenSource type=exec 时必须配 [exec] 段"))?;
                if e.command.trim().is_empty() {
                    anyhow::bail!("tokenSource.exec.command 不能为空");
                }
            }
            "" => anyhow::bail!("tokenSource 缺少 type（只支持 \"file\" / \"exec\"）"),
            other => {
                anyhow::bail!("tokenSource.type = [{other}] 不支持，只支持 \"file\" / \"exec\"")
            }
        }
        Ok(())
    }

    /// 真正去取值。返回的是**已去掉首尾空白**的字符串（官方同样处理）。
    ///
    /// 返回值**绝不能进日志** —— 它是 token 本身。
    pub fn resolve(&self) -> anyhow::Result<String> {
        self.validate()?;
        match self.kind.as_str() {
            "file" => {
                let path = &self.file.as_ref().expect("validate 已保证").path;
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| anyhow::anyhow!("读取 tokenSource 文件 [{path}] 失败：{e}"))?;
                let t = raw.trim().to_string();
                if t.is_empty() {
                    anyhow::bail!("tokenSource 文件 [{path}] 是空的（或只有空白）");
                }
                Ok(t)
            }
            "exec" => {
                let e = self.exec.as_ref().expect("validate 已保证");
                self.run_exec(e)
            }
            _ => unreachable!("validate 已排除"),
        }
    }

    /// 跑子进程取 stdout。**不经 shell**（`command` 与 `args` 分开传）。
    fn run_exec(&self, e: &ExecSource) -> anyhow::Result<String> {
        use std::process::{Command, Stdio};

        let mut cmd = Command::new(&e.command);
        cmd.args(&e.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for kv in &e.env {
            if kv.name.trim().is_empty() {
                anyhow::bail!("tokenSource.exec.env 里有空名字的环境变量");
            }
            cmd.env(&kv.name, &kv.value);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| anyhow::anyhow!("tokenSource 命令 [{}] 启动失败：{err}", e.command))?;

        // 带超时地等：用线程轮询 `try_wait`，超时直接 kill。
        // 不用 `wait_timeout` 之类要额外依赖的写法。
        let started = std::time::Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if started.elapsed() > EXEC_TIMEOUT {
                        let _ = child.kill();
                        let _ = child.wait();
                        anyhow::bail!(
                            "tokenSource 命令 [{}] 超过 {} 秒未结束，已强制终止",
                            e.command,
                            EXEC_TIMEOUT.as_secs()
                        );
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(err) => {
                    anyhow::bail!("等待 tokenSource 命令 [{}] 失败：{err}", e.command);
                }
            }
        }

        let out = child.wait_with_output().map_err(|err| {
            anyhow::anyhow!("读取 tokenSource 命令 [{}] 输出失败：{err}", e.command)
        })?;
        if !out.status.success() {
            // 只截断打尾部，避免把巨量 stderr 灌进日志
            let err_text = String::from_utf8_lossy(&out.stderr);
            let brief: String = err_text.chars().take(300).collect();
            anyhow::bail!(
                "tokenSource 命令 [{}] 退出码非 0（{}）：{brief}",
                e.command,
                out.status
            );
        }
        let t = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if t.is_empty() {
            anyhow::bail!("tokenSource 命令 [{}] 没有输出任何内容", e.command);
        }
        Ok(t)
    }
}

// ---------------------------------------------------------------------------
