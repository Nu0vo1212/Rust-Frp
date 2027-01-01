use super::*;

// ---------------------------------------------------------------------------
// NFrp 私有的服务端管理命令（面板：增删代理 / 踢人）
// ---------------------------------------------------------------------------
//
// 官方 frp 的消息类型表里没有"服务端让客户端加一条代理"这种东西 ——
// 官方的做法要么是改配置文件后热重载，要么是 frpc 自己开一个管理 API。
// 想让**面板**直接下发，就必须有这条消息。
//
// 安全边界很清楚：服务端只会在客户端于 `Login` 里声明了 `server_cmd`
// 能力时才发它（见 [`NfrpCaps`]），官方 frpc 永远不会收到。

/// 面板下发的管理命令：新增一条代理。
pub const CMD_ADD_PROXY: &str = "add_proxy";
/// 面板下发的管理命令：停掉一条代理。
pub const CMD_REMOVE_PROXY: &str = "remove_proxy";

/// 服务端 → 客户端的管理命令。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCmd {
    /// 命令 ID，回执里**原样带回**。
    ///
    /// 服务端靠它把 `ServerCmdResp` 对回自己正在等的那条命令 ——
    /// 面板一次只发一条，但控制连接上还跑着心跳、工作连接请求，
    /// 没有 ID 就只能"收到回执就算这条成了"，并发时必然串行出错。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub id: String,
    /// [`CMD_ADD_PROXY`] / [`CMD_REMOVE_PROXY`]。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub op: String,
    /// 目标代理名（**不带** `{user}.` 前缀，客户端自己会加）。
    ///
    /// `add_proxy` 时若与 `proxy.name` 不一致，以 `proxy.name` 为准。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// `add_proxy` 时携带的整条代理配置（原版 frp `[[proxies]]` 的 JSON 形态）。
    ///
    /// 用 `serde_json::Value` 而不是 `ProxyConfig`：这条消息要能被任何版本的
    /// 客户端解析，配置结构体演进时不该因为一个字段改名就把整条命令打废。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<serde_json::Value>,
    /// 给人看的理由（会进客户端日志）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub reason: String,
}

impl NewProxy {
    pub fn from_config(p: &ProxyConfig, user: &str) -> Self {
        // 线上名字 = `{user}.{name}`，与官方 frpc 的 `wireName` 对齐
        let proxy_name = crate::util::add_user_prefix(user, &p.name);

        // 官方 frpc 只在值**不等于默认的 `client`** 时才发 `bandwidth_limit_mode`
        // （`MarshalToMsg` 里写着 `if c.Transport.BandwidthLimitMode != "client"`），
        // 所以这里把 `client` 归一化成空串，报文才能和官方 frpc 逐字段一致。
        let bandwidth_limit_mode = if p.bandwidth_limit_mode.eq_ignore_ascii_case("client") {
            String::new()
        } else {
            p.bandwidth_limit_mode.clone()
        };

        let mut m = NewProxy {
            proxy_name,
            proxy_type: p.proxy_type.clone(),
            // 带宽上限：官方 frpc 会原样上报，平台拿它做限流校验
            bandwidth_limit: p.bandwidth_limit.clone(),
            bandwidth_limit_mode,
            // 这里放的是**代理级** `[proxies.metadatas]`，不是顶层 `[metadatas]`。
            //   官方 frpc 的 `MarshalToMsg` 写的是 `m.Metas = c.Metadatas`，
            //   顶层那份只进登录消息（`Login.Metas`）。
            metas: p.metas.clone(),
            // 官方 frpc 的 `MarshalToMsg`：`m.Annotations = c.Annotations`
            //   （基础代理配置对所有类型都带）—— 只透传，不解读。
            annotations: p.annotations.clone(),
            // 数据面开关必须上报：服务端靠它决定要不要解密/解压。
            //
            // 漏传的后果是最难查的那种：客户端加密了、服务端当明文
            // 透传，用户看到“能连上但数据全乱”。实测就是这样发现的。
            use_encryption: p.use_encryption,
            use_compression: p.use_compression,
            ..Default::default()
        };

        match p.proxy_type.as_str() {
            "http" | "https" => {
                m.custom_domains = p.custom_domains.clone();
                m.subdomain = p.subdomain.clone();
                m.locations = p.locations.clone();
                m.http_user = p.http_user.clone();
                m.http_pwd = p.http_pwd.clone();
                m.host_header_rewrite = p.host_header_rewrite.clone();
                m.group = p.group.clone();
                m.group_key = p.group_key.clone();
            }
            // stcp / xtcp / sudp：不带 remote_port，靠共享密钥 + visitor 接入
            // （sudp 与 stcp 同一套鉴权，只是数据面是 UDP）
            "stcp" | "xtcp" | "sudp" => {
                m.sk = p.secret_key.clone();
                m.allow_users = p.allow_users.clone();
            }
            // tcpmux：和 http 一样靠**域名**路由（服务端那个 CONNECT 复用器按 host 分发），
            // 但没有 `locations` —— 官方 `TCPMuxProxyConfig` 里确实没有这个字段，
            // 多发一个空 `locations` 反而会和官方 frpc 的报文对不上。
            "tcpmux" => {
                m.custom_domains = p.custom_domains.clone();
                m.subdomain = p.subdomain.clone();
                m.multiplexer = p.multiplexer.clone();
                m.http_user = p.http_user.clone();
                m.http_pwd = p.http_pwd.clone();
                m.route_by_http_user = p.route_by_http_user.clone();
                m.group = p.group.clone();
                m.group_key = p.group_key.clone();
            }
            // tcp / udp：remote_port + 负载均衡分组
            _ => {
                m.remote_port = p.remote_port;
                m.group = p.group.clone();
                m.group_key = p.group_key.clone();
            }
        }

        m
    }
}

impl ServerCmd {
    /// 把 `proxy` 字段反序列化成配置类型。
    ///
    /// 放在这里而不是客户端里，是为了让「命令里的 JSON → 代理配置」只有一份实现：
    /// 配置结构体将来改字段名时不用两处改。失败只返回人话错误串 ——
    /// 这条路径的错误是要原样显示到面板上的。
    pub fn proxy_config<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        let v = self
            .proxy
            .clone()
            .ok_or_else(|| "add_proxy 缺少 proxy 配置".to_string())?;
        serde_json::from_value(v).map_err(|e| format!("解析代理配置失败：{e}"))
    }
}

/// 客户端 → 服务端：命令执行结果。
///
/// 面板是同步等这个回包的（超时就当成"已下发但结果未知"），
/// 所以客户端**必须**对每条 `ServerCmd` 回一条，哪怕失败了。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCmdResp {
    /// 对应 [`ServerCmd::id`]。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub op: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// 空串表示成功。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}
