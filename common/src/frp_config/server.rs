use super::helpers::{hoist, rename_all};
use super::*;

// 服务端
// ---------------------------------------------------------------------------

/// 服务端配置的顶层键名映射。
pub(crate) const SERVER_TOP: Renames = &[
    ("bindAddr", "bind_addr"),
    ("bindPort", "bind_port"),
    ("logLevel", "log_level"),
    ("vhostHTTPPort", "vhost_http_port"),
    ("vhostHTTPSPort", "vhost_https_port"),
    // tcpmux：官方 frps.toml 里是 camelCase，NFrp 里是 snake_case。
    // 少这一行就会**静默忽略** —— 用户配了 tcpmuxHTTPConnectPort 却启动不了
    //   CONNECT 复用器，然后 tcpmux 代理一条都注册不上，报错还指向代理而不是配置。
    ("tcpmuxHTTPConnectPort", "tcpmux_http_connect_port"),
    ("tcpmuxPassthrough", "tcpmux_passthrough"),
    // 虚拟主机 / 端口管控（官方 frps.toml 里都是顶层 camelCase）
    ("vhostHTTPTimeout", "vhost_http_timeout"),
    ("custom404Page", "custom_404_page"),
    // 安全相关：少了这两行，"端口白名单 + 单客户端端口数上限"会**静默失效** ——
    //   用户以为锁住了 22 / 3306，实际任何客户端都能申请。
    ("allowPorts", "allow_ports"),
    ("maxPortsPerClient", "max_ports_per_client"),
    ("detailedErrorsToClient", "detailed_errors_to_client"),
    ("subdomainHost", "subdomain_host"),
    ("transportProtocol", "transport_protocol"),
    // 数据面监听地址与"等用户连接配工作连接"的超时（官方顶层键）。
    ("proxyBindAddr", "proxy_bind_addr"),
    ("userConnTimeout", "user_conn_timeout"),
    // 官方 0.71 新增的顶层键（serde 里已经是 camelCase，这里只是为了
    // 折叠大小写：`PprofEnable` / `SSHTunnelGateway` 也要能读）。
    ("assetsDir", "assetsDir"),
    ("pprofEnable", "pprofEnable"),
    (
        "natholeAnalysisDataReserveHours",
        "natholeAnalysisDataReserveHours",
    ),
    ("httpPlugins", "httpPlugins"),
    ("sshTunnelGateway", "sshTunnelGateway"),
];

/// 把一份服务端配置的键名从 frp 风格规范化成 NFrp 风格（原地修改）。
pub fn normalize_server(root: &mut toml::Value) {
    let Some(t) = root.as_table_mut() else {
        return;
    };

    rename_all(t, SERVER_TOP);

    // frp 的 `bindPort` 表示"控制连接与工作连接共用同一个端口"，NFrp 用
    // `bind_port` 表示同一件事；另外还认一下更老的 `controlPort`。
    if !t.contains_key("bind_port") {
        if let Some(v) = t.remove("controlPort") {
            t.insert("bind_port".to_string(), v);
        }
    }

    hoist(
        t,
        &["transport"],
        &[
            ("tcpMux", "tcp_mux"),
            ("protocol", "transport_protocol"),
            // frp 的线协议版本。服务端**按魔术字自动识别**对端走 v1 还是 v2
            // （与官方 frps 的 `wire.CheckMagic` 一致），这一项只是为了
            // "原版 frps 配置能直接喂进来"而接受它。
            ("wireProtocol", "protocol"),
            ("heartbeatTimeout", "heartbeat_timeout"),
            // 空闲工作连接池上限。官方默认 5，nfrp 默认 0 = 不限。
            ("maxPoolCount", "max_pool_count"),
            // yamux 保活间隔 + 主端口 TCP keepalive。
            ("tcpMuxKeepaliveInterval", "tcp_mux_keepalive_interval"),
            ("tcpKeepalive", "tcp_keepalive"),
        ],
    );
    hoist(
        t,
        &["transport", "tls"],
        &[
            ("force", "tls_force"),
            // 服务端自定义证书 + mTLS。
            ("certFile", "certFile"),
            ("keyFile", "keyFile"),
            ("trustedCaFile", "trustedCaFile"),
        ],
    );

    hoist(t, &["auth"], &[("token", "token")]);
    hoist(
        t,
        &["log"],
        &[
            ("level", "log_level"),
            ("to", "log_to"),
            ("maxDays", "max_days"),
            ("disablePrintColor", "disable_print_color"),
        ],
    );

    // 内置面板：frp 放在 `[webServer]`
    hoist(
        t,
        &["webServer"],
        &[
            ("port", "dashboard_port"),
            ("user", "dashboard_user"),
            ("password", "dashboard_pwd"),
            // 官方把静态资源与 pprof 开关也放在 [webServer] 下。
            // 少这两行会静默忽略：用户以为开了 pprof / 换了面板，
            // 实际一个字节都没变。
            ("assetsDir", "assetsDir"),
            ("pprofEnable", "pprofEnable"),
        ],
    );
}

// ---------------------------------------------------------------------------
