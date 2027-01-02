# Changelog

格式参考 [Keep a Changelog 1.1.0](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

> 本文件的条目只从 `git log` 中可核对的事实提炼（逐轮历史记录另见 `docs/fix-log.md`
> 与 `SECURITY-ALL-FIXES.md`）。每条列出问题、结论与回归测试名；找不到可命名的
> 测试时写「未标注」，不拿 e2e 名称去冒充单元测试。

## [0.7.12] - 2027-01-02

2027-01-02 独立审计（177 项：high 12 / medium 58 / low 92 / info 15）的修复版本。
high 12/12 已修；medium 55 已修、2 条部分修（#37、#49）、1 条不适用（#41，v1 线协议规定）；
low/info 未处理。完整对照表见仓库外的审计修复报告。

### Security

- **0.7.12 / 2027-01-02** —— 问题：测试夹具与断言里硬编码了真实第三方平台 token
  （`client/src/tests.rs`、`common/src/frp_config/tests.rs` 的 `LOLIA_FRPC` 夹具共 4 处）；
  结论：全部换成占位符并同步断言，真实 token 已在对应平台吊销轮换；
  回归测试：`原版_frp_配置应当可以直接解析`（夹具断言，未单独命名）。
- **0.7.12 / 2027-01-02** —— 问题：跨租户嵌套 `locations` 可靠最长前缀匹配寄生于他人域名；
  结论：跨租户前缀重叠即判归属冲突（同租户嵌套保留）；回归测试：`跨租户不得用嵌套路径寄生域名`。
- **0.7.12 / 2027-01-02** —— 问题：WebSocket `poll_write` 部分写返回 `Pending` 时帧已入队，
  `write_all` 重试会把同一载荷重复发一帧；结论：记录 `pending_write` 已接受长度，重试只续写；
  回归测试：`部分写后重试不得重复发送载荷`。
- **0.7.12 / 2027-01-02** —— 问题：HTTPS 代理 `CONNECT` 用了关闭证书校验的 TLS 配置；
  QUIC 客户端硬编码跳过校验并忽略 `transport.tls.verifyServerCert`；
  结论：HTTPS 代理改用 `client_config_verifying`；QUIC 新增 `client_config_with_verify`，
  标准 QUIC 与 NLink QUIC 两条路径都按 `verifyServerCert` 决定是否校验（默认仍与官方 frpc 一致）；
  回归测试：`证书校验贯通_nlink_QUIC_且本地绑定生效`（QUIC 校验）等。
- **0.7.12 / 2027-01-02** —— 问题：热重载暴露面检查只看顶层字段，漏 `[webServer]` 回退；
  基线快照会吸收未生效字段形成两步绕过；结论：统一用 `effective_*()` 判定，基线只更新可热改字段；
  回归测试：`webserver_段落启动的面板不得靠热重载清空鉴权`、`不可热改字段不得被吸收进热重载基线`。
- **0.7.12 / 2027-01-02** —— 问题：客户端管理界面不校验 `Host`，DNS rebinding 可读状态与代理列表；
  结论：按实际监听地址校验 Host（回环监听只认回环 Host；非回环监听认回环 + 字面 IP + 绑定主机名/本机主机名），
  新增 `webServer.allowNonLoopbackHost`（默认 false）作为显式逃生开关；回归测试：`host_校验按监听地址区分`。
- **0.7.12 / 2027-01-02** —— 问题：QUIC 传输静默忽略 `transport.proxyURL` 与 `connectServerLocalIP`；
  结论：`proxyURL` 与 QUIC 组合明确报错；`connectServerLocalIP` 解析后作为 quinn 的本地 bind；
  回归测试：`quic_本地出口绑定`、`quic_与_proxy_url_组合必须明确报错`。
- **0.7.12 / 2027-01-02** —— 问题：`httpPlugins` 默认关闭 TLS 校验；结论：`tlsVerify` 默认改为 true，
  显式 `tlsVerify = false` 仍可关；回归测试：`插件端点默认校验证书`。
- **0.7.12 / 2027-01-02** —— 问题：`wintun.dll` 从 CWD / 裸文件名默认搜索顺序加载（DLL 预置提权）；
  结论：只认 `NFRP_WINTUN_DLL`、可执行文件同目录、System32（`LOAD_LIBRARY_SEARCH_SYSTEM32`）；
  回归测试：`缺少_dll_时报错要可操作`、`非管理员创建网卡要给提权提示`。
- **0.7.12 / 2027-01-02** —— 问题：审计日志字段原样写入（换行可伪造、体积无界）；
  结论：字段按字符边界截断 512 字节并把控制字符换成空格；回归测试：`审计字段超长与控制字符被清洗`。
- **0.7.12 / 2027-01-02** —— 问题：`CONNECT` 目标主机名未校验即拼入请求行与 `Host` 头；
  结论：字符集校验 + IPv6 方括号；回归测试：`connect_目标主机名不得注入头部`。
- **0.7.12 / 2027-01-02** —— 问题：vhost dot-segment 只检查未解码路径，`%2f` / `%5c` 可绕过；
  结论：单次百分号解码后再分段；回归测试：未标注（见 `server/src/vhost/http/tests.rs`）。
- **0.7.12 / 2027-01-02** —— 问题：`api_v2` 枚举闸可被任意过滤键绕过，`/api/v2/ports` 泄漏租户代理名；
  结论：按端点实际生效的过滤键判定并给 `/ports` 加闸 + `?user=` 过滤；回归测试：`被忽略的过滤键不得绕过枚举闸`。
- **0.7.12 / 2027-01-02** —— 问题：客户端接受服务端下发的过宽网段（`prefix = 0` 会装默认路由）、
  DNS 应答未校验来源地址、`NewWorkConn` / `Ping` 的 `Debug` 泄漏 `privilege_key`；
  结论：`prefix < 8` 拒绝建卡、校验 DNS 应答来源、`Debug` 脱敏；
  回归测试：`服务端下发的过宽网段必须拒绝`、`凭证字段的_debug_必须脱敏但不影响序列化`。
- **0.7.12 / 2027-01-02** —— 问题：cargo audit 对发布依赖报 4 条公告（`serde_json` 1.0.151：
  RUSTSEC-2026-0649 / 0650 / 0659；`p521` 0.14.0：RUSTSEC-2026-0662，均在 SSH 网关依赖链上）；
  结论：`serde_json` 升到 1.0.158、`p521` 升到 0.14.1（连带 `ecdsa` 0.17.0 → 0.17.1）；
  回归测试：未标注（`cargo audit` + `cargo test --workspace` 全量 1077 通过）。

### Fixed

- **0.7.12 / 2027-01-02** —— 问题：Windows TUN 的 `Drop` 只 `sleep(20ms)` 就释放 session（读线程仍可能在内）；
  结论：保存读线程 `JoinHandle`，`Drop` 先 `SetEvent(stop_event)` 再 `join()`，之后才 `rx.close()` / `end_session` / `close_adapter`。
  复核补强：内层 drain 循环每取一个包前也非阻塞检查一次停止事件，避免持续入站流量下 `join()` 被拖住；
  读循环抽成可单测的状态机，回归测试：`读循环_持续有包时停止信号也必须退出`、`读循环_等待阶段停止直接退出`、
  `读循环_取尽后回到等待_再收到停止`、`读循环_取包致命错误直接退出`、`停止事件_置位后_stop_signaled_为真且可反复检查`。
- **0.7.12 / 2027-01-02** —— 问题：主监听 `accept` 出错用 `?` 直接杀掉整个服务端；结论：记日志 + 短暂退避 + `continue`；
  回归测试：未标注。
- **0.7.12 / 2027-01-02** —— 问题：vhost 访客连接不受 `max_total_conns` / `max_conns_per_client` 约束，
  且 spawn 前无首字节超时（slowloris）；结论：全局 permit + RAII 归还、`VISITOR_FIRST_BYTE_TIMEOUT = 12s`；
  回归测试：`vhost_数据面受全局连接数限制并在结束后归还`、`vhost_访客首包超时不得永久挂住`。
- **0.7.12 / 2027-01-02** —— 问题：VirtualNet 明文 TCP 无限并发、入站帧未按 `MAX_IP_PACKET` 限制；
  结论：`MAX_VNET_CONNS = 256` 信号量 + 超限帧丢弃（明文传输保留，属官方兼容取舍）；回归测试：未标注。
- **0.7.12 / 2027-01-02** —— 问题：上游响应 `Content-Length` 非法时静默当 0，keep-alive 下可能跨访客串响应；
  结论：非法 CL 不转发响应体、访客侧回 `Connection: close` 并关闭、同步关闭上游、记 debug 日志；
  回归测试：`上游非法_content_length_不转发响应体并关闭双端`。
- **0.7.12 / 2027-01-02** —— 问题：WebSocket 升级读头无总超时（预认证 slowloris）；结论：`ws::accept` / `ws::connect` 共用
  `read_upgrade_head`，整个升级读头阶段总预算 10s，超时 shutdown 底层连接并返回 Handshake 错误；
  回归测试：`升级半截头超时必须关闭`、`frpc_websocket_升级_e2e_回归`。
- **0.7.12 / 2027-01-02** —— 问题：带宽限速转发只给一个方向设超时，超时后另一个 copy task 被 detach 泄漏 socket；
  结论：任意一方结束（半关闭）后才给另一方 10s 宽限，超时或出错一律 abort 另一方向；
  回归测试：`双向转发超时必须返回并释放两条流`、`一方结束后宽限超时必须取消另一方向`、`长连接不受宽限影响`。
- **0.7.12 / 2027-01-02** —— 问题：KCP 写侧队列（`app_rx` / `net_rx` / `SessionTx` / `pkt_tx`）无界，
  `accept()` 对任意 UDP 源建会话；结论：`app_rx` / `net_rx` 有界 128（满则反压，可靠不丢）、
  `SessionTx` / `pkt_tx` 有界 1024 满即丢、`poll_write` 用 `PollSender` 原子入队、`waitsnd` 闸门 64，
  新建会话令牌桶 + KCP 头校验；回归测试：`写队列满再恢复后字节流完整`、`双端压测反压生效且字节流完整`、
  `非法_kcp_头不得建立会话`。
- **0.7.12 / 2027-01-02** —— 问题：NatHole 指纹表 / 回报表无上限（客户端可控指纹可撑爆）；
  结论：两张表均 4096 条上限，满时按 `last_update` / `created` 批量淘汰最旧 1/8，key 按字节限长 256，
  单 key 分数列表限 32；回归测试：`指纹_key_按字节限长`、`单_key_分数列表有上限`、`指纹表满时按最旧批量淘汰`。
- **0.7.12 / 2027-01-02** —— 问题：QUIC 每条流在取未认证名额前就 spawn（标准 QUIC 与 NLink QUIC 两条入口）；
  结论：准入在 `accept_bi` 之后、`spawn` 之前完成，endpoint 级并发流上限 1024，超限 reset 丢流；
  回归测试：`并发流超过上限时被丢弃`、`并发流在准入放行时都能处理`、`准入被拒时流被丢弃`。
- **0.7.12 / 2027-01-02** —— 问题：SUDP 桥接不带全局连接配额、每桥中继通道 1024 可缓冲约 128 MiB；
  结论：spawn 前取全局连接名额，通道容量降到 64（每桥约 8 MiB，实测吞吐 7.0 vs 7.2 MiB/s）；
  回归测试：`sudp_桥接占全局连接名额且队列有界`、`sudp_中继通道深度_64_的吞吐可以接受`。
- **0.7.12 / 2027-01-02** —— 问题：客户端 UDP 代理每个 visitor 无界建会话（socket + 2 task）；
  结论：`MAX_UDP_SESSIONS = 256`，会话带活动时间、满时先回收空闲过期条目；回归测试：`udp_会话数达到上限必须拒绝`、
  `udp_会话过期后可以重新接纳新访客`。
- **0.7.12 / 2027-01-02** —— 问题：Knock 校验在数据面 accept 循环里阻塞最多 2s；结论：移入独立任务，
  并给在途敲门登记 `(ip, port) → watch` 信号，数据连接先等这次敲门出结果（最多 2s）再判定；
  回归测试：`未敲门连接的校验不阻塞_accept_循环`、`敲完立刻连必须放行`。
- **0.7.12 / 2027-01-02** —— 问题：vhost ACL 拒绝在 accept 循环里同步落盘审计（可被放大刷盘）；
  结论：移出循环，5s 窗口最多放行 2 条、折叠条数写进下一条事件，另起 5s 空闲任务汇总尾数，不静默丢失；
  回归测试：`acl_拒绝事件带折叠计数`、`acl_拒绝审计按窗口折叠`、`acl_拒绝折叠计数的尾数可以被取走`。
- **0.7.12 / 2027-01-02** —— 问题：`http1::read_request` 无读超时、缓冲上限与头/体混用；SNI 嗅探无读超时；
  管理界面预认证无并发上限；`--check` preflight 漏 vnet / NLink QUIC 校验；结论：10s 读超时 + 请求体 1 MiB 上限、
  SNI 10s 超时、`MAX_WEB_CONNS = 64`、preflight 复用启动同款校验；回归测试：`读请求超时必须返回`、
  `请求头超过_max_head_就停`、`请求体不得超过_max_body`、`嗅探超时必须返回错误`、`管理界面并发连接上限生效`、
  `preflight_必须校验_vnet_与_nlink_quic`。
- **0.7.12 / 2027-01-02** —— 问题：chunked trailer 绕过 `MAX_BODY`、重复 `Transfer-Encoding` 只读第一个、Snappy 解压无输出上限、
  PROXY v2 地址块无上限、非法 PROXY 头与"未收全"共用哨兵、SUDP visitor 绕过 `NewUserConn` 插件闸、
  打洞丢包日志无限流、`allowPorts` 空条目静默降级为不限制；结论：逐项加限与校验；
  回归测试：`v2_超长地址块不得无限等待`、`snappy_解压输出必须有上限` 等。
- **0.7.12 / 2027-01-02** —— 问题：`config/tests.rs` 三条脱敏 / serde 断言恒真或恒假；结论：断言改同源常量、补 `secret_key`
  泄漏断言并改为完整 serde 往返；回归测试：`common/src/config/tests.rs` 对应三条（未改名）。

### Changed

- **0.7.12 / 2027-01-02** —— 行为收紧：`httpPlugins[].tlsVerify` 默认 `false → true`；自签证书的 https 插件部署需显式
  `tlsVerify = false`。官方 frp 默认是 false。
- **0.7.12 / 2027-01-02** —— 行为变更：`webServer.allowNonLoopbackHost` 新增（默认 false）；反代 / 自定义域名访问面板会被 403。
- **0.7.12 / 2027-01-02** —— 行为变更：QUIC + `transport.proxyURL` 由静默忽略改为直接报错
  （`transport.proxyURL 与 QUIC 传输不兼容（代理仅支持 TCP），请改用 tcp 传输或去掉 proxyURL`）。
- **0.7.12 / 2027-01-02** —— 行为收紧：HTTPS 代理 `CONNECT` 强制校验上游证书；QUIC 显式开 `verifyServerCert` 时真校验。
- **0.7.12 / 2027-01-02** —— 新增 `SECURITY.md`（安全模型、已知边界、漏洞报告渠道）；新增独立审计修复对应的回归测试 52 条
  （1025 → 1077）；CRLF 等格式无变化。

### 兼容基线（2027-01-02 修订，不升版本号）

- **0.7.12 / 2027-01-02** —— 问题：上游兼容基线钉在官方 frp `0.71.0`，上游已发 `0.72.0` / `0.72.1` / `0.73.0`，
  差分台只出现两条版本号输出差异（`cli/server-version`、`cli/client-version`），issue #2 / #3 / #6 仍未关闭；
  结论：`FRP_WIRE_VERSION` 与 `scripts/upstream-version.txt` 推进到 `0.73.0`（`-v` 输出裸 `0.73.0`），
  语料库、反向互通 / OpenWrt 脚本与文档同步；关闭 #2 / #3 / #6。版本号保持 `0.7.12`，重新出包也不升版本号；
  回归测试：`frp_兼容版本号必须是三段式纯数字`（既有）；官方 0.73.0 差分与双向互通在 CI 实跑（关闭 #2 / #3 / #6）。

## [0.7.11] - 2026-12-02

### Added

- **0.7.11 / 2026-12-02** —— 问题：「与官方 frp 行为一致」此前只靠人工比对和单方向
  interop 冒烟守，上游每发一版都可能悄悄改掉 CLI 选项、配置报错或握手字段；
  结论：新增上游差分台 `scripts/upstream_diff.py`，把 CLI / 配置语料库 / 日志事件 /
  双向 wire+数据面量化成 JSON 报告，未登记的差异直接红灯，已登记的差异逐条写理由在
  `scripts/upstream-diff-whitelist.json`；回归测试：`scripts/upstream_diff.py`（CI `e2e smoke`）。
- **0.7.11 / 2026-12-02** —— 问题：配置语料库（22 条合法/非法 TOML）对比官方 0.71.0 时
  发现**单文件内代理重名**在 `frpc verify` 阶段被放行，官方却报 `proxy name [x] is duplicated`，
  属于"校验通过但起不来"的假绿灯；结论：在 `parse_client` 阶段补上唯一性检查（代理 + 访客）；
  回归测试：语料库 `client-duplicate-name`（`scripts/upstream-corpus/`）。
- **0.7.11 / 2026-12-02** —— 问题：上游发版后没有人会主动去验兼容性；结论：新增
  `upstream-watch.yml`，每天查 fatedier/frp 最新 Release，有新版就跑差分、上传报告并开/追加
  issue，版本钉在 `scripts/upstream-version.txt`；回归测试：workflow 自身（手动 dispatch 可验）。
- **0.7.11 / 2026-12-02** —— 问题：wire 编码、PROXY protocol 解析、CIDR 匹配这三块直接读对端
  字节，单测只覆盖想得到的分支；结论：补 wire golden（字面量钉住 v1/v2 帧）、proptest 属性测试、
  Miri 门、混沌 e2e（服务端/客户端强杀重启、传输中 RST）、fuzz 新增 `cidr` / `proxy_protocol`；
  回归测试：`common/tests/wire_golden.rs`、`common/tests/proptests.rs`、`scripts/e2e_chaos.py`。
- **0.7.11 / 2026-12-02** —— 问题：发布包只有 SHA256 + cosign，缺依赖清单；打包用的
  `tarfile.open("w:gz")` 会把当前时间写进 gzip 头，同一份输入每次 sha256 都不同；结论：新增
  CycloneDX SBOM（`scripts/gen_sbom.py`，serialNumber 由内容派生）并纳入校验和/签名范围，
  打包时间戳归零（`scripts/check_reproducible.py` 双跑比对，CI 强制）；
  回归测试：`scripts/check_reproducible.py`。
- **0.7.11 / 2026-12-02** —— 问题：OpenWrt 只有目录里的示例脚本，没有可安装的包，也没有
  systemd 单元；结论：新增 `scripts/build_ipk.py`（确定性 ipk：二进制 + procd 脚本 + UCI 配置 +
  conffiles，自检包内文件与 control 字段），init 脚本支持 `/etc/config/frps|frpc`
  （`enabled` / `config` / `log_level`，无 UCI 环境时保持原行为），Linux 包内附
  `packaging/systemd/*.service`；回归测试：`build_ipk.py` 内置自检 + `scripts/e2e_openwrt.py`。
- **0.7.11 / 2026-12-02** —— 问题：二进制里 vnet / ssh_gateway / kcp / pprof 无法裁剪，
  "只要 tcp/http" 的部署也得带着这些代码；结论：四者各自成为 cargo feature，**默认全开**
  （发布产物的代码路径与 0.7.10 完全一致），关掉后配置里开启会在启动/`--check` 阶段明确报错；
  回归测试：CI `cargo check --workspace --no-default-features`。
- **0.7.11 / 2026-12-02** —— 问题：品牌名在个别资源里写成 `NFRp`；结论：统一为 `NFrp`
  （只改展示文案，crate 名 `nfrp-*`、二进制名 `frps`/`frpc`、协议输出不动）；
  回归测试：未标注（纯文案）。

## [Unreleased]

### Docs

- **Unreleased · 2026-11-21** —— 问题：README 里 pprof 被写成「Unix 有，Windows 501」，
  且 SSH 网关 e2e 的覆盖情况描述过期；结论：改为「仅 64 位 Unix 支持，Windows / Android /
  32 位 ARM / MIPS 一律 501」，并写明 tcpmux / stcp 数据面 e2e 自 0.7.8 起已覆盖；
  回归测试：未标注（纯文档）。提交 `3893553`。
- **Unreleased · 2026-11-21** —— 问题：README 暗示 0.7.8 / 0.7.10 已发布到 crates.io；
  结论：如实写明 crates.io 仍停在 0.7.7，0.7.8 与 0.7.10 只有 GitHub Release 包；
  回归测试：未标注（纯文档）。提交 `c2ee48e`。
- **Unreleased · 2026-11-21** —— 问题：OpenWrt 交付报告里「ring 不支持 MIPS」的旧结论
  仍然留着；结论：更正为 ring 不是阻塞、0.7.10 起正式出包；
  回归测试：未标注（报告文档 `run/OPENWRT-REPORT.md`）。提交 `44ca7af`。

## [0.7.10] - 2026-11-21

### Added

- **0.7.10 / 2026-11-21** —— 问题：Android 包一直靠本机手工打（`README-ANDROID.md`
  只躺在仓库外，CI 上 `pack_android.py` 直接 raise），且该文件内容还停在 0.5.5；
  结论：把 README 收进 `assets/`，给 `pack_android.py` 加 `--out` / `--no-sync-release`，
  由 `release.yml` 的 `build-android` 在 ubuntu-latest 上编 aarch64 与 x86_64 并产出
  `nfrp-android.zip`，checksums 与 cosign 自动覆盖；
  回归测试：未标注（CI 工作流）。提交 `1169cc0`。

### Changed

- **0.7.10 / 2026-11-21** —— 问题：32 位 MIPS 此前只验过 `-v`，属于「实验性 best effort」，
  不能算可交付；结论：在 qemu 里对 mipsel_24kc / mips_24kc 各跑一遍 nfrp-server +
  nfrp-client（token + `transport.tls.enable`），把本地 HTTP 经 remotePort 穿透并校验内容，
  MIPS 由此转为正式出包；CI cross-build 的 artifact 名也与 Release 包名对齐；
  回归测试：未标注（qemu 手工端到端穿透）。提交 `763a520`。
- **0.7.10 / 2026-11-21** —— 问题：`make_src_tarball.py` 只排除 `target`，交叉编译产生的
  `target-linux` / `target-cross` 会被打进源码包（曾到 209 MB）；
  结论：排除所有 `target*` 同级目录；
  回归测试：未标注。提交 `763a520`。

### Fixed

- **0.7.10 / 2026-11-21** —— 问题：CI 的 MIPS 断言要求静态链接，但 OpenWrt SDK 的 gcc
  默认产出 PIE 动态链接（interpreter 为 `/lib/ld-musl-<arch>-sf.so.1`），
  被误判成 ring 不支持；结论：断言放宽为「必须是 32 位 MIPS ELF，且静态或 interpreter
  指向 ld-musl」，并补 `STAGING_DIR`；
  回归测试：未标注（CI 断言）。提交 `525ba2b`。
- **0.7.10 / 2026-11-21** —— 问题：rootfs smoke 的两项 `frpc init` / `frps init` 恒报
  「缺少 respawn / stdout=logd / stderr=logd」，实际是 mock 环境没放 `/usr/bin/frpc|frps`，
  `start_service()` 在 `[ -x "$BIN" ]` 的第一道门就 return；结论：mock 前先放占位可执行文件；
  回归测试：`scripts/e2e_openwrt.py` 的 `frpc init: respawn/logd/reload`、
  `frps init: respawn/logd/reload`（解析逻辑由 `scripts/test_e2e_openwrt.py` 的
  `TestProcdLog` 覆盖）。提交 `2f0aa0f`。
- **0.7.10 / 2026-11-21** —— 问题：openwrt rootfs smoke 的 `run:` 续行 `\` 被 YAML 折叠成
  「转义空格」，argv 出现带前导空格的参数，argparse 报 `required: --bin-dir`；
  结论：两处改成 `|` 块标量；
  回归测试：未标注（CI 工作流）。提交 `b5a4fd6`。

### Removed

- **0.7.10 / 2026-11-21** —— 问题：误加的 `release-ghcr.yml` 与 `release.yml` 重复，
  打 tag 时会重复构建；结论：删除该工作流（362 行）；
  回归测试：未标注。提交 `e463dc1`。
