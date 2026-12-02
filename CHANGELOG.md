# Changelog

格式参考 [Keep a Changelog 1.1.0](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

> 本文件的条目只从 `git log` 中可核对的事实提炼（仓库内**不存在** `docs/fix-log.md`，
> 因此没有可对齐的旧编号）。每条列出问题、结论与回归测试名；找不到可命名的
> 测试时写「未标注」，不拿 e2e 名称去冒充单元测试。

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
