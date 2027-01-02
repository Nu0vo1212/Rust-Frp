# Security Policy

NFrp is a Rust reimplementation of `fatedier/frp`, wire-compatible with frp v1 and v2.
This document describes how to report vulnerabilities, which versions receive fixes,
and the **security boundaries you must understand before deploying NFrp on an untrusted network**.

---

## Reporting a Vulnerability

**Please do not open a public GitHub Issue for security bugs.**

Preferred channel: **GitHub Private Vulnerability Reporting**
(`https://github.com/Nu0vo1212/Rust-Frp/security/advisories/new`).

Alternative: email the maintainer at <1503116017@qq.com> with the subject
`[NFrp Security] <short summary>`.

Include in your report:

- Affected version / commit and platform (`frps`, `frpc`, or both).
- Configuration needed to reproduce (redact real tokens, passwords, OIDC client secrets, and hostnames).
- Step-by-step reproduction, PoC, or minimal test case.
- Expected vs. actual behaviour and your assessment of impact.

**Response timeline:**

| Stage | Target |
|---|---|
| Acknowledgement | within 48 hours |
| Initial triage / severity assessment | within 7 days |
| Fix development and coordinated disclosure | typically within 90 days |

We will credit reporters in the advisory and release notes unless you ask to remain anonymous.
Please give us a reasonable window to ship a fix before public disclosure.

---

## Supported Versions

| Version | Supported |
|---|---|
| `0.7.x` (current: `0.7.11`) | Yes — security fixes land on the latest `0.7.x` release |
| `< 0.7.0` | No — upgrade to the latest `0.7.x` |

Security fixes are released as patch versions. Check `CHANGELOG.md` for the fixed version.

---

## Security Model & Known Boundaries

These are **design constraints derived from frp wire compatibility**, not oversights.
Know them before exposing `frps` or `frpc` to the public internet.

### 1. Transport authentication and certificates

- **v1 login uses `md5(token + timestamp)`.** The server enforces a freshness window
  (default ±300 s), but an attacker who captures one login packet can brute-force a
  weak `token` offline at ~1 MD5 per guess, independent of the window. Use a
  sufficiently random token (≥16 chars, mixed classes), or prefer v2 / OIDC.
  `frps` emits a startup warning for weak/placeholder tokens.
- **`transport.tls` encrypts but does not verify the peer certificate by default**
  (same as upstream frp: `InsecureSkipVerify = true`). It defends against passive
  snooping, **not active MITM**. Set `transport.tls.verifyServerCert = true` (with
  `trustedCaFile` where needed) for TCP/TLS and QUIC to enable verification.
  QUIC honours `verifyServerCert`; HTTPS proxies always verify certificates.
- **OIDC deployments must use TLS.** The OIDC `privilege_key` carries the raw access
  token in clear text on the login message. Without TLS, anyone on the path can steal it.

### 2. Identity and tenancy

- **`user` is self-reported by the client.** Even with `[[roles]]`, anyone holding the
  shared token can claim another user's name and inherit their role.
  `[[roles]]` is a guard against misconfiguration, **not tenant isolation**.
  For real isolation use OIDC (identity from a verified `sub`) or separate tokens and
  separate `frps` instances per tenant.
- **`[[httpPlugins]]` `NewUserConn` / `NewWorkConn`** are the extension hooks for
  custom admission policies; all user-facing paths (tcp, vhost, stcp, xtcp, sudp,
  visitor) pass through `NewUserConn`.

### 3. Exposed services

- **Dashboard / client web UI:** non-loopback listeners require full Basic Auth
  credentials (`dashboard_user` + `dashboard_pwd`, or `[webServer]` `user` +
  `password`), unless `allow_insecure_dashboard = true` is explicitly set.
  Hot reload refuses changes that would anonymise an exposed panel.
  Client web UI write endpoints require a local `Origin` (if sent) and the
  `X-Nfrp-Client: 1` header to stop CSRF / DNS rebinding.
- **VirtualNet (`vnet_port`) is plain TCP.** Registration and all tunnelled IP packets
  are unencrypted, matching upstream frp's vnet protocol. In OIDC mode the registration
  line carries the raw access token. Only run `vnet_port` on a trusted network or wrap
  it in an outer TLS/VPN layer. Inbound frames are capped at `MAX_IP_PACKET` and
  concurrent connections are bounded, but confidentiality is **not** provided.
- **xtcp P2P** keeps data off the server, but the server holds `secret_key` and creates
  `sid`, so it is not a trust boundary against a malicious `frps`.

### 4. Resource limits

Set these on public deployments: `max_total_conns`, `max_conns_per_client`,
`allowPorts`, `auth.tokenSource` (file/exec rather than an inline secret), and
`log_level` / audit log rotation (`maxFileMB`). Unauthenticated handshakes,
vhost visitors, and VirtualNet connections all have timeouts and concurrency gates,
but no single knob replaces network-level filtering (firewall / ACL).

### 5. Never commit real credentials

Configuration examples and test fixtures must use placeholders. Tokens, panel
passwords, OIDC client secrets, and proxy `secret_key` values are redacted in
`Debug` output, but serde serialisation preserves them verbatim — be careful with
`--gen-config` and log dumps.

---

## Hardening Checklist

1. Use OIDC or a high-entropy token; never use example values such as `your_secret_token`.
2. Enable `transport.tls.enable = true` plus `transport.tls.verifyServerCert = true`
   (and `trustedCaFile` for private CAs) on all public links.
3. Bind the dashboard to `127.0.0.1`, or set both user and password before binding to `0.0.0.0`.
4. Keep `vnet_port` off untrusted networks.
5. Restrict `allowPorts` and use IP ACLs / `allow_users` where applicable.
6. Rotate credentials via `auth.tokenSource` and keep `frps` / `frpc` on the latest `0.7.x`.

---

## 中文摘要

- **漏洞报告**：不要用公开 Issue；走 GitHub Private Vulnerability Reporting，或发邮件到
  <1503116017@qq.com>（标题 `[NFrp Security] ...`）。48 小时内确认，7 天内初判，通常 90 天内协调披露。
- **支持版本**：仅 `0.7.x` 最新补丁版；`< 0.7.0` 不再提供安全修复。
- **必须知道的安全边界**：v1 的 `md5(token+timestamp)` 强度完全取决于 token 随机性；
  官方兼容要求 `transport.tls` 默认**不校验证书**（可开 `verifyServerCert`）；
  OIDC 部署**必须配 TLS**；`user` 自报、`[[roles]]` 不是租户隔离；
  `vnet_port` 是**明文 TCP**，只应放在可信网络或外层 TLS/VPN 中。
- **面板**：非回环监听必须有完整 Basic Auth 凭据，热重载不会放行把对外面板改成匿名的配置；
  客户端管理界面写操作需要本机 `Origin` 与 `X-Nfrp-Client: 1`。
