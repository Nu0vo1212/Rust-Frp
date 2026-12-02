#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""上游差分台：把**官方 frp** 与 NFrp 放在同一组用例上逐项对比。

为什么需要它
------------
本项目的核心承诺是「与官方 frp 行为一致」。这句话此前只靠人工比对和
`e2e_interop_reverse.py` 两个方向的冒烟来守，属于「想起来才验」。
上游每发一版（0.71.0 -> 0.72.0）都可能悄悄改掉：CLI 选项名、配置键、
严格模式的报错、握手字段、日志里的关键事件。这一层把「不一致」变成
可执行的检查，产出机器可读的 JSON。

比什么
------
1. **CLI**：`-v` 的裸版本号、`--help` 里的选项名/短选项/默认值；
2. **配置**：`scripts/upstream-corpus/` 的合法/非法 TOML，逐条比较
   「接受还是拒绝」以及**报错分类**（语法 / 未知字段 / 类型 / 范围 /
   重复 / 缺字段 / 不支持的代理类型）；
3. **日志**：同一套流量下，两边的关键事件序列（监听 / 登录 / 建代理 /
   工作连接）是否都出现且次数一致；
4. **wire + 数据面**：官方 frps <-> NFRp frpc、NFRp frps <-> 官方 frpc
   两个方向各跑 tcp + http，校验隧道里收到的字节完全一致
   （含 0x00-0xFF 全字节载荷）。

白名单
------
差异不一定都是缺陷：例如 NFRp 多了 `--check`（官方没有）、
`--port` 与官方的 `--bind-port` 是同一个短选项 `-p`。
白名单文件 `scripts/upstream-diff-whitelist.json` 只允许**逐条写明理由**
的豁免；未登记的差异一律让进程非零退出。白名单不能全部豁免（下面有
上限断言），避免它退化成「一键忽略」。

用法
----
    python scripts/upstream_diff.py --bin-dir target/release
    python scripts/upstream_diff.py --bin-dir /opt/nfrp --only cli,config
    python scripts/upstream_diff.py --bin-dir target/release \
        --json tmp/upstream-diff/report.json --official-version 0.71.0

退出码
------
    0 没有未登记差异 / 1 存在未登记差异或用例失败 / 2 环境准备失败
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import http.server
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
import urllib.request
import zipfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "scripts" / "upstream-corpus"
DEFAULT_WHITELIST = ROOT / "scripts" / "upstream-diff-whitelist.json"
DEFAULT_CACHE = ROOT / "tmp" / "interop-cache"
VERSION_FILE = ROOT / "scripts" / "upstream-version.txt"


def pinned_version() -> str:
    """上游版本只有一处真源：scripts/upstream-version.txt（工作流也读它）。"""
    try:
        return VERSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        raise SystemExit(f"缺少 {VERSION_FILE}（里面应当只有一行版本号，例如 0.71.0）")

# 白名单里允许出现的最多条目数。超过这个数说明大家开始「批量忽略」，
# 差分台就失去意义了 —— 宁可红着让人处理。
MAX_WHITELIST_ENTRIES = 24

KINDS = ("cli", "config", "log", "wire")
CASES: list[dict] = []


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------
def log(msg: str) -> None:
    print(msg, flush=True)


def record(kind: str, case: str, status: str, detail: str = "", **extra) -> None:
    """status: pass / fail / diff(待白名单裁决) / known(已豁免)。"""
    item = {"kind": kind, "case": case, "status": status, "detail": detail}
    item.update(extra)
    CASES.append(item)
    mark = {"pass": "ok  ", "fail": "FAIL", "diff": "DIFF", "known": "known"}[status]
    line = f"  [{mark}] {kind}/{case}"
    if detail:
        line += f" — {detail}"
    log(line)


def exe(name: str) -> str:
    return name + ".exe" if os.name == "nt" else name


def find_bin(bin_dir: Path, name: str) -> Path:
    for candidate in (bin_dir / exe(name), bin_dir / name):
        if candidate.exists():
            return candidate
    raise SystemExit(f"在 {bin_dir} 里找不到 {name}（先 cargo build --release --workspace）")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            try:
                s.connect(("127.0.0.1", port))
                return True
            except OSError:
                time.sleep(0.05)
    return False


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], timeout: float = 60.0) -> tuple[int, str]:
    """跑一条命令，返回 (退出码, 合并后的输出)。超时按失败处理。"""
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124, "<timeout>"
    return p.returncode, p.stdout.decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# 官方产物：缓存 / 下载 / 校验
# ---------------------------------------------------------------------------
def platform_asset(version: str) -> tuple[str, str]:
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if arch is None:
        raise SystemExit(f"不支持的 CPU 架构：{machine}")
    if sys.platform.startswith("win"):
        return f"frp_{version}_windows_{arch}.zip", "zip"
    if sys.platform.startswith("linux"):
        return f"frp_{version}_linux_{arch}.tar.gz", "tar.gz"
    if sys.platform == "darwin":
        return f"frp_{version}_darwin_{arch}.tar.gz", "tar.gz"
    raise SystemExit(f"不支持的操作系统：{sys.platform}")


def ensure_official(version: str, cache: Path) -> tuple[Path, str]:
    """返回 (官方二进制目录, 归档 sha256)。

    校验和策略与 e2e_interop_reverse.py 一致：官方提供 checksums 文件就按官方值；
    拿不到就首次记录实际值（TOFU），后续比对 —— 不伪造「已验证」。
    """
    asset, kind = platform_asset(version)
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / asset
    stamp = cache / (asset + ".sha256")
    if not archive.exists():
        url = f"https://github.com/fatedier/frp/releases/download/v{version}/{asset}"
        log(f"  下载官方 frp v{version}：{url}")
        part = archive.with_suffix(archive.suffix + ".part")
        last: Exception | None = None
        for attempt in range(1, 4):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "nfrp-upstream-diff/1.0"})
                with urllib.request.urlopen(req, timeout=180) as r, open(part, "wb") as f:
                    shutil.copyfileobj(r, f)
                part.replace(archive)
                last = None
                break
            except Exception as e:  # noqa: BLE001 - 重试三次后报错
                last = e
                log(f"  下载失败（{attempt}/3）：{e}")
                time.sleep(1.5 * attempt)
        if last is not None:
            raise SystemExit(f"下载官方 frp 失败：{last}")
    digest = file_sha256(archive)
    if stamp.exists():
        recorded = stamp.read_text(encoding="utf-8").strip()
        if recorded and recorded != digest:
            raise SystemExit(
                f"官方归档 sha256 与首次记录不一致：\n  记录 {recorded}\n  实际 {digest}\n"
                "如果确认是官方重新打包，删除该 .sha256 旁路文件后重跑。"
            )
    else:
        stamp.write_text(digest + "\n", encoding="utf-8")

    out = cache / f"official-{version}"
    if not (out / exe("frps")).exists():
        out.mkdir(parents=True, exist_ok=True)
        if kind == "zip":
            with zipfile.ZipFile(archive) as z:
                z.extractall(out)
        else:
            with tarfile.open(archive, "r:gz") as t:
                t.extractall(out)
        nested = [p for p in out.iterdir() if p.is_dir()]
        if len(nested) == 1 and (nested[0] / exe("frps")).exists():
            for f in nested[0].iterdir():
                f.replace(out / f.name)
            nested[0].rmdir()
    if not (out / exe("frps")).exists():
        raise SystemExit(f"官方产物里找不到 frps：{out}")
    return out, digest


# ---------------------------------------------------------------------------
# 1) CLI
# ---------------------------------------------------------------------------
FLAG_RE = re.compile(r"^\s+(?:-(\w),\s+)?(--[A-Za-z0-9._-]+)", re.M)
DEFAULT_RE = re.compile(r"\(default ([^)]*)\)")


def parse_help(text: str) -> dict[str, dict[str, str]]:
    """从 --help 文本里抽出 long 选项 -> {short, default}。"""
    flags: dict[str, dict[str, str]] = {}
    for m in FLAG_RE.finditer(text):
        short, long = m.group(1) or "", m.group(2)
        line_end = text.find("\n", m.end())
        tail = text[m.end() : line_end if line_end != -1 else len(text)]
        dm = DEFAULT_RE.search(tail)
        flags[long] = {"short": short, "default": dm.group(1) if dm else ""}
    return flags


def cli_diff(side: str, nfrp_bin: Path, official_bin: Path, extensions: set[str]) -> None:
    kind = "cli"
    nfrp_help = run([str(nfrp_bin), "--help"])[1]
    official_help = run([str(official_bin), "--help"])[1]

    # -v 必须逐字节一致：面板/启动器会解析它来决定下发 INI 还是 TOML。
    n_code, n_ver = run([str(nfrp_bin), "-v"])
    o_code, o_ver = run([str(official_bin), "-v"])
    n_ver, o_ver = n_ver.strip(), o_ver.strip()
    if n_code == 0 and o_code == 0 and n_ver == o_ver:
        record(kind, f"{side}-version", "pass", f"-v = {n_ver}")
    else:
        record(
            kind,
            f"{side}-version",
            "diff",
            f"nfrp={n_ver!r}(rc={n_code}) official={o_ver!r}(rc={o_code})",
        )

    n_flags = parse_help(nfrp_help)
    o_flags = parse_help(official_help)
    if not n_flags or not o_flags:
        record(kind, f"{side}-help-parse", "fail", "解析不出 --help 里的选项")
        return

    for long, meta in sorted(n_flags.items()):
        case = f"{side}-flag{long}"
        if long not in o_flags:
            # NFRp 独有的选项：白名单里逐条列出来的才算"扩展"，否则是新出现的
            # 对外接口 —— 那必须显式登记理由（否则用户会以为它是官方选项）。
            if long in extensions:
                record(kind, case, "known", f"NFRp 扩展（官方无 {long}）")
            else:
                record(kind, case, "diff", f"NFRp 独有且未登记（官方无 {long}）")
            continue
        o_meta = o_flags[long]
        problems = []
        if meta["short"] != o_meta["short"]:
            problems.append(f"短选项 nfrp={meta['short'] or '-'} official={o_meta['short'] or '-'}")
        # 默认值只比较两边都写出来的项：Go 的 usage 文案格式与 clap 不同，
        # 一边没写默认值不代表行为不同。
        if meta["default"] and o_meta["default"] and meta["default"] != o_meta["default"]:
            problems.append(f"默认值 nfrp={meta['default']} official={o_meta['default']}")
        if problems:
            record(kind, case, "diff", "；".join(problems))
        else:
            record(kind, case, "pass")

    # 官方有、NFRp 没有的选项：只统计不逐条失败 —— 这是能力缺口清单，
    # 全量塞进白名单会把真正的差异淹掉。
    missing = sorted(set(o_flags) - set(n_flags))
    record(
        kind,
        f"{side}-official-only-flags",
        "pass",
        f"{len(missing)} 个官方选项 NFRp 未实现：" + (", ".join(missing) if missing else "无"),
    )


# ---------------------------------------------------------------------------
# 2) 配置语料库
# ---------------------------------------------------------------------------
# 顺序 = 判定优先级。**语义桶在前，"TOML 解析失败"这类外层前缀在最后**：
# 官方 Go 版的 toml 库给所有错误都加 `toml:` 前缀（连"键重复"也是），
# 先把 `toml:` 当 syntax 会让 duplicate/range/type 全部被吞成 syntax，
# 两边分类就永远对不上。
ERROR_BUCKETS: list[tuple[str, re.Pattern[str]]] = [
    ("duplicate", re.compile(r"already defined|duplicated|duplicate key|重复|already exists", re.I)),
    ("unknown-field", re.compile(r"unknown field|unknown key|未知字段|未识别|unknown configuration", re.I)),
    ("unsupported-proxy", re.compile(r"unknown proxy type|不受支持|unsupported proxy|invalid proxy", re.I)),
    # 端口越界在 TOML 里表现为 `invalid value: integer ... expected u16`；
    # 必须排在 type 之前，否则会被当成类型错误。
    ("range", re.compile(r"must be in the range|out of range|范围|65535|invalid value: integer", re.I)),
    ("type", re.compile(r"cannot unmarshal|into int|into string|invalid type|类型|expected .* but found", re.I)),
    ("missing", re.compile(r"should not be empty|is required|缺|不能为空|missing", re.I)),
    ("syntax", re.compile(r"toml|incomplete|expected character|invalid string|expected `|语法|解析|parse error|invalid table header|invalid character", re.I)),
]


def error_bucket(text: str) -> str:
    for name, pat in ERROR_BUCKETS:
        if pat.search(text):
            return name
    return "other"


# 只说明"失败"而不说明"为什么失败"的行：拿它们比对报错等于什么都没比。
HEADER_LINE = re.compile(
    r"^(配置校验失败：|配置校验通过：|Error:|Caused by:|警告：|warning:)", re.I
)


def error_text(text: str) -> str:
    """把命令输出压成"真正的报错正文"。

    anyhow 会先打 `Error: <外层上下文>`，真正的原因在 `Caused by:` 的各行里；
    `frpc verify` 则是"配置校验失败：<路径>" + 下一行原因。
    只取第一行的话，两边都只剩一句"失败"，比对不出任何东西（第一版差分台
    就是这么把 6 条报错全判成 `other` 的）。
    """
    parts: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or "syntax is ok" in line or HEADER_LINE.match(line):
            continue
        parts.append(re.sub(r"^\d+:\s*", "", line))
    return " | ".join(parts)


def config_diff(bin_dir: Path, official_dir: Path) -> None:
    kind = "config"
    manifest = json.loads((CORPUS / "manifest.json").read_text(encoding="utf-8"))
    for case in manifest["cases"]:
        cid, side, rel, expect = case["id"], case["side"], case["file"], case["expect"]
        path = CORPUS / rel
        if side == "server":
            n_cmd = [str(find_bin(bin_dir, "nfrp-server")), "--check", "-c", str(path)]
            o_cmd = [str(official_dir / exe("frps")), "verify", "-c", str(path)]
        else:
            n_cmd = [str(find_bin(bin_dir, "nfrp-client")), "verify", "-c", str(path)]
            o_cmd = [str(official_dir / exe("frpc")), "verify", "-c", str(path)]

        n_code, n_out = run(n_cmd)
        o_code, o_out = run(o_cmd)
        n_verdict = "accept" if n_code == 0 else "reject"
        o_verdict = "accept" if o_code == 0 else "reject"
        extra = {
            "side": side,
            "file": rel,
            "expect": expect,
            "note": case.get("note", ""),
            "official": {"rc": o_code, "verdict": o_verdict, "message": error_text(o_out)[:600]},
            "nfrp": {"rc": n_code, "verdict": n_verdict, "message": error_text(n_out)[:600]},
        }

        if o_verdict != expect:
            record(kind, cid, "fail", f"语料表写的是 {expect}，官方实测 {o_verdict}", **extra)
            continue
        if n_verdict != o_verdict:
            record(kind, cid, "diff", f"官方 {o_verdict} / NFRp {n_verdict}", **extra)
            continue
        if o_verdict == "reject":
            o_bucket = error_bucket(extra["official"]["message"])
            n_bucket = error_bucket(extra["nfrp"]["message"])
            extra["official"]["bucket"] = o_bucket
            extra["nfrp"]["bucket"] = n_bucket
            if o_bucket != n_bucket:
                record(kind, cid, "diff", f"报错分类 官方={o_bucket} NFRp={n_bucket}", **extra)
                continue
        record(kind, cid, "pass", **extra)


# ---------------------------------------------------------------------------
# 3) 日志事件 & 4) wire/数据面
# ---------------------------------------------------------------------------
EVENT_PATTERNS: dict[str, re.Pattern[str]] = {
    # 服务端「开始监听」
    "server.listen": re.compile(
        r"frps tcp listen on|frps started successfully|server started|已启动|开始监听|tcp listen",
        re.I,
    ),
    # 客户端登录成功（服务端视角）
    "server.client-login": re.compile(
        r"client login info|client.*login|登录成功|客户端登录|login.*success", re.I
    ),
    # 代理注册成功
    "server.proxy-start": re.compile(
        r"start proxy success|proxy.*success|代理注册成功|proxy added|new proxy", re.I
    ),
    # 工作连接建立
    "server.work-conn": re.compile(r"new work connection|work conn|工作连接", re.I),
}


class LineCollector:
    """后台把子进程输出按行收进列表（不阻塞、不丢）。"""

    def __init__(self, proc: subprocess.Popen):
        self.lines: list[str] = []
        self._proc = proc
        self._t = threading.Thread(target=self._pump, daemon=True)
        self._t.start()

    def _pump(self) -> None:
        assert self._proc.stdout is not None
        for raw in iter(self._proc.stdout.readline, b""):
            self.lines.append(raw.decode("utf-8", "replace").rstrip())
        self._proc.stdout.close()

    def text(self) -> str:
        return "\n".join(self.lines)

    def wait(self, timeout: float = 5.0) -> None:
        self._t.join(timeout)


def kill(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.kill()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


class EchoTcp:
    """本地 TCP echo 后端：收到什么原样回去，用于数据面逐字节校验。"""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _handle(conn: socket.socket) -> None:
        with conn:
            while True:
                data = conn.recv(65536)
                if not data:
                    return
                conn.sendall(data)

    def close(self) -> None:
        self._stop = True
        self.sock.close()


class HttpBackend:
    def __init__(self) -> None:
        body = b"upstream-diff-http-ok"
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a) -> None:  # 静音
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()


def write_toml(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def http_get(port: int, host: str) -> tuple[int, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        s.sendall(req)
        chunks = []
        while True:
            d = s.recv(65536)
            if not d:
                break
            chunks.append(d)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head else 0
    return status, body


def interop_case(
    label: str,
    server_bin: Path,
    client_bin: Path,
    workdir: Path,
) -> tuple[bool, str, list[str]]:
    """起 server+client，跑 tcp / http，返回 (是否通过, 说明, 服务端日志行)。"""
    srv_port, tcp_remote, http_vhost = free_port(), free_port(), free_port()
    echo = EchoTcp()
    web = HttpBackend()
    echo_port, http_port = echo.port, web.port
    token = "upstream-diff-token"
    logs: list[str] = []
    procs: list[subprocess.Popen] = []
    collectors: list[LineCollector] = []
    try:
        server_cfg = write_toml(
            workdir / f"{label}-server.toml",
            f"""bindPort = {srv_port}
vhostHTTPPort = {http_vhost}

auth.method = "token"
auth.token = "{token}"
""",
        )
        client_cfg = write_toml(
            workdir / f"{label}-client.toml",
            f"""serverAddr = "127.0.0.1"
serverPort = {srv_port}
loginFailExit = true

auth.method = "token"
auth.token = "{token}"

[[proxies]]
name = "{label}-tcp"
type = "tcp"
localIP = "127.0.0.1"
localPort = {echo_port}
remotePort = {tcp_remote}

[[proxies]]
name = "{label}-http"
type = "http"
localIP = "127.0.0.1"
localPort = {http_port}
customDomains = ["{label}.example.com"]
""",
        )
        s = subprocess.Popen(
            [str(server_bin), "-c", str(server_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        c = subprocess.Popen(
            [str(client_bin), "-c", str(client_cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        procs = [s, c]
        sc, cc = LineCollector(s), LineCollector(c)
        collectors = [sc, cc]

        if not wait_port(srv_port) or not wait_port(tcp_remote, 20):
            return False, "服务端/隧道端口没起来", sc.lines

        # --- 数据面：全字节载荷 ---
        payload = bytes(range(256)) * 16
        with socket.create_connection(("127.0.0.1", tcp_remote), timeout=10) as sock:
            sock.sendall(payload)
            got = b""
            while len(got) < len(payload):
                chunk = sock.recv(65536)
                if not chunk:
                    break
                got += chunk
        if got != payload:
            return False, f"tcp 数据面不一致：发送 {len(payload)}B，收到 {len(got)}B", sc.lines

        status, body = http_get(http_vhost, f"{label}.example.com")
        if status != 200 or body != b"upstream-diff-http-ok":
            return False, f"http 数据面异常：status={status} body={body[:40]!r}", sc.lines
        return True, "tcp/http 数据面逐字节一致", sc.lines
    except Exception as e:  # noqa: BLE001 - 任何异常都算用例失败并带上下文
        extra = ""
        if collectors:
            extra = "\n--- server log ---\n" + "\n".join(collectors[0].lines[-20:])
        return False, f"{type(e).__name__}: {e}{extra}", logs
    finally:
        for p in procs:
            kill(p)
        echo.close()
        web.close()


def log_events(text: str) -> dict[str, int]:
    return {name: len(pat.findall(text)) for name, pat in EVENT_PATTERNS.items()}


def log_diff(official_log: str, nfrp_log: str) -> None:
    kind = "log"
    o_events = log_events(official_log)
    n_events = log_events(nfrp_log)
    for name in EVENT_PATTERNS:
        if o_events[name] == n_events[name]:
            detail = f"两边各 {o_events[name]} 次"
            if o_events[name] == 0:
                # 0 对 0 也算一致，但要让人看见"这条事件其实没被这组流量触发"。
                detail += "（该事件未触发，本组流量覆盖不到）"
            record(kind, name, "pass", detail)
        else:
            record(
                kind,
                name,
                "diff",
                f"官方 {o_events[name]} 次 / NFRp {n_events[name]} 次",
                official_log=official_log[-4000:],
                nfrp_log=nfrp_log[-4000:],
            )


# ---------------------------------------------------------------------------
# 白名单裁决
# ---------------------------------------------------------------------------
def apply_whitelist(whitelist: dict) -> None:
    entries = whitelist.get("entries", {})
    total = sum(len(v) for v in entries.values() if isinstance(v, dict))
    if total > MAX_WHITELIST_ENTRIES:
        raise SystemExit(
            f"白名单条目 {total} 条超过上限 {MAX_WHITELIST_ENTRIES}："
            "差异应就地修复，而不是批量豁免"
        )
    for item in CASES:
        if item["status"] != "diff":
            continue
        reason = entries.get(item["kind"], {}).get(item["case"])
        if reason:
            item["status"] = "known"
            item["whitelist_reason"] = reason


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------
def main() -> int:
    ap = argparse.ArgumentParser(description="官方 frp 与 NFRp 差分台")
    ap.add_argument("--bin-dir", default="target/release", help="NFRp 二进制的目录")
    ap.add_argument("--official-version", default=pinned_version())
    ap.add_argument("--official-bin-dir", default="", help="已有官方 frps/frpc 的目录（跳过下载）")
    ap.add_argument("--only", default=",".join(KINDS), help="只跑这些类别：cli,config,log,wire")
    ap.add_argument("--json", default=str(ROOT / "tmp" / "upstream-diff" / "report.json"))
    ap.add_argument("--whitelist", default=str(DEFAULT_WHITELIST))
    ap.add_argument("--keep", action="store_true", help="保留临时工作目录（调试用）")
    args = ap.parse_args()

    kinds = [k.strip() for k in args.only.split(",") if k.strip()]
    unknown = [k for k in kinds if k not in KINDS]
    if unknown:
        raise SystemExit(f"未知类别：{unknown}（可选 {list(KINDS)}）")

    bin_dir = (ROOT / args.bin_dir).resolve() if not Path(args.bin_dir).is_absolute() else Path(args.bin_dir)
    if not bin_dir.exists():
        raise SystemExit(f"--bin-dir 不存在：{bin_dir}")
    whitelist_path = Path(args.whitelist)
    whitelist = (
        json.loads(whitelist_path.read_text(encoding="utf-8")) if whitelist_path.exists() else {"entries": {}}
    )

    started = time.time()
    official_dir: Path | None = None
    archive_sha = ""
    if "cli" in kinds or "config" in kinds or "log" in kinds or "wire" in kinds:
        if args.official_bin_dir:
            official_dir = Path(args.official_bin_dir).resolve()
            if not (official_dir / exe("frps")).exists():
                raise SystemExit(f"--official-bin-dir 里没有 {exe('frps')}：{official_dir}")
        else:
            official_dir, archive_sha = ensure_official(args.official_version, DEFAULT_CACHE)
    official_version_text = run([str(official_dir / exe("frps")), "-v"])[1].strip() if official_dir else ""

    workdir = Path(tempfile.mkdtemp(prefix="upstream-diff-"))
    try:
        if "cli" in kinds:
            log("[1/4] CLI 面")
            for side, nfrp_name, official_name in (
                ("server", "nfrp-server", "frps"),
                ("client", "nfrp-client", "frpc"),
            ):
                cli_diff(
                    side,
                    find_bin(bin_dir, nfrp_name),
                    official_dir / exe(official_name),
                    set(whitelist.get("nfrp_extensions", {}).get(side, [])),
                )

        if "config" in kinds:
            log("[2/4] 配置语料库")
            config_diff(bin_dir, official_dir)

        if "log" in kinds or "wire" in kinds:
            log("[3/4] wire / 数据面（双向互通）")
            # 官方 frps + NFRp frpc
            ok, detail, o_log = interop_case(
                "official-server",
                official_dir / exe("frps"),
                find_bin(bin_dir, "nfrp-client"),
                workdir,
            )
            record("wire", "official-frps__nfrp-frpc", "pass" if ok else "fail", detail)
            if "log" in kinds and ok:
                log("[4/4] 日志事件（官方 frps vs NFRp frps，同一套 NFRp 客户端流量）")
                ok2, detail2, n_log = interop_case(
                    "nfrp-server",
                    find_bin(bin_dir, "nfrp-server"),
                    find_bin(bin_dir, "nfrp-client"),
                    workdir,
                )
                record("wire", "nfrp-frps__nfrp-frpc", "pass" if ok2 else "fail", detail2)
                if ok2:
                    log_diff("\n".join(o_log), "\n".join(n_log))
            # NFRp frps + 官方 frpc
            ok3, detail3, _ = interop_case(
                "nfrp-server-official-client",
                find_bin(bin_dir, "nfrp-server"),
                official_dir / exe("frpc"),
                workdir,
            )
            record("wire", "nfrp-frps__official-frpc", "pass" if ok3 else "fail", detail3)
    finally:
        if args.keep:
            log(f"临时目录保留在：{workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    apply_whitelist(whitelist)

    summary = {s: sum(1 for c in CASES if c["status"] == s) for s in ("pass", "known", "diff", "fail")}
    report = {
        "tool": "upstream_diff",
        "generated_at": _dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "official": {
            "version": official_version_text or args.official_version,
            "archive_sha256": archive_sha,
        },
        "nfrp": {
            "bin_dir": str(bin_dir),
            "frp_wire_version": run([str(find_bin(bin_dir, "nfrp-server")), "-v"])[1].strip(),
        },
        "whitelist": str(whitelist_path),
        "summary": summary,
        "duration_sec": round(time.time() - started, 2),
        "cases": CASES,
    }
    out = Path(args.json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    log("")
    log(
        f"结果：pass {summary['pass']} / known {summary['known']} / "
        f"diff {summary['diff']} / fail {summary['fail']}（{report['duration_sec']}s）"
    )
    log(f"JSON 报告：{out}")
    if summary["fail"] or summary["diff"]:
        log("有未登记的差异或失败用例 —— 见报告里的 diff/fail 条目。")
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except SystemExit:
        raise
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        sys.exit(2)
