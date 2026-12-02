#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""混沌 e2e：进程被**强杀**之后的恢复能力。

为什么单测抓不到
----------------
单测里的"断开"全是优雅关闭：`drop(stream)`、`shutdown()`、读到 EOF。
真实世界更常见的是服务端被 OOM killer 干掉、容器被 `docker kill`、
路由器掉电 —— 对端连 FIN 都收不到，控制连接就那么悬着。

本脚本用真二进制跑三条路径：

1. **服务端强杀后重启**：客户端应自动重连，隧道恢复可用；
2. **客户端强杀后重启**：服务端要清掉旧代理，新客户端注册同名的代理
   不能被"幽灵代理"挡住；
3. **传输中 RST**：连接中途被强制重置，不应把监听端口或后续连接一起带走。

每条都校验**数据面内容**（不只是"端口通了"）—— 只看端口会漏掉
"连上了但转发到错误的后端"这类问题。

用法：
    python scripts/e2e_chaos.py --bin-dir target/release
    python scripts/e2e_chaos.py --bin-dir /opt/nfrp --keep

退出码：0 全过 / 1 有用例失败 / 2 环境准备失败。
"""

from __future__ import annotations

import argparse
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
RESULTS: list[tuple[str, bool, str]] = []


def log(msg: str) -> None:
    print(msg, flush=True)


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    log(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    return ok


def exe(name: str) -> str:
    return name + ".exe" if os.name == "nt" else name


def find_bin(bin_dir: Path, name: str) -> Path:
    for candidate in (bin_dir / exe(name), bin_dir / name):
        if candidate.exists():
            return candidate
    raise SystemExit(f"在 {bin_dir} 里找不到 {name}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Echo:
    """本地 TCP echo 后端。"""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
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
        self.sock.close()


def wait_tunnel(port: int, payload: bytes, timeout: float = 30.0) -> tuple[bool, str]:
    """反复尝试穿过隧道收发，直到超时。返回 (是否成功, 最后错误)。"""
    deadline = time.time() + timeout
    last = "从未连上"
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                s.sendall(payload)
                got = b""
                while len(got) < len(payload):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    got += chunk
                if got == payload:
                    return True, ""
                last = f"回显不一致：发送 {payload!r}，收到 {got!r}"
        except OSError as e:
            last = f"{type(e).__name__}: {e}"
        time.sleep(0.25)
    return False, last


def spawn(cmd: list[str]) -> subprocess.Popen:
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def kill(proc: subprocess.Popen | None) -> None:
    """强杀（Windows 上是 TerminateProcess）——要的就是没有 FIN 的效果。"""
    if proc is None or proc.poll() is not None:
        return
    proc.kill()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description="强杀 / 重启 混沌 e2e")
    ap.add_argument("--bin-dir", default=str(ROOT / "target" / "release"))
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()

    bin_dir = Path(args.bin_dir).resolve()
    server_bin = find_bin(bin_dir, "nfrp-server")
    client_bin = find_bin(bin_dir, "nfrp-client")

    work = Path(tempfile.mkdtemp(prefix="nfrp-chaos-"))
    srv_port, remote_port = free_port(), free_port()
    token = "chaos-token-0123456789"
    echo = Echo()
    server = client = None
    try:
        srv_cfg = write(
            work / "frps.toml",
            f"""bindPort = {srv_port}

auth.method = "token"
auth.token = "{token}"
""",
        )
        cli_cfg = write(
            work / "frpc.toml",
            f"""serverAddr = "127.0.0.1"
serverPort = {srv_port}
loginFailExit = false

auth.method = "token"
auth.token = "{token}"

[[proxies]]
name = "chaos-tcp"
type = "tcp"
localIP = "127.0.0.1"
localPort = {echo.port}
remotePort = {remote_port}
""",
        )

        log("[1/3] 服务端强杀后重启")
        server = spawn([str(server_bin), "-c", str(srv_cfg)])
        client = spawn([str(client_bin), "-c", str(cli_cfg)])
        ok, why = wait_tunnel(remote_port, b"chaos-before-kill")
        check("强杀前隧道可用", ok, why)
        if ok:
            kill(server)
            time.sleep(1.0)
            # 服务端重启：同一份配置、同一个端口
            server = spawn([str(server_bin), "-c", str(srv_cfg)])
            ok, why = wait_tunnel(remote_port, b"chaos-after-restart")
            check("服务端重启后客户端自动重连、隧道恢复", ok, why)
            if not ok:
                check("客户端进程仍存活（loginFailExit=false）", client.poll() is None, "客户端自己退出了")

        log("[2/3] 客户端强杀后重启")
        kill(client)
        time.sleep(1.0)
        client = spawn([str(client_bin), "-c", str(cli_cfg)])
        ok, why = wait_tunnel(remote_port, b"chaos-client-restart")
        check("客户端重启后同名代理能重新注册", ok, why)

        log("[3/3] 传输中 RST")
        try:
            # SO_LINGER=0：close 时直接发 RST，而不是 FIN。
            s = socket.create_connection(("127.0.0.1", remote_port), timeout=5)
            s.sendall(b"half-sent-payload")
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            s.close()
        except OSError as e:
            check("制造 RST 连接", False, f"{type(e).__name__}: {e}")
        time.sleep(0.5)
        ok, why = wait_tunnel(remote_port, b"chaos-after-rst", timeout=10)
        check("RST 之后新连接仍然正常", ok, why)
        check("服务端进程未退出", server.poll() is None, "" if server.poll() is None else "服务端被这条 RST 带崩了")
        check("客户端进程未退出", client.poll() is None, "" if client.poll() is None else "客户端被这条 RST 带崩了")
    except Exception:  # noqa: BLE001
        traceback.print_exc()
        return 2
    finally:
        kill(server)
        kill(client)
        echo.close()
        if args.keep:
            log(f"工作目录保留在：{work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    failed = [r for r in RESULTS if not r[1]]
    log("")
    log(f"结果：{len(RESULTS) - len(failed)}/{len(RESULTS)} 通过")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
