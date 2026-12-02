#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""可复现性检查。

"可复现"在发布语境下有两层，这里都查：

1. **打包可复现**（默认，快）
   同一批文件打两次包，sha256 必须完全相同。`release.py` 已经把 zip 时间戳
   固定到 1980-01-01、tar 的 mtime 归零，但 **gzip 头里的 mtime 是另一回事** ——
   `tarfile.open(mode="w:gz")` 会写当前时间，于是同一份输入每次得到的
   `.tar.gz` 都不一样。本脚本顺带断言 gzip 头 mtime == 0。

2. **二进制可复现**（`--mode binary`，慢：要编两遍）
   用 `--remap-path-prefix` 抹掉构建路径，两个独立 target 目录各编一次，
   比较 `nfrp-server` / `nfrp-client` 的 sha256。这条在 CI 上按需触发，
   因为 rustc / 依赖版本的细微差异都可能让它红，不适合每次 push 都跑。

用法：
    python scripts/check_reproducible.py                     # 打包层
    python scripts/check_reproducible.py --mode binary       # 连二进制一起
    python scripts/check_reproducible.py --out tmp/repro     # 保留中间产物

退出码：0 可复现 / 1 不可复现或检查失败。
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_release_module():
    spec = importlib.util.spec_from_file_location("nfrp_release", ROOT / "scripts" / "release.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_fixture(dst: Path) -> list[Path]:
    """固定输入：两个"二进制" + 两个普通文件，覆盖 0755/0644 两条路径。"""
    dst.mkdir(parents=True, exist_ok=True)
    files = []
    for name, content in (
        ("frps", b"\x7fELF-fake-server-binary\n"),
        ("frpc", b"\x7fELF-fake-client-binary\n"),
        ("LICENSE", (ROOT / "LICENSE").read_bytes()),
        ("NOTICE", (ROOT / "NOTICE").read_bytes()),
    ):
        p = dst / name
        p.write_bytes(content)
        files.append(p)
    return files


def check_package(out: Path) -> bool:
    rel = load_release_module()
    ok = True
    for kind, maker, suffix in (
        ("tar.gz", rel.make_tar, ".tar.gz"),
        ("zip", rel.make_zip, ".zip"),
    ):
        a, b = out / f"a-{kind}", out / f"b-{kind}"
        arch_a, arch_b = a / f"pkg{suffix}", b / f"pkg{suffix}"
        maker(make_fixture(a), arch_a)
        maker(make_fixture(b), arch_b)
        ha, hb = sha256(arch_a), sha256(arch_b)
        same = ha == hb
        log(f"  [{'ok  ' if same else 'FAIL'}] {kind}: {ha[:16]} vs {hb[:16]}")
        ok &= same

    # gzip 头 mtime 必须是 0（否则上面的 hash 会随打包时间漂移，
    # 只是因为两次打包恰好在同一秒内完成才碰巧相等）。
    tar_path = out / "a-tar.gz" / "pkg.tar.gz"
    head = tar_path.read_bytes()[:10]
    mtime = int.from_bytes(head[4:8], "little")
    same = head[0:2] == b"\x1f\x8b" and mtime == 0
    log(f"  [{'ok  ' if same else 'FAIL'}] gzip 头 mtime = {mtime}（要求 0）")
    ok &= same
    return ok


def remap_root() -> str:
    """把仓库绝对路径映射成一个固定前缀，抹掉机器差异。"""
    root = str(ROOT).replace("\\", "/")
    return root


def check_binary(out: Path) -> bool:
    flags = f"--remap-path-prefix={remap_root()}=/build/nfrp"
    hashes: dict[str, dict[str, str]] = {}
    for name in ("a", "b"):
        target = out / f"target-{name}"
        env = os.environ.copy()
        env.update(
            {
                "RUSTFLAGS": flags,
                "CARGO_INCREMENTAL": "0",
                "CARGO_TARGET_DIR": str(target),
            }
        )
        log(f"  构建 {name}（--locked，独立 target 目录）…")
        proc = subprocess.run(
            ["cargo", "build", "--release", "--locked", "-p", "nfrp-server", "-p", "nfrp-client"],
            cwd=ROOT,
            env=env,
        )
        if proc.returncode != 0:
            log("  构建失败，无法判定可复现性")
            return False
        hashes[name] = {}
        for bin_name in ("nfrp-server", "nfrp-client"):
            exe = bin_name + (".exe" if os.name == "nt" else "")
            path = target / "release" / exe
            if not path.exists():
                log(f"  找不到 {path}")
                return False
            hashes[name][bin_name] = sha256(path)

    ok = True
    for bin_name in ("nfrp-server", "nfrp-client"):
        same = hashes["a"][bin_name] == hashes["b"][bin_name]
        log(f"  [{'ok  ' if same else 'FAIL'}] {bin_name}: {hashes['a'][bin_name][:16]} vs {hashes['b'][bin_name][:16]}")
        if not same:
            log("       两次构建的二进制不同 —— 检查是否有构建期时间戳 / 绝对路径被写进产物")
        ok &= same
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description="可复现性检查")
    ap.add_argument("--mode", choices=["package", "binary", "all"], default="package")
    ap.add_argument("--out", default="", help="保留中间产物的目录（默认临时目录，跑完删除）")
    args = ap.parse_args()

    keep = bool(args.out)
    out = Path(args.out) if keep else Path(tempfile.mkdtemp(prefix="nfrp-repro-"))
    out.mkdir(parents=True, exist_ok=True)
    ok = True
    try:
        log("[1/2] 打包可复现（zip / tar.gz）")
        ok &= check_package(out)
        if args.mode in ("binary", "all"):
            log("[2/2] 二进制可复现（编两遍）")
            ok &= check_binary(out)
    finally:
        if keep:
            log(f"中间产物保留在：{out}")
        else:
            shutil.rmtree(out, ignore_errors=True)

    log("")
    log("结论：" + ("可复现" if ok else "**不可复现**（见上面的 FAIL）"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
