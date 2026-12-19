#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把已编译好的 frps / frpc 打成 OpenWrt `.ipk`。

为什么单独写一个脚本，而不是用 OpenWrt SDK 的 `make package/...`
------------------------------------------------------------------
Rust 的交叉编译在这里已经由 release.yml 做完了（musl / OpenWrt SDK 工具链）。
再用 SDK 编一遍属于重复工作，而且 SDK 里的 cargo 版本不受控。
`.ipk` 本身只是 **ar 归档里塞两个 gzip tar**：

    ipk = ar( debian-binary, control.tar.gz, data.tar.gz )

所以直接在 Python 里按格式组装，顺带把时间戳归零（同样输入同样 sha256）。

包里放什么
----------
    /usr/bin/frps, /usr/bin/frpc        二进制（就是 nfrp-server / nfrp-client）
    /etc/init.d/frps, /etc/init.d/frpc  procd 启动脚本
    /etc/config/frps, /etc/config/frpc  UCI 配置（enabled / config / log_level）
    /etc/frp/frps.toml, frpc.toml       示例配置（conffiles，升级不覆盖）

`postinst` **不会**自动 enable：示例配置里 token 是空的，自动开机会让一台
路由器在上电后监听 7000 端口。装完由用户改好配置再 `/etc/init.d/frps enable`。

用法：
    python scripts/build_ipk.py --bin-dir target/release --arch aarch64_cortex-a53 --out dist
    python scripts/build_ipk.py --bin-dir D:/out --arch mipsel_24kc --out dist --keep

退出码：0 成功 / 1 失败（缺二进制、字段非法等）。
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import sys
import tarfile
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
OPENWRT = ROOT / "openwrt"

# 安装到设备上的路径（包内路径）
INSTALL_BIN = "usr/bin"
DATA_SCRIPT = "etc/init.d"
DATA_CONFIG = "etc/config"
DATA_FRP = "etc/frp"


def log(msg: str) -> None:
    print(msg, flush=True)


def workspace_version() -> str:
    with open(ROOT / "Cargo.toml", "rb") as f:
        return tomllib.load(f)["workspace"]["package"]["version"]


def find_bin(bin_dir: Path, stem: str) -> Path:
    for name in (stem, stem + ".exe"):
        p = bin_dir / name
        if p.exists():
            return p
    raise SystemExit(f"在 {bin_dir} 里找不到 {stem}（先跑 cargo build --release）")


def tar_gz(entries: list[tuple[str, bytes, int]]) -> bytes:
    """确定性的 tar.gz：mtime=0、uid/gid=0、root:root、gzip 头 mtime=0。"""
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as t:
            for name, data, mode in entries:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                ti.mode = mode
                ti.mtime = 0
                ti.uid = ti.gid = 0
                ti.uname = ti.gname = "root"
                t.addfile(ti, io.BytesIO(data))
    return raw.getvalue()


def ar_archive(members: list[tuple[str, bytes]]) -> bytes:
    """写一个 ar 归档（ipk 的外层容器）。

    头固定 60 字节：name(16) mtime(12) uid(6) gid(6) mode(8) size(10) magic(2)。
    数据按偶数字节对齐（奇数补一个 '\\n'）。
    """
    out = bytearray(b"!<arch>\n")
    for name, data in members:
        if len(name) > 16:
            raise SystemExit(f"ar 成员名超过 16 字节：{name}")
        header = (
            f"{name:<16}"
            f"{0:<12}"  # mtime：归零，便于复现
            f"{0:<6}"
            f"{0:<6}"
            f"{100644:<8}"
            f"{len(data):<10}"
            "`\n"
        ).encode("ascii")
        assert len(header) == 60
        out += header
        out += data
        if len(data) % 2:
            out += b"\n"
    return bytes(out)


def control_files(version: str, arch: str, installed_kb: int) -> bytes:
    control = (
        "Package: nfrp\n"
        f"Version: {version}\n"
        "Depends: libc\n"
        "Section: net\n"
        "Priority: optional\n"
        f"Architecture: {arch}\n"
        f"Installed-Size: {installed_kb}\n"
        "Maintainer: NFRp contributors <noreply@github.com>\n"
        "License: Apache-2.0\n"
        "Source: https://github.com/Nu0vo1212/Rust-Frp\n"
        "SourceName: nfrp\n"
        "Description: NFrp - frp-compatible tunnel server and client in Rust\n"
        " Wire-compatible with upstream frp; small footprint, single binary.\n"
    )
    conffiles = (
        "/etc/frp/frps.toml\n"
        "/etc/frp/frpc.toml\n"
        "/etc/config/frps\n"
        "/etc/config/frpc\n"
    )
    # 不自动 enable：示例配置里的 token 是空的，自动开机等于把 7000 端口敞开。
    # 只提示用户下一步做什么（IPKG_INSTROOT 非空表示在 offline 安装，跳过提示）。
    postinst = (
        "#!/bin/sh\n"
        '[ -n "${IPKG_INSTROOT}" ] && exit 0\n'
        'echo "NFrp 已安装：编辑 /etc/config/frps 或 /etc/frp/frps.toml 后执行"\n'
        'echo "  /etc/init.d/frps enable && /etc/init.d/frps start"\n'
        "exit 0\n"
    )
    prerm = (
        "#!/bin/sh\n"
        '[ -n "${IPKG_INSTROOT}" ] && exit 0\n'
        "/etc/init.d/frps stop 2>/dev/null\n"
        "/etc/init.d/frpc stop 2>/dev/null\n"
        "exit 0\n"
    )
    entries = [
        ("control", control.encode("utf-8"), 0o644),
        ("conffiles", conffiles.encode("utf-8"), 0o644),
        ("postinst", postinst.encode("utf-8"), 0o755),
        ("prerm", prerm.encode("utf-8"), 0o755),
    ]
    return tar_gz(entries)


def data_files(bin_dir: Path) -> list[tuple[str, bytes, int]]:
    entries: list[tuple[str, bytes, int]] = []

    def add(path: str, data: bytes, mode: int) -> None:
        entries.append(("./" + path, data, mode))

    for stem, installed in (("nfrp-server", "frps"), ("nfrp-client", "frpc")):
        add(f"{INSTALL_BIN}/{installed}", find_bin(bin_dir, stem).read_bytes(), 0o755)

    for name in ("frps", "frpc"):
        src = OPENWRT / "etc" / "init.d" / name
        if not src.is_file():
            raise SystemExit(f"缺少 {src}")
        add(f"{DATA_SCRIPT}/{name}", src.read_bytes(), 0o755)

    for name in sorted(p.name for p in (OPENWRT / "etc" / "config").iterdir() if p.is_file()):
        add(f"{DATA_CONFIG}/{name}", (OPENWRT / "etc" / "config" / name).read_bytes(), 0o644)

    for name in sorted(p.name for p in (OPENWRT / "etc" / "frp").iterdir() if p.is_file()):
        add(f"{DATA_FRP}/{name}", (OPENWRT / "etc" / "frp" / name).read_bytes(), 0o644)

    return sorted(entries, key=lambda e: e[0])


def read_ar_members(blob: bytes) -> dict[str, bytes]:
    """最小 ar 读取器（只用于自检，不依赖系统 ar 命令）。"""
    if not blob.startswith(b"!<arch>\n"):
        raise SystemExit("不是 ar 归档")
    pos, out = 8, {}
    while pos + 60 <= len(blob):
        header = blob[pos : pos + 60]
        name = header[0:16].decode("ascii").rstrip()
        size = int(header[48:58].decode("ascii").strip())
        pos += 60
        out[name] = blob[pos : pos + size]
        pos += size + (size % 2)
    return out


def verify_ipk(ipk: Path, expected: list[tuple[str, bytes, int]], version: str) -> None:
    members = read_ar_members(ipk.read_bytes())
    for required in ("debian-binary", "control.tar.gz", "data.tar.gz"):
        if required not in members:
            raise SystemExit(f"{ipk.name} 缺少 {required}")
    data_tar = gzip.decompress(members["data.tar.gz"])
    got: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data_tar), mode="r:") as t:
        for m in t.getmembers():
            if m.isfile():
                fh = t.extractfile(m)
                assert fh is not None
                got[m.name] = fh.read()
    want = {name: data for name, data, _ in expected}
    if set(got) != set(want):
        missing = sorted(set(want) - set(got))
        extra = sorted(set(got) - set(want))
        raise SystemExit(f"包内文件与预期不一致：缺 {missing} 多 {extra}")
    for name, data in want.items():
        if got[name] != data:
            raise SystemExit(f"包内 {name} 的内容与源文件不一致")
    control = gzip.decompress(members["control.tar.gz"])
    with tarfile.open(fileobj=io.BytesIO(control), mode="r:") as t:
        ctl = t.extractfile("control")
        assert ctl is not None
        text = ctl.read().decode("utf-8")
    if f"Version: {version}" not in text:
        raise SystemExit("control 里的 Version 不对")
    log(f"  自检通过：{len(want)} 个文件，control/postinst 齐全")


def main() -> int:
    ap = argparse.ArgumentParser(description="构建 OpenWrt ipk")
    ap.add_argument("--bin-dir", required=True, help="nfrp-server / nfrp-client 所在目录")
    ap.add_argument("--arch", required=True, help="OpenWrt 架构名，例如 aarch64_cortex-a53 / mipsel_24kc / x86_64")
    ap.add_argument("--out", default=str(ROOT / "dist"), help="ipk 输出目录")
    ap.add_argument("--version", default="", help="覆盖版本号（默认取 workspace Cargo.toml）")
    args = ap.parse_args()

    bin_dir = Path(args.bin_dir).resolve()
    version = args.version or workspace_version()
    arch = args.arch.strip()
    if not arch or any(c.isspace() for c in arch):
        raise SystemExit(f"--arch 非法：{arch!r}")

    data = data_files(bin_dir)
    installed_kb = sum(len(d) for _, d, _ in data) // 1024 + 1
    ipk = ar_archive(
        [
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", control_files(version, arch, installed_kb)),
            ("data.tar.gz", tar_gz(data)),
        ]
    )

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"nfrp_{version}_{arch}.ipk"
    target.write_bytes(ipk)
    log(f"ipk：{target}（{len(ipk)} 字节，架构 {arch}）")
    verify_ipk(target, data, version)
    log(f"  sha256: {hashlib.sha256(ipk).hexdigest()}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(1)
