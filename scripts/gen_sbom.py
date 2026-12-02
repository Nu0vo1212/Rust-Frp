#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 CycloneDX SBOM（软件物料清单）。

为什么需要它
------------
发布包里的二进制是 200+ 个 crate 链接出来的。用户（和企业审计）需要能回答
「这个 frps 里到底有哪些第三方代码、什么版本、什么许可证、有没有已知漏洞」。
`Cargo.lock` 只回答了前一半，而且不随发布包分发。

这里用 **cargo metadata**（`--locked`，与构建用的是同一份锁文件）加上
`Cargo.lock` 里的校验和，产出 CycloneDX 1.5 JSON：

* `components[]`：每个依赖的 name / version / purl / licenses / sha256；
* `metadata.component`：NFrp 自身（版本取自 workspace `Cargo.toml`）；
* `serialNumber`：由内容哈希派生的 UUIDv5 —— **同样的依赖树得到同样的
  serialNumber**，便于比对两次构建的 SBOM 有没有漂移。

用法：
    python scripts/gen_sbom.py --out dist/nfrp-0.7.11.cdx.json
    python scripts/gen_sbom.py --check          # 只校验能生成、不写文件

退出码：0 成功 / 1 生成失败（缺 cargo、锁文件与 metadata 不一致等）。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
# CycloneDX 1.5 要求的 urn:uuid 命名空间（固定值，换掉会让 serialNumber 全变）
NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")


def workspace_version() -> str:
    with open(ROOT / "Cargo.toml", "rb") as f:
        manifest = tomllib.load(f)
    return manifest["workspace"]["package"]["version"]


def cargo_metadata() -> dict:
    proc = subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0:
        raise SystemExit(
            "cargo metadata 失败（需要已安装 cargo 且能读到本地 registry 缓存）：\n"
            + proc.stderr.decode("utf-8", "replace")
        )
    return json.loads(proc.stdout)


def lock_checksums() -> dict[tuple[str, str], str]:
    with open(ROOT / "Cargo.lock", "rb") as f:
        lock = tomllib.load(f)
    out: dict[tuple[str, str], str] = {}
    for pkg in lock.get("package", []):
        checksum = pkg.get("checksum")
        if checksum:
            out[(pkg["name"], pkg["version"])] = checksum
    return out


def purl(name: str, version: str) -> str:
    return f"pkg:cargo/{name}@{version}"


def build_sbom(version: str) -> dict:
    meta = cargo_metadata()
    sums = lock_checksums()
    members = {p["name"] for p in meta["packages"] if p["source"] is None}
    components = []
    for p in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
        # workspace 成员（common/server/client）本身就是本产品，不列成第三方依赖
        if p["name"] in members:
            continue
        component: dict = {
            "type": "library",
            "name": p["name"],
            "version": p["version"],
            "purl": purl(p["name"], p["version"]),
            "scope": "required",
        }
        if p.get("license"):
            component["licenses"] = [{"license": {"expression": p["license"]}}]
        checksum = sums.get((p["name"], p["version"]))
        if checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(component)

    body = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": [{"vendor": "NFrp", "name": "scripts/gen_sbom.py", "version": "1"}],
            "component": {
                "type": "application",
                "name": "nfrp",
                "version": version,
                "purl": purl("nfrp", version),
                "licenses": [{"license": {"expression": "Apache-2.0"}}],
            },
        },
        "components": components,
    }
    # serialNumber 由内容派生：同样的依赖树 ⇒ 同样的编号。
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    body["serialNumber"] = f"urn:uuid:{uuid.uuid5(NAMESPACE, digest)}"
    return body


def main() -> int:
    ap = argparse.ArgumentParser(description="生成 CycloneDX SBOM")
    ap.add_argument("--out", default="", help="完整输出路径（优先于 --out-dir）")
    ap.add_argument(
        "--out-dir",
        default=str(ROOT / "dist"),
        help="输出目录，文件名固定为 nfrp-<version>.cdx.json",
    )
    ap.add_argument("--check", action="store_true", help="只生成并校验，不写文件")
    args = ap.parse_args()

    version = workspace_version()
    sbom = build_sbom(version)
    if len(sbom["components"]) < 50:
        # 依赖树异常缩水通常意味着 cargo metadata 读到的不是完整图
        print(f"::error::SBOM 里只有 {len(sbom['components'])} 个组件，明显不完整")
        return 1
    if args.check:
        print(f"SBOM 可生成：{len(sbom['components'])} 个组件，serialNumber={sbom['serialNumber']}")
        return 0

    out = Path(args.out) if args.out else Path(args.out_dir) / f"nfrp-{version}.cdx.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"SBOM：{out}（{len(sbom['components'])} 个组件）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
