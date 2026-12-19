#!/usr/bin/env bash
# build-mipsel.sh — 本地交叉编译 nfrp 的 OpenWrt MIPS（mipsel / mips，24kc）静态二进制
#
# 方案B（精简版）：直接使用 OpenWrt 工具链自带的 GCC unwinder（libgcc_eh.a）提供
#       _Unwind_* 符号，不再自行编译 / 复制 libunwind。
#       保留 pprof 特性，不依赖 Docker/Podman。
#
# 用法：
#   ./scripts/build-mipsel.sh                 # 只编 mipsel
#   ./scripts/build-mipsel.sh --arch mips     # 编大端 mips
#   ./scripts/build-mipsel.sh --arch both     # 两个都编
#   ./scripts/build-mipsel.sh --sdk-dir DIR   # 用已解压好的 SDK
#   ./scripts/build-mipsel.sh --no-install    # 不自动 rustup 装 nightly
#
# 依赖：rustup / curl / sha256sum / tar / xz。首次运行会下载 SDK。

set -euo pipefail

usage() {
  echo "用法： $0 [--arch mipsel|mips|both] [--sdk-dir DIR] [--no-install]" >&2
  exit 2
}

ARCH="mipsel"
SDK_DIR_OVERRIDE=""
AUTO_INSTALL=1

while [ $# -gt 0 ]; do
  case "$1" in
    --arch)     ARCH="${2:?--arch 需要参数}"; shift 2 ;;
    --sdk-dir)  SDK_DIR_OVERRIDE="${2:?--sdk-dir 需要参数}"; shift 2 ;;
    --no-install) AUTO_INSTALL=0; shift ;;
    -h|--help)  usage ;;
    *)          echo "未知参数：$1" >&2; usage ;;
  esac
done

case "$ARCH" in
  mipsel|mips|both) ;;
  *) echo "--arch 只能是 mipsel / mips / both" >&2; exit 2 ;;
esac

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [ -z "$REPO_ROOT" ]; then
  REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fi
cd "$REPO_ROOT"

# ---------- 工具函数 ----------
sdk_url_for() {
  case "$1" in
    mipsel) echo "https://downloads.openwrt.org/releases/23.05.5/targets/ramips/mt76x8/openwrt-sdk-23.05.5-ramips-mt76x8_gcc-12.3.0_musl.Linux-x86_64.tar.xz" ;;
    mips)   echo "https://downloads.openwrt.org/releases/23.05.5/targets/ath79/generic/openwrt-sdk-23.05.5-ath79-generic_gcc-12.3.0_musl.Linux-x86_64.tar.xz" ;;
  esac
}
sdk_sha_for() {
  case "$1" in
    mipsel) echo "d3fc656e5ecc5099f16379860582c22fd57b9e03a81521b17c9ad31034cde1c0" ;;
    mips)   echo "dc2ffaf036929630e3de601be2006829d57ed30d018ed4e9e71496bd75d9cbb6" ;;
  esac
}
gcc_prefix_for() {
  case "$1" in
    mipsel) echo "mipsel-openwrt-linux-musl" ;;
    mips)   echo "mips-openwrt-linux-musl" ;;
  esac
}
target_for() {
  case "$1" in
    mipsel) echo "mipsel-unknown-linux-musl" ;;
    mips)   echo "mips-unknown-linux-musl" ;;
  esac
}
ipk_arch_for() {
  case "$1" in
    mipsel) echo "mipsel_24kc" ;;
    mips)   echo "mips_24kc" ;;
  esac
}
platform_for() {
  case "$1" in
    mipsel) echo "linux-mipsle" ;;
    mips)   echo "linux-mips" ;;
  esac
}

# ---------- 确保 nightly + rust-src ----------
if ! command -v rustup >/dev/null 2>&1; then
  echo "需要 rustup，请先安装：https://rustup.rs" >&2
  exit 1
fi
if ! rustup toolchain list | grep -q '^nightly'; then
  if [ "$AUTO_INSTALL" -eq 1 ]; then
    echo "[1/4] 安装 nightly 工具链 ..."
    rustup toolchain install nightly --profile minimal
  else
    echo "缺少 nightly 工具链，--no-install 已指定，退出。" >&2
    exit 1
  fi
fi
if ! rustup component list --toolchain nightly --installed 2>/dev/null | grep -q 'rust-src'; then
  if [ "$AUTO_INSTALL" -eq 1 ]; then
    echo "[1/4] 安装 rust-src 组件 ..."
    rustup component add rust-src --toolchain nightly
  else
    echo "缺少 rust-src，--no-install 已指定，退出。" >&2
    exit 1
  fi
fi

CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/nfrp-mipsel-sdk"

# ---------- 主编译函数 ----------
build_one() {
  local arch="$1"
  local target gcc_prefix sdk_url sdk_sha sdk_dir sdk_bin gcc tuc tc_lib gcc_ver

  target="$(target_for "$arch")"
  gcc_prefix="$(gcc_prefix_for "$arch")"
  sdk_url="$(sdk_url_for "$arch")"
  sdk_sha="$(sdk_sha_for "$arch")"

  if [ -n "$SDK_DIR_OVERRIDE" ]; then
    sdk_dir="$SDK_DIR_OVERRIDE"
  else
    sdk_dir="$CACHE_DIR/$arch"
  fi

  # 下载 + 校验 + 解压 SDK
  if [ ! -d "$sdk_dir/staging_dir" ]; then
    mkdir -p "$sdk_dir"
    local tarball="$sdk_dir/sdk.tar.xz"
    echo "[2/4] 下载 OpenWrt SDK（$arch）..."
    curl -fsSL --retry 3 -o "$tarball" "$sdk_url"
    echo "[2/4] 校验 SHA256 ..."
    echo "$sdk_sha  $tarball" | sha256sum -c -
    echo "[2/4] 解压 SDK ..."
    tar -xJf "$tarball" -C "$sdk_dir" --strip-components=1
    rm -f "$tarball"
  else
    echo "[2/4] 复用已存在的 SDK：$sdk_dir"
  fi

  # 定位工具链
  gcc="$(find "$sdk_dir/staging_dir" -type f -name "${gcc_prefix}-gcc" | head -n1)"
  if [ -z "$gcc" ]; then
    echo "SDK 里找不到 ${gcc_prefix}-gcc" >&2
    exit 1
  fi
  sdk_bin="$(dirname "$(realpath "$gcc")")"
  tc_lib="$(dirname "$(dirname "$(realpath "$gcc")")")/lib"
  gcc_ver="$("${gcc}" -dumpversion)"

  # 导出 STAGING_DIR / PATH
  export STAGING_DIR="$sdk_dir/staging_dir"
  export PATH="$sdk_bin:$PATH"

  # 编译器自检：能链出一个空程序才继续
  if ! printf 'int main(){return 0;}' | "${gcc_prefix}-gcc" -x c - -o /tmp/nfrp_cc_probe 2>/dev/null; then
    echo "交叉编译器无法生成可执行文件，检查 STAGING_DIR=$STAGING_DIR 是否指向含 target-*/lib 的 staging_dir" >&2
    exit 1
  fi
  rm -f /tmp/nfrp_cc_probe

  # ===== 用工具链自带的 GCC unwinder 顶替 libunwind =====
  local gcc_eh_dir="$tc_lib/gcc/$gcc_prefix/$gcc_ver"
  local gcc_eh="$gcc_eh_dir/libgcc_eh.a"
  if [ ! -f "$gcc_eh" ]; then
    echo "找不到 libgcc_eh.a：$gcc_eh" >&2
    exit 1
  fi

  # 清掉之前所有实验残留，避免 ld 选中错误的文件
  rm -f "$tc_lib/libunwind.a" "$tc_lib/libunwind.so" \
        "$gcc_eh_dir/libunwind.a" "$gcc_eh_dir/libunwind.so"

  # INPUT 只写文件名，不写绝对路径。
  # 绝对路径会被 ld 当成相对 sysroot 重定位（cannot find ... inside <sysroot>）。
  # 只写文件名时，ld 会在 -L 搜索路径里找，而 RUSTFLAGS 已带 -L $gcc_eh_dir。
  printf 'INPUT(libgcc_eh.a)\n' > "$tc_lib/libunwind.a"
  echo "已生成 $tc_lib/libunwind.a -> libgcc_eh.a（文件名别名，靠 -L 搜索）"

  echo "[3/4] 编译 $target ..."
  export "CC_${target//-/_}"="${gcc_prefix}-gcc"
  export "AR_${target//-/_}"="${gcc_prefix}-ar"
  tuc="$(printf '%s' "$target" | tr '[:lower:]' '[:upper:]' | tr '-' '_')"
  export "CARGO_TARGET_${tuc}_LINKER"="${gcc_prefix}-gcc"

  # 恢复 -L：让 rustc 找到 crt1.o/crti.o/libc.a（$tc_lib）
  # 和 crtbegin.o/crtend.o（$gcc_eh_dir）。
  # 不加 --sysroot、不加 -C link-arg、不加 -lunwind。
  # -lunwind 由上面的 libunwind.a 静态别名解析到 libgcc_eh.a。
  export RUSTFLAGS="-C target-feature=+crt-static \
    -C relocation-model=static \
    -L $tc_lib \
    -L $gcc_eh_dir"

  cargo +nightly build --release --workspace \
    -Z build-std=std,panic_abort \
    --target "$target" \
    -p nfrp-server -p nfrp-client

  echo "[4/4] 校验产物 ..."
  local d="target/$target/release"
  local b
  for b in nfrp-server nfrp-client; do
    if [ ! -f "$d/$b" ]; then
      echo "缺少产物 $d/$b" >&2
      exit 1
    fi
    if ! file "$d/$b" | grep -Eq 'statically linked|static-pie'; then
      echo "$d/$b 不是静态链接" >&2
      file "$d/$b" >&2
      exit 1
    fi
  done
  ls -lh "$d/nfrp-server" "$d/nfrp-client"
  echo "OK：$target 静态二进制已就绪（工具链 $gcc_prefix，unwind 由 libgcc_eh 提供）"
}

if [ "$ARCH" = "both" ]; then
  build_one mipsel
  build_one mips
else
  build_one "$ARCH"
fi

echo
echo "编译完成。后续打包用仓库自带脚本："
echo "  python3 scripts/release.py pack --target $(platform_for "$ARCH"):target/$(target_for "$ARCH")/release --out ."
echo "  python3 scripts/build_ipk.py --bin-dir target/$(target_for "$ARCH")/release --arch $(ipk_arch_for "$ARCH") --out ."
