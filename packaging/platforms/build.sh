#!/usr/bin/env bash
# 为 targets.json 中的一个目标构建发布程序，最后一行打印程序路径。
# 用法：bash packaging/platforms/build.sh PACKAGE
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: bash packaging/platforms/build.sh PACKAGE" >&2
    exit 2
fi

package=$1
directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd -- "$directory/../.."
read -r target build < <(jq -r --arg package "$package" \
    '.[] | select(.package == $package) | "\(.target) \(.build)"' packaging/platforms/targets.json | tr -d '\r')
test -n "$target"

# `POST /upgrade` 按这个名称下载新版本。
export OXIDEPATH_PACKAGE=$package
export RUSTUP_TOOLCHAIN=${RUSTUP_TOOLCHAIN:-1.95.0}
work=${RUNNER_TEMP:-$PWD/tmp}/cross-$target
mkdir -p "$work"
suffix=${target//-/_}
command=(cargo build)
options=(--locked --release --bin oxidepath --target "$target")
flags=()

prebuilt=1
available=$(rustup target list)
# Rust 1.95 的 ARMv7 标准库也可能用到 d16 以上的浮点寄存器。
# 龙芯的预编译标准库使用 LSX，旧处理器需要一并重建。
if [[ "$package" != linux-armv7 && "$package" != linux-loong64 ]] && grep -Eq "^$target( |\$)" <<< "$available"; then
    rustup target add "$target" >&2
else
    # 没有适用的预编译标准库时，让标准库和程序使用相同的 CPU 选项。
    prebuilt=
    rustup component add rust-src >&2
    options+=(-Zbuild-std=std,panic_abort)
    export RUSTC_BOOTSTRAP=1
fi

use_compiler() {
    export "CC_$suffix=$1" "CXX_$suffix=$1++" "AR_$suffix=$2"
    export "CARGO_TARGET_$(tr '[:lower:]' '[:upper:]' <<< "$suffix")_LINKER=$1"
}

case "$build" in
    native)
        # 静态链接 C 运行库，用户不必另装 Visual C++ 组件。
        if [[ "$target" == *-msvc ]]; then
            flags+=(-C target-feature=+crt-static)
        fi
        ;;
    zig)
        command=(cargo-zigbuild build)
        case "$package" in
            linux-armv7)
                # 包括无 NEON、只有 16 个双精度寄存器的处理器。
                flags+=(-C target-feature=-neon,-d32,+vfp3d16)
                ;;
            linux-mips|linux-mipsle)
                # 4Kc 等第一代 MIPS32 没有 r2 的 ins 指令。
                flags+=(-C target-cpu=mips32 -C target-feature=-mips32r2,+mips32)
                ;;
            linux-mips64|linux-mips64le)
                flags+=(-C target-cpu=mips64 -C target-feature=-mips64r2,-mips32r2,+mips64)
                ;;
            linux-loong64)
                flags+=(-C target-cpu=generic-la64 -C target-feature=-lsx)
                # cargo-zigbuild 只转发 CPU 名。Zig 的 generic_la64 默认不含 LP64D 需要的双精度浮点。
                export CARGO_ZIGBUILD_ZIG_COMMAND="$work/zig-loong64"
                unset CARGO_ZIGBUILD_ZIG_COMMAND_ARGS
                cat > "$CARGO_ZIGBUILD_ZIG_COMMAND" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=("$@")
for index in "${!args[@]}"; do
    if [[ "${args[index]}" == -mcpu=generic_la64 ]]; then
        args[index]=-mcpu=generic_la64+d
    fi
done
exec python3 -m ziglang "${args[@]}"
EOF
                chmod +x "$CARGO_ZIGBUILD_ZIG_COMMAND"
                ;;
        esac
        flags+=(-C target-feature=+crt-static)
        # 启动文件由 zig 提供。只有自带标准库的目标才有另一份，其路径会被 cargo-zigbuild 去掉。
        if [[ -z "$prebuilt" ]]; then
            flags+=(-C link-self-contained=no)
        fi
        ;;
    freebsd)
        case "$target" in
            x86_64-*) mirror=amd64 sha256=769f60a6eea2938ad6b7943cfbcc17dfaf7d1f7ba59a32b869a00349302df853 ;;
            i686-*) mirror=i386 sha256=ebf70c34b274fcb3fed3d4b3a07bda0f4d630bd296314869d10780effbe9b928 ;;
            aarch64-*) mirror=arm64/aarch64 sha256=c456bf75ee3d0b4da0b0b527402b0a9e61497f02756b2cc5801b51e80b3f90c4 ;;
        esac
        curl -fsSL --retry 3 -o "$work/base.txz" "https://download.freebsd.org/releases/$mirror/14.4-RELEASE/base.txz"
        echo "$sha256  $work/base.txz" | sha256sum --check >&2
        mkdir -p "$work/sysroot"
        tar -xJf "$work/base.txz" -C "$work/sysroot" ./lib ./usr/lib ./usr/include
        for tool in clang clang++; do
            printf '#!/bin/sh\nexec %s --target=%s --sysroot=%s -fuse-ld=lld "$@"\n' \
                "$tool" "${target/unknown-freebsd/unknown-freebsd14}" "$work/sysroot" > "$work/$tool"
            chmod +x "$work/$tool"
        done
        use_compiler "$work/clang" "$(command -v llvm-ar || ls /usr/bin/llvm-ar-* | tail -n 1)"
        ;;
    android)
        bin=${ANDROID_NDK_HOME:-$ANDROID_NDK_LATEST_HOME}/toolchains/llvm/prebuilt/linux-x86_64/bin
        # 接口枚举和 DHCP 用到的 getifaddrs、freeifaddrs 从 Android API 24 起提供。
        use_compiler "$bin/${target/armv7-/armv7a-}24-clang" "$bin/llvm-ar"
        ;;
esac

if (( ${#flags[@]} )); then
    export RUSTFLAGS="${flags[*]}"
fi
"${command[@]}" "${options[@]}" >&2
program=target/$target/release/oxidepath
if [[ -e "$program.exe" ]]; then
    program=$program.exe
fi
printf '%s\n' "$program"
