# Oxidepath 多平台开发包

**`main` 新增的 26 个构建目标尚未发布。** 下表列出构建和测试计划，实际结果请看对应提交的 [Platform Tests](https://github.com/Fu021/Oxidepath/actions/workflows/platform-tests.yml)。已发布的 [v0.1.0-alpha.13](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.13) 只提供 Linux x86-64 和 ARM64 的 glibc 包。

## 选择安装包

在 Actions 中打开所需提交的运行记录，下载名为 `package-<包名>` 的产物。先解开 Actions 的外层压缩包，里面应有 `oxidepath-<版本>-<包名>.tar.gz` 和同名的 `.sha256` 文件。Windows 用 `.zip`。多个开发构建可能共用版本号，解压后可通过 `REVISION` 核对源码提交。

| 系统及处理器 | 包名 | 选择时注意 |
| --- | --- | --- |
| Windows | `windows-x86_64`、`windows-aarch64`、`windows-i686` | 依次为 64 位 Intel / AMD、ARM64、32 位 x86 |
| macOS | `macos-aarch64`、`macos-x86_64` | Apple 芯片选前者，Intel 选后者 |
| Linux / OpenWrt，x86 或 ARM64 | `linux-x86_64-musl`、`linux-aarch64-musl`、`linux-i686` | 依次为 x86-64、ARM64、32 位 x86 |
| Linux / OpenWrt，32 位 ARM | `linux-armv5`、`linux-armv6`、`linux-armv7` | ARMv5TE 用软浮点，ARMv6、ARMv7 用硬浮点，分别需要 VFPv2、VFPv3-D16 |
| Linux / OpenWrt，32 位 MIPS | `linux-mips`、`linux-mipsle` | MIPS32r2 软浮点，前者大端，后者小端 |
| Linux / OpenWrt，64 位 MIPS | `linux-mips64`、`linux-mips64le` | MIPS64r2、N64 ABI，前者大端，后者小端 |
| Linux，其他 64 位架构 | `linux-loong64`、`linux-ppc64le`、`linux-riscv64`、`linux-s390x` | 龙芯目标为 LoongArch64 新 ABI，需 LSX，旧 ABI1 未覆盖 |
| FreeBSD | `freebsd-x86_64`、`freebsd-aarch64`、`freebsd-i686` | 无 TUN，32 位包也不支持进程查找 |
| Android | `android-aarch64`、`android-armv7`、`android-x86_64`、`android-i686` | 命令行程序，无 APK。编译使用 [API 24](https://raw.githubusercontent.com/aosp-mirror/platform_bionic/master/libc/libc.map.txt) 提供的网卡枚举接口。四个目标均安排模拟器验证，仍需 Android 真机测试 |

Linux 可用 `uname -m` 查看架构，软路由还要核对固件的位数、字节序和浮点指令支持。上表的 Linux 目标按 musl 静态链接构建。普通 glibc 发行版另有 [Linux Packages](https://github.com/Fu021/Oxidepath/actions/workflows/linux-packages.yml) 的 `linux-x86_64` 和 `linux-aarch64` 两个包。x86-64 不另分 v2、v3，32 位 x86 需要 SSE2。项目使用的 `ring` 0.17.14 在编译时要求 SSE 和 SSE2，未覆盖固定版另提供的 386 软浮点目标。

## 校验和试运行

将一个安装包和它的校验文件单独放在同一目录。以下命令从该目录执行。先保留旧程序和原配置，确认校验成功后再解压。

Linux 使用 `sha256sum`，macOS 使用 `shasum`，FreeBSD 使用 `sha256`。Android 包可在电脑上校验、解压，再用下文的 `--adb` 测试。

```sh
set -- oxidepath-*.tar.gz
archive=$1
test "$#" -eq 1 && test -s "$archive" && test -s "$archive.sha256" &&
case "$(uname -s)" in
  Darwin)  shasum -a 256 -c "$archive.sha256" ;;
  FreeBSD) actual=$(sha256 -q "$archive") && test "$actual" = "$(cut -d ' ' -f 1 "$archive.sha256")" ;;
  Linux)   sha256sum -c "$archive.sha256" ;;
  *)       false ;;
esac &&
tar -xzf "$archive" &&
cd "${archive%.tar.gz}"
```

在与安装包匹配的系统上，进入解压后的目录，先检查配置，再启动。

```sh
./oxidepath -d . -f config.example.yaml -t &&
./oxidepath -d . -f config.example.yaml
```

Windows 在 PowerShell 中运行。

```powershell
$files = @(Get-ChildItem -File -Filter 'oxidepath-*-windows-*.zip')
if ($files.Count -ne 1) { throw '请在当前目录只放一个 Windows 安装包' }
$archive = $files[0].FullName
$expected = (Get-Content -LiteralPath "$archive.sha256" -Raw -ErrorAction Stop).Split(' ')[0]
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) { throw 'SHA-256 校验失败' }
Expand-Archive -LiteralPath $archive -DestinationPath . -ErrorAction Stop
Set-Location -LiteralPath $files[0].BaseName -ErrorAction Stop
.\oxidepath.exe -d . -f config.example.yaml -t
if ($LASTEXITCODE -eq 0) { .\oxidepath.exe -d . -f config.example.yaml }
```

示例在 `127.0.0.1:7890` 提供 HTTP 和 SOCKS5 代理，所有请求直连。按 Ctrl+C 退出。换用自己的配置时，将两条命令中的 `config.example.yaml` 换为实际路径，并将 `-d` 指向配置目录。更多用法见[使用指南](https://github.com/Fu021/Oxidepath/blob/main/docs/usage.md)。

启用 TUN 时，Windows 需要管理员权限，包内已嵌入 [Wintun](https://www.wintun.net/)，许可见 `LICENSE-wintun.txt`。Linux、macOS 和 Android 的 TUN 测试使用 root 权限。OpenWrt 还需要内核支持 TUN，使用 `auto-redirect` 时需提供 nftables 或 iptables。静态链接不会替代这些系统组件。

## 从源码构建

从 Git 仓库根目录执行。准备 Bash、Git、jq、Python 3.11 或更高版本、rustup、系统 C/C++ 工具链及支持 proto3 可选字段的 `protoc`。工作流使用 Rust 1.95.0，工具版本见[构建环境配置](https://github.com/Fu021/Oxidepath/blob/main/.github/actions/rust/action.yml)。

以下以 Linux x86-64 主机上的 musl 包为例。构建脚本按[目标清单](https://github.com/Fu021/Oxidepath/blob/main/packaging/platforms/targets.json)选择工具链，将包名写入程序供 `POST /upgrade` 使用，最后一行输出程序路径。

```bash
set -eo pipefail
rustup toolchain install 1.95.0 --profile minimal
python3 -m venv tmp/platform-tools
source tmp/platform-tools/bin/activate
python3 -m pip install ziglang==0.17.1 cargo-zigbuild==0.25.1
package=linux-x86_64-musl
program=$(bash packaging/platforms/build.sh "$package" | tail -n 1)
python3 packaging/platforms/package.py "$program" "$package" "tmp/packages/$package"
```

Windows 和 macOS 在对应系统上原生构建，跳过 Zig 安装。Windows 使用 Git Bash、MSVC 及 `python`，x64 构建机还需 NASM。FreeBSD 包在 Linux 上使用 Clang、LLD 和 LLVM，脚本下载并校验 FreeBSD 14.4 的系统文件。Android 包在 Linux x86-64 上使用 NDK，设置 `ANDROID_NDK_HOME` 指向 NDK 根目录。没有预编译标准库的目标会安装 `rust-src` 并编译标准库。

## 验证构建

在上面的 Linux x86-64 主机上继续执行。每个输入目录只放一对安装包和校验文件。脚本校验包、提取程序，再下载并核对同架构的固定版 mihomo，使用回环服务检查配置、HTTP、SOCKS5、DNS、控制器、重载和重启。

```bash
smoke="tmp/smoke/$package"
mkdir -p "$smoke"
python3 packaging/platforms/unpack.py "tmp/packages/$package" "$smoke"
python3 compat/platform_reference.py "$package" "$smoke"
python3 compat/platform_smoke.py "$smoke/oxidepath" --reference "$smoke/mihomo" \
  --version "$(cat "$smoke/VERSION")" --json "$smoke/result.json"
```

本机单元测试用 `cargo +1.95.0 test --locked`。冒烟测试默认不开 TUN。加 `--tun` 会修改路由、DNS 等系统设置并测试强制退出后的恢复，请沿用工作流中的隔离环境。Windows 工作流还使用 `--windows-strict` 检查严格路由和网卡的 DNS 设置，测试期间会限制其他程序的 IPv6 和 DNS。其他架构的 Linux 包可按清单使用 `--launcher` 指定 QEMU，Android 用 `--adb` 连接测试设备。

有仓库工作流运行权限时，可以用 GitHub CLI 选择多个包，包名用空格分隔。省略 `packages` 会选中全部 26 个目标。Platform Tests 会先打包，再按目标使用原生系统、QEMU、FreeBSD 虚拟机或 Android 模拟器。选中 `linux-x86_64-musl` 时还会在 OpenWrt 的 fw3 和 fw4 根文件系统中测试局域网转发。

```sh
gh workflow run platform-tests.yml --ref main -f packages='windows-x86_64 macos-aarch64 linux-x86_64-musl'
```

只改动冒烟脚本时，可用 `-f source-run=<运行编号>` 复测已经上传的包，跳过编译和单元测试。来源限本仓库在 `main` 手动启动的 Platform Tests 或 Platform Packages。工作流摘要记录产物来源，复测验证的是原构建的程序。正式发布始终从标签重新构建。
