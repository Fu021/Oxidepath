# Oxidepath 多平台安装包

从 [v0.1.0-alpha.14](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14) 起，GitHub Release 同步提供下表 26 个多平台包以及 `linux-x86_64`、`linux-aarch64` 两个 Linux glibc 优化包（共 28 个包）。每次推送和发布的验证记录见 [Platform Tests](https://github.com/Fu021/Oxidepath/actions/workflows/platform-tests.yml)。

## 选择安装包

从对应版本的 GitHub Release 直接下载 `oxidepath-<版本>-<包名>.tar.gz`（Windows 为 `.zip`）及同名的 `.sha256` 文件。若试用 `main` 分支尚未发版的构建，可在 Actions 的运行记录中下载名为 `package-<包名>` 的产物并先解开外层压缩包。解压后可通过 `REVISION` 核对源码提交。

| 系统及处理器 | 包名 | 选择时注意 |
| --- | --- | --- |
| Windows | `windows-x86_64`、`windows-aarch64`、`windows-i686` | 依次为 64 位 Intel / AMD、ARM64、32 位 x86。Intel / AMD 包的 [Rust 工具链](https://doc.rust-lang.org/stable/rustc/platform-support.html) 要求 Windows 10 或 Windows Server 2016 及以上 |
| macOS | `macos-aarch64`、`macos-x86_64` | Apple 芯片选前者，Intel 选后者 |
| Linux / OpenWrt，x86 或 ARM64 | `linux-x86_64-musl`、`linux-aarch64-musl`、`linux-i686` | 依次为 x86-64、ARM64、32 位 x86 |
| Linux / OpenWrt，32 位 ARM | `linux-armv5`、`linux-armv6`、`linux-armv7` | ARMv5TE 用软浮点，ARMv6、ARMv7 用硬浮点，分别需要 VFPv2、VFPv3-D16 |
| Linux / OpenWrt，32 位 MIPS | `linux-mips`、`linux-mipsle` | MIPS32 Release 1 软浮点，前者大端，后者小端 |
| Linux / OpenWrt，64 位 MIPS | `linux-mips64`、`linux-mips64le` | MIPS64 Release 1、N64 ABI、双精度硬浮点，前者大端，后者小端。不适用于 MIPS III 的龙芯 2F |
| Linux，其他 64 位架构 | `linux-loong64`、`linux-ppc64le`、`linux-riscv64`、`linux-s390x` | [龙芯目标](https://doc.rust-lang.org/stable/rustc/platform-support/loongarch-linux.html) 为 LoongArch64 新 ABI（LP64D），不要求 LSX 或 LASX，旧 ABI1 未覆盖 |
| FreeBSD | `freebsd-x86_64`、`freebsd-aarch64`、`freebsd-i686` | 无 TUN，32 位包也不支持进程查找 |
| Android | `android-aarch64`、`android-armv7`、`android-x86_64`、`android-i686` | 命令行程序，无 APK。编译使用 [API 24](https://raw.githubusercontent.com/aosp-mirror/platform_bionic/master/libc/libc.map.txt) 提供的网卡枚举接口。四个目标均安排模拟器验证，仍需 Android 真机测试 |

Linux 可用 `uname -m` 查看架构，软路由还要核对固件的位数、字节序和浮点指令支持。上表的 Linux 目标按 musl 静态链接构建。普通 glibc 发行版另有 [Linux Packages](https://github.com/Fu021/Oxidepath/actions/workflows/linux-packages.yml) 的 `linux-x86_64` 和 `linux-aarch64` 两个包。

x86-64 不另分 v2、v3。32 位 x86 需要 SSE2，[Android x86](https://developer.android.com/ndk/guides/abis#x86) 还需要 SSSE3。项目使用的 `ring` 和 AWS-LC 在 32 位 x86 上都要求 SSE2，无法覆盖固定版另提供的 Linux 386 软浮点包。旧系统的适用范围取决于目标工具链与系统接口，不能仅凭处理器架构判断。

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

工作流用 QEMU 的 4Kc 和 5Kf 分别检查大、小端的 MIPS32 和 MIPS64 包。ARMv7 使用禁用 NEON 和高 16 个浮点寄存器的 Cortex-A9，覆盖只提供 VFPv3-D16 的处理器。LoongArch64 使用关闭 LSX 和 LASX 的 LA464。检查包含配置解析和代理转发，只运行 `-v` 无法发现配置解析等路径里的不兼容指令。用户态模拟共用宿主的 Linux 内核，路由和防火墙另在完整的 OpenWrt 系统里验证。

在上面的 Linux x86-64 主机上继续执行。每个输入目录只放一对安装包和校验文件。`unpack.py` 检查校验文件中的包名、摘要、归档目录、程序架构、许可证和 `REVISION`，省略输出目录时只校验。还可以用 `--revision` 指定构建提交的完整 SHA，用 `--version` 指定不带 `v` 的版本号。随后下载并核对同架构的固定版 mihomo，使用回环服务检查配置、HTTP、SOCKS5、DNS、控制器、重载和重启。

```bash
smoke="tmp/smoke/$package"
mkdir -p "$smoke"
python3 packaging/platforms/unpack.py "tmp/packages/$package" "$smoke" --package "$package"
python3 compat/platform_reference.py "$package" "$smoke"
python3 compat/platform_smoke.py "$smoke/oxidepath" --reference "$smoke/mihomo" \
  --version "$(cat "$smoke/VERSION")" --json "$smoke/result.json"
```

本机单元测试用 `cargo +1.95.0 test --locked`。冒烟测试默认不开 TUN。加 `--tun` 会修改路由、DNS 等系统设置并测试强制退出后的恢复，请沿用工作流中的隔离环境。Windows 工作流还使用 `--windows-strict` 检查严格路由和网卡的 DNS 设置，测试期间会限制其他程序的 IPv6 和 DNS。其他架构的 Linux 包可按清单使用 `--launcher` 指定 QEMU，Android 用 `--adb` 连接测试设备。

macOS 测试显式设置 `dns-mode: hijack`，通过 `scutil --dns` 验证系统解析器，关闭后核对恢复情况。Windows 和 macOS 还分别用 `getaddrinfo` 查询新的测试域名，检查系统解析器是否实际返回 fake-IP。FreeBSD 测试要求程序明确拒绝创建 TUN，并确认没有增加网卡和路由。只有 FreeBSD i686 包允许无法识别发起连接的进程。

Windows、macOS、Linux、OpenWrt 的隔离环境和 Android 模拟器还会开启 `--route-recovery`。脚本确认测试网卡、目标网段、路由表或网关后，删除本次 TUN 在 `198.51.100.0/24` 上的路由。路由自动恢复后，必须能再次通过代理转发。只有完成上述核对才会删除路由，不要在日用主机上执行。

Windows 冒烟为混合入站、控制器和 DNS 从 20000–49151 中选择回环端口，逐个确认 TCP 与 UDP 都可绑定。避开[系统默认动态端口段](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/default-dynamic-port-range-tcpip-chang)，降低创建 Wintun 后原 UDP 端口在重启时被系统保留的概率。正常退出、强杀后的恢复和重启仍使用原端口。

Windows 的隔离测试还用独立的 Wintun 句柄保留一张随机命名的网卡。尝试创建同名 TUN 后，核对原网卡的名称、GUID、地址、DNS、MTU、优先级和路由。热重载测试修改本次 TUN 的 MTU，核对网卡身份和实际转发。

Android 的完整测试需要支持 root 调试的隔离设备。删除路由和包名分流测试只允许在模拟器执行。脚本用两个不同身份的探针建立连接，检查控制器返回的 UID、进程启动名和共享 UID 名；第二个探针只将本次客户端切换到 shell 用户（UID 2000），再从独立线程发起请求。`--android-packages` 另用已安装的系统包 `com.android.shell`（UID 2000）与 root 对比 `include-package` 和 `exclude-package` 的 TUN 分流路径，并在切换后核对网络残留；该能力依赖内核支持 `uidrange` 策略路由规则，API 24 模拟器为 Linux 3.18，因此工作流在 API 30 和 API 34 模拟器上启用此项。只跑 `-v` 和 `-t` 不需要安装探针。

ARMv7 使用 Android 7.0（API 24）的 `armeabi-v7a` 系统镜像，在已配置 Android SDK 许可的 x86-64 运行器上用支持 ARM 软件模拟的 [官方模拟器 35.1.21](https://developer.android.com/studio/emulator_archive)（核对归档摘要后解压到临时目录）启动；API 24 的链接器可能输出 `unsupported flags DT_FLAGS_1=0x8000001` 警告，冒烟脚本保留这条诊断并单独检查标准输出中的版本号。ARM64 在 35.1.21 软件模拟下触发系统 `zygote` 段错误且 API 27 以上无对应 QEMU2 后端，工作流改用带官方 `arm64-v8a` 翻译层的 Android 14（API 34，`google_apis;x86_64`）模拟器在 KVM 下直接运行安装包的真实 `android-aarch64` 程序，并将设备探针按模拟器原生架构编译；由于固定版 `mihomo` 的 ARM64 Go 程序在该翻译层下段错误退出，同一模拟器内的行为对照改用同版本 `android-x86_64` 固定版（翻译层下的 RSS 包含翻译器开销，不可与原生内存直接对比）。32 位和 64 位 x86 程序分别在 API 30 和 API 34 的 `default` 镜像上测试。四个目标仍需 Android 真机验证。

Android 上的 UDP 请求和进程查询需要设备端探针。以 Linux x86-64 主机和 ARM64 测试设备为例，先将 `android-aarch64` 包和对应固定版解到同一个目录，再运行下列命令。连接多个设备时须先用 `ANDROID_SERIAL` 指定目标。要测 TUN，需在有相应权限的隔离设备上额外传入 `--tun`。探针只用于验证，安装包不包含它。

```bash
smoke=tmp/smoke/android-aarch64
"$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android24-clang" \
  -std=c11 -Wall -Wextra -Werror -O2 compat/android_probe.c -o "$smoke/android-probe"
python3 compat/platform_smoke.py "$smoke/oxidepath" --reference "$smoke/mihomo" --adb \
  --version "$(cat "$smoke/VERSION")" --json "$smoke/result.json"
```

有仓库工作流运行权限时，可以用 GitHub CLI 选择多个包，包名用空格分隔。省略 `packages` 会选中全部 26 个目标。Platform Tests 会先打包，再按目标使用原生系统、QEMU、FreeBSD 虚拟机或 Android 模拟器。选中 `linux-x86_64-musl` 时还会在 OpenWrt 的 fw3 和 fw4 根文件系统中测试局域网转发。

```sh
gh workflow run platform-tests.yml --ref main -f packages='windows-x86_64 macos-aarch64 linux-x86_64-musl'
```

只改动冒烟脚本时，可用 `-f source-run=<运行编号>` 复测已经上传的包，跳过编译和单元测试。来源限本仓库在 `main` 手动启动的 Platform Tests 或 Platform Packages。复测会用原构建的提交核对包内的 `REVISION`。此时 `packages=all` 仅覆盖该次运行中可下载的包，摘要会列出缺少的目标。显式指定的包缺失时，复测会失败。

正式发布从标签重新构建。上传前逐包核对版本、提交与文件，上传后还要核对 GitHub 返回的每个包及校验文件的 SHA-256。重试已有的 Release 时重新下载并检查已发布的文件，检查通过后才继续发布到 crates.io。
