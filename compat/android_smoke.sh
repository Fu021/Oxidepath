#!/usr/bin/env bash
# 在临时运行器上用 Android 官方镜像启动原生程序，只操作本次创建的模拟器。
set -euo pipefail

directory=$1
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/avd"
export ANDROID_SERIAL=emulator-5554
avd="oxidepath-$$"
mkdir -p "$ANDROID_AVD_HOME"
case "$PACKAGE" in
    android-armv7) abi=armeabi-v7a ;;
    android-aarch64) abi=arm64-v8a ;;
    android-i686) abi=x86 ;;
    android-x86_64) abi=x86_64 ;;
    *) echo "unknown Android package: $PACKAGE" >&2; exit 2 ;;
esac
# 探针按模拟器原生架构编译。在带官方 ARM64 翻译层的 x86_64 模拟器中，
# binfmt_misc 翻译器会拒绝改写 argv[0] 的 ARM64 探针；被测的 oxidepath 仍使用安装包本身的 ARM64 程序。
case "$IMAGE" in
    armeabi-v7a) target=armv7a-linux-androideabi ;;
    arm64-v8a) target=aarch64-linux-android ;;
    x86) target=i686-linux-android ;;
    x86_64) target=x86_64-linux-android ;;
    *) echo "unknown Android image: $IMAGE" >&2; exit 2 ;;
esac

# 旧镜像不一定有 nc。探针使用与被测程序相同的 ABI，支持 TCP 和 UDP。
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:?Android NDK required}}
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/${target}24-clang" \
    -std=c11 -Wall -Wextra -Werror -O2 compat/android_probe.c -o "$directory/android-probe"

# 使用托管运行器已配置的 SDK，不在工作流里代为确认许可。
image="system-images;android-$API;${TAG:-default};$IMAGE"
sdkmanager --install emulator platform-tools "$image" < /dev/null
printf 'no\n' | avdmanager create avd --name "$avd" --package "$image"

emulator="$ANDROID_HOME/emulator/emulator"
gpu=swiftshader
extra=()
prop_timeout=10
if [[ "$IMAGE" == arm64-v8a || "$IMAGE" == armeabi-v7a ]]; then
    # API 24 的 ARM64 系统不能运行 ARMv7 程序。35.2 起 x86 启动器也不再支持 ARM。
    [[ "$IMAGE" == "$abi" && "$API" == 24 ]]
    # SDK Manager 按许可文本的 SHA-1 判断运行器是否已接受稳定版的许可。只读，不写入许可。
    python3 - "$ANDROID_HOME" <<'PY'
import hashlib
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

sdk = Path(sys.argv[1])
license_id = "android-sdk-license"
package = ET.parse(sdk / "emulator/package.xml")
terms = package.findtext(f".//{{*}}license[@id='{license_id}']")
accepted = sdk / "licenses" / license_id
if not terms or not accepted.is_file() or hashlib.sha1(terms.encode()).hexdigest() not in accepted.read_text().splitlines():
    sys.exit("Android SDK license has not been accepted on this runner")
PY
    # https://developer.android.com/studio/emulator_archive 中的 Linux 35.1.21 稳定版。
    # 只在临时目录解压，保留 SDK 中的当前版本。
    work=$(mktemp -d "$RUNNER_TEMP/oxidepath-emulator.XXXXXXXX")
    archive="$work/emulator-linux_x64-12325540.zip"
    sha256=ce341c87c25327cfcd7a08caae7bdbd807d607485305e4a1a408982e95574a03
    curl --fail --silent --show-error --location --proto '=https' --retry 3 \
        "https://dl.google.com/android/repository/$(basename "$archive")" --output "$archive"
    printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check -
    unzip -q "$archive" -d "$work"
    emulator="$work/emulator/emulator"
    for backend in aarch64 armel; do
        engine="$work/emulator/qemu/linux-x86_64/qemu-system-$backend"
        if [[ ! -x "$engine" || ! -x "$engine-headless" ]]; then
            echo "missing emulator backend: $backend" >&2
            exit 1
        fi
    done
    export ANDROID_SDK_ROOT="$ANDROID_HOME"
    gpu=swiftshader_indirect
    acceleration=off
    deadline=$((SECONDS + 2100))
    if [[ "$IMAGE" == arm64-v8a ]]; then
        # x86 主机上只能软件模拟 ARM64。记录内核和 Android 各阶段，
        # 慢启动与设备未上线分别诊断，仍须等待完整开机。
        extra+=(-show-kernel -feature -Vulkan -cores 1 -camera-front none -camera-back none)
        prop_timeout=25
        deadline=$((SECONDS + 2700))
        grep -E '^(hw\.(cpu|ramSize|lcd)|skin\.)' "$ANDROID_AVD_HOME/$avd.avd/config.ini" || true
    fi
else
    acceleration=on
    deadline=$((SECONDS + 600))
fi
adb start-server
devices=$(adb devices)
if grep -q "^$ANDROID_SERIAL[[:space:]]" <<< "$devices"; then
    echo "$ANDROID_SERIAL already in use" >&2
    exit 1
fi
logs=$(mktemp -d "$RUNNER_TEMP/oxidepath-avd-logs.XXXXXXXX")
if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf 'logs=%s\n' "$logs" >> "$GITHUB_OUTPUT"
fi
log="$logs/emulator.log"
"$emulator" -avd "$avd" -port 5554 -accel "$acceleration" -memory 2048 -no-window -no-audio \
    -gpu "$gpu" -no-boot-anim -no-snapshot -no-metrics "${extra[@]}" > "$log" 2>&1 &
pid=$!
our_device() {
    local name
    name=$(timeout 10 adb emu avd name | tr -d '\r') || return 1
    [[ "${name%%$'\n'*}" == "$avd" ]]
}
cleanup() {
    local status=$? code=0 transport
    if (( status != 0 )); then
        tail -100 "$log" >&2 || true
        if ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" || code=$?
            echo "Android emulator exited before cleanup (exit $code)" >&2
            return "$status"
        fi
        # 先固定本次 adb 连接，再核对 AVD 名称，防止端口易主时采集别的设备日志。
        transport=$(timeout 10 adb devices -l | awk -v serial="$ANDROID_SERIAL" '
            $1 == serial && $2 == "device" {
                for (i = 3; i <= NF; i++) if (sub(/^transport_id:/, "", $i)) print $i
            }') || transport=
        if [[ "$transport" =~ ^[0-9]+$ ]] && our_device; then
            timeout 20 env -u ANDROID_SERIAL adb -t "$transport" logcat -b all -d -t 400 \
                -s SystemServer:I ActivityManager:I AndroidRuntime:E \
                PackageManager:I dex2oat:I art:W > "$logs/logcat.log" || true
            tail -100 "$logs/logcat.log" >&2 || true
        fi
    fi
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
}
trap cleanup EXIT
progress=$((SECONDS + 60))
while ! timeout "$prop_timeout" adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx 1; do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "Android emulator exited during boot: $image" >&2
        exit 1
    fi
    if (( SECONDS >= deadline )); then
        echo "Android emulator boot timed out (${SECONDS}s): $image" >&2
        exit 1
    fi
    if (( SECONDS >= progress )); then
        echo "Waiting for $IMAGE to boot (${SECONDS}s)"
        if [[ "$IMAGE" == arm64-v8a ]] &&
           [[ $(grep -cE "Service 'zygote(64)?' .*killed by signal 11" "$log" || true) -ge 5 ]]; then
            echo "Android zygote repeatedly crashed during boot: $image" >&2
            exit 1
        fi
        ps -p "$pid" -o pid,stat,etime,time,pcpu,rss,comm || true
        timeout 10 adb get-state || true
        our_device && timeout 15 adb shell '
            cat /proc/uptime
            (ps -A 2>/dev/null || ps) | grep -E "zygote|system_server|dex2oat|installd|surfaceflinger" || true
            for key in sys.boot_completed init.svc.zygote init.svc.bootanim init.svc.netd; do
                echo "$key=$(getprop "$key")"
            done
        ' || true
        progress=$((SECONDS + 60))
    fi
    sleep 4
done
# 启动过程中端口也可能被占用，确认连接的是本次的设备再提权。
our_device
timeout 90 adb root
# adbd 会重启，wait-for-device 也可能返回仍未断开的旧连接。
deadline=$((SECONDS + 90))
while ! timeout 10 adb shell id -u 2>/dev/null | tr -d '\r' | grep -qx 0; do
    if ! kill -0 "$pid" 2>/dev/null || (( SECONDS >= deadline )); then
        echo "Android emulator did not return as root" >&2
        exit 1
    fi
    sleep 2
done
adb shell getprop ro.build.version.sdk | tr -d '\r' | grep -qx "$API"
abis=$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')
echo "Android API $API ($abis), expected $abi"
[[ ",$abis," == *",$abi,"* ]]
# root 身份不保证能读包列表和进程信息。只记录访问结果，方便定位镜像差异。
timeout 30 adb shell -T '
    echo "SELinux $(getenforce), private DNS mode $(settings get global private_dns_mode)"
    grep "^CapEff:" /proc/self/status
    for file in /etc/resolv.conf /data/system/packages.xml /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
        if [ ! -e "$file" ]; then state=missing
        elif dd if="$file" of=/dev/null bs=1 count=1 2>/dev/null; then state=readable
        else state=denied; fi
        echo "$file $state"
    done
    if [ -c /dev/tun ]; then ls -l /dev/tun; else echo "/dev/tun missing"; fi
'
package_check=()
# 按包名/UID 的 TUN 策略路由依赖内核的 FRA_UID_RANGE（uidrange）规则。
# API 24 模拟器运行 Linux 3.18，不支持该规则；API 30/34 默认启用包名分流验证。
if [[ "${OXIDEPATH_ANDROID_PACKAGES:-auto}" == 1 ]] ||
   [[ "${OXIDEPATH_ANDROID_PACKAGES:-auto}" == auto && "$API" -ge 28 ]]; then
    package_check=(--android-packages)
fi
reference="$directory/mihomo"
if [[ "$PACKAGE" == android-aarch64 && "$IMAGE" == x86_64 ]]; then
    # 固定版 mihomo 的 ARM64 Go 程序在官方 Berberis ARM64 翻译层下触发 SIGSEGV，
    # 在同一 Android 14 模拟器内改用同版本 android-x86_64 固定版作为行为对照。
    echo "note: using android-x86_64 mihomo as same-emulator behavioral reference for android-aarch64"
    mkdir -p "$directory/ref-x64"
    python3 -B compat/platform_reference.py android-x86_64 "$directory/ref-x64"
    cp "$directory/android-probe" "$directory/ref-x64/android-probe"
    reference="$directory/ref-x64/mihomo"
fi
python3 -B compat/platform_smoke.py "$directory/oxidepath" --reference "$reference" --adb --tun --route-recovery \
    --version "$(cat "$directory/VERSION")" --json "$directory/result.json" "${package_check[@]}"
