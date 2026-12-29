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
    android-armv7) abi=armeabi-v7a; target=armv7a-linux-androideabi ;;
    android-aarch64) abi=arm64-v8a; target=aarch64-linux-android ;;
    android-i686) abi=x86; target=i686-linux-android ;;
    android-x86_64) abi=x86_64; target=x86_64-linux-android ;;
    *) echo "unknown Android package: $PACKAGE" >&2; exit 2 ;;
esac

# 旧镜像不一定有 nc。探针使用与被测程序相同的 ABI，支持 TCP 和 UDP。
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:?Android NDK required}}
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/${target}24-clang" \
    -std=c11 -Wall -Wextra -Werror -O2 compat/android_probe.c -o "$directory/android-probe"

# 使用托管运行器已配置的 SDK，不在工作流里代为确认许可。
image="system-images;android-$API;default;$IMAGE"
sdkmanager --install emulator platform-tools "$image" < /dev/null
printf 'no\n' | avdmanager create avd --name "$avd" --package "$image"

if [[ "$IMAGE" == arm64-v8a ]]; then
    # x86 主机运行 ARM 系统时没有 KVM。使用仍支持软件模拟的旧镜像。
    acceleration=off
    deadline=$((SECONDS + 2100))
else
    acceleration=on
    deadline=$((SECONDS + 600))
fi
log="$RUNNER_TEMP/emulator.log"
adb start-server
devices=$(adb devices)
if grep -q "^$ANDROID_SERIAL[[:space:]]" <<< "$devices"; then
    echo "$ANDROID_SERIAL already in use" >&2
    exit 1
fi
emulator -avd "$avd" -port 5554 -accel "$acceleration" -memory 2048 -no-window -no-audio \
    -gpu swiftshader -no-boot-anim -no-snapshot -no-metrics > "$log" 2>&1 &
pid=$!
cleanup() {
    if (( $? != 0 )); then tail -100 "$log" >&2; fi
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
}
trap cleanup EXIT
while ! timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' | grep -qx 1; do
    if ! kill -0 "$pid" 2>/dev/null || (( SECONDS >= deadline )); then
        echo "Android emulator failed to boot: $image" >&2
        exit 1
    fi
    sleep 4
done
# 启动过程中端口也可能被占用，确认连接的是本次的设备再提权。
name=$(timeout 10 adb emu avd name | tr -d '\r')
[[ "${name%%$'\n'*}" == "$avd" ]]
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
python3 -B compat/platform_smoke.py "$directory/oxidepath" --reference "$directory/mihomo" --adb --tun \
    --version "$(cat "$directory/VERSION")" --json "$directory/result.json"
