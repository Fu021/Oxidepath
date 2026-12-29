#!/usr/bin/env bash
# 在临时运行器上用 Android 官方镜像启动原生程序，只操作本次创建的模拟器。
set -euo pipefail

directory=$1
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
export ANDROID_AVD_HOME="$RUNNER_TEMP/avd"
export ANDROID_SERIAL=emulator-5554
mkdir -p "$ANDROID_AVD_HOME"
case "$PACKAGE" in
    android-armv7) abi=armeabi-v7a ;;
    android-aarch64) abi=arm64-v8a ;;
    android-i686) abi=x86 ;;
    android-x86_64) abi=x86_64 ;;
    *) echo "unknown Android package: $PACKAGE" >&2; exit 2 ;;
esac

# 使用托管运行器已配置的 SDK，不在工作流里代为确认许可。
image="system-images;android-$API;default;$IMAGE"
sdkmanager --install emulator platform-tools "$image" < /dev/null
printf 'no\n' | avdmanager create avd --name oxidepath --package "$image" --force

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
emulator -avd oxidepath -port 5554 -accel "$acceleration" -memory 2048 -no-window -no-audio \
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
adb root
timeout 90 adb wait-for-device
adb shell id -u | tr -d '\r' | grep -qx 0
abis=$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')
echo "Android API $API ($abis), expected $abi"
[[ ",$abis," == *",$abi,"* ]]
python3 -B compat/platform_smoke.py "$directory/oxidepath" --reference "$directory/mihomo" --adb --tun \
    --version "$(cat "$directory/VERSION")" --json "$directory/result.json"
