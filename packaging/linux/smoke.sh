#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: bash packaging/linux/smoke.sh ARCHIVE" >&2
    exit 2
fi

archive=$(realpath -- "$1")
name=$(basename -- "$archive")
if [[ "$name" != *-linux-"$(uname -m)".tar.gz ]]; then
    echo "Package architecture does not match this system: $name" >&2
    exit 1
fi
(
    cd -- "$(dirname -- "$archive")"
    if [[ "$(sha256sum -- "$name")" != "$(< "$name.sha256")" ]]; then
        echo "Checksum or package name mismatch: $name" >&2
        exit 1
    fi
)

test_root=$(mktemp -d)
origin_pid=
proxy_pid=
cleanup() {
    local status=$?
    if [[ -n "$proxy_pid" ]]; then
        kill "$proxy_pid" 2>/dev/null || true
        wait "$proxy_pid" 2>/dev/null || true
    fi
    if [[ -n "$origin_pid" ]]; then
        kill "$origin_pid" 2>/dev/null || true
        wait "$origin_pid" 2>/dev/null || true
    fi
    if (( status != 0 )); then
        for log in "$test_root/oxidepath.log" "$test_root/origin.log"; do
            if [[ -f "$log" ]]; then
                cat -- "$log" >&2
            fi
        done
    fi
    rm -rf -- "$test_root"
}
trap cleanup EXIT

mkdir "$test_root/bundle" "$test_root/origin"
tar --no-same-owner -xzf "$archive" -C "$test_root/bundle" --strip-components=1
test -x "$test_root/bundle/oxidepath"
test -s "$test_root/bundle/LICENSE-boringtun"
export HOME="$test_root/home" XDG_CONFIG_HOME="$test_root/config"
unset CLASH_HOME_DIR CLASH_CONFIG_FILE
binary="$HOME/.local/bin/oxidepath"
install -Dm 0755 -- "$test_root/bundle/oxidepath" "$binary"
config="$XDG_CONFIG_HOME/oxidepath/config.yaml"
install -Dm 0644 -- "$test_root/bundle/config.example.yaml" "$config"
"$binary" -v
"$binary" -t

read -r origin_port proxy_port < <(python3 -c '
import socket
with socket.socket() as origin, socket.socket() as proxy:
    for listener in (origin, proxy):
        listener.bind(("127.0.0.1", 0))
    print(origin.getsockname()[1], proxy.getsockname()[1])
')
sed -i "s/^mixed-port: 7890$/mixed-port: $proxy_port/" "$config"
printf 'oxidepath package smoke\n' > "$test_root/origin/probe"
python3 -m http.server "$origin_port" --bind 127.0.0.1 --directory "$test_root/origin" \
    > "$test_root/origin.log" 2>&1 &
origin_pid=$!

wait_for_listener() {
    python3 - "$@" <<'PY'
import socket
import sys
import time

for argument in sys.argv[1:]:
    port = int(argument)
    deadline = time.monotonic() + 5
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)
PY
}

start_proxy() {
    "$binary" >> "$test_root/oxidepath.log" 2>&1 &
    proxy_pid=$!
    wait_for_listener "$proxy_port"
}

verify_forwarding() {
    local mode scheme
    local -a options
    for mode in http-connect http-forward socks5h; do
        scheme=http
        options=()
        case "$mode" in
            http-connect) options+=(--proxytunnel) ;;
            socks5h) scheme=socks5h ;;
        esac
        curl --disable --fail --silent --show-error --noproxy '' --max-time 5 \
            --proxy "$scheme://127.0.0.1:$proxy_port" \
            "${options[@]}" "http://127.0.0.1:$origin_port/probe" > "$test_root/response"
        cmp -- "$test_root/origin/probe" "$test_root/response"
        printf '%s forwarded the expected response\n' "$mode"
    done
    kill -0 "$proxy_pid"
}

wait_for_listener "$origin_port"
start_proxy
verify_forwarding

kill -TERM "$proxy_pid"
for (( attempt=0; attempt<50; attempt++ )); do
    if ! kill -0 "$proxy_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if kill -0 "$proxy_pid" 2>/dev/null; then
    echo "Oxidepath did not exit within five seconds of SIGTERM" >&2
    kill -KILL "$proxy_pid"
    exit 1
fi
status=0
wait "$proxy_pid" 2>/dev/null || status=$?
proxy_pid=
test "$status" -eq 0 || test "$status" -eq 143
echo "Oxidepath exited after SIGTERM, restarting on the same port"

start_proxy
verify_forwarding
