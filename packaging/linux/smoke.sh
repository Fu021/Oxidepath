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
    sha256sum --check -- "$name.sha256"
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
tar -xzf "$archive" -C "$test_root/bundle" --strip-components=1
test -x "$test_root/bundle/oxidepath"
export HOME="$test_root/home" XDG_CONFIG_HOME="$test_root/config"
unset CLASH_HOME_DIR CLASH_CONFIG_FILE
binary="$HOME/.local/bin/oxidepath"
install -Dm 0755 -- "$test_root/bundle/oxidepath" "$binary"
config="$XDG_CONFIG_HOME/oxidepath/config.yaml"
install -Dm 0644 -- "$test_root/bundle/config.example.yaml" "$config"
"$binary" --version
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
"$binary" > "$test_root/oxidepath.log" 2>&1 &
proxy_pid=$!

python3 - "$origin_port" "$proxy_port" <<'PY'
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
