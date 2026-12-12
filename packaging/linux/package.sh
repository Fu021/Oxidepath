#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )); then
    echo "Usage: bash packaging/linux/package.sh BINARY OUTPUT_DIRECTORY" >&2
    exit 2
fi

binary=$1
output=$2
packaging=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$packaging/../.." && pwd)
architecture=$(uname -m)
case "$architecture" in
    x86_64 | aarch64) ;;
    *) echo "Unsupported architecture: $architecture" >&2; exit 1 ;;
esac

version=$("$binary" --version)
if [[ ! "$version" =~ ^oxidepath\ ([[:alnum:].+-]+)$ ]]; then
    echo "Unexpected oxidepath version: $version" >&2
    exit 1
fi

name="oxidepath-${BASH_REMATCH[1]}-linux-$architecture"
archive="$name.tar.gz"
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
bundle="$staging/$name"
install -Dm 0755 -- "$binary" "$bundle/oxidepath"
install -m 0644 -- "$packaging/config.example.yaml" "$packaging/README.md" "$repo/LICENSE" "$bundle/"
install -m 0644 -- "$repo/vendor/boringtun/LICENSE" "$bundle/LICENSE-boringtun"
git -C "$repo" rev-parse HEAD > "$bundle/REVISION"

(
    cd -- "$staging"
    tar -czf "$archive" "$name"
    sha256sum -- "$archive" > "$archive.sha256"
)
mkdir -p -- "$output"
mv -- "$staging/$archive" "$staging/$archive.sha256" "$output/"
printf '%s\n' "$output/$archive"
