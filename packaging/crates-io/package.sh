#!/usr/bin/env bash
# 按仓库版本生成 crates.io 指引包的源目录，并输出版本号。
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: bash packaging/crates-io/package.sh OUTPUT_DIRECTORY" >&2
    exit 2
fi

output=$1
template=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$template/../.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$repo/Cargo.toml" | head -n 1)
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "Unexpected version: $version" >&2
    exit 1
fi

mkdir -p -- "$output/src"
sed "s/^version = \"0\.0\.0\"$/version = \"$version\"/" "$template/Cargo.toml.in" > "$output/Cargo.toml"
grep -qx "version = \"$version\"" "$output/Cargo.toml"
sed "s/@VERSION@/$version/g" "$template/README.md" > "$output/README.md"
cp -- "$template/src/main.rs" "$output/src/"
cp -- "$repo/LICENSE" "$output/"
printf '%s\n' "$version"
