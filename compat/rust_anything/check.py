import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile

from compat.assets import cached_archive


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def unpack(archive, directory):
    with tarfile.open(archive, "r:gz") as compressed:
        compressed.extractall(directory, filter="data")


def check(directory, cache):
    machine = platform.machine()
    go_arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(machine)
    if platform.system() != "Linux" or go_arch is None:
        raise SystemExit(f"Unsupported platform: {platform.system()} {machine}")

    tools = json.loads((HERE / "tools.json").read_text(encoding="utf-8"))
    reference = json.loads((HERE.parent / "reference.json").read_text(encoding="utf-8"))
    rust_anything = tools["rust_anything"]
    release = f'v{rust_anything["version"]}'
    binary_dir = f"rust-anything-{release}-{machine}-unknown-linux-gnu"
    binary_name = f"{binary_dir}.tar.gz"
    go = tools["go"]
    go_name = f'go{go["version"]}.linux-{go_arch}.tar.gz'
    commit = reference["commit"]
    source_name = f"mihomo-{commit}.tar.gz"

    unpack(cached_archive(
        cache, binary_name,
        f"https://github.com/erkamyaman/rust-anything/releases/download/{release}/{binary_name}",
        rust_anything["sha256"][machine],
    ), directory)
    unpack(cached_archive(
        cache, go_name, f"https://go.dev/dl/{go_name}", go["sha256"][go_arch],
    ), directory)
    unpack(cached_archive(
        cache, source_name,
        f'https://codeload.github.com/{reference["repository"]}/tar.gz/{commit}',
        reference["source_sha256"],
    ), directory)

    go_bin = directory / "go" / "bin"
    shim = directory / "bin"
    shim.mkdir()
    shutil.copyfile(HERE / "go.sh", shim / "go")
    (shim / "go").chmod(0o700)
    environment = os.environ.copy()
    environment.update(
        PATH=os.pathsep.join((str(shim), str(go_bin), os.environ["PATH"])),
        GOROOT=str(go_bin.parent),
        GOTOOLCHAIN="local",
        GOWORK="off",
        GOENV="off",
        RUSTUP_TOOLCHAIN=tools["rust"],
    )
    environment.setdefault("GOMODCACHE", str(cache / "go-mod"))
    environment.setdefault("GOCACHE", str(cache / "go-build"))
    environment.setdefault("XDG_CACHE_HOME", str(cache))
    tool = directory / binary_dir / "rust-anything"
    source = directory / f"mihomo-{commit}"
    unit = "oxidepath_compat_domain"
    wrapper = source / unit
    wrapper.mkdir()
    shutil.copyfile(HERE / "domain.go", wrapper / "domain.go")
    project = directory / "domain-rs"

    def run(*args):
        result = subprocess.run([tool, *args], cwd=directory, env=environment)
        if result.returncode:
            raise SystemExit(result.returncode)

    run("bridge", source, f"{unit}/", "--out", project, "--name", "domain-rs", "--end-state", "scaffold")
    manifest = project / "Cargo.toml"
    contents = manifest.read_text(encoding="utf-8")
    manifest.write_text(
        contents.replace('rust-version = "1.97"', f'rust-version = "{tools["rust"]}"'),
        encoding="utf-8",
    )
    shutil.copyfile(HERE / "Cargo.lock", project / "Cargo.lock")
    source_dir = project / "src"
    (source_dir / "port").mkdir()
    shutil.copyfile(HERE / "port.rs", source_dir / "port.rs")
    shutil.copyfile(REPO / "src" / "dns" / "domain.rs", source_dir / "port" / "domain.rs")
    run("record", project, "--count", "200", "--inputs", HERE / "domains.jsonl")
    run("gate", project)


def main():
    parser = argparse.ArgumentParser(description="Run the Rust Anything component compatibility gate.")
    parser.add_argument("--cache-dir", type=Path, default=REPO / ".cache" / "rust-anything")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="oxidepath-domain-") as temporary:
        check(Path(temporary), args.cache_dir.resolve())


if __name__ == "__main__":
    main()
