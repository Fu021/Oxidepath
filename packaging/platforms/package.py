"""把一个平台的程序打成发布包，并生成同名的 `.sha256` 文件。

    python3 packaging/platforms/package.py PROGRAM PACKAGE OUTPUT_DIRECTORY

名称和目录结构与 `POST /upgrade` 约定一致：Windows 用 zip，其余用 tar.gz，程序在唯一的顶层目录中。
"""

import hashlib
import io
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

DIRECTORY = Path(__file__).resolve().parent
ROOT = DIRECTORY.parents[1]


def main():
    program, package, output = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    windows = package.startswith("windows-")
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    name = f"oxidepath-{manifest['package']['version']}-{package}"
    revision = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"], stdout=subprocess.PIPE, check=True,
    ).stdout
    files = {
        "oxidepath.exe" if windows else "oxidepath": program.read_bytes(),
        "config.example.yaml": (ROOT / "packaging/linux/config.example.yaml").read_bytes(),
        "README.md": (DIRECTORY / "README.md").read_bytes(),
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "LICENSE-boringtun": (ROOT / "vendor/boringtun/LICENSE").read_bytes(),
        "REVISION": revision,
    }
    if windows:
        files["LICENSE-wintun.txt"] = (ROOT / "src/inbound/tun/wintun/LICENSE.txt").read_bytes()

    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{name}{'.zip' if windows else '.tar.gz'}"
    if windows:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as contents:
            for file, data in files.items():
                contents.writestr(f"{name}/{file}", data)
    else:
        with tarfile.open(archive, "w:gz", format=tarfile.GNU_FORMAT) as contents:
            for file, data in files.items():
                entry = tarfile.TarInfo(f"{name}/{file}")
                entry.size = len(data)
                entry.mode = 0o755 if file == "oxidepath" else 0o644
                contents.addfile(entry, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    Path(f"{archive}.sha256").write_bytes(f"{digest}  {archive.name}\n".encode())
    print(archive.as_posix())


if __name__ == "__main__":
    main()
