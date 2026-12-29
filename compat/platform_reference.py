"""下载各平台的固定版 mihomo，核对散列后解出程序，并打印其路径。

    python3 compat/platform_reference.py PACKAGE DIRECTORY
"""

import gzip
import json
import sys
import zipfile
from pathlib import Path

from assets import cached_archive

LOCK = Path(__file__).with_name("platform_reference.json")


def main():
    package, directory = sys.argv[1], Path(sys.argv[2])
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    version = json.loads(LOCK.with_name("reference.json").read_text(encoding="utf-8"))["version"]
    if lock["version"] != version:
        raise SystemExit(f"platform_reference.json has {lock['version']}, reference.json has {version}")
    asset = lock["assets"][package]
    url = f"https://github.com/MetaCubeX/mihomo/releases/download/{version}/{asset['name']}"
    archive = cached_archive(directory, asset["name"], url, asset["sha256"])
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as contents:
            data = contents.read(next(name for name in contents.namelist() if name.endswith(".exe")))
    else:
        data = gzip.decompress(archive.read_bytes())
    program = directory / ("mihomo.exe" if archive.suffix == ".zip" else "mihomo")
    program.write_bytes(data)
    program.chmod(0o755)
    print(program.as_posix())


if __name__ == "__main__":
    main()
