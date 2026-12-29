"""核对一个发布包并解出程序，同时写出包名中的版本号，供测试使用。

    python3 packaging/platforms/unpack.py PACKAGE_DIRECTORY OUTPUT_DIRECTORY
"""

import hashlib
import sys
import tarfile
import zipfile
from pathlib import Path


def main():
    source, output = Path(sys.argv[1]), Path(sys.argv[2])
    checksum, = source.glob("oxidepath-*.sha256")
    digest, name = checksum.read_text(encoding="utf-8").split()
    archive = source / name
    if checksum.name != f"{name}.sha256" or hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"{archive} does not match its checksum")
    windows = name.endswith(".zip")
    root = name.removesuffix(".zip" if windows else ".tar.gz")
    program = "oxidepath.exe" if windows else "oxidepath"
    if windows:
        with zipfile.ZipFile(archive) as contents:
            data = contents.read(f"{root}/{program}")
    else:
        with tarfile.open(archive) as contents:
            entry = contents.getmember(f"{root}/{program}")
            if entry.mode != 0o755:
                raise SystemExit(f"{program} is not executable")
            data = contents.extractfile(entry).read()
    target = output / program
    target.write_bytes(data)
    target.chmod(0o755)
    # 名称形如 oxidepath-0.1.0-alpha.13-linux-armv7，系统名之前是版本号。
    version = root.removeprefix("oxidepath-")
    for system in ("linux", "macos", "windows", "freebsd", "android"):
        version = version.split(f"-{system}-")[0]
    (output / "VERSION").write_text(version, encoding="utf-8")


if __name__ == "__main__":
    main()
