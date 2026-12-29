"""核对单个发布包。指定输出目录时，同时解出程序并写入 VERSION。

    python3 packaging/platforms/unpack.py SOURCE [OUTPUT_DIRECTORY] \
        [--package PACKAGE] [--version VERSION] [--revision COMMIT]

SOURCE 可以是只有一对包和校验文件的目录，也可以直接指向安装包。
"""

import argparse
import hashlib
import io
import json
import re
import stat
import struct
import tarfile
import zipfile
from pathlib import Path


GLIBC = {"linux-x86_64": b"/lib64/ld-linux-x86-64.so.2", "linux-aarch64": b"/lib/ld-linux-aarch64.so.1"}
TARGETS = set(GLIBC) | {
    entry["package"] for entry in json.loads(Path(__file__).with_name("targets.json").read_text(encoding="utf-8"))
}

# ELF 的位数、字节序和 e_machine。具体指令集另由各目标的运行测试验证。
ELF = {
    "i686": (1, 1, 3), "x86_64": (2, 1, 62), "aarch64": (2, 1, 183),
    "armv5": (1, 1, 40), "armv6": (1, 1, 40), "armv7": (1, 1, 40),
    "mips": (1, 2, 8), "mipsle": (1, 1, 8), "mips64": (2, 2, 8), "mips64le": (2, 1, 8),
    "loong64": (2, 1, 258), "ppc64le": (2, 1, 21), "riscv64": (2, 1, 243), "s390x": (2, 2, 22),
}


def archive_path(source):
    if not source.is_dir():
        return source
    files = [p for p in source.glob("oxidepath-*") if p.name.endswith((".tar.gz", ".zip", ".sha256"))]
    archives = [p for p in files if p.suffix != ".sha256"]
    if len(archives) != 1 or len(files) != 2 or Path(f"{archives[0]}.sha256") not in files:
        raise ValueError(f"{source} must contain exactly one package and its checksum")
    return archives[0]


def identity(name):
    root = name.removesuffix(".tar.gz").removesuffix(".zip")
    package = next((target for target in TARGETS if root.endswith(f"-{target}")), None)
    if not package or not name.startswith("oxidepath-"):
        raise ValueError(f"unknown package name: {name}")
    extension = ".zip" if package.startswith("windows-") else ".tar.gz"
    version = root.removeprefix("oxidepath-").removesuffix(f"-{package}")
    if name != root + extension or not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?", version):
        raise ValueError(f"invalid package version or extension: {name}")
    return root, package, version


def matches_binary(data, package):
    system, arch = package.removesuffix("-musl").split("-", 1)
    if len(data) < 64:
        return False
    if system == "windows":
        offset = int.from_bytes(data[60:64], "little")
        machine = {"i686": 0x14C, "x86_64": 0x8664, "aarch64": 0xAA64}[arch]
        return data[:2] == b"MZ" and data[offset:offset + 6] == b"PE\0\0" + machine.to_bytes(2, "little")
    if system == "macos":
        cpu = {"x86_64": 0x01000007, "aarch64": 0x0100000C}[arch]
        return struct.unpack_from("<II4xI", data) == (0xFEEDFACF, cpu, 2)

    bits, order, machine = ELF[arch]
    endian = "<" if order == 1 else ">"
    kind, cpu = struct.unpack_from(endian + "HH", data, 16)
    if data[:6] != b"\x7fELF" + bytes([bits, order]) or kind not in (2, 3) or cpu != machine:
        return False
    if system == "linux" and arch.startswith("armv"):
        # 同为 EM_ARM，armv5 使用软浮点 ABI，armv6/7 使用硬浮点 ABI。
        flags = struct.unpack_from("<I", data, 36)[0]
        if flags & 0x600 != (0x200 if arch == "armv5" else 0x400):
            return False
    if arch == "loong64" and struct.unpack_from("<I", data, 48)[0] & 0xC7 != 0x43:
        return False  # 新 ABI 的 OBJ-v1、双精度浮点
    # 同一 CPU 上的 glibc、静态 musl、FreeBSD 和 Android 包有不同的程序解释器。
    if bits == 1:
        offset, size, count = struct.unpack_from(endian + "I10xHH", data, 28)
        header = struct.Struct(endian + "II8xI12x")
    else:
        offset, size, count = struct.unpack_from(endian + "Q14xHH", data, 32)
        header = struct.Struct(endian + "I4xQ16xQ16x")
    if not count or size != header.size or offset + size * count > len(data):
        return False
    loadable = False
    interpreters = []
    for index in range(count):
        kind, start, length = header.unpack_from(data, offset + index * size)
        if start + length > len(data):
            return False
        if kind == 1 and length:  # PT_LOAD
            loadable = True
        if kind == 3:  # PT_INTERP
            if not length or data[start + length - 1] != 0:
                return False
            interpreters.append(data[start:start + length - 1])
    if not loadable:
        return False
    if system == "android":
        return interpreters == [b"/system/bin/linker64" if bits == 2 else b"/system/bin/linker"]
    if system == "freebsd":
        return interpreters in ([b"/libexec/ld-elf.so.1"], [b"/libexec/ld-elf32.so.1"])
    return interpreters == ([GLIBC[package]] if package in GLIBC else [])


def members(data, windows, root):
    if windows:
        with zipfile.ZipFile(data) as archive:
            for entry in archive.infolist():
                if entry.filename == f"{root}/" and entry.is_dir():
                    continue
                if entry.is_dir() or stat.S_IFMT(entry.external_attr >> 16) not in (0, stat.S_IFREG):
                    raise ValueError(f"invalid zip member: {entry.filename}")
                yield entry.filename, archive.read(entry)
    else:
        with tarfile.open(fileobj=data, mode="r:gz") as archive:
            for entry in archive:
                # Linux glibc 包由 tar 创建，显式包含顶层目录。
                if entry.name == root and entry.isdir():
                    continue
                if not entry.isfile() or (entry.name == f"{root}/oxidepath" and entry.mode != 0o755):
                    raise ValueError(f"invalid tar member or mode: {entry.name}")
                yield entry.name, archive.extractfile(entry).read()


def verify(source, *, package=None, version=None, revision=None):
    archive = archive_path(source)
    root, target, current = identity(archive.name)
    if package is not None and target != package:
        raise ValueError(f"expected {package}, got {target}")
    if version is not None and current != version:
        raise ValueError(f"expected version {version}, got {current}")
    data = archive.read_bytes()
    checksum = Path(f"{archive}.sha256").read_text(encoding="utf-8").splitlines()
    if checksum != [f"{hashlib.sha256(data).hexdigest()}  {archive.name}"]:
        raise ValueError(f"{archive} does not match its checksum or file name")

    windows = target.startswith("windows-")
    program = "oxidepath.exe" if windows else "oxidepath"
    required = {program, "README.md", "config.example.yaml", "LICENSE", "REVISION"}
    if windows:
        required.add("LICENSE-wintun.txt")
    # 最早的 glibc 发布包还没有引入 boringtun。
    allowed = required | {"LICENSE-boringtun"}
    if target not in GLIBC or current != "0.1.0-alpha.2":
        required.add("LICENSE-boringtun")
    files = {}
    for path, contents in members(io.BytesIO(data), windows, root):
        name = path.removeprefix(f"{root}/")
        if path != f"{root}/{name}" or name not in allowed or name in files or not contents:
            raise ValueError(f"unexpected, duplicate or empty package member: {path}")
        files[name] = contents
    if missing := required - files.keys():
        raise ValueError(f"missing package files: {sorted(missing)}")
    commit = files["REVISION"].decode("ascii").splitlines()
    if len(commit) != 1 or not re.fullmatch("[0-9a-f]{40}", commit[0]) or (revision is not None and commit[0] != revision):
        raise ValueError(f"invalid or mismatched REVISION in {archive.name}")
    if not matches_binary(files[program], target):
        raise ValueError(f"executable does not match {target}")
    return program, files[program], current


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", nargs="?", type=Path)
    parser.add_argument("--package", choices=sorted(TARGETS))
    parser.add_argument("--version")
    parser.add_argument("--revision")
    args = parser.parse_args()
    try:
        program, data, version = verify(args.source, package=args.package, version=args.version, revision=args.revision)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, f"{error}\n")
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
        target = args.output / program
        target.write_bytes(data)
        target.chmod(0o755)
        (args.output / "VERSION").write_text(version, encoding="utf-8")


if __name__ == "__main__":
    main()
