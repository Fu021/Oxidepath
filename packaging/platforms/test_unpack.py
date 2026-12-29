"""平台包校验的回归测试。用最小文件头模拟跨架构程序，不运行包中的内容。"""

import hashlib
import io
import struct
import subprocess
import sys
import tarfile
import unittest
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory

import unpack


COMMIT = "abcd0123" * 5
VERSION = "0.1.0-alpha.13"


def elf(machine=62, bits=2, order=1, interpreter=None):
    endian = "<" if order == 1 else ">"
    header = bytearray(64)
    header[:6] = b"\x7fELF" + bytes([bits, order])
    struct.pack_into(endian + "HH", header, 16, 2, machine)
    count = 2 if interpreter else 1
    if bits == 1:
        struct.pack_into(endian + "I", header, 28, 64)
        struct.pack_into(endian + "HH", header, 42, 32, count)
        entry = struct.Struct(endian + "IIIIIIII")
        data = entry.pack(1, 0, 0, 0, 64, 64, 5, 4096)
        if interpreter:
            data += entry.pack(3, 128, 0, 0, len(interpreter) + 1, 0, 0, 0)
    else:
        struct.pack_into(endian + "Q", header, 32, 64)
        struct.pack_into(endian + "HH", header, 54, 56, count)
        entry = struct.Struct(endian + "IIQQQQQQ")
        data = entry.pack(1, 5, 0, 0, 0, 64, 64, 4096)
        if interpreter:
            data += entry.pack(3, 4, 176, 0, 0, len(interpreter) + 1, 0, 0)
    return bytes(header) + data + (interpreter + b"\0" if interpreter else b"")


def pe(machine):
    return b"MZ" + bytes(58) + struct.pack("<I4sH", 64, b"PE\0\0", machine)


def checksum(path):
    return Path(f"{path}.sha256")


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def make(self, target="linux-x86_64-musl", version=VERSION, binary=None, omit="", mode=0o755,
             commit=COMMIT, extra=None):
        root = f"oxidepath-{version}-{target}"
        windows = target.startswith("windows-")
        path = self.root / (root + (".zip" if windows else ".tar.gz"))
        program = "oxidepath.exe" if windows else "oxidepath"
        files = {
            program: binary if binary is not None else elf(),
            "config.example.yaml": b"mode: rule",
            "README.md": b"README",
            "LICENSE": b"LICENSE",
            "LICENSE-boringtun": b"boringtun",
            "REVISION": (commit + "\n").encode(),
        }
        if windows:
            files["LICENSE-wintun.txt"] = b"wintun"
        if omit:
            del files[omit]
        if windows:
            with zipfile.ZipFile(path, "w") as archive:
                for name, data in files.items():
                    archive.writestr(f"{root}/{name}", data)
        else:
            with tarfile.open(path, "w:gz") as archive:
                if target in unpack.GLIBC:
                    directory = tarfile.TarInfo(root)
                    directory.type = tarfile.DIRTYPE
                    archive.addfile(directory)
                for name, data in files.items():
                    entry = tarfile.TarInfo(f"{root}/{name}")
                    entry.size = len(data)
                    entry.mode = mode if name == program else 0o644
                    archive.addfile(entry, io.BytesIO(data))
                if extra:
                    entry = tarfile.TarInfo(f"{root}/{extra}")
                    entry.size = 1
                    archive.addfile(entry, io.BytesIO(b"x"))
        checksum(path).write_text(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
        return path

    def test_original_two_argument_command(self):
        path = self.make()
        subprocess.run([sys.executable, "-B", unpack.__file__, self.root, self.root], check=True)
        self.assertEqual((self.root / "oxidepath").read_bytes(), elf())
        self.assertEqual((self.root / "VERSION").read_text(), VERSION)
        self.assertTrue(path.exists())

    def test_release_can_validate_one_archive_in_a_directory_of_packages(self):
        path = self.make()
        self.make("windows-i686", binary=pe(0x14C))
        with self.assertRaisesRegex(ValueError, "exactly one"):
            unpack.verify(self.root)
        subprocess.run([
            sys.executable, "-B", unpack.__file__, path,
            "--package", "linux-x86_64-musl", "--version", VERSION, "--revision", COMMIT,
        ], check=True)
        self.assertFalse((self.root / "oxidepath").exists())
        self.assertFalse((self.root / "VERSION").exists())

    def test_archive_identity_and_revision_must_match(self):
        path = self.make()
        for expected in ({"package": "linux-i686"}, {"version": "0.1.0"}, {"revision": "f" * 40}):
            with self.subTest(expected=expected), self.assertRaises(ValueError):
                unpack.verify(path, **expected)
        for invalid in ("abc123", COMMIT + "\n" + COMMIT, "z" * 40):
            with self.subTest(commit=invalid), self.assertRaisesRegex(ValueError, "REVISION"):
                unpack.verify(self.make(commit=invalid))

    def test_checksum_covers_only_the_named_archive(self):
        path = self.make()
        line = checksum(path).read_text()
        for invalid in (line.replace(path.name, "other.tar.gz"), line * 2, line.replace("  ", "\n")):
            checksum(path).write_text(invalid)
            with self.assertRaisesRegex(ValueError, "checksum"):
                unpack.verify(path)
        checksum(path).write_text(line)
        path.write_bytes(b"broken")
        with self.assertRaisesRegex(ValueError, "checksum"):
            unpack.verify(path)

    def test_required_files_and_executable_mode(self):
        for name in ("README.md", "config.example.yaml", "LICENSE", "LICENSE-boringtun", "REVISION", "oxidepath"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "missing"):
                unpack.verify(self.make(omit=name))
        with self.assertRaisesRegex(ValueError, "mode"):
            unpack.verify(self.make(mode=0o644))
        with self.assertRaisesRegex(ValueError, "empty"):
            unpack.verify(self.make(binary=b""))

    def test_rejects_duplicates_and_other_directories(self):
        for extra in ("README.md", "../README.md", "bin/oxidepath"):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "unexpected"):
                unpack.verify(self.make(extra=extra))

    def test_glibc_directory_and_legacy_license(self):
        binary = elf(interpreter=b"/lib64/ld-linux-x86-64.so.2")
        for version, omit in [(VERSION, ""), ("0.1.0-alpha.2", "LICENSE-boringtun")]:
            path = self.make("linux-x86_64", version, binary, omit=omit)
            self.assertEqual(unpack.verify(path), ("oxidepath", binary, version))
        with self.assertRaisesRegex(ValueError, "missing"):
            unpack.verify(self.make("linux-x86_64", binary=binary, omit="LICENSE-boringtun"))

    def test_windows_package_includes_the_wintun_license(self):
        path = self.make("windows-i686", binary=pe(0x14C), commit=COMMIT + "\r")
        self.assertEqual(unpack.verify(path, revision=COMMIT), ("oxidepath.exe", pe(0x14C), VERSION))
        with self.assertRaisesRegex(ValueError, "LICENSE-wintun"):
            unpack.verify(self.make("windows-i686", binary=pe(0x14C), omit="LICENSE-wintun.txt"))

    def test_wrong_executable_fails_even_if_it_can_run_on_the_test_host(self):
        with self.assertRaisesRegex(ValueError, "does not match linux-i686"):
            unpack.verify(self.make("linux-i686", binary=elf()))
        with self.assertRaisesRegex(ValueError, "does not match windows-i686"):
            unpack.verify(self.make("windows-i686", binary=pe(0x8664)))

    def test_arm_float_abi_and_loongarch_object_abi(self):
        data = bytearray(elf(40, 1))
        struct.pack_into("<I", data, 36, 0x05000200)
        self.assertTrue(unpack.matches_binary(data, "linux-armv5"))
        self.assertFalse(unpack.matches_binary(data, "linux-armv6"))
        struct.pack_into("<I", data, 36, 0x05000400)
        self.assertTrue(unpack.matches_binary(data, "linux-armv7"))
        self.assertFalse(unpack.matches_binary(data, "linux-armv5"))
        data = bytearray(elf(258))
        struct.pack_into("<I", data, 48, 3)
        self.assertFalse(unpack.matches_binary(data, "linux-loong64"))
        struct.pack_into("<I", data, 48, 0x43)
        self.assertTrue(unpack.matches_binary(data, "linux-loong64"))

    def test_truncated_load_segment_is_not_executable(self):
        data = bytearray(elf())
        struct.pack_into("<Q", data, 64 + 32, len(data) + 1)
        self.assertFalse(unpack.matches_binary(data, "linux-x86_64-musl"))

    def test_binary_format_architecture_byte_order_and_interpreter(self):
        mac = struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 2) + bytes(48)
        for binary, right, wrong in [
            (pe(0xAA64), "windows-aarch64", "windows-x86_64"),
            (mac, "macos-aarch64", "macos-x86_64"),
            (elf(8, 1, 2), "linux-mips", "linux-mipsle"),
            (elf(8, 2, 1), "linux-mips64le", "linux-mipsle"),
            (elf(183), "linux-aarch64-musl", "linux-aarch64"),
            (elf(183, interpreter=b"/lib/ld-linux-aarch64.so.1"), "linux-aarch64", "linux-aarch64-musl"),
            (elf(183, interpreter=b"/system/bin/linker64"), "android-aarch64", "freebsd-aarch64"),
            (elf(3, 1, interpreter=b"/libexec/ld-elf.so.1"), "freebsd-i686", "android-i686"),
        ]:
            with self.subTest(package=right):
                self.assertTrue(unpack.matches_binary(binary, right))
                self.assertFalse(unpack.matches_binary(binary, wrong))


if __name__ == "__main__":
    unittest.main()
