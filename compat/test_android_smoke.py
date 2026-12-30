"""Android 平台冒烟脚本的离线测试。无需安装 SDK，也不操作任何 adb 设备。"""

import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, Mock, patch
import zipfile

import platform_smoke as smoke


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("unzip"), "Linux emulator runner")
class EmulatorTests(unittest.TestCase):
    """离线运行脚本的准备阶段。用本地微型压缩包代替下载，禁止启动 adb。"""

    def setUp(self):
        repo = Path(__file__).resolve().parents[1]
        (repo / "tmp").mkdir(exist_ok=True)
        directory = tempfile.TemporaryDirectory(dir=repo / "tmp")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = (repo / "compat/android_smoke.sh").read_text()
        targets = json.loads((repo / "packaging/platforms/targets.json").read_text())
        self.targets = {t["package"]: t for t in targets if t["smoke"] == "android"}
        self.sdk = self.root / "sdk"
        self.tools = self.sdk / "cmdline-tools/latest/bin"
        self.tools.mkdir(parents=True)
        self.ndk = self.root / "ndk"
        (self.sdk / "emulator").mkdir()
        (self.sdk / "emulator/package.xml").write_text(
            '<repository><license id="android-sdk-license">sample</license></repository>'
        )
        self.license = self.sdk / "licenses/android-sdk-license"
        self.license.parent.mkdir()
        self.license.write_text(hashlib.sha1(b"sample").hexdigest() + "\n")
        self.executable(self.tools / "sdkmanager", 'echo "sdkmanager $*"; if read -r input; then exit 5; fi')
        self.executable(self.tools / "avdmanager", "read -r input && test \"$input\" = no")
        self.executable(self.tools / "adb", 'echo "reached adb"; exit 97')
        self.executable(self.tools / "curl", 'echo "download $*"; cp "$RUNNER_TEMP/sample.zip" "${!#}"')
        for backend in ("aarch64-linux-android", "armv7a-linux-androideabi", "i686-linux-android", "x86_64-linux-android"):
            self.executable(self.ndk / f"toolchains/llvm/prebuilt/linux-x86_64/bin/{backend}24-clang", "exit 0")

    @staticmethod
    def executable(path, body):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/bash\n" + body + "\n")
        path.chmod(0o755)

    def prepare(self, package, omit=None, valid_hash=True):
        archive = self.root / "sample.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            for name in ("aarch64", "armel", "aarch64-headless", "armel-headless"):
                if name != omit:
                    info = zipfile.ZipInfo(f"emulator/qemu/linux-x86_64/qemu-system-{name}")
                    info.external_attr = 0o100755 << 16
                    bundle.writestr(info, "#!/bin/bash\nexit 99\n")
        source = self.source
        if valid_hash:
            source = source.replace("ce341c87c25327cfcd7a08caae7bdbd807d607485305e4a1a408982e95574a03",
                                    hashlib.sha256(archive.read_bytes()).hexdigest())
        target = self.targets[package]
        env = dict(ANDROID_HOME=str(self.sdk), ANDROID_NDK_HOME=str(self.ndk), RUNNER_TEMP=str(self.root),
                   PACKAGE=package, IMAGE=target["image"], API=str(target["api"]),
                   TAG=target.get("tag", "default"), PATH="/usr/bin:/bin")
        return subprocess.run(["bash", "-c", source, "android_smoke.sh", "smoke"], env=env, cwd=self.root,
                              text=True, capture_output=True, timeout=10)

    def test_arm_uses_separate_images_and_checks_both_backends(self):
        result = self.prepare("android-armv7")
        self.assertEqual(result.returncode, 97, result.stderr)
        self.assertIn("system-images;android-24;default;armeabi-v7a", result.stdout)
        self.assertIn("https://dl.google.com/android/repository/emulator-linux_x64-12325540.zip", result.stdout)
        result = self.prepare("android-armv7", omit="aarch64")
        self.assertIn("missing emulator backend", result.stderr)
        self.assertNotIn("reached adb", result.stdout)

    def test_arm64_uses_google_apis_x86_64_translation_image(self):
        result = self.prepare("android-aarch64")
        self.assertEqual(result.returncode, 97, result.stderr)
        self.assertIn("system-images;android-34;google_apis;x86_64", result.stdout)
        self.assertNotIn("download", result.stdout)

    def test_no_arm_download_without_preexisting_matching_license(self):
        self.license.write_text("stale\n")
        for _ in range(2):
            result = self.prepare("android-armv7")
            self.assertIn("license has not been accepted", result.stderr)
            self.assertNotIn("download", result.stdout)
            self.assertNotIn("reached adb", result.stdout)
            self.license.unlink(missing_ok=True)

    def test_unverified_archive_is_never_extracted(self):
        result = self.prepare("android-armv7", valid_hash=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FAILED", result.stdout)
        self.assertFalse(list(self.root.glob("oxidepath-emulator.*/emulator")))

    def test_x86_uses_the_sdk_emulator(self):
        for package in ("android-i686", "android-x86_64"):
            result = self.prepare(package)
            self.assertEqual(result.returncode, 97, result.stderr)
            self.assertNotIn("download", result.stdout)


class AndroidTests(unittest.TestCase):
    def setUp(self):
        self.host = smoke.Android()
        self.host.home = "/data/local/tmp/oxsmoke.abcdef"
        self.host.program = [self.host.path("program")]

    def test_disconnect_never_means_stopped_or_clean(self):
        self.host.pid = 123
        with patch.object(smoke, "output", return_value=(1, "device offline")):
            for action in (self.host.running, self.host.stop, self.host.network):
                with self.subTest(action=action), self.assertRaisesRegex(smoke.Failure, "device offline"):
                    action()
        self.assertEqual(self.host.pid, 123)

    def test_android_cli_keeps_linker_diagnostics_off_stdout(self):
        def execute(command, **options):
            self.assertEqual(command[:3], ["adb", "shell", "-T"])
            self.assertNotIn("stderr", options)
            return run([sys.executable, "-c",
                "import sys; print('WARNING: linker', file=sys.stderr); print('oxidepath 1.2.3')"],
                stderr=subprocess.PIPE, **options)

        run = subprocess.run
        with patch.object(smoke.subprocess, "run", side_effect=execute):
            self.assertEqual(self.host.run("-v"), (0, "oxidepath 1.2.3\n"))

    def test_only_explicit_stop_allows_restart(self):
        self.host.pid = 123
        with patch.object(smoke, "output", side_effect=[
            (0, "running\n"), (0, "running\n"), (0, "stopped\n"), (0, "pid=321\n"),
        ]) as output:
            with self.assertRaisesRegex(smoke.Failure, "still running"):
                self.host.start()
            self.assertTrue(self.host.stop())
            self.host.start()
        self.assertEqual(self.host.pid, 321)
        request = output.call_args_list[1].args[0][-1]
        self.assertIn("/proc/123/exe", request)
        self.assertIn(self.host.program[0], request)
        self.assertIn("kill -TERM 123", request)

    def test_android_executable_disappears_before_proc_entry(self):
        self.host.pid = 123
        with patch.object(smoke.time, "sleep"), patch.object(smoke, "output", side_effect=[
            (0, "running\n"), (0, "unreadable\n"), (0, "stopped\n")
        ]) as calls:
            self.assertTrue(self.host.stop(force=True))
        self.assertIsNone(self.host.pid)
        for call in calls.call_args_list[1:]:
            self.assertNotIn("kill -", call.args[0][-1])

    def test_android_unreadable_executable_never_counts_as_stopped(self):
        self.host.pid = 123
        with patch.object(smoke.time, "sleep"), patch.object(smoke, "output", return_value=(0, "unreadable\n")):
            with self.assertRaisesRegex(smoke.Failure, "cannot identify"):
                self.host.running()
        self.assertEqual(self.host.pid, 123)

    def test_unexpected_pid_is_not_reused(self):
        with patch.object(smoke, "output", return_value=(0, "pid=1\n")), self.assertRaises(smoke.Failure):
            self.host.start()
        self.assertIsNone(self.host.pid)
        self.host.pid = 123
        with patch.object(smoke, "output", return_value=(1, "unexpected executable")), self.assertRaises(smoke.Failure):
            self.host.stop(force=True)
        self.assertEqual(self.host.pid, 123)

    def test_nonempty_network_snapshot_and_no_nft_dependency(self):
        with patch.object(smoke, "output", return_value=(0, "")), self.assertRaises(smoke.Failure):
            self.host.network()
        with patch.object(smoke, "output", return_value=(0, "  9000: from all lookup 2022\n")) as output:
            self.assertEqual(smoke.Smoke.network(Mock(host=self.host)), {"9000: from all lookup 2022"})
        self.assertEqual(
            {call.args[0][-1] for call in output.call_args_list},
            {"ip -o address", "ip rule", "ip -6 rule", "ip route show table all", "ip -6 route show table all"},
        )

    def test_binary_dns_replies_include_the_query_id(self):
        server = ("198.51.100.53", 53)
        query = smoke.dns_query(smoke.FAKE_NAME)
        answer = smoke.answer_dns(query)
        result = subprocess.CompletedProcess([], 0, answer, b"")
        with patch.object(subprocess, "run", return_value=result) as run:
            for tcp in (True, False):
                self.assertEqual(self.host.resolve(server, smoke.FAKE_NAME, tcp=tcp), "127.0.0.1")
                self.assertEqual(run.call_args.args[0][:3], ["adb", "shell", "-T"])
                expected = struct.pack("!H", len(query)) + query if tcp else query
                self.assertEqual(run.call_args.kwargs["input"], expected)
            result.stdout = b"\0\0" + answer[2:]
            with self.assertRaises(smoke.Failure):
                self.host.resolve(server, smoke.FAKE_NAME)

    def test_socks_udp_checks_the_return_address(self):
        test = Mock(dns=1234)
        test.socks.return_value = MagicMock(), ("0.0.0.0", 4567)
        header = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", test.dns)
        answer = smoke.answer_dns(smoke.dns_query("real.smoke.test"))
        with patch.object(self.host, "probe", side_effect=[header + answer, bytes(10) + answer]) as probe:
            self.assertEqual(self.host.socks_udp(test), "ok")
            self.assertEqual(probe.call_args.args, (
                "udp", ("127.0.0.1", 4567), header + smoke.dns_query("real.smoke.test"),
            ))
            with self.assertRaises(smoke.Failure):
                self.host.socks_udp(test)

    def test_process_observation_belongs_to_held_connection(self):
        test = Mock(mixed=1234)
        test.fixtures.origin = 8080
        test.origin_request.return_value = b"GET /hold HTTP/1.0\r\n\r\n"
        name = "org.oxidepath.probe:worker"
        data = {"process": name, "processPath": name, "uid": 0, "sourcePort": "4567"}
        test.api.return_value = (200, {"connections": [{"metadata": dict(data, destinationPort="8080")}]})
        header = struct.pack("!HI", 4567, 0) + name.encode() + b"\0"
        reply = header + b"HTTP/1.0 200 OK\r\n\r\n" + smoke.PROBE
        with patch.object(self.host, "probe", return_value=reply), patch("builtins.print"):
            self.assertEqual(self.host.observe_process(test), smoke.EXPECTED["process"])
            self.assertEqual(json.loads(self.host.observations[0].removeprefix("[Android probe] ")), data)
            metadata = test.api.return_value[1]["connections"][0]["metadata"]
            for key, value, error in [
                ("sourcePort", "4568", "source port"), ("uid", 2000, "UID"),
                ("processPath", "/data/local/tmp/oxprobe", "processPath"), ("process", "oxprobe", "process name"),
            ]:
                with self.subTest(key=key), patch.dict(metadata, {key: value}), self.assertRaisesRegex(smoke.Failure, error):
                    self.host.observe_process(test)
        with patch.object(self.host, "probe", return_value=reply[6:]), self.assertRaisesRegex(smoke.Failure, "source port"):
            self.host.observe_process(test)
        self.assertTrue(smoke.Origin.release.is_set())

    def test_shell_probe_compares_the_actual_package_on_the_same_device(self):
        test = Mock(mixed=1234)
        test.fixtures.origin = 8080
        name = "org.oxidepath.probe:worker"
        data = {"uid": 2000, "process": "android.uid.shell", "processPath": name}
        metadata = dict(data, destinationPort="8080", sourcePort="4567")
        test.api.return_value = (200, {"connections": [{"metadata": metadata}]})
        header = struct.pack("!HI", 4567, 2000) + name.encode() + b"\0"
        reply = header + b"HTTP/1.0 200 OK\r\n\r\n" + smoke.PROBE
        with patch.object(self.host, "probe", return_value=reply) as probe, patch("builtins.print"):
            stale = {"id": "old", "metadata": dict(metadata, uid=0, sourcePort="4566")}
            active = {"id": "new", "metadata": metadata}
            test.api.side_effect = [(200, {"connections": [stale]}), (200, {"connections": [stale, active]})]
            self.assertEqual(self.host.observe_process(test, shell=True), data)
            test.api.side_effect = None
            self.assertEqual(probe.call_args.args[0], "socks-shell")
            with patch.dict(metadata, {"process": ""}), self.assertRaisesRegex(smoke.Failure, "missing"):
                self.host.observe_process(test, shell=True)
            with patch.dict(metadata, {"processPath": "oxprobe-io"}), self.assertRaisesRegex(smoke.Failure, "processPath"):
                self.host.observe_process(test, shell=True)
        key = "process.android-shell"
        reference = {key: data}
        alternate = {key: dict(data, process="com.android.shell")}
        self.assertFalse(smoke.compare(reference, reference))
        self.assertFalse(smoke.compare(alternate, alternate))
        self.assertTrue(smoke.compare(alternate, reference))
        self.assertTrue(smoke.compare(reference, {}))
        self.assertTrue(smoke.compare({key: "failure"}, {key: "failure"}))

    def test_android_package_routes_checks_install_paths_and_cleanup(self):
        fixtures = Mock(origin=8080)
        test = smoke.Smoke(self.host, fixtures, True, False)
        test.controller = 9090
        test.mixed = 7890
        test.dns = 1053
        direct = b"HTTP/1.0 200 OK\r\n\r\n" + smoke.PROBE
        proxied = b"HTTP/1.0 200 OK\r\n\r\nvia 10.0.2.2:8080\n"
        details = "package:/system/priv-app/Shell/Shell.apk\n  appId=2000\n"
        with patch.object(self.host, "shell", side_effect=["0\n", details]), \
             patch.object(test, "api", return_value=(204, "")) as api, \
             patch.object(test, "linux_test_route", return_value=True), \
             patch.object(test, "leftovers", return_value="clean"), \
             patch.object(self.host, "probe", side_effect=[direct, direct, proxied, direct, direct, proxied]):
            result = test.android_package_routes()
        self.assertEqual(result, smoke.EXPECTED["tun.android-packages"])
        self.assertEqual(api.call_count, 4)
        self.assertEqual(api.call_args_list[0].args[2]["tun"]["include-package"], ["com.android.shell"])
        self.assertEqual(api.call_args_list[2].args[2]["tun"]["exclude-package"], ["com.android.shell"])

        with patch.object(self.host, "shell", side_effect=["0\n", "package:/system/priv-app/Shell/Shell.apk\n  appId=1000\n"]):
            with self.assertRaisesRegex(smoke.Failure, "UID 2000"):
                test.android_package_routes()


if __name__ == "__main__":
    unittest.main()
