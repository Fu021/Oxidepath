"""测试平台冒烟脚本的子进程、网络快照和判定逻辑，不修改宿主网络。"""

import concurrent.futures
import contextlib
import ctypes
import errno
import io
import json
from pathlib import Path
import subprocess
import threading
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import MagicMock, Mock, patch

import platform_smoke as smoke
import windows_guard


class PortTests(unittest.TestCase):
    @staticmethod
    def sockets(count):
        sockets = [MagicMock() for _ in range(count)]
        for sock in sockets:
            sock.__enter__.return_value = sock
        return sockets

    def test_windows_avoids_dynamic_range_and_checks_both_protocols(self):
        sockets = self.sockets(8)
        sockets[0].bind.side_effect = OSError(errno.EADDRINUSE, "TCP busy")
        sockets[3].bind.side_effect = OSError(10013, "UDP reserved")
        for i, tcp in enumerate(sockets[::2]):
            tcp.getsockname.return_value = ("127.0.0.1", 20_000 + i)
        with patch.object(smoke.sys, "platform", "win32"), \
                patch.object(smoke.random, "randrange", side_effect=range(20_000, 20_004)) as choose, \
                patch.object(smoke.socket, "socket", side_effect=sockets):
            self.assertEqual(smoke.free_ports(2), [20_002, 20_003])
        self.assertTrue(all(c.args == (20_000, 49_152) for c in choose.call_args_list))
        for i, sock in enumerate(sockets):
            sock.__exit__.assert_called_once()
            if i != 1:
                sock.bind.assert_called_once_with(("127.0.0.1", 20_000 + i // 2))

    def test_unrelated_bind_failure_propagates_and_releases_reservations(self):
        sockets = self.sockets(4)
        sockets[-1].bind.side_effect = OSError(errno.EINVAL, "invalid")
        with patch.object(smoke.socket, "socket", side_effect=sockets), self.assertRaises(OSError):
            smoke.free_ports(2)
        for sock in sockets:
            sock.__exit__.assert_called_once()


class WindowsMemoryTests(unittest.TestCase):
    def test_reads_current_working_set_and_releases_process_handle(self):
        kernel = Mock()
        kernel.OpenProcess.return_value = 123

        def read(handle, data, size):
            self.assertEqual(handle, 123)
            counters = ctypes.cast(data, ctypes.POINTER(windows_guard.ProcessMemoryCounters)).contents
            self.assertEqual((counters.cb, size), (8 + 8 * ctypes.sizeof(ctypes.c_size_t),) * 2)
            counters.PeakWorkingSetSize = 4096 * 1024
            counters.WorkingSetSize = 1024 * 1024 + 513
            return True

        kernel.K32GetProcessMemoryInfo.side_effect = read
        with patch.object(ctypes, "WinDLL", return_value=kernel, create=True):
            self.assertEqual(windows_guard.working_set_kib(17), 1024)
        kernel.OpenProcess.assert_called_once_with(0x1000, False, 17)
        kernel.CloseHandle.assert_called_once_with(123)

    def test_failed_sample_releases_handle_and_does_not_report_zero(self):
        kernel = Mock()
        kernel.OpenProcess.return_value = 123
        kernel.K32GetProcessMemoryInfo.return_value = False
        with patch.object(ctypes, "WinDLL", return_value=kernel, create=True), \
                patch.object(ctypes, "get_last_error", return_value=5, create=True), \
                patch.object(ctypes, "WinError", side_effect=OSError, create=True):
            with self.assertRaises(OSError):
                windows_guard.working_set_kib(17)
        kernel.CloseHandle.assert_called_once_with(123)


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.host = smoke.Local([])
        self.host.process = Mock()
        self.host.process.poll.return_value = None
        self.host.log = io.BytesIO()

    def test_cannot_overwrite_a_live_process(self):
        with self.assertRaises(smoke.Failure):
            self.host.start()

    def test_crash_is_not_a_successful_stop(self):
        self.host.process.poll.return_value = -11
        self.host.process.returncode = -11
        with self.assertRaisesRegex(smoke.Failure, "exited before stop"):
            self.host.stop(force=True)
        self.host.process.kill.assert_not_called()
        self.assertTrue(self.host.log.closed)

    def test_unexpected_exit_code_during_normal_stop(self):
        self.host.process.wait.return_value = 101
        with patch.object(smoke, "WINDOWS", False):
            self.assertEqual(self.host.stop(), "exit 101")

    def test_failed_windows_signal_reaps_process_and_fails_the_check(self):
        process = self.host.process
        process.send_signal.side_effect = OSError("no shared console")
        with patch.object(smoke, "WINDOWS", True), patch.object(smoke.signal, "CTRL_BREAK_EVENT", 1, create=True):
            with self.assertRaisesRegex(OSError, "no shared console"):
                self.host.stop()
        process.kill.assert_called_once()
        process.wait.assert_called_once()
        self.assertTrue(self.host.log.closed)

    def test_timeout_reaps_process_and_fails_the_check(self):
        process = self.host.process
        process.wait.side_effect = [subprocess.TimeoutExpired("test", 20), 0]
        with patch.object(smoke, "WINDOWS", False), self.assertRaises(subprocess.TimeoutExpired):
            self.host.stop()
        process.kill.assert_called_once()
        self.assertEqual(process.wait.call_count, 2)
        self.assertTrue(self.host.log.closed)


class CheckTests(unittest.TestCase):
    def test_linux_process_needs_matching_uid_and_name(self):
        check = Mock()
        stream = MagicMock()
        stream.getsockname.return_value = ("127.0.0.1", 41001)
        check.socks.return_value = stream, None
        metadata = dict(sourcePort="41001", process="python3", uid=1001)
        check.api.return_value = 200, {"connections": [{"metadata": metadata}]}
        with patch.object(smoke, "LINUX", True), patch.object(smoke.time, "sleep"), \
                patch.object(smoke.os, "getuid", return_value=1001, create=True), \
                patch.object(smoke, "process_name", return_value="python3"):
            self.assertEqual(smoke.Smoke.connection_process(check), "found")
            metadata["uid"] = 1002
            self.assertIn("UID 1002", smoke.Smoke.connection_process(check))
            metadata.update(uid=1001, process="")
            self.assertEqual(smoke.Smoke.connection_process(check), "unknown")

    def test_adapter_fixture_requires_opt_in_on_hosted_windows(self):
        with patch.dict(smoke.os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}), \
                patch.object(smoke, "WINDOWS", True):
            self.assertTrue(smoke.windows_adapter_check(True, False))
            self.assertFalse(smoke.windows_adapter_check(False, False))
            self.assertFalse(smoke.windows_adapter_check(True, True))
            with patch.object(smoke, "WINDOWS", False):
                self.assertFalse(smoke.windows_adapter_check(True, False))
            smoke.os.environ["RUNNER_ENVIRONMENT"] = "self-hosted"
            self.assertFalse(smoke.windows_adapter_check(True, False))

    def test_adapter_collision_only_ignores_automatic_link_local_addresses(self):
        baseline = dict(guid="original", alias="oxg", metric=88, mtu=65535, routes=[], dns=["192.0.2.53"],
                        ips=[{"address": "192.0.2.233", "manual": True}])
        extra = {"address": "169.254.170.22", "manual": False}
        other = {**baseline, "ips": baseline["ips"] + [extra]}
        self.assertEqual(windows_guard.stable(other), baseline)
        for field, value in dict(guid="other", alias="oxg 1", mtu=9000, metric=None, dns=["198.18.0.2"],
                                 routes=["198.51.100.0/24 via 198.18.0.2 metric 0"],
                                 ips=baseline["ips"] + [{**extra, "manual": True}]).items():
            with self.subTest(field=field):
                self.assertNotEqual(windows_guard.stable({**other, field: value}), baseline)
        check = Mock()
        check.config.return_value = {"tun": {}}
        check.host.running.return_value = False
        with patch.object(windows_guard, "held_adapter", return_value=contextlib.nullcontext(("oxg", 19, "wrong"))), \
                patch.object(windows_guard, "state", return_value=baseline):
            with self.assertRaisesRegex(OSError, "invalid adapter baseline"):
                windows_guard.collision(check, Mock())
        check.set_tun.assert_not_called()

    def test_reload_requires_same_adapter_and_restores_file_before_restart(self):
        check = Mock()
        check.config.side_effect = lambda: {"tun": {"device": "smoketun", "enable": False}}
        check.reload.return_value = [204, "ok"]
        with patch.object(windows_guard, "powershell", return_value="19"), \
                patch.object(windows_guard, "state", side_effect=[dict(guid="old", mtu=9000), dict(guid="new", mtu=1370)]):
            self.assertIn("after", windows_guard.reload_adapter(check, Mock()))
        check.tun_fetch.assert_not_called()
        self.assertEqual(json.loads(check.host.write.call_args.args[1]), check.config())

    def test_network_snapshot_must_not_include_command_errors(self):
        host = smoke.Local([])
        with patch.object(smoke, "output", return_value=(1, "command failed")):
            with self.assertRaisesRegex(smoke.Failure, "command failed"):
                host.shell("netsh interface show interface", required=True)

    def test_failed_transfer_during_load_is_reported(self):
        worker = Mock()
        worker.large_download.return_value = "wrong payload"
        with self.assertRaisesRegex(smoke.Failure, "download 1/12: .*wrong payload"):
            smoke.Smoke.load_worker(worker)

    def test_failed_download_breaks_barrier_with_original_error(self):
        server = Mock(ready=threading.Barrier(2, timeout=1), resume=threading.Event())
        worker = concurrent.futures.Future()
        worker.set_exception(ConnectionResetError("early close"))
        with self.assertRaisesRegex(ConnectionResetError, "early close"):
            smoke.Smoke.sample_load(Mock(), server, [worker], "load")
        self.assertTrue(server.resume.is_set())

    def test_concurrent_timeout_releases_transfers(self):
        server = Mock(ready=threading.Barrier(2, timeout=0), resume=threading.Event())
        with self.assertRaisesRegex(smoke.Failure, "tun.load: timed out"):
            smoke.Smoke.sample_load(Mock(), server, [concurrent.futures.Future()], "tun.load")
        self.assertTrue(server.resume.is_set())

    def test_both_programs_failing_is_still_a_failure(self):
        results = {"tun.dns.interface": "not configured", "load": "timed out"}
        self.assertEqual(len(smoke.compare(results, results)), 2)

    def test_only_freebsd_i686_can_skip_process_lookup(self):
        results = {"process": "unknown"}
        with TemporaryDirectory() as root, patch.object(smoke, "FREEBSD", True):
            program = Path(root) / "oxidepath"
            for bits, machine, unsupported in [(1, 3, True), (2, 62, False), (2, 183, False), (1, 40, False)]:
                with self.subTest(bits=bits, machine=machine):
                    program.write_bytes(b"\x7fELF" + bytes([bits, 1]) + bytes(12) + bytes([machine, 0]))
                    self.assertEqual(smoke.freebsd_i686(program), unsupported)
                    with patch("builtins.print"):
                        failures = smoke.compare(results, results, process_unsupported=smoke.freebsd_i686(program))
                    self.assertEqual(bool(failures), not unsupported)
        self.assertTrue(smoke.compare(results, results))

    def test_freebsd_never_probes_the_external_destination(self):
        host = Mock(remote=False, linux=False)
        host.read_log.side_effect = ["old\n", "old\nStart TUN listening error: configure tun interface: invalid argument"]
        with patch.object(smoke, "FREEBSD", True), patch("builtins.print"):
            check = smoke.Smoke(host, Mock(), True, False)
            check.network = Mock(side_effect=[set(), {"smoketun: flags"}, set()])
            check.set_tun = Mock(return_value=204)
            check.tun()
        host.fetch.assert_not_called()
        self.assertEqual(check.results["tun.unsupported"], "invalid argument")
        self.assertEqual(check.results["tun.leftovers.disabled"], "clean")
        self.assertEqual(check.results["tun.leftovers.unsupported"], ["smoketun: flags"])
        self.assertTrue(smoke.compare(check.results, check.results))

    def test_freebsd_rejects_wrong_or_stale_error(self):
        check = smoke.Smoke(Mock(), Mock(), True, False)
        previous = "Start TUN listening error: invalid argument"
        check.host.read_log.return_value = previous + "\nStart TUN listening error: permission denied"
        with patch.object(smoke.time, "monotonic", side_effect=[0, 6]):
            self.assertNotEqual(check.unsupported_tun(len(previous)), "invalid argument")

    def test_macos_checks_the_system_nameserver(self):
        with patch.object(smoke, "MACOS", True), patch.object(smoke, "WINDOWS", False):
            check = smoke.Smoke(Mock(remote=False), Mock(), True, False)
            check.before = {"State:/Network/Service/sing-tun-old/DNS"}
            check.macos_dns_services = Mock(return_value=check.before | {"State:/Network/Service/oxidepath-a/DNS"})
            self.assertEqual(check.config()["tun"]["dns-mode"], "hijack")
            check.host.shell.return_value = "  nameserver[0] : 198.18.0.2\n"
            self.assertEqual(check.interface_dns(), "configured")
            check.host.shell.assert_called_once_with("scutil --dns", required=True)
            for services in [check.before, {"State:/Network/Service/oxidepath-a/DNS",
                                             "State:/Network/Service/oxidepath-b/DNS"}]:
                check.macos_dns_services.return_value = services
                with patch.object(smoke.time, "monotonic", side_effect=[0, 11]):
                    self.assertNotEqual(check.interface_dns(), "configured")
            check.host.shell.return_value = "  nameserver[0] : 198.18.0.20\n"
            with patch.object(smoke.time, "monotonic", side_effect=[0, 11]):
                self.assertNotEqual(check.interface_dns(), "configured")
            self.assertEqual(check.macos_dns_services.call_count, 3)

    def test_macos_checks_each_new_dynamic_dns_service_even_if_the_resolver_is_gone(self):
        check = smoke.Smoke(Mock(remote=False, linux=False), Mock(), True, False)
        check.host.shell.return_value = "nameserver[0] : 192.0.2.53\n"
        with patch.object(smoke, "MACOS", True), patch.object(smoke, "WINDOWS", False), \
                patch.object(smoke.subprocess, "run") as scutil:
            scutil.return_value.stdout = b"  subKey [0] = State:/Network/Service/sing-tun-old/DNS\n"
            check.before = check.network()
            scutil.return_value.stdout += b"  subKey [1] = State:/Network/Service/wifi/DNS\n"
            self.assertEqual(check.leftovers(wait=0), "clean")
            keys = ["State:/Network/Service/oxidepath-a/DNS", "State:/Network/Service/sing-tun-b/DNS"]
            for index, key in enumerate(keys, 2):
                scutil.return_value.stdout += f"  subKey [{index}] = {key}\n".encode()
            self.assertEqual(check.leftovers(wait=0), keys)
            self.assertEqual(scutil.call_args.kwargs["input"], b"list State:/Network/Service/.*/DNS\n")
            scutil.return_value.stdout = b"  no keys.\n"
            self.assertEqual(check.leftovers(wait=0), "clean")
            scutil.return_value.stdout = b"  error querying dynamic store\n"
            with self.assertRaises(smoke.Failure):
                check.leftovers(wait=0)

    def test_desktop_refuses_to_reuse_the_test_dns_address(self):
        for macos, line in [(True, "nameserver[0] : 198.18.0.2"), (False, "DNS Servers: 198.18.0.2")]:
            check = smoke.Smoke(Mock(remote=False), Mock(), True, False)
            check.network = Mock(return_value={line})
            check.set_tun = Mock()
            with patch.object(smoke, "MACOS", macos), patch.object(smoke, "WINDOWS", not macos), \
                    self.assertRaisesRegex(smoke.Failure, "test DNS address"):
                check.tun()
            check.set_tun.assert_not_called()

    def test_windows_checks_test_adapter_and_dns_disappear_independently(self):
        check = smoke.Smoke(Mock(remote=False, linux=False), Mock(), True, False)
        with patch.object(smoke, "MACOS", False), patch.object(smoke, "WINDOWS", True), \
                patch.object(smoke, "TUN_DEVICE", "smoketun"):
            check.host.shell.return_value = "DNS Servers: 198.18.0.2"
            self.assertEqual(check.interface_dns(), "configured")
            check.host.shell.assert_called_once_with("netsh interface ipv4 show dnsservers name=smoketun", required=True)
            check.before = set()
            for line in ["Configuration for interface \"smoketun\"", "DNS Servers: 198.18.0.2"]:
                check.host.shell.return_value = line
                self.assertEqual(check.leftovers(wait=0), [line])
            check.host.shell.return_value = "Configuration for interface \"Ethernet\"\nDNS Servers: 192.0.2.53"
            self.assertEqual(check.leftovers(wait=0), "clean")

    def test_system_dns_must_return_fake_ip_for_a_fresh_name(self):
        check = smoke.Smoke(Mock(), Mock(), True, False)
        check.resolve = Mock(side_effect=["198.18.0.30", "198.18.0.30", "127.0.0.1"])
        with patch.object(smoke, "output", side_effect=[(0, "198.18.0.30\n"), (0, "198.18.0.31\n"),
                                                       (0, "127.0.0.1\n")]) as run:
            self.assertEqual(check.system_dns(), "fake address")
            self.assertIn("internal DNS returned 198.18.0.30", check.system_dns())
            self.assertEqual(check.system_dns(), "127.0.0.1")
        names = [call.args[0][-1] for call in run.call_args_list]
        self.assertEqual(len(set(names)), len(names))
        self.assertTrue(all(name.endswith(".fake.smoke.test.") for name in names))
        self.assertEqual([call.args[0] for call in check.resolve.call_args_list], [name.rstrip(".") for name in names])

    def test_linux_route_recovery_requires_an_unambiguous_test_route(self):
        check = smoke.Smoke(Mock(linux=True, remote=False), Mock(), True, False)
        route = "198.51.100.0/24 via 198.18.0.2 dev smoketun table 2022"
        check.tun_fetch = Mock(return_value=smoke.EXPECTED["tun.route-restored"])
        with patch.object(smoke.subprocess, "run") as run, patch.object(smoke.time, "sleep"):
            for table in [route.replace("smoketun", "eth0"), route.replace("2022", "2023"),
                          route.replace("0.2 ", "0.3 "), route.replace("/24", "/28"),
                          route + "\n" + route, route.replace(" table 2022", "")]:
                check.host.shell.return_value = table
                with self.subTest(table=table), self.assertRaises(smoke.Failure):
                    check.repair_route()
            run.assert_not_called()
            check.tun_fetch.assert_not_called()
            check.host.shell.side_effect = [route, "default dev eth0", route]
            self.assertEqual(check.repair_route(), smoke.EXPECTED["tun.route-restored"])
            run.assert_called_once_with(
                ["ip", "route", "del", "198.51.100.0/24", "dev", "smoketun", "table", "2022", "via", "198.18.0.2"],
                check=True, timeout=10)
            check.tun_fetch.assert_called_once_with("198.51.100.15")

    def test_android_route_recovery_touches_only_the_emulator_direct_route(self):
        check = smoke.Smoke(Mock(linux=True, remote=True), Mock(), True, False)
        route = "198.51.100.0/24 dev smoketun table 2022 scope link"
        check.tun_fetch = Mock(return_value=smoke.EXPECTED["tun.route-restored"])
        check.host.shell.return_value = route + " via 198.18.0.2"
        with self.assertRaises(smoke.Failure):
            check.repair_route()
        check.host.adb.assert_not_called()
        check.host.shell.side_effect = [route, "default dev eth0", route]
        with patch.object(smoke.time, "sleep"):
            self.assertEqual(check.repair_route(), smoke.EXPECTED["tun.route-restored"])
        check.host.adb.assert_called_once_with("shell", "ip", "route", "del", "198.51.100.0/24",
                                              "dev", "smoketun", "table", "2022")
        check.tun_fetch.assert_called_once_with("198.51.100.15")

    def test_macos_route_recovery_touches_only_the_test_device_and_gateway(self):
        check = smoke.Smoke(Mock(linux=False, remote=False), Mock(), True, False)
        check.tun_fetch = Mock(return_value="via 198.51.100.15:80")
        route = "198.51.100/24 198.18.0.1 UGSc utun225"
        with patch.object(smoke, "MACOS", True), patch.object(smoke, "TUN_DEVICE", "utun225"):
            scoped = route.replace("UGSc", "UGScI")
            other = "198.51.100 10.0.0.1 UGSc en0"
            for table in [route.replace("utun225", "en0"), route.replace("0.1 ", "0.2 "),
                          route.replace("/24", "/28"), route + "\n" + route,
                          route.replace("UGSc", "UG"), scoped, scoped + "\n" + other, route + "\n" + other]:
                check.host.shell.return_value = table
                with self.subTest(table=table), self.assertRaises(smoke.Failure):
                    check.repair_route()
                check.host.shell.assert_called_once_with("netstat -rn -f inet", required=True)
                check.host.shell.reset_mock()
            check.tun_fetch.assert_not_called()
            check.host.shell.side_effect = [route, "deleted", "", route]
            with patch.object(smoke.time, "sleep"):
                self.assertEqual(check.repair_route(), smoke.EXPECTED["tun.route-restored"])
            self.assertEqual(check.host.shell.call_args_list[1].args[0],
                             "route -n delete -net 198.51.100.0/24 198.18.0.1")
            check.tun_fetch.assert_called_once_with("198.51.100.15")

    def test_macos_does_not_replace_an_existing_route_for_the_test_network(self):
        check = smoke.Smoke(Mock(linux=False, remote=False), Mock(), True, False, route_recovery=True)
        check.network = Mock(return_value={"198.51.100 10.0.0.1 UGSc en0"})
        check.set_tun = Mock()
        with patch.object(smoke, "MACOS", True), self.assertRaises(smoke.Failure):
            check.tun()
        check.set_tun.assert_not_called()

    def test_windows_does_not_probe_if_route_was_not_repaired(self):
        check = smoke.Smoke(Mock(linux=False, remote=False), Mock(), True, False)
        with patch.object(smoke, "WINDOWS", True), patch.object(smoke, "MACOS", False), \
                patch.object(smoke, "output", return_value=(0, "missing route")) as command:
            self.assertEqual(check.repair_route(), "missing route")
            check.host.fetch.assert_not_called()
            script = command.call_args.args[0][-1]
            for condition in ("-InterfaceAlias", "ActiveStore", "198.51.100.0/24", "198.18.0.2",
                              "$routes.Count -ne 1", "Remove-NetRoute -InputObject"):
                self.assertIn(condition, script)

    def test_crash_residue_is_only_tolerated_before_recovery(self):
        residue = ["9000: from all lookup 2022"]
        results = {"tun.leftovers.after-kill": residue, "tun.leftovers.after-recovery": residue}
        with patch("builtins.print"):
            failures = smoke.compare(results, None)
        self.assertEqual(len(failures), 1)
        self.assertIn("after-recovery", failures[0])


if __name__ == "__main__":
    unittest.main()
