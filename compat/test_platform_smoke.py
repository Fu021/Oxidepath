"""测试平台冒烟脚本的子进程、网络快照和判定逻辑，不修改宿主网络。"""

import io
import subprocess
import unittest
from unittest.mock import Mock, patch

import platform_smoke as smoke


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.host = smoke.Local([])
        self.host.process = Mock()
        self.host.process.poll.return_value = None
        self.host.log = io.BytesIO()

    def test_cannot_overwrite_a_live_process(self):
        with self.assertRaises(smoke.Failure):
            self.host.start()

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
    def test_network_snapshot_must_not_include_command_errors(self):
        host = smoke.Local([])
        with patch.object(smoke, "output", return_value=(1, "command failed")):
            with self.assertRaisesRegex(smoke.Failure, "command failed"):
                host.shell("netsh interface show interface", required=True)

    def test_failed_transfer_during_load_is_reported(self):
        worker = Mock()
        worker.large_download.return_value = "wrong payload"
        with self.assertRaises(smoke.Failure):
            smoke.Smoke.load_worker(worker)

    def test_both_programs_failing_is_still_a_failure(self):
        results = {"tun.dns.interface": "not configured", "load": "timed out"}
        self.assertEqual(len(smoke.compare(results, results)), 2)

    def test_crash_residue_is_only_tolerated_before_recovery(self):
        residue = ["9000: from all lookup 2022"]
        results = {"tun.leftovers.after-kill": residue, "tun.leftovers.after-recovery": residue}
        with patch("builtins.print"):
            failures = smoke.compare(results, None)
        self.assertEqual(len(failures), 1)
        self.assertIn("after-recovery", failures[0])


if __name__ == "__main__":
    unittest.main()
