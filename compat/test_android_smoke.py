"""Android 平台冒烟脚本的离线测试。无需安装 SDK，也不操作任何 adb 设备。"""

import json
import socket
import struct
import subprocess
import unittest
from unittest.mock import MagicMock, Mock, patch

import platform_smoke as smoke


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
        data = {"process": "name", "processPath": "/path", "uid": 0, "sourcePort": "4567"}
        test.api.return_value = (200, {"connections": [{"metadata": dict(data, destinationPort="8080")}]})
        reply = struct.pack("!H", 4567) + b"HTTP/1.0 200 OK\r\n\r\n" + smoke.PROBE
        with patch.object(self.host, "probe", return_value=reply), patch("builtins.print"):
            self.assertEqual(self.host.observe_process(test), data)
            self.assertEqual(json.loads(self.host.observations[0].removeprefix("[Android probe] ")), data)
            test.api.return_value[1]["connections"][0]["metadata"]["sourcePort"] = "4568"
            with self.assertRaisesRegex(smoke.Failure, "source port"):
                self.host.observe_process(test)
        self.assertTrue(smoke.Origin.release.is_set())


if __name__ == "__main__":
    unittest.main()
