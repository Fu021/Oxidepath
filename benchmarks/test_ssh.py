"""SSH 共享会话的统计只纳入完整、未串线的通道。"""

from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import bench_ssh


class SshMemoryTests(unittest.TestCase):
    def test_echo_checks_the_whole_payload_and_the_channel(self):
        client = Mock()
        client.getsockname.return_value = ("127.0.0.1", 0x1234)
        client.recv.side_effect = [b"\x12", b"\x34\x12"]
        bench_ssh.echo(client, 3)
        client.sendall.assert_called_once_with(b"\x12\x34\x12")
        client.recv.side_effect = [b"\x12", b""]
        with self.assertRaises(ConnectionError):
            bench_ssh.echo(client, 3)
        client.recv.side_effect = [b"\x12\x35\x12"]
        with self.assertRaises(ValueError):
            bench_ssh.echo(client, 3)

    @patch("bench_ssh.ssh_echo_fixture")
    @patch("bench_ssh.check_config")
    def test_only_explicitly_unsupported_controls_are_skipped(self, check, fixture):
        fixture.return_value.__enter__.return_value = ({"host": "ssh-ed25519 test", "port": 1}, b"fixture")
        args = SimpleNamespace(fixture=None, nodes=1, rounds=1)
        report = {"skipped": []}
        check.return_value = {"exit": 1, "diagnostic": True}
        bench_ssh.scenario(args, {"meow": None}, "ssh-ed25519", report)
        self.assertEqual(report["skipped"], [["ssh-ed25519", "meow", "unsupported proxy type: ssh"]])
        for name in ("candidate", "before", "mihomo"):
            with self.assertRaises(RuntimeError):
                bench_ssh.scenario(args, {name: None}, "ssh-ed25519", report)
        check.return_value = {"exit": 1, "diagnostic": False}
        with self.assertRaises(RuntimeError):
            bench_ssh.scenario(args, {"meow": None}, "ssh-ed25519", report)
