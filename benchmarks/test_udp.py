"""UDP 发包端与回显端独占各自的 CPU，代理进程不能继承发包端的集合。"""

import os
import struct
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from bench import udp_cpu_sets, use_cpus
from bench_memory import UDP_PAYLOAD, udp_pass, udp_socket


class UdpSessionTests(unittest.TestCase):
    def test_source_order_is_stable_between_passes(self):
        with udp_socket() as origin, udp_socket() as one, udp_socket() as two:
            clients = [(one, b""), (two, b"")]
            for client, _ in clients:
                client.connect(origin.getsockname())
            for step in range(2):
                self.assertEqual(udp_pass(clients, origin, step), [one.getsockname(), two.getsockname()])

    def test_wrong_header_or_payload_cannot_count_as_an_echo(self):
        client, origin = Mock(), Mock()
        header = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x00\x35"
        clients = [(client, header)]
        payload = bytes(8) + b"x" * (UDP_PAYLOAD - 8)
        origin.recvfrom.return_value = (payload, ("127.0.0.1", 12345))
        for reply in (header[:-1] + b"0" + payload, header + payload[:-1]):
            client.recv.return_value = reply
            with self.assertRaisesRegex(RuntimeError, "at client"):
                udp_pass(clients, origin, 0)
        with self.assertRaisesRegex(RuntimeError, "at origin"):
            udp_pass(clients, origin, 1)

    def test_shared_sources_are_not_distinct_sessions(self):
        client, origin = Mock(), Mock()
        packets = [struct.pack("!II", i, 0) + b"x" * (UDP_PAYLOAD - 8) for i in range(2)]
        origin.recvfrom.side_effect = [(p, ("127.0.0.1", 5555)) for p in packets]
        client.recv.side_effect = packets
        with self.assertRaisesRegex(RuntimeError, "shared a source"):
            udp_pass([(client, b""), (client, b"")], origin, 0)


class UdpCpuTests(unittest.TestCase):
    def test_available_cpu_set_can_be_sparse(self):
        self.assertEqual(
            udp_cpu_sets({2, 7, 6, 11, 14}),
            {"proxy": [2, 6, 7], "origin": [11], "client": [14]},
        )
        with self.assertRaisesRegex(ValueError, "at least four"):
            udp_cpu_sets({1, 4, 6})

    def test_default_does_not_adjust_affinity(self):
        with patch.object(os, "sched_setaffinity") as adjust, use_cpus(None):
            adjust.assert_not_called()
        adjust.assert_not_called()

    def test_only_child_inherits_restricted_cpus(self):
        previous = os.sched_getaffinity(0)
        first = min(previous)
        with use_cpus([first]):
            process = subprocess.Popen(
                [sys.executable, "-B", "-c", "import os; print(*sorted(os.sched_getaffinity(0)))"],
                stdout=subprocess.PIPE, text=True,
            )
        with process:
            output, _ = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0)
            self.assertEqual(output.strip(), str(first))
        self.assertEqual(os.sched_getaffinity(0), previous)

    def test_restores_affinity_after_error(self):
        previous = os.sched_getaffinity(0)
        with self.assertRaisesRegex(ValueError, "trial"):
            with use_cpus([max(previous)]):
                self.assertEqual(os.sched_getaffinity(0), {max(previous)})
                raise ValueError("trial interrupted")
        self.assertEqual(os.sched_getaffinity(0), previous)


if __name__ == "__main__":
    unittest.main()
