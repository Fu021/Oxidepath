"""UDP 会话、CPU 分配和按实发率配对的回归测试。"""

import os
import struct
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from bench import udp_cpu_sets, use_cpus
from bench_memory import UDP_PAYLOAD, udp_pass, udp_socket
from summarize_udp import PROXIES, summarize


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


class UdpComparisonTests(unittest.TestCase):
    def report(self, *rounds):
        runs = []
        for n, counts in enumerate(rounds, 1):
            for name, sent in zip((*PROXIES, "direct"), (*counts, 10), strict=True):
                load = {
                    "seconds": 2, "scheduled": 1000, "sent": sent, "missed_schedule": 1000 - sent,
                    "send_errors": 0, "invalid_replies": 0, "timely": sent - 2, "late": 1, "lost": 1,
                    "received_bytes": (sent - 2) * 1200, "loss_pct": 100 / sent,
                    "rtt_ms": {"p99": float(n)}, "cpu_cores": 0.5,
                }
                runs.append({"binary": name, "scenario": "udp-500", "workload": "udp", "round": n, "load": load})
        return {
            "schema_version": 3, "suite": "direct", "binaries": dict.fromkeys(PROXIES),
            "parameters": {"udp_origin_process": True, "seconds": 2, "udp_payload": 1200,
                           "rounds": len(rounds), "udp_rates": [500]},
            "runs": runs,
        }

    def test_match_includes_both_boundaries_and_excludes_direct(self):
        report = self.report((950, 970, 962, 957), (949, 963, 950, 961), (965, 960, 968, 981))
        report["runs"].reverse()
        text = summarize(report)
        self.assertIn("rounds=[1] of 3, direct=5.0 pps", text)
        self.assertIn("475 pps  loss=0.105%  p99=1.000 ms", text)

    def test_no_comparable_round_has_no_medians(self):
        text = summarize(self.report((900, 999, 963, 998)))
        self.assertIn("rounds=[]", text)
        self.assertNotIn("loss=", text)

    def test_total_loss_is_not_a_zero_tail_latency(self):
        report = self.report((1000,) * 4)
        report["runs"][0]["load"].update(timely=0, late=0, lost=1000, received_bytes=0, loss_pct=100,
                                          rtt_ms={"p99": None})
        self.assertIn("loss=100.000%  p99=n/a", summarize(report))

    def test_missing_duplicate_and_inconsistent_runs_fail(self):
        for field, value in (("late", 0), ("lost", 2), ("loss_pct", 0), ("sent", 999),
                             ("invalid_replies", 1), ("cpu_cores", float("nan"))):
            with self.subTest(field=field), self.assertRaises(ValueError):
                report = self.report((1000,) * 4)
                report["runs"][1]["load"][field] = value
                summarize(report)
        report = self.report((1000,) * 4)
        report["runs"].pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            summarize(report)
        report["runs"].append(report["runs"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            summarize(report)

    def test_mismatched_cpu_groups_fail(self):
        report = self.report((1000,) * 4)
        report["environment"] = {"cpu_affinity": [1, 2, 3, 4]}
        report["parameters"]["udp_cpu_sets"] = udp_cpu_sets([0, 1, 2, 3])
        with self.assertRaisesRegex(ValueError, "CPU"):
            summarize(report)


if __name__ == "__main__":
    unittest.main()
