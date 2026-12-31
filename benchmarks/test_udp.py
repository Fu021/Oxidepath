"""UDP 会话、CPU 分配和按实发率配对的回归测试。"""

import os
import shutil
import socket
import struct
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from bench import udp_cpu_sets, use_cpus
from bench_memory import UDP_PAYLOAD, udp_pass, udp_socket
from bench_udp import drop_delta, udp_route, udp_socket_drops, udp_socket_limits
from summarize_udp import PROXIES, summarize


class UdpSessionTests(unittest.TestCase):
    @patch("bench_udp.wait_for_controller")
    @patch("bench_udp.available_ports", return_value=range(10001, 10007))
    @patch("bench_udp.running_service")
    def test_only_xudp_loopback_server_accepts_overlapping_tcp_udp_ports(self, server, ports, ready):
        for kind in ("socks5", "ss", "vless", "vmess"):
            with self.subTest(kind=kind):
                server.reset_mock()
                with udp_route("reference", "direct", kind) as (config, hops):
                    self.assertEqual(set(hops), {"last"})
                    self.assertNotIn("DISABLE_LOOPBACK_DETECTOR", config)
                    self.assertEqual(config["proxies"][0]["type"], kind)
                server.assert_called_once()
                self.assertEqual(server.call_args.args[0], "reference")
                self.assertEqual(
                    server.call_args.kwargs.get("environment"),
                    {"DISABLE_LOOPBACK_DETECTOR": "true"} if kind in ("vless", "vmess") else None,
                )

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


class UdpDropTests(unittest.TestCase):
    def test_counter_deltas_keep_the_socket_identity(self):
        before = {1: ("echo", 53, 20), 2: ("outbound", 54, 5), 3: ("outbound", 55, 4)}
        after = {1: ("echo", 53, 21), 2: ("outbound", 54, 7), 3: ("outbound", 55, 9)}
        self.assertEqual(drop_delta(before, after), {"echo": 1, "outbound": 7})
        for invalid in (after | {4: ("outbound", 56, 0)}, after | {1: ("listener", 53, 21)},
                        after | {3: ("outbound", 55, 1)}, after | {1: ("echo", 56, 21)}):
            with self.assertRaises(ValueError):
                drop_delta(before, invalid)

    def test_own_udp_sockets_only(self):
        with udp_socket() as client, udp_socket() as echo, udp_socket() as listener, udp_socket() as outbound:
            client.connect(listener.getsockname())
            outbound.connect(echo.getsockname())
            before = udp_socket_drops(client, echo, None)
            self.assertEqual({side for side, _, _ in before.values()}, {"client", "echo"})
            proxy = SimpleNamespace(pid=os.getpid())
            state = udp_socket_drops(client, echo, proxy)
            self.assertEqual({side for side, _, _ in state.values()}, {"listener", "outbound", "client", "echo"})

    @unittest.skipUnless(shutil.which("ss"), "requires iproute2")
    def test_reported_limits_match_real_socket_options(self):
        with udp_socket() as client, udp_socket() as echo:
            echo.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            client.connect(echo.getsockname())
            actual = udp_socket_limits(udp_socket_drops(client, echo, None))
            for label, endpoint in (("client", client), ("echo", echo)):
                self.assertEqual(actual[label], [endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)])

    def test_uses_only_requested_inodes_and_requires_unique_matches(self):
        sockets = {10: ("outbound", 53, 4), 11: ("outbound", 55, 6)}
        one = "ino:10 skmem:(r0,rb120,t0)\n"
        two = "ino:11 skmem:(r50,rb100,t0)\n"
        with patch("bench_udp.subprocess.check_output", return_value="ino:1\n" + one + two) as command:
            self.assertEqual(udp_socket_limits(sockets), {"outbound": [100, 120]})
            self.assertEqual(command.call_args.args[0][-1], "( sport = :53 or sport = :55 )")
        for output in (one + one + two, one, one + "ino:11 skmem:(r0,t0)\n"):
            with patch("bench_udp.subprocess.check_output", return_value=output), self.assertRaises(ValueError):
                udp_socket_limits(sockets)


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
                    "cpu_seconds": 1.1, "process_sample_seconds": 2.2,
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

    def test_cpu_per_echo_uses_total_cpu_and_includes_late_replies(self):
        report = self.report((1000,) * 4, (980,) * 4, (970,) * 4, (900,) * 4)
        for run in report["runs"]:
            if run["binary"] not in ("baseline", "oxidepath"):
                continue
            cost = {"oxidepath": (9, 5, 4, 1), "baseline": (5, 10, 10, 1)}[run["binary"]][run["round"] - 1]
            load = run["load"]
            cpu = cost * (load["sent"] - 1) / 1e3
            load.update(cpu_seconds=cpu, cpu_cores=cpu / load["process_sample_seconds"])
        text = summarize(report)
        self.assertIn("CPU/echo=5000.000 us", text)
        self.assertIn("relative to baseline=50.00%  lower=2/3", text)
        next(r for r in report["runs"] if r["binary"] == "oxidepath")["load"]["cpu_quantized"] = True
        text = summarize(report)
        self.assertIn("CPU/echo=n/a", text)
        self.assertNotIn("relative to baseline", text)

    def test_kernel_totals_are_for_paired_rounds_only(self):
        report = self.report((970,) * 4, (980,) * 4, (930,) * 4)
        report["parameters"]["udp_socket_drops"] = True
        for run in report["runs"]:
            counters = {"client": 0, "echo": int(run["round"] != 2)}
            if run["binary"] != "direct":
                counters.update(listener=0, outbound=0)
            run["load"].update(udp_socket_drops=counters, udp_echo_rcvbuf=212992)
        text = summarize(report)
        self.assertEqual(text.count("lost=2 listener=0 echo=1 outbound=0 client=0 residual=1"), 4)
        self.assertIn("SO_RCVBUF=212992", text)
        for value in ({"udp_echo_rcvbuf": 1}, {"udp_socket_drops": {"echo": -1}}):
            original = report["runs"][0]["load"]
            report["runs"][0]["load"] = original | value
            with self.assertRaises(ValueError):
                summarize(report)
            report["runs"][0]["load"] = original

    def test_total_loss_is_not_a_zero_tail_latency(self):
        report = self.report((1000,) * 4)
        report["runs"][0]["load"].update(timely=0, late=0, lost=1000, received_bytes=0, loss_pct=100,
                                          rtt_ms={"p99": None})
        self.assertIn("loss=100.000%  p99=n/a", summarize(report))

    def test_limits_agree_with_echo_socket_and_include_only_paired_rounds(self):
        report = self.report((950,) * 4, (930,) * 4)
        report["parameters"].update(udp_socket_drops=True, udp_socket_limits=True)
        for run in report["runs"]:
            limits = {"echo": [8192], "client": [12288]}
            if run["binary"] != "direct":
                limits.update(listener=[run["round"] * 4096], outbound=[2048])
            run["load"].update(udp_echo_rcvbuf=8192, udp_socket_limits=limits,
                               udp_socket_drops=dict.fromkeys(limits, 0))
        text = summarize(report)
        self.assertEqual(text.count("listener SO_RCVBUF bytes=[4096]"), 4)
        for field, value in (("echo", [4096]), ("outbound", []), ("client", [0])):
            original = report["runs"][0]["load"]["udp_socket_limits"]
            report["runs"][0]["load"]["udp_socket_limits"] = original | {field: value}
            with self.assertRaises(ValueError):
                summarize(report)
            report["runs"][0]["load"]["udp_socket_limits"] = original

    def test_missing_duplicate_and_inconsistent_runs_fail(self):
        for field, value in (("late", 0), ("lost", 2), ("loss_pct", 0), ("sent", 999),
                             ("invalid_replies", 1), ("cpu_cores", float("nan")),
                             ("cpu_seconds", 0.8), ("process_sample_seconds", 0)):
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
