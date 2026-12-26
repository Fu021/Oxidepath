"""核对吞吐统计只配对相同的成功轮次，且不同方向权重相同。"""

from contextlib import redirect_stdout
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from bench_transports import BLOCK, Usage, measure, receive, schedule, send, summarize
from bench_transport_syscalls import counts, point
import quic_delay


class DelayTests(unittest.TestCase):
    def test_multiple_payload_sizes(self):
        sock = Mock()
        send(sock, total=2 * len(BLOCK))
        self.assertEqual(sock.sendall.call_count, 2)
        sock.recv_into.side_effect = (7, 3, 4, 0, 11)
        self.assertEqual(receive(sock, total=10), "ok")
        self.assertEqual(receive(sock, total=10), "closed at 4")
        self.assertIn("expected 10", receive(sock, total=10))

    def test_only_count_measured_queue_traffic(self):
        binary = Path(sys.executable).resolve()
        with subprocess.Popen([binary, "-B", "-c", "input()"], stdin=subprocess.PIPE, text=True) as child:
            try:
                output = io.StringIO()
                link = quic_delay.Delay(50, 50.1)
                with patch("quic_delay.counters", side_effect=[(16, 2), (86, 3)]), redirect_stdout(output):
                    measured = measure(lambda *_: "ok", binary, {}, 0, link=link)
                    self.assertEqual(measured(0, 0, "upload"), "ok")
                row = json.loads(output.getvalue())
                self.assertEqual((row["packets"], row["drops"]), (70, 1))
            finally:
                child.communicate("\n", timeout=5)


class CallTests(unittest.TestCase):
    def test_skip_headers_and_totals_and_keep_errors(self):
        self.assertEqual(counts("""
% time     seconds  usecs/call     calls    errors syscall
 56.42    0.000101           2        49           sendto
 43.58    0.000078           2        36         2 recvfrom
100.00    0.000179           2        85         2 total
"""), {"sendto": {"calls": 49, "errors": 0}, "recvfrom": {"calls": 36, "errors": 2}})

    def test_invalid_point_must_not_skip_a_transfer(self):
        self.assertEqual(point("vmess:client:download"), ("vmess", "client", "download"))
        for key in ("vmess:server", "unknown:server:upload", "vmess:both:download", "tuic:client:echo"):
            with self.subTest(key=key), self.assertRaises(argparse.ArgumentTypeError):
                point(key)


class SummaryTests(unittest.TestCase):
    def test_rss_matches_the_measured_child(self):
        program = Path(sys.executable).resolve()
        with subprocess.Popen(
            [program, "-B", "-c", "print('ready', flush=True); input()"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), "ready")
                usage = Usage(program)
                self.assertEqual(usage.process.name, str(child.pid))
                output = io.StringIO()
                with redirect_stdout(output):
                    measured = measure(lambda *_: "ok", program, {"proto": "test"}, 0.01)
                    self.assertEqual(measured(0, 0, "upload"), "ok")
                row = json.loads(output.getvalue())
                self.assertGreater(row["settled"], 0)
                self.assertGreaterEqual(row["peak"], row["idle"])
                self.assertGreater(row["started_at"], 0)
            finally:
                child.communicate("\n", timeout=5)

    def summarize(self, rows, baseline="reference", **checks):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "samples.jsonl"
            path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                summarize([path], baseline, **checks)
            return output.getvalue()

    def row(self, name, iteration, speed, direction="upload", **fields):
        return {
            "prog": name, "proto": "vmess", "role": "client", "dir": direction,
            "round": iteration, "gbit": speed, "peak": 8, "cpu": 1, "ok": "ok",
            **fields,
        }

    def test_pair_by_round_numbers(self):
        rows = [
            self.row(name, r, r * scale)
            for name, rounds, scale in (
                ("reference", (1, 2), 1), ("candidate", (2, 1), 2),
                ("partial", (1,), 1), ("shifted", (2, 3), 1),
            )
            for r in rounds
        ]
        rows.append(self.row("candidate", 3, 0, ok="closed"))
        text = self.summarize(rows)
        self.assertIn("candidate/reference pairs=1/1 speed=200.00% peak=100.00% speed>=90%=1", text)
        self.assertIn("partial/reference pairs=0/1", text)
        self.assertIn("shifted/reference pairs=0/1", text)

    def test_require_isolated_and_verified_udp_delay(self):
        row = self.row("reference", 1, 0.4, proto="hysteria2", udp_rtt_ms=50, measured_rtt_ms=50.2,
                       mib=64, packets=60000, drops=0)
        self.assertIn("payload=64MiB udp_rtt_ms=50", self.summarize([row]))
        for change in ({"drops": 1}, {"packets": 0}, {"measured_rtt_ms": 0}, {"measured_rtt_ms": float("nan")},
                       {"proto": "vmess"}, {"udp_rtt_ms": None}, {"mib": -1}):
            with self.subTest(change=change), self.assertRaises(SystemExit):
                self.summarize([row | change])

    def test_do_not_combine_different_workloads(self):
        plain = self.row("reference", 1, 1, proto="tuic")
        shaped = dict(udp_rtt_ms=0, measured_rtt_ms=0.1, packets=100, drops=0)
        for change in ({"mib": 64}, shaped, shaped | {"udp_rtt_ms": 25, "measured_rtt_ms": 25.2}):
            with self.subTest(change=change), self.assertRaisesRegex(SystemExit, "cannot mix"):
                self.summarize([plain, plain | change | {"round": 2}])

    def test_equal_weight_for_directions(self):
        rows = [self.row(name, r, speed) for r in (1, 2, 3) for name, speed in (("reference", 1), ("candidate", 2))]
        # 旧数据没有轮次号，仍可以比较样本数相同的记录。
        for name, speed in (("reference", 4), ("candidate", 2)):
            row = self.row(name, 1, speed, direction="download")
            del row["round"]
            rows.append(row)
        self.assertIn("candidate/reference pairs=2/2 speed=100.00% peak=100.00% speed>=90%=1", self.summarize(rows))

    def test_missing_baseline(self):
        with self.assertRaisesRegex(SystemExit, "no measurements"):
            self.summarize([self.row("candidate", 1, 1)])

    def full_round(self):
        return [
            self.row(name, 3, 4, direction, role=role, idle=1, cpu=cpu, settled=rss, settle_seconds=3)
            for name, cpu, rss in (("reference", 2, 8), ("candidate", 1, 6))
            for role in ("server", "client") for direction in ("upload", "download")
        ]

    def checked(self, rows):
        return self.summarize(rows, require=["candidate"], protocols=["vmess"], rounds=range(3, 4), delay=3)

    def test_require_complete_detects_same_gap_on_both_sides(self):
        rows = self.full_round()
        self.assertIn("cpu=50.00% settled@3s=75.00%", self.checked(rows))
        partial = [r for r in rows if not (r["dir"] == "upload" and r["role"] == "client")]
        self.assertIn("pairs=3/3", self.summarize(partial))
        with self.assertRaisesRegex(SystemExit, "client upload: expected rounds"):
            self.checked(partial)
        rows[0]["ok"] = "closed"
        with self.assertRaisesRegex(SystemExit, "reference vmess server upload"):
            self.checked(rows)

    def test_settled_requires_same_wait(self):
        rows = self.full_round()
        rows[0]["settle_seconds"] = 10
        self.assertNotIn("settled@", self.summarize(rows))
        with self.assertRaisesRegex(SystemExit, "expected settled RSS"):
            self.checked(rows)

    def test_invalid_release_metrics(self):
        for fields, message in (
            ({"peak": 0.5}, "below idle"), ({"cpu": float("nan")}, "invalid cpu"),
            ({"gbit": 0}, "invalid gbit"), ({"round": 4}, "expected rounds"),
            ({"proto": "other"}, "unexpected measurements"),
        ):
            rows = self.full_round()
            rows[0].update(fields)
            with self.subTest(**fields), self.assertRaisesRegex(SystemExit, message):
                self.checked(rows)

    def test_resumed_order_and_duplicate_rows(self):
        programs = ["reference", "baseline", "candidate"]
        full = list(schedule(programs, 1, 5))
        self.assertEqual(list(schedule(programs, 3, 3)), full[2:])
        self.assertEqual(full[2], (3, ["candidate", "reference", "baseline"]))
        with self.assertRaisesRegex(SystemExit, "duplicate sample"):
            self.summarize([self.row("reference", 2, 1)] * 2)


if __name__ == "__main__":
    unittest.main()
