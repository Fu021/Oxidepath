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

from bench_transports import Usage, measure, schedule, summarize
from bench_transport_syscalls import counts, point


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

    def summarize(self, rows, baseline="reference"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "samples.jsonl"
            path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                summarize([path], baseline)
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

    def test_resumed_order_and_duplicate_rows(self):
        programs = ["reference", "baseline", "candidate"]
        full = list(schedule(programs, 1, 5))
        self.assertEqual(list(schedule(programs, 3, 3)), full[2:])
        self.assertEqual(full[2], (3, ["candidate", "reference", "baseline"]))
        with self.assertRaisesRegex(SystemExit, "duplicate sample"):
            self.summarize([self.row("reference", 2, 1)] * 2)


if __name__ == "__main__":
    unittest.main()
