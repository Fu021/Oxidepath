"""BBR 回放必须逐个相位核对两边结果，再计算耗时。"""
from contextlib import redirect_stdout
import io
import itertools
import unittest

from bench_bbr import VARIANTS, summarize


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.rows = [
            {"set": i, "phase": phase, "round": n, "variant": name,
             "window": 64, "batch": 2, "rtt_us": 500, "gaps": False, "profile": "standard",
             "packets": 100, "bytes": 135000, "checksum": phase, "cwnd": 2000, "rate": 8000,
             "ns": 1000 if name == "old" else 900}
            for i, phase, n, name in itertools.product(range(6), range(7), range(1, 5), VARIANTS)
        ]

    def test_identical_outputs_for_complete_pairs(self):
        with redirect_stdout(io.StringIO()) as out:
            summarize(reversed(self.rows))
        self.assertIn("42 identical output sets", out.getvalue())
        self.assertIn("-10.00%", out.getvalue())

    def test_missing_and_mismatched_pairs_are_rejected(self):
        for items in (self.rows[:-1], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                summarize(items)
        for key in ("packets", "checksum", "rate", "batch", "ns"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                summarize(self.rows[:-1] + [self.rows[-1] | {key: 0}])


if __name__ == "__main__":
    unittest.main()
