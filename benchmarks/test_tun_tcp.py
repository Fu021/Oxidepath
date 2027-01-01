"""TUN 传输基准的完整性和计量单位。"""

import json
import unittest

import bench_tun_tcp as bench


class TunTcpTests(unittest.TestCase):
    def setUp(self):
        self.header = {
            "programs": {"candidate": "sha"}, "stacks": ["gvisor"], "held": [128],
            "flows": [8], "mib": 128, "rounds": 2, "settle": 28,
        }
        key = {"stack": "gvisor", "name": "candidate", "held": 128}
        self.rows = [
            key | {"flows": 8, "trial": trial, "direction": direction, "seconds": seconds,
                   "bytes": 128 << 20, "mbps": round(8e-6 * (128 << 20) / seconds, 3),
                   "cpu_seconds": trial / 4, "memory": {"peak_rss_mib": 64 + trial}}
            for trial in (1, 2) for direction, seconds in (("down", 1), ("up", 2))
        ]
        self.end = key | {
            "resumed": 128,
            "samples": {stage: {"rss_mib": value} for stage, value in
                        zip(("idle", "ready", "after", "settled"), (12, 50, 60, 18))},
        }

    def summarize(self):
        return bench.summarize(map(json.dumps, [self.header, *self.rows, self.end]))

    def test_rates_in_mbit_and_cost_per_gib(self):
        self.assertEqual(self.summarize(), [
            ("gvisor", "candidate", 128, [12, 50, 66, 18], [1074, 537], [3.0, 3.0]),
        ])
        self.header["settle"] = 0
        self.end["samples"].pop("settled")
        self.assertEqual(self.summarize()[0][3], [12, 50, 66])

    def test_every_trial_needed_exactly_once(self):
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.summarize()
        self.rows.append(self.rows[0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.summarize()

    def test_all_held_connections_must_resume(self):
        self.end["resumed"] -= 1
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.summarize()

    def test_rejects_broken_measurements(self):
        original = self.rows[0]
        for change in ({"error": "EOFError"}, {"cpu_seconds": -1}, {"mbps": 2}, {"seconds": 0},
                       {"bytes": 0}, {"bytes": (128 << 20) - 1}, {"memory": {"peak_rss_mib": 0}}):
            self.rows[0] = original | change
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.summarize()

    def test_rejects_ambiguous_or_invalid_parameters(self):
        for flows in ([], [0], [3], [8, 8]):
            self.header["flows"] = flows
            with self.subTest(flows=flows), self.assertRaises(ValueError):
                self.summarize()
