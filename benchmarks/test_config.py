"""验证 -t 配置检查的输入和逐轮比较。"""

import hashlib
import json
import unittest

from bench_config import PROGRAMS, configuration, rotation, summarize


class ConfigTests(unittest.TestCase):
    def report(self):
        rows = []
        for i, (base, head) in enumerate(((10, 5), (50, 40), (1000, 900))):
            rows.append({
                name: {"wall_ms": head if name == "candidate" else base, "cpu_ms": 5}
                for name in rotation(i)
            })
        return {
            "binaries": {name: {"sha256": str(i) * 64} for i, name in enumerate(PROGRAMS)},
            "rounds": 3, "cases": [{"nodes": 0, "config_sha256": hashlib.sha256(configuration(0)).hexdigest(),
                                   "runs": rows}],
        }

    def test_workload(self):
        self.assertNotIn("proxies", json.loads(configuration(0)))
        group = json.loads(configuration(300))
        nodes = group["proxies"]
        self.assertEqual(len(nodes), 300)
        self.assertEqual(len({p["type"] for p in nodes}), 6)
        self.assertEqual(group["proxy-groups"][0]["proxies"], [p["name"] for p in nodes])

    def test_paired_ratios_and_rotation(self):
        self.assertEqual([rotation(i)[0] for i in range(4)], list(PROGRAMS))
        self.assertEqual(rotation(4), PROGRAMS)
        report = self.report()
        report["cases"][0]["runs"][0]["candidate"]["wall_ms"] = 6
        report["cases"][0]["runs"][2]["candidate"]["wall_ms"] = 300
        self.assertIn("0 candidate 3 40.000 5.000 60.00 100.00", summarize(report))

    def test_incomplete_or_invalid_results(self):
        for cause in ("round", "time", "program", "hash", "rotation", "duplicate", "nonfinite"):
            report = self.report()
            case = report["cases"][0]
            rows = case["runs"]
            if cause == "round":
                rows.pop()
            elif cause == "time":
                rows[1]["baseline"]["cpu_ms"] = 0
            elif cause == "program":
                rows[0].pop("candidate")
            elif cause == "hash":
                case["config_sha256"] = "a" * 64
            elif cause == "rotation":
                rows.reverse()
            elif cause == "duplicate":
                report["cases"].append(case)
            else:
                rows[0]["candidate"]["wall_ms"] = float("nan")
            with self.subTest(cause=cause), self.assertRaises(ValueError):
                summarize(report)
