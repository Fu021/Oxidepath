"""校验进程规则基准的正反例、失败记录与统计样本。"""

import unittest
from unittest.mock import MagicMock, patch

import bench_process as bench


def report():
    runs = []
    for program in bench.PROGRAMS:
        for mode in bench.MODES:
            runs.append({
                "program": program, "mode": mode, "round": 1, "first_echo_us": [11, 21, 13],
                "miss_header": "05000001", "idle": {"rss_mib": 18}, "cooled": {"rss_mib": 19},
                "load": {"completed": 3, "cpu_ns": 30000, "memory_kib": {"rss_kib": {"peak": 20480}}},
            })
    return {"rounds": 1, "samples": 3, "runs": runs}


class ProcessBenchmarkTests(unittest.TestCase):
    def test_negative_control_changes_only_the_process_name(self):
        configs = bench.configurations(8080, "python3.12")
        self.assertEqual(configs["direct"]["find-process-mode"], "off")
        good = configs["process"]
        self.assertEqual(good["rules"], ["PROCESS-NAME,python3.12,DIRECT", "MATCH,REJECT"])
        self.assertEqual(configs["miss"], good | {"rules": ["PROCESS-NAME,python3.12.missing,DIRECT", "MATCH,REJECT"]})

    def test_socks_success_must_not_allow_an_echo_on_a_miss(self):
        client = MagicMock()
        stream = client.__enter__.return_value.makefile.return_value.__enter__.return_value
        with patch.object(bench, "open_local", return_value=client), \
                patch.object(bench, "socks_request", return_value={"method": "0500", "header": "05000001"}):
            stream.read.return_value = b"?"
            with self.assertRaisesRegex(ValueError, "reached the origin"):
                bench.check_miss(8080, 9000)
            stream.read.return_value = b""
            self.assertEqual(bench.check_miss(8080, 9000), "05000001")

    def test_only_verified_connections_contribute(self):
        data = report()
        data["runs"][1].update(error="unknown process", first_echo_us=[0])
        summary = bench.summarize(data)
        self.assertEqual(summary["mihomo/process"], {"ok": 0, "errors": 1})
        result = summary["candidate/process"]
        self.assertEqual((result["median_us"], result["p95_us"]), (13, 21))
        self.assertEqual(result["cpu_us_per_connection"], 10)
        self.assertEqual(result["sampled_peak_rss_mib"], 20)

    def test_incomplete_duplicate_and_invalid_data_fail(self):
        for field in ("miss_header", "round", "samples", "duplicate", "unknown"):
            data = report()
            row = data["runs"][-1]
            if field == "miss_header":
                del row[field]
            elif field == "round":
                data["runs"].pop()
            elif field == "samples":
                row["first_echo_us"][0] = float("nan")
            elif field == "duplicate":
                data["runs"].append(row)
            else:
                row["program"] = "other"
            with self.subTest(field=field), self.assertRaises(ValueError):
                bench.summarize(data)
