"""实机下载只比较同一轮中的完整四种组合。"""
from copy import deepcopy
import unittest

from summarize_field_downloads import PROGRAMS, SIZE, rate, summarize, validate


def row(number, speeds):
    pairs = {}
    for client in PROGRAMS:
        pairs[client] = {}
        for server, mbps in zip(PROGRAMS, speeds):
            pairs[client][server] = {"ms": round(SIZE * 8 / mbps / 1000, 1), "mbps": mbps}
    return {"round": number, "first": PROGRAMS[(number // 12) % 2], "pairs": pairs}


def report():
    return {
        "site": "B", "server_order": list(PROGRAMS),
        "protocol": "shadowquic", "version": "0.1.0-alpha.10", "bytes": SIZE, "body_sha256": "0"*64,
        "client_sha256": {"mihomo": "1"*64, "oxidepath": "2"*64},
        "server_sha256": {"mihomo": "3"*64, "oxidepath": "4"*64},
        "rounds": [row(12, [10, 20]), row(24, [80, 88]), row(36, [100, 50])],
    }


class DownloadTests(unittest.TestCase):
    def test_per_round_ratios_and_client_order(self):
        data = report()
        for item in data["rounds"]:
            item["pairs"]["oxidepath"] = row(item["round"], [75, 60])["pairs"]["oxidepath"]
        text = summarize([data])
        self.assertIn("3 3 0 mihomo 1 80.00 50.00 +10.00", text)
        self.assertIn("3 3 0 oxidepath 2 75.00 60.00 -20.00", text)

    def test_reports_failures_and_excludes_entire_round(self):
        data = report()
        data["rounds"][0]["pairs"]["mihomo"]["oxidepath"] = None
        text = summarize([data])
        self.assertIn("3 2 1 mihomo 1 90.00 69.00 -20.00", text)
        self.assertIn("3 2 1 oxidepath 1 90.00 69.00 -20.00", text)
        for item in data["rounds"]:
            item["pairs"]["oxidepath"]["oxidepath"] = None
        self.assertIn("3 0 4 mihomo 0 - - -", summarize([data]))

    def test_compare_clients_with_the_same_server(self):
        data = report()
        for item in data["rounds"]:
            item["pairs"]["oxidepath"] = row(item["round"], [60, 100])["pairs"]["oxidepath"]
        text = summarize([data], clients=True)
        self.assertIn("client_delta_%", text)
        self.assertIn("3 3 0 mihomo 3 80.00 60.00 -25.00", text)
        self.assertIn("3 3 0 oxidepath 0 50.00 100.00 +100.00", text)

    def test_validates_rounds_and_binaries(self):
        for change in (
            lambda r: r.update(bytes=123),
            lambda r: r.update(site="X"),
            lambda r: r["server_order"].reverse(),
            lambda r: r["client_sha256"].update(mihomo="invalid"),
            lambda r: r["server_sha256"].update(oxidepath="2"*64),
            lambda r: r["rounds"].pop(1),
            lambda r: r["rounds"][0].update(first="mihomo"),
            lambda r: r["rounds"][1].update(round=12),
            lambda r: r["rounds"][0]["pairs"]["oxidepath"].pop("mihomo"),
        ):
            data = report()
            change(data)
            with self.assertRaises(ValueError):
                validate(data)

    def test_curl_rounding_and_invalid_data(self):
        self.assertEqual(rate({"ms": 1856.7, "mbps": 72.29}), 72.29)
        for invalid in (0, True, -1, 71.2, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                rate({"ms": 1856.7, "mbps": invalid})

    def test_different_releases_must_share_the_workload(self):
        old = report()
        new = deepcopy(old)
        new.update(version="0.1.0-alpha.11", rounds=[row(48, [100, 110])])
        new["client_sha256"]["oxidepath"] = "5"*64
        new["server_sha256"]["oxidepath"] = "6"*64
        self.assertIn("0.1.0-alpha.11", summarize([old, new]))
        with self.assertRaises(ValueError):
            summarize([new, old])
        for field, value in (("site", "A"), ("protocol", "tuic"), ("version", old["version"]), ("body_sha256", "a"*64)):
            with self.assertRaises(ValueError):
                summarize([old, new | {field: value}])
        new["server_sha256"]["mihomo"] = "b"*64
        with self.assertRaises(ValueError):
            summarize([old, new])


if __name__ == "__main__":
    unittest.main()
