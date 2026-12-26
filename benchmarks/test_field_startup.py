"""实机启动记录按线路和轮次配对，后六包先在同一连接内取中位数。"""

from itertools import permutations, product
import unittest

from summarize_field_startup import CLIENTS, PROTOCOLS, SERVERS, summarize, validate


def report():
    def sha(names):
        return {name: str(i) * 64 for i, name in enumerate(names)}

    def paths():
        rows = []
        for number, order in enumerate(permutations(CLIENTS), 1):
            for server, protocol in product(SERVERS, PROTOCOLS):
                amounts = {"mihomo": [50] * 7, "baseline": [61, 9, 11, 10, 10, 10, 100],
                           "oxidepath": [11, 9, 11, 9, 11, 12, 10]}
                rows.append(dict(round=number, order=order, server=server, protocol=protocol, ms=amounts))
        return rows

    return {"client_sha256": sha(CLIENTS), "server_sha256": sha(SERVERS),
            "pause_ms": 250, "payload_bytes": 80, "routes": {"A": paths(), "B": paths()}}


class FieldStartupTests(unittest.TestCase):
    def test_deltas_count_paths_once(self):
        summary = summarize(report())
        self.assertIn("all baseline 48 48 -50.000 0 +0.500", summary)
        self.assertIn("hysteria2 baseline 24 24 -50.000 0 +0.500", summary)
        self.assertIn("B mihomo 24 24 -39.000 24 -39.500", summary)

    def test_repeated_round_or_order_rejected(self):
        for field in ("round", "order"):
            data = report()
            paths = data["routes"]["B"]
            for row in paths[-4:]:
                row[field] = paths[0][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate(data)

    def test_no_partial_rounds(self):
        for times in ([1] * 6, [2] * 6 + [float("inf")], [False] * 7):
            data = report()
            data["routes"]["A"][1]["ms"]["baseline"] = times
            with self.subTest(times=times), self.assertRaises(ValueError):
                validate(data)


if __name__ == "__main__":
    unittest.main()
