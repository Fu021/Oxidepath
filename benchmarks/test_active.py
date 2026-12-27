"""活动连接快照必须包含全部在用连接，标识稳定、选路与流量一致。"""

import unittest
from bench import SnapshotCheck


def response():
    items = [{"id": f"conn{i}", "start": "t0", "metadata": {"sourcePort": i, "type": "Socks5", "network": "tcp"},
              "chains": ["DIRECT", "Inner", "Outer"], "providerChains": ["", "", ""],
              "rule": "Match", "upload": 2, "download": 1} for i in (81, 82)]
    return {"connections": items, "uploadTotal": 4, "downloadTotal": 2}


class SnapshotTests(unittest.TestCase):
    def test_reordered_connections(self):
        data = response()
        check = SnapshotCheck({"81", "82"}, True, False)
        check.verify(data)
        data["connections"].reverse()
        check.verify(data)
        data["connections"][0]["start"] = "t1"
        with self.assertRaisesRegex(OSError, "identity"):
            check.verify(data)

    def test_missing_provider_chain_only_for_meow(self):
        data = response()
        del data["connections"][0]["providerChains"]
        SnapshotCheck({"81", "82"}, True, True).verify(data)
        with self.assertRaises(OSError):
            SnapshotCheck({"81", "82"}, True, False).verify(data)

    def test_each_record_and_totals_are_checked(self):
        for change in ({"id": "conn81"}, {"upload": 1}, {"download": 2}, {"chains": ["DIRECT"]},
                       {"providerChains": [""]}):
            data = response()
            data["connections"][1].update(change)
            with self.subTest(change=change), self.assertRaises(OSError):
                SnapshotCheck({"81", "82"}, True, False).verify(data)
        data = response()
        data["downloadTotal"] = 0
        with self.assertRaises(OSError):
            SnapshotCheck({"81", "82"}, True, False).verify(data)

    def test_port_match(self):
        data = response()
        data["connections"][0]["metadata"]["sourcePort"] = 82
        with self.assertRaisesRegex(OSError, "source port"):
            SnapshotCheck({"81", "82"}, True, False).verify(data)


if __name__ == "__main__":
    unittest.main()
