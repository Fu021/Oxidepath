"""验证隧道长流的隔离与记录完整性。"""

import unittest
from unittest.mock import Mock, patch

import bench_tunnel_memory as bench


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.header = dict(programs={"a": "a" * 64}, modes=["probe"], rounds=1,
                           steps=4, settle=1, mib_per_step=1)
        sample = dict(rss_mib=12.0, peak_rss_mib=11.0)
        self.row = dict(mode="probe", round=1, name="a", algorithm="bbr3", sack=True,
                        probe_ms=100, udp_drops=1, initial=sample.copy(), settled=sample.copy(),
                        progress=[dict(sample, mib=i, seconds=i / 2) for i in range(1, 5)])

    def test_peak_retains_earlier_readings(self):
        group = bench.checked_groups(self.header, [self.row])
        self.assertEqual(bench.peak(group["probe", "a"][1]), 12)
        self.row["progress"][0]["peak_rss_mib"] = 18
        self.assertEqual(bench.peak(self.row), 18)

    def test_duplicate_or_missing_run_is_rejected(self):
        for rows in ([], [self.row] * 2, [dict(self.row, round=2)]):
            with self.assertRaises(ValueError):
                bench.checked_groups(self.header, rows)

    def test_must_match_traffic_and_tcp_options(self):
        for change in (dict(algorithm="cubic"), dict(sack=False), dict(udp_drops=0),
                       dict(probe_ms=float("nan")), dict(progress=self.row["progress"][:-1]),
                       dict(settled=dict(rss_mib=-1, peak_rss_mib=12))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bench.checked_groups(self.header, [dict(self.row, **change)])
        self.header["modes"] = ["no-sack"]
        self.row.update(mode="no-sack", algorithm="cubic", udp_drops=0)
        with self.assertRaises(ValueError):
            bench.checked_groups(self.header, [self.row])
        self.row["sack"] = False
        bench.checked_groups(self.header, [self.row])

    def test_namespace_must_change_and_contain_only_loopback(self):
        lo = [(1, "lo")]
        for before, after, interfaces in (("net:[1]", "net:[1]", lo), ("file", "net:[2]", lo),
                                         ("net:[1]", "net:[2]", lo + [(2, "eth0")])):
            with patch.object(bench.os, "readlink", return_value=before), \
                    patch.object(bench.os, "close") as close, \
                    patch.object(bench, "namespace", return_value=after), \
                    patch.object(bench.socket, "if_nameindex", return_value=interfaces):
                with self.assertRaises(RuntimeError):
                    bench.check_namespace(3)
                close.assert_called_once_with(3)

    def test_read_receipt_across_segments(self):
        stream = Mock()
        stream.recv.side_effect = [b"d", b"on", b"e", b"a", b""]
        self.assertEqual(bench.receive(stream, 4), b"done")
        with self.assertRaises(EOFError):
            bench.receive(stream, 2)
