"""隧道基准用对端的确认字节数计速，并按传输方向拆分计数器。"""

import io
import json
import random
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

import bench_tunnel as bench


class TunnelMeasurementTests(unittest.TestCase):
    def upload(self, body, receipt):
        client = MagicMock()
        client.__enter__.return_value = client
        client.recv.side_effect = io.BytesIO(b"HTTP/1.1 200 OK\r\n\r\n").read
        client.makefile.return_value = io.BytesIO(receipt)
        with (
            patch.object(bench.socket, "create_connection", return_value=client),
            patch.object(bench.time, "monotonic", side_effect=[0, 0.1, 1, 1.25]),
        ):
            rate = bench.transfer(1000, "example.test", "u", 1, body)
        self.assertEqual(rate, 0.42)
        return client.sendall.call_args.args[0]

    def test_payload_and_receipt(self):
        compile(bench.SERVER, "<tunnel-origin>", "exec")
        self.assertEqual(self.upload("zero", b"65536\n"), bytes(65536))
        self.assertEqual(self.upload("random", b"65536\n"), random.Random(1234).randbytes(65536))
        with self.assertRaises(ValueError):
            self.upload("random", b"65535\n")
        with self.assertRaises(EOFError):
            self.upload("zero", b"65536")

    def test_counts_only_the_netem_queue(self):
        queues = [
            {"kind": "prio", "packets": 123},
            {"kind": "netem", "bytes": 4096, "packets": 3, "drops": 1},
        ]
        with patch.object(bench.subprocess, "check_output", return_value=json.dumps(queues)):
            wire, threads = bench.counters(0, {"lo": []})
        self.assertEqual(wire, {"lo_bytes": 4096, "lo_packets": 3, "lo_drops": 1})
        self.assertFalse(threads)

    def test_udp_errors_are_separate_from_netem_and_match_columns_by_name(self):
        snmp = ("Tcp: other\nTcp: 0\n"
                "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors MemErrors\n"
                "Udp: 10 7 6 20 4 3 42\n")
        with patch.object(bench.Path, "read_text", return_value=snmp):
            self.assertEqual(bench.udp_counters({"both": 1}), {
                "both_InDatagrams": 10, "both_OutDatagrams": 20, "both_InErrors": 6,
                "both_RcvbufErrors": 4, "both_SndbufErrors": 3})
        with patch.object(bench.Path, "read_text", return_value=snmp.replace(" 42", "")):
            with self.assertRaises(ValueError):
                bench.udp_counters({"both": 1})

    def test_segment_before_netem_only_changes_lab_links_and_verifies_features(self):
        def inside(ns, *cmd):
            return [ns, *cmd]

        with (patch.object(bench.subprocess, "run") as configure,
              patch.object(bench.subprocess, "check_output", return_value=(
                  "\ttx-udp-segmentation: off [fixed]\ngeneric-receive-offload: off\n")) as read):
            bench.segment_before_netem(inside)
            self.assertEqual([c.args[0] for c in configure.call_args_list], [
                ["edge", "ethtool", "-K", "up0", "tx-udp-segmentation", "off"],
                ["peer", "ethtool", "-K", "up0", "tx-udp-segmentation", "off"],
                ["nat", "ethtool", "-K", "up0", "gro", "off"],
                ["nat", "ethtool", "-K", "down0", "gro", "off"],
            ])
            read.return_value = "tx-udp-segmentation: on\n"
            with self.assertRaisesRegex(RuntimeError, "edge"):
                bench.segment_before_netem(inside)

    def test_earlier_rss_peak_survives_lower_final_hwm(self):
        options = SimpleNamespace(seconds=2, diagnostics=False, settle_seconds=3, netem_seed=None)
        samples = [
            {"cpu_seconds": i, "peak_rss_mib": peak, "rss_mib": rss}
            for i, (peak, rss) in enumerate([
                (38.2, 38.2), (41.2, 41.2), (40.9, 39.8), (40.9, 39.8), (44, 36),
            ])
        ]
        with patch.object(bench, "usage", side_effect=samples), patch.object(bench.time, "sleep"):
            result = bench.measure(Mock(side_effect=[623, 19]), 123, options, {"lo": []})
        self.assertEqual(result["peak_rss_mib"], 41.2)
        self.assertEqual(result["final_hwm_mib"], 40.9)
        self.assertEqual(result["settled_rss_mib"], 36)

    def test_per_direction_deltas_and_actual_rss(self):
        options = SimpleNamespace(seconds=3, diagnostics=True, settle_seconds=5, netem_seed=None)
        samples = [
            {"cpu_seconds": t, "peak_rss_mib": 60 + t, "rss_mib": 22 + t}
            for t in (0, 1, 3, 4, 7, 8, 9)
        ]
        counts = [({"lo_bytes": b}, {"thread": b * 10}) for b in (1, 6, 9, 11)]
        run = Mock(side_effect=[200, 100])
        with (
            patch.object(bench, "usage", side_effect=samples),
            patch.object(bench, "counters", side_effect=counts),
            patch.object(bench, "udp_counters", side_effect=[{"edge_RcvbufErrors": x} for x in (1, 5, 6, 8)]),
            patch.object(bench.os, "sysconf", return_value=100),
            patch.object(bench.time, "sleep") as pause,
            patch.object(bench.time, "monotonic", side_effect=[1, 4, 5, 9]),
        ):
            result = bench.measure(run, 123, options, {"lo": []}, path=Mock(side_effect=["a", "b", "c"]))
        self.assertEqual((result["path_before"], result["path_after_download"], result["path"]), ("a", "b", "c"))
        pause.assert_called_once_with(5)
        self.assertEqual(result["idle_rss_mib"], 22)
        self.assertEqual(result["peak_rss_mib"], 68)
        self.assertEqual(result["settled_rss_mib"], 31)
        self.assertEqual(result["download_diagnostics"]["rss_mib"], 25)
        self.assertEqual(result["download_diagnostics"]["peak_rss_mib"], 63)
        self.assertEqual(result["upload_diagnostics"]["rss_mib"], 29)
        self.assertEqual(result["upload_diagnostics"]["peak_rss_mib"], 67)
        self.assertEqual(result["cpu_seconds"], 8)
        self.assertEqual(result["download_diagnostics"]["udp"], {"edge_RcvbufErrors": 4})
        self.assertEqual(result["upload_diagnostics"]["udp"], {"edge_RcvbufErrors": 2})
        self.assertEqual(result["download_diagnostics"]["netem"], {"lo_bytes": 5})
        self.assertEqual(result["upload_diagnostics"]["netem"], {"lo_bytes": 2})
        self.assertEqual(result["upload_diagnostics"]["top_thread_seconds"], [0.2])
        self.assertEqual(result["upload_diagnostics"]["cpu_seconds"], 3)


class TunnelSummaryTests(unittest.TestCase):
    def setUp(self):
        self.header = {
            "programs": {"candidate": "hash", "reference": "hash"}, "rounds": 2,
            "links": ["50:0", "170:0.5"], "networks": ["tailscale"], "settle_seconds": 28,
        }
        self.rows = [
            {"network": "tailscale", "rtt_ms": rtt, "loss_percent": loss, "round": number,
             "name": name, "download_mbps": 1.5, "upload_mbps": 2, "idle_rss_mib": 7,
             "peak_rss_mib": 8, "settled_rss_mib": 6,
             "path_before": "10.90.1.2", "path_after_download": "10.90.1.2", "path": "10.90.1.2"}
            for rtt, loss in ((50, 0), (170, 0.5)) for name in self.header["programs"] for number in (1, 2)
        ]

    def test_seeds_rotate_by_round_and_direction_and_match_across_programs(self):
        header = self.header | {"netem_seed": 2026}
        for row in self.rows:
            start = bench.round_seed(header["netem_seed"], row["round"])
            row["netem_seeds"] = bench.seed_plan(start, ["up0", "down0"])
        self.assertEqual(self.rows[1]["netem_seeds"], {
            "download": {"down0": 2030, "up0": 2031}, "upload": {"down0": 2032, "up0": 2033},
        })
        self.assertEqual(bench.seed_plan(5, ["lo"]), {"download": {"lo": 5}, "upload": {"lo": 7}})
        bench.check_complete(header, self.rows)
        with self.assertRaises(ValueError):
            bench.check_complete(self.header, self.rows)
        self.rows[0]["netem_seeds"]["download"]["up0"] += 1
        with self.assertRaises(ValueError):
            bench.check_complete(header, self.rows)
        del self.rows[0]["netem_seeds"]
        with self.assertRaises(ValueError):
            bench.check_complete(header, self.rows)
        for invalid in (0, -1, 2.5, True, 2**32 - 7):
            with self.assertRaises(ValueError):
                bench.round_seed(invalid, 2)

    def test_reset_only_accepts_seeds_read_back_from_netem(self):
        device = {"up0": ["ip", "netns", "exec", "nat"]}
        state = json.dumps([{"kind": "netem", "options": {"seed": 10}}])
        with patch.object(bench.subprocess, "run") as run, patch.object(bench.subprocess, "check_output", return_value=state):
            bench.reset_netem(device, 170, 0.5, {"up0": 10})
            self.assertEqual(run.call_args.args[0], [
                *device["up0"], "tc", "qdisc", "change", "dev", "up0", "root", "netem", "limit", str(bench.QUEUE),
                "delay", "85.0ms", "loss", "0.5%", "seed", "10",
            ])
            with self.assertRaises(RuntimeError):
                bench.reset_netem(device, 170, 0.5, {"up0": 11})

    def test_every_cell_must_be_present_once(self):
        bench.check_complete(self.header, self.rows)
        for incomplete in (self.rows[:4], self.rows[1:], self.rows + self.rows[:1], self.rows[:-1] + self.rows[:1],
                           [r for r in self.rows if r["name"] == "candidate"]):
            with self.assertRaises(ValueError):
                bench.check_complete(self.header, incomplete)
        with self.assertRaises(ValueError):
            bench.parse_links(["50:0", "50.0:0"])
        for spec in ("50", "inf:0", "-1:0", "0:nan", "0:101"):
            with self.assertRaises(ValueError):
                bench.parse_links([spec])

    def test_errors_incomplete_metrics_and_relay(self):
        for change in ({"error": "dial"}, {"settled_rss_mib": None}, {"peak_rss_mib": 1},
                       {"idle_peak_rss_mib": 9}, {"final_hwm_mib": 9}, {"final_hwm_mib": float("nan")},
                       {"upload_mbps": float("nan")}, {"round": True}):
            with self.assertRaises(ValueError):
                bench.check_complete(self.header, [self.rows[0] | change, *self.rows[1:]])
        bench.check_complete(self.header, self.rows, direct=True)
        self.rows[0]["path"] = "[2001:db8::1]"
        bench.check_complete(self.header, self.rows, direct=True)
        for path in ("relay", "unknown", "", True, None):
            self.rows[0]["path_after_download"] = path
            bench.check_complete(self.header, self.rows)
            with self.assertRaises(ValueError):
                bench.check_complete(self.header, self.rows, direct=True)

    def test_legacy_header_and_diagnostics(self):
        links = self.header.pop("links")
        with self.assertRaises(ValueError):
            bench.check_complete(self.header, self.rows)
        bench.check_complete(self.header, self.rows, links=links)
        self.header["diagnostics"] = True
        with self.assertRaises(ValueError):
            bench.check_complete(self.header, self.rows, links=links)
        for row in self.rows:
            for direction in ("download", "upload"):
                netem = {f"{dev}_{counter}": 3 for dev in ("up0", "down0") for counter in ("bytes", "packets", "drops")}
                row[direction + "_diagnostics"] = {"seconds": 1, "cpu_seconds": 0, "netem": netem}
        bench.check_complete(self.header, self.rows, links=links)
        self.header["udp_namespace_stats"] = True
        with self.assertRaises(ValueError):
            bench.check_complete(self.header, self.rows, links=links)
        for row in self.rows:
            for direction in ("download", "upload"):
                row[direction + "_diagnostics"]["udp"] = {
                    f"{ns}_{field}": 0 for ns in ("peer", "edge") for field in bench.UDP_FIELDS}
        bench.check_complete(self.header, self.rows, links=links)
        self.header["direction_rss"] = True
        with self.assertRaises(ValueError):
            bench.check_complete(self.header, self.rows, links=links)
        for row in self.rows:
            for direction in ("download", "upload"):
                row[direction + "_diagnostics"].update(rss_mib=7, peak_rss_mib=8)
        bench.check_complete(self.header, self.rows, links=links)
        for rss, peak in ((None, 8), (8, 7), (9, 10), (7, float("nan"))):
            self.rows[0]["download_diagnostics"].update(rss_mib=rss, peak_rss_mib=peak)
            with self.assertRaises(ValueError):
                bench.check_complete(self.header, self.rows, links=links)
        self.rows[0]["download_diagnostics"].update(rss_mib=7, peak_rss_mib=8)
        for value in (-1, None, float("nan")):
            self.rows[0]["download_diagnostics"]["netem"]["up0_packets"] = value
            with self.assertRaises(ValueError):
                bench.check_complete(self.header, self.rows, links=links)


if __name__ == "__main__":
    unittest.main()
