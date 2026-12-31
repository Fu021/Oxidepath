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

    def test_per_direction_deltas_and_actual_rss(self):
        options = SimpleNamespace(seconds=3, diagnostics=True, settle_seconds=5)
        samples = [
            {"cpu_seconds": t, "peak_rss_mib": 60 + t, "rss_mib": 22 + t}
            for t in (0, 1, 3, 4, 7, 8, 9)
        ]
        counts = [({"lo_bytes": b}, {"thread": b * 10}) for b in (1, 6, 9, 11)]
        run = Mock(side_effect=[200, 100])
        with (
            patch.object(bench, "usage", side_effect=samples),
            patch.object(bench, "counters", side_effect=counts),
            patch.object(bench.os, "sysconf", return_value=100),
            patch.object(bench.time, "sleep") as pause,
            patch.object(bench.time, "monotonic", side_effect=[1, 4, 5, 9]),
        ):
            result = bench.measure(run, 123, options, {"lo": []})
        pause.assert_called_once_with(5)
        self.assertEqual(result["idle_rss_mib"], 22)
        self.assertEqual(result["peak_rss_mib"], 68)
        self.assertEqual(result["settled_rss_mib"], 31)
        self.assertEqual(result["cpu_seconds"], 8)
        self.assertEqual(result["download_diagnostics"]["netem"], {"lo_bytes": 5})
        self.assertEqual(result["upload_diagnostics"]["netem"], {"lo_bytes": 2})
        self.assertEqual(result["upload_diagnostics"]["top_thread_seconds"], [0.2])
        self.assertEqual(result["upload_diagnostics"]["cpu_seconds"], 3)


if __name__ == "__main__":
    unittest.main()
