"""内存基准必须完整读取握手和双向负载，不能将断流当成一次有效采样。"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import os
import socket
import unittest
from unittest.mock import patch

import bench_memory as bench


class TransferTests(unittest.TestCase):
    def handshake(self, listener, address):
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(5)
            self.assertEqual(peer.recv(3, socket.MSG_WAITALL), b"\x05\x01\x00")
            peer.sendall(b"\x05\x00")
            request = peer.recv(10, socket.MSG_WAITALL)
            self.assertEqual(request, b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
            peer.sendall(b"\x05\x00\x00")
            peer.sendall(address)
            if len(address) > 6:
                bench.serve(peer)

    def test_both_address_families_and_bidirectional_load(self):
        for address in (b"\x01" + bytes(6), b"\x04" + bytes(18)):
            with self.subTest(atyp=address[0]), socket.create_server((bench.LOOPBACK, 0)) as listener, \
                    ThreadPoolExecutor(max_workers=1) as worker:
                listener.settimeout(5)
                handler = worker.submit(self.handshake, listener, address)
                with bench.connect(listener.getsockname()[1], 80, initial_download=1000) as client:
                    for transfer in (bench.download, bench.upload, bench.download):
                        peak = bench.transfer_all([client], 65537, os.getpid(), transfer)
                        self.assertGreater(peak["rss_mib"], 0)
                handler.result()

    def test_truncated_socks_reply(self):
        with socket.create_server((bench.LOOPBACK, 0)) as listener, ThreadPoolExecutor(max_workers=1) as worker:
            listener.settimeout(5)
            handler = worker.submit(self.handshake, listener, b"\x01" + bytes(5))
            with self.assertRaises(ConnectionError):
                with bench.connect(listener.getsockname()[1], 80):
                    self.fail("accepted a partial bound port")
            handler.result()

    def test_incomplete_transfer_fails_the_batch(self):
        for transfer in (bench.download, bench.upload):
            client, peer = socket.socketpair()
            with self.subTest(direction=transfer.__name__), client, peer:
                client.settimeout(5)
                peer.shutdown(socket.SHUT_WR)
                with self.assertRaises(ConnectionError):
                    bench.transfer_all([client], 32, os.getpid(), transfer)

    def test_record_retries_without_changing_connection_count(self):
        outcomes = [nullcontext(), TimeoutError("first"), ConnectionError("second"), nullcontext()]
        with (
            patch.object(bench, "warm_up"), patch.object(bench.time, "sleep"),
            patch.object(bench, "connect", side_effect=outcomes),
            patch.object(bench, "memory", side_effect=[{"anonymous_mib": v} for v in (2, 4, 3)]),
        ):
            row = bench.measure_connections(0, 0, 0, 2, 0, attempts=3)
        self.assertEqual(row["kib_per_connection"], 1024)
        self.assertEqual(row["connection_retries"], 2)
        self.assertEqual(row["retry_details"], [
            {"connection": 2, "attempt": 1, "error": "TimeoutError('first')"},
            {"connection": 2, "attempt": 2, "error": "ConnectionError('second')"},
        ])

    def test_failed_setup_identifies_the_incomplete_connection(self):
        with (
            patch.object(bench, "warm_up"), patch.object(bench.time, "sleep"), patch.object(bench, "memory"),
            patch.object(bench, "connect", side_effect=[nullcontext(), TimeoutError(), TimeoutError()]),
        ):
            with self.assertRaisesRegex(ConnectionError, "connection 2/3 attempt 2: TimeoutError"):
                bench.measure_connections(0, 0, 0, 3, 0, attempts=2)


if __name__ == "__main__":
    unittest.main()
