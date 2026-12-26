"""首包基准要检查回显内容，且中转应当跨越两次收发。"""

from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import Mock

from bench_udp_startup import PROGRAMS, Relay, exchange, summarize, tunnel_options, udp_socket


class StartupTests(unittest.TestCase):
    def test_echo_order_and_payload(self):
        with udp_socket() as client, udp_socket() as origin:
            client.connect(origin.getsockname())
            sent, first, done = exchange(client, b"", origin, None, b"one")
            self.assertLessEqual(sent, first)
            self.assertLessEqual(first, done)
            with self.assertRaisesRegex(ValueError, "data at UDP origin"):
                exchange(client, b"extra", origin, None, b"two")

    def test_forwarding_both_ways_and_checking_address(self):
        with (
            udp_socket(timeout=3) as server, udp_socket() as bridge,
            udp_socket() as client, udp_socket() as origin, ThreadPoolExecutor(1) as worker,
        ):
            relay = Relay(bridge, server.getsockname())
            client.connect(bridge.getsockname())

            def forward(header):
                query, peer = server.recvfrom(1024)
                server.sendto(query[1:], origin.getsockname())
                data, _ = server.recvfrom(1024)
                server.sendto(header + data, peer)

            for payload in (b"first", b"second"):
                pending = worker.submit(forward, b"!")
                exchange(client, b"!", origin, relay, payload)
                pending.result()
                self.assertEqual(relay.peer, client.getsockname())
            pending = worker.submit(forward, b"?")
            with self.assertRaisesRegex(ValueError, "incorrect UDP echo"):
                exchange(client, b"!", origin, relay, b"data")
            pending.result()

    def test_incomplete_measurement_is_an_error(self):
        with udp_socket() as client, udp_socket() as origin:
            client.connect(origin.getsockname())
            with self.assertRaises(TimeoutError):
                exchange(client, b"", origin, None, b"data", timeout=0)


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.rows = []
        self.report = {
            "rounds": 3, "protocols": ["ss"], "pause_ms": [0], "binaries": dict.fromkeys(PROGRAMS),
            "runs": self.rows,
        }
        for name in PROGRAMS:
            for number in (1, 2, 3):
                row = dict(protocol="ss", pause_ms=0, program=name, round=number)
                if name == "meow" or (name, number) in (("baseline", 2), ("candidate", 3)):
                    row["error"] = "timeout"
                else:
                    echo = 100 * number + (7 if name == "candidate" else 0)
                    row.update(ready_ms=2, before_send_ms=1, first_send_ms=1, first_echo_ms=echo,
                               launch_to_echo_ms=echo + 3, second_echo_ms=1)
                self.rows.append(row)

    def test_shadowsocks_ciphers_match_both_ends(self):
        for name, method in (("ss-none", "none"), ("ss", "aes-128-gcm"), ("ss-stream", "aes-128-ctr"),
                             ("ss2022-aes-128", "2022-blake3-aes-128-gcm")):
            server, client = tunnel_options(name, (None, Mock(), Mock()))
            self.assertEqual(server["cipher"], method)
            self.assertEqual(client["cipher"], method)
            self.assertEqual(client["password"], server["password"])

    def test_wait_is_part_of_startup(self):
        report = self.report | {"pause_ms": [250], "runs": [row | {"pause_ms": 250} for row in self.rows]}
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            summarize(report)

    def test_only_pair_completed_rounds(self):
        text = summarize(self.report)
        self.assertIn("meow ok=0/3 —", text)
        self.assertIn("candidate ok=2/3", text)
        self.assertIn("paired=1/3 +0.00 / +0.00 / +0.00 / +7.00 / +7.00 / +0.00", text)
        self.rows[-3]["error"] = "timeout"
        self.assertIn("paired=0/3 —", summarize(self.report))

    def test_incomplete_or_duplicate_data(self):
        row = self.rows.pop()
        with self.assertRaisesRegex(ValueError, "missing"):
            summarize(self.report)
        self.rows.extend([row, row])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            summarize(self.report)

    def test_reject_inconsistent_durations(self):
        for key, value in [("first_send_ms", 101), ("launch_to_echo_ms", 100), ("second_echo_ms", float("nan"))]:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "inconsistent"):
                report = self.report | {"runs": [self.rows[0] | {key: value}, *self.rows[1:]]}
                summarize(report)


if __name__ == "__main__":
    unittest.main()
