"""同名并发负载要校验每个请求的编号，每批只计一次完成时间。"""

import struct
import unittest
from unittest.mock import Mock

from bench import summarize
from bench_dns import ANSWER, QUESTION_TYPE, check_reply, dns_burst, wire_name


NAME = "one.benchmark.test."
QUESTION = wire_name(NAME) + QUESTION_TYPE


def reply(identifier, question=QUESTION, address=ANSWER):
    header = struct.pack("!6H", identifier, 0x8180, 1, 1, 0, 0)
    data = b"\xc0\x0c" + QUESTION_TYPE + struct.pack("!IH", 123, len(address)) + address
    return header + question + data


class DnsBurstTests(unittest.TestCase):
    def test_all_ports_send_before_the_first_receive_and_ids_wrap(self):
        sequence = []
        clients = [Mock() for _ in range(3)]

        def receive(identifier):
            self.assertEqual(len(sequence), len(clients))
            return reply(identifier)

        for client, identifier in zip(clients, (65535, 0, 1)):
            client.send.side_effect = sequence.append
            client.recv.side_effect = lambda size, number=identifier: receive(number)
        self.assertGreaterEqual(dns_burst(clients, NAME, 65535), 0)
        self.assertEqual([int.from_bytes(packet[:2], "big") for packet in sequence], [65535, 0, 1])
        self.assertEqual([packet[12:] for packet in sequence], [QUESTION] * 3)

    def test_mismatched_response_invalidates_the_burst(self):
        for packet in (reply(3), reply(4, wire_name("two.benchmark.test.") + QUESTION_TYPE),
                       reply(4, address=b"\x01\x02\x03\x04"), reply(4)[:-1]):
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                check_reply(packet, NAME, QUESTION, 4, False)

    def test_timeout_cannot_be_counted_as_a_reply(self):
        client = Mock()
        client.recv.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            dns_burst([client], NAME, 0)

    def test_summary_distinguishes_batch_latency_from_query_latency(self):
        load = {"errors": 0, "timeouts": 0, "upstream_queries": 36, "bursts": 9,
                "burst_ms": {"p50": 1.0, "p95": 1.5, "p99": 2.0}}
        run = {"workload": "dns-burst", "binary": "direct", "scenario": "dns-burst",
               "host_cpu_busy_fraction": 0.2, "load": load}
        summary = summarize([run])["dns-burst/direct"]
        self.assertEqual(summary["upstream_per_burst"]["median"], 4)
        self.assertEqual(summary["burst_p99_ms"]["median"], 2)
        self.assertNotIn("rtt_p99_ms", summary)


if __name__ == "__main__":
    unittest.main()
