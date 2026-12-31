"""核对 DNS 上游会话计数、进程归属和负载应答。"""

from threading import Event, Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import bench_tailnet_dns as bench


class TailnetDNSTests(unittest.TestCase):
    def test_only_own_established_connections_to_the_selected_resolvers(self):
        def row(inode, remote, state="01"):
            return f"0: 0100007F:3039 {remote} {state} rest of the kernel columns {inode}"

        rows = [
            row(10, "08080808:01BB"), row(11, "01010101:01BB"),
            row(12, "0000000000000000FFFF000001010101:01BB"),
            row(13, "01010101:0035"), row(14, "08080808:01BB", "06"),
            row(15, "08080808:01BB"), row(16, "02020202:01BB"),
        ]
        self.assertEqual(bench.sessions(rows, {"10", "11", "12", "13", "14", "16"}), {"h1": 1, "h2": 2})

    def test_every_name_must_reach_the_expected_provider(self):
        server = SimpleNamespace(sessions={
            "one.public.test.": ("dns.google", 101),
            "two.public.test.": ("dns.google", 102),
            "one.h2.test.": ("cloudflare-dns.com", "123"),
            "two.h2.test.": ("cloudflare-dns.com", "123"),
        })
        names = [name[:-1] for name in server.sessions]
        self.assertEqual(bench.counts([server], names), {"h1": 2, "h2": 1})
        with self.assertRaises(KeyError):
            bench.counts([server], names + ["missing.h2.test"])
        server.sessions["one.h2.test."] = ("dns.google", "102")
        with self.assertRaises(ValueError):
            bench.counts([server], names)
        server.sessions["one.h2.test."] = ("cloudflare-dns.com", None)
        with self.assertRaises(ValueError):
            bench.counts([server], names)

    def test_rejects_wrong_or_missing_answers(self):
        reply = {"rcode": 0, "aa": True, "ra": True, "answers": [["a.h2.test.", 1, 1, 60, "192.0.2.45"]]}
        with patch.object(bench, "dns_query", side_effect=[reply, reply, {"timeout": True}]):
            bench.query(1, "a.h2.test")
            with self.assertRaises(ValueError):
                bench.query(1, "b.h2.test")
            with self.assertRaises(ValueError):
                bench.query(1, "a.h2.test")

    def test_busy_burst_counts_all_parallel_sessions_and_restores_the_server(self):
        accepted, returned = Event(), Event()
        server = SimpleNamespace(server_address=("8.8.8.8", 443), sessions={}, get_request=accepted.set)
        lab = SimpleNamespace(endpoints=[server], dns=1)
        threads = []

        def answer(_, name):
            _, group, slot = name.split(".")[0].split("-")
            if group == "1":
                if slot == "0":
                    threads.append(Thread(target=server.get_request, daemon=True))
                    threads[0].start()
                self.assertTrue(returned.wait(5))
            server.sessions[name + "."] = slot
            server.before_reply(name + ".")
            if group == "0":
                returned.set()

        with patch.object(bench, "query", side_effect=answer):
            result = bench.busy_burst(lab, size=3)
        threads[0].join(timeout=1)
        self.assertTrue(accepted.is_set())
        self.assertEqual(result["concurrent_waiters"], 3)
        self.assertEqual(result["reused"], 3)
        self.assertEqual(result["delivered"], 6)
        self.assertIsNotNone(result["elapsed_ms"])
        for key in ("finish_first_ms", "arrive_second_ms", "finish_second_ms"):
            self.assertEqual(len(result[key]), 3)
            self.assertEqual(result[key], sorted(result[key]))
        self.assertFalse(hasattr(server, "before_reply"))
        self.assertEqual(server.get_request, accepted.set)

    def test_delayed_handshake_records_timeout_separately_from_answer_failures(self):
        answers = [{"rcode": 0, "aa": True, "ra": True, "answers": [[name + ".", 1, 1, 60, "192.0.2.45"]]}
                   for name in bench.BUSY_NAMES]
        probe = SimpleNamespace(delivered=[True, False], reused=False, answers=answers, elapsed_ms=None)
        with patch.object(bench, "available_session", return_value=probe):
            result = bench.busy_session(None)
            self.assertIsNone(result["elapsed_ms"])
            self.assertEqual(result["delivered"], [True, False])
            self.assertFalse(result["reused"])
            answers.reverse()
            with self.assertRaises(ValueError):
                bench.busy_session(None)
