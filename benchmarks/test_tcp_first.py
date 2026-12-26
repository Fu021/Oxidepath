"""检查启动时间分解、丢失的轮次与跨版本配对。"""

from contextlib import contextmanager
from copy import deepcopy
import unittest
from unittest.mock import Mock, patch

from bench_tcp_first import PROGRAMS, echoes, group_runs, options, summarize


def report():
    samples = []
    point = {"rss_mib": 17, "peak_rss_mib": 19, "anonymous_mib": 3,
             "cpu_ms": 60, "executable": {"code_kib": {"Rss": 13000}}}
    for number in (1, 2, 3):
        for name in PROGRAMS:
            row = {"round": number, "protocol": "vless", "pause_ms": 250, "program": name}
            if (number, name) in ((1, "baseline"), (3, "candidate")):
                row.update(error="no echo")
            else:
                elapsed = number + (50 if name == "baseline" else 0)
                row.update(ready_ms=8, before_connect_ms=251, setup_ms=0.1,
                           first_echo_ms=elapsed, launch_to_echo_ms=259 + elapsed, second_echo_ms=0.4,
                           connect={"tcp_connect_ms": 0.01, "socks_method_ms": 0.02,
                                    "socks_request_ms": 0.03, "proxy_setup_ms": 0.08},
                           idle=deepcopy(point), after=deepcopy(point))
            samples.append(row)
    return {"binaries": {name: {"sha256": "0" * 64} for name in PROGRAMS},
            "protocols": ["vless"], "pause_ms": [250], "rounds": 3, "runs": samples}


class FirstConnectionTests(unittest.TestCase):
    def test_vless_plain_uses_a_plain_listener_and_the_same_account(self):
        credentials = None, Mock(), Mock()
        server, client = options("vless-plain", credentials)
        self.assertTrue(server["allow-insecure"])
        self.assertNotIn("certificate", server)
        self.assertNotIn("tls", client)
        self.assertEqual(server["users"][0]["uuid"], client["uuid"])
        server, client = options("vless", credentials)
        self.assertNotIn("allow-insecure", server)
        self.assertTrue(client["tls"])

    def test_only_same_round_successes_form_pairs(self):
        self.assertIn("vless 250 candidate-baseline 1/3 +0.00 +0.00 -50.00", summarize(report()))

    def test_each_program_must_have_unique_complete_rounds(self):
        sample = report()
        with self.assertRaisesRegex(ValueError, "incomplete"):
            group_runs(sample | {"runs": sample["runs"][:-1]})
        with self.assertRaisesRegex(ValueError, "duplicate"):
            group_runs(sample | {"runs": sample["runs"] + sample["runs"][:1]})

    def test_consistency_checks(self):
        for change in ({"idle": {"cpu_ms": -1}}, {"launch_to_echo_ms": 258},
                       {"second_echo_ms": float("nan")}, {"error": "failed"}, {"setup_ms": 5}):
            sample = report()
            sample["runs"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                group_runs(sample)

    def test_nested_timings_are_bounded_by_their_measurement(self):
        for key in ("tcp_connect_ms", "socks_request_ms", "socks_method_ms", "proxy_setup_ms"):
            sample = report()
            sample["runs"][0]["connect"][key] = 0.22
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "SOCKS"):
                group_runs(sample)

    def test_immediate_request_has_no_idle_sampling(self):
        sample = report()
        sample["pause_ms"] = [0]
        for row in sample["runs"]:
            row["pause_ms"] = 0
        with self.assertRaisesRegex(ValueError, "unexpected idle"):
            group_runs(sample)
        for row in sample["runs"]:
            row.pop("idle", None)
        self.assertIn("vless 0 candidate-baseline 1/3", summarize(sample))

    def test_echoes_verify_each_payload(self):
        for first, second in [(b"a", b"b"), (b"b", b"a"), (b"a", b"a")]:
            client, stream = Mock(), Mock()
            stream.read.side_effect = [first * 80, second * 80]

            @contextmanager
            def connect(*args, **kwargs):
                yield client, stream

            with self.subTest(first=first, second=second), patch("bench_tcp_first.tcp_client", connect):
                if (first, second) == (b"a", b"b"):
                    started, ready, received, done, _ = echoes(1, 2)
                    self.assertTrue(started <= ready <= received <= done)
                    self.assertEqual(client.sendall.call_count, 2)
                else:
                    with self.assertRaisesRegex(ValueError, "TCP echo"):
                        echoes(1, 2)


if __name__ == "__main__":
    unittest.main()
