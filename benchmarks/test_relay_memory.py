"""检查发布对照的程序身份、工作量和统计口径。"""
from copy import deepcopy
import unittest

from summarize_relay_memory import summarize


def point(total):
    return {"rss_mib": total, "anonymous_mib": total - 1, "fds": 11}


def builds(previous):
    names = ["mihomo", "meow", previous, "candidate"]
    return {name: {"sha256": str(i) * 64} for i, name in enumerate(names)}


def http_report():
    programs = builds("baseline")
    report = {"machine": "aarch64", "binaries": programs, "count": 500, "bytes": 65536,
              "hold_seconds": 2, "cooldown_seconds": 10, "scenario": "keep-alive", "rounds": []}
    order = list(programs)
    for peak in (29, 24, 31):
        row = {"idle": point(10), "ready": point(15), "peak": point(peak), "samples": 10,
               "sending": point(20) | {"origin_pending": 500}, "held": point(18),
               "after": point(12), "requests": 1500}
        batch = {name: deepcopy(row) for name in order}
        batch["meow"] = {"unsupported": "Connection: close after GET", "requests": 500}
        report["rounds"].append(batch)
        order = order[1:] + order[:1]
    return report


def udp_report():
    programs = builds("alpha10")
    row = {"idle": point(10), "sessions": 500, "payload_bytes": 1200, "associated": point(16),
           "active": [point(i) for i in range(30, 14, -1)], "held": point(15),
           "closed-10": point(15) | {"elapsed_seconds": 10}, "closed-70": point(11) | {"elapsed_seconds": 70},
           "hop_sessions": {"first": 500, "last": 500}}
    return {"machine": "aarch64", "binaries": programs, "udp_ss_via": "ss", "failures": [], "retried": [],
            "udp": {name: deepcopy(row) for name in programs}}


class RelayMemoryTests(unittest.TestCase):
    def test_xudp_is_checked_as_one_relay(self):
        for protocol in ("vmess", "vless"):
            report = udp_report()
            del report["udp_ss_via"]
            key = f"udp_{protocol}_via"
            report[key] = "direct"
            with self.assertRaises(ValueError):
                summarize([("udp", report)])
            for row in report["udp"].values():
                del row["hop_sessions"]["first"]
            summarize([("udp", report)])
            with self.assertRaises(ValueError):
                summarize([("udp", report | {key: "ss"})])

    def test_aggregate_with_different_previous_build_labels(self):
        udp = udp_report()
        udp["retried"].append({"binary": "mihomo"})
        text = summarize([("keep", http_report()), ("udp", udp)])
        self.assertIn("meow skipped", text)
        self.assertIn("peak=29.0/28.0/11", text)
        self.assertIn("peak=30.0/29.0/11", text)
        self.assertIn("retries 1", text)
        del udp["binaries"]["alpha10"], udp["udp"]["alpha10"]
        self.assertNotIn("alpha10", summarize([("udp", udp)]))

    def test_rejects_inconsistent_binaries(self):
        for key in ("alpha10", "candidate", "meow"):
            udp = udp_report()
            udp["binaries"][key]["sha256"] = "e" * 64
            with self.assertRaises(ValueError):
                summarize([("http", http_report()), ("udp", udp)])

    def test_http_requires_matching_loads_and_all_rounds(self):
        for change in ({"samples": 0}, {"requests": 1499}, {"sending": {"origin_pending": 499}},
                       {"peak": point(19)}, {"after": point(float("nan"))}, {"unsupported": ""}):
            report = http_report()
            report["rounds"][0]["candidate"].update(change)
            with self.assertRaises(ValueError):
                summarize([("http", report)])
        for change in ({"ready_hold_seconds": 6}, {"scenario": "single-post"}, {"count": 501}):
            with self.assertRaises(ValueError):
                summarize([("http", http_report() | change)])
        report = http_report()
        report["rounds"].reverse()
        with self.assertRaises(ValueError):
            summarize([("http", report)])

    def test_udp_requires_hops_samples_and_timings(self):
        for change in ({"active": []}, {"sessions": 1}, {"hop_sessions": {"last": 500}},
                       {"held": point(-1)}, {"closed-70": point(12) | {"elapsed_seconds": 10}}):
            report = udp_report()
            report["udp"]["candidate"].update(change)
            with self.assertRaises(ValueError):
                summarize([("udp", report)])
        report = udp_report()
        del report["udp"]["candidate"]
        with self.assertRaises(ValueError):
            summarize([("udp", report)])
