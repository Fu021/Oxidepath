"""控制器大列表基准必须检查正文，不能只看 HTTP 状态或数组长度。"""
import hashlib
import json
import unittest

from bench_controller_lists import BUILTIN, NO_HITS, PATHS, configuration, member_index, summarize, validate


class ControllerListTest(unittest.TestCase):
    def test_individual_member_identity_and_type(self):
        entries = configuration("member", 6, 8000)["proxy-providers"]["Nodes"]["payload"]
        self.assertEqual([node["name"] for node in entries], [f"n{i}" for i in range(6)])
        self.assertEqual([member_index(6, i) for i in range(4)], [0, 3, 5, 0])
        valid = {"name": "n5", "type": "Hysteria2", "provider-name": "Nodes"}
        validate("member", 6, valid, 5)
        for change in ({"name": "n1"}, {"type": "AnyTLS"}, {"provider-name": "Other"}):
            with self.assertRaises(ValueError):
                validate("member", 6, valid | change, 5)
        with self.assertRaises(ValueError):
            validate("member", 5, valid, 5)

    def test_rules_have_the_expected_order_and_zero_counters(self):
        rules = [
            {"index": i, "type": "Domain" if i < 2 else "Match", "payload": f"d{i}.test" if i < 2 else "",
             "proxy": "DIRECT", "size": -1, "extra": NO_HITS.copy()}
            for i in range(3)
        ]
        validate("rules", 2, {"rules": rules})
        for wrong in (rules[1:], rules[::-1], rules * 2):
            with self.assertRaises(ValueError):
                validate("rules", 2, {"rules": wrong})
        rules[1]["extra"]["missCount"] = 1
        with self.assertRaises(ValueError):
            validate("rules", 2, {"rules": rules})

    def test_only_groups_have_ordered_members(self):
        config = configuration("proxies", 3, 9000)
        views = {p["name"]: p for p in config["proxies"]}
        views.update({n: {"name": n, "type": "special"} for n in BUILTIN})
        views.update({g["name"]: g | {"all": g["proxies"]} for g in config["proxy-groups"]})
        validate("proxies", 3, {"proxies": dict(reversed(views.items()))})
        views["Even"]["all"].reverse()
        with self.assertRaises(ValueError):
            validate("proxies", 3, {"proxies": views})

    def test_compatible_providers_must_be_complete(self):
        with self.assertRaises(ValueError):
            validate("providers", 1, {"providers": {}})
        members = {"default": ["DIRECT", "REJECT", "n0", "All", "Even"], "All": ["n0"], "Even": ["n0"]}
        providers = {key: {"proxies": [{"name": n} for n in names]} for key, names in members.items()}
        validate("providers", 1, {"providers": providers})
        providers["default"]["proxies"].pop()
        with self.assertRaises(ValueError):
            validate("providers", 1, {"providers": providers})


def sample_report():
    config = json.dumps(configuration("rules", 3, 8000), separators=(",", ":"))
    point = {"rss_mib": 30, "anonymous_mib": 10, "peak_rss_mib": 36}
    measurement = {
        "samples": 18, "cpu_seconds": 0.0, "median_ms": 1.5,
        "responses": [{"bytes": 32, "ms": 1}, {"bytes": 32, "ms": 2}],
        "idle": point, "load": point, "after": point,
    }
    names = ["mihomo", "meow", "candidate"]
    return {
        "workers": 2, "repetitions": 1, "rounds": 2,
        "binaries": {name: {"sha256": "1" * 64} for name in names},
        "scenarios": {"rules": {
            "items": 3, "path": "/rules", "port": 8000, "config_sha256": hashlib.sha256(config.encode()).hexdigest(),
            "rounds": [dict.fromkeys(names, measurement), dict.fromkeys(names[1:] + names[:1], measurement)],
        }},
    }


class SummaryTest(unittest.TestCase):
    def test_member_sequence_restarts_for_each_worker(self):
        report = sample_report()
        section = report["scenarios"].pop("rules")
        report["scenarios"]["member"] = section
        config = json.dumps(configuration("member", 3, 8000), separators=(",", ":"))
        section.update(path=PATHS["member"], config_sha256=hashlib.sha256(config.encode()).hexdigest())
        # 两个并发任务各查一次，都从第一个节点开始。
        rows = section["rounds"][0]["candidate"]["responses"]
        for row in rows:
            row["index"] = 0
        self.assertIn("member candidate 2", summarize(report))
        rows[1]["index"] = 1
        with self.assertRaisesRegex(ValueError, "member order"):
            summarize(report)

    def test_summary(self):
        self.assertIn("rules candidate 2 30.000 30.000 30.000 36.000 0.000 1.500", summarize(sample_report()))

    def test_bad_config_or_skipped_comparison(self):
        for change in ({"config_sha256": ""}, {"skipped": {"meow": "empty providers for groups and default"}}):
            report = sample_report()
            report["scenarios"]["rules"].update(change)
            with self.assertRaises(ValueError):
                summarize(report)

    def test_missing_measurements_and_inconsistent_medians(self):
        for changes in ({"median_ms": 0}, {"cpu_seconds": -1}, {"responses": []}, {"samples": 0}):
            report = sample_report()
            report["scenarios"]["rules"]["rounds"][0]["candidate"].update(changes)
            with self.assertRaises(ValueError):
                summarize(report)

    def test_order_rotation(self):
        report = sample_report()
        rows = report["scenarios"]["rules"]["rounds"]
        rows[1] = rows[0]
        with self.assertRaisesRegex(ValueError, "rotation"):
            summarize(report)


if __name__ == "__main__":
    unittest.main()
