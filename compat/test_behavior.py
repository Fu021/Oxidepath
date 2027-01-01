"""确认差分重跑保留原始观测，回放时检查 JSON 类型和每个分片的完整性。"""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import behavior
from behavior import differences, failure_log, merge_repeat
from observations import DEVIATIONS, candidate_baseline, same_value


class RepeatTests(unittest.TestCase):
    def test_timing_sensitive_script_runs_once_after_other_workers(self):
        script = "script:http3_probe_cases"
        phases = ["candidate", "reference-1", "reference-2"]
        calls = []

        def pool(session, selected, wanted, durations, jobs, directory):
            calls.append((selected, wanted, jobs))
            directory.mkdir()
            if script in wanted:
                (directory / f"candidate@{script}.log").write_text("first assertion")
            return {phase: {key: {"results": {}} for key in wanted} for phase in selected}

        with TemporaryDirectory() as temp, patch.object(behavior, "pool", pool):
            logs = Path(temp) / "first"
            results = behavior.first_pass(None, phases, {"regular", script}, {}, 4, logs)
            self.assertEqual((logs / f"candidate@{script}.log").read_text(), "first assertion")
        self.assertEqual(calls, [(phases, {"regular"}, 4), (["candidate"], {script}, 1)])
        self.assertEqual(set(results["candidate"]), {"regular", script})
        for phase in phases[1:]:
            self.assertEqual(set(results[phase]), {"regular"})

    def test_serial_comparisons_keep_both_reference_runs_and_their_logs(self):
        phases = ["candidate", "reference-1", "reference-2"]
        main = {"exercise_wireguard_confirmation", "exercise_wireguard_peer_reserved"}
        script = "script:http3_probe_cases"
        calls = []

        def pool(session, selected, wanted, durations, jobs, directory):
            calls.append((selected, wanted, jobs))
            directory.mkdir()
            observed = {}
            for phase in selected:
                keys = wanted if phase == "candidate" else wanted - {script}
                observed[phase] = {key: {"results": {key: phase}} for key in keys}
                for key in keys:
                    (directory / f"{phase}@{key}.log").write_text(phase)
            return observed

        with TemporaryDirectory() as temp, patch.object(behavior, "pool", pool):
            logs = Path(temp) / "first"
            results = behavior.first_pass(None, phases, main | {"regular", script}, {}, 4, logs)
            self.assertEqual(calls, [(phases, {"regular"}, 4), (phases, main | {script}, 1)])
            for phase in phases:
                expected = main | {"regular"}
                if phase == "candidate":
                    expected.add(script)
                self.assertEqual(set(results[phase]), expected)
                for key in expected:
                    self.assertEqual(results[phase][key]["results"], {key: phase})
                    self.assertEqual((logs / f"{phase}@{key}.log").read_text(), phase)

    def test_single_worker_and_single_group_need_no_extra_pool(self):
        script = "script:http3_probe_cases"
        for keys, jobs, expected in (({script}, 4, 1), ({script, "regular"}, 1, 1), ({"regular"}, 4, 4)):
            with self.subTest(keys=keys), patch.object(behavior, "pool") as pool:
                behavior.first_pass(None, ["candidate"], keys, {}, jobs, Path("first"))
                pool.assert_called_once_with(None, ["candidate"], keys, {}, expected, Path("first"))

    def test_boolean_is_not_a_number_even_in_nested_results(self):
        golden = {"state": [{"enabled": True}, {"enabled": False}]}
        first = {"results": {"state": [{"enabled": 1}, {"enabled": False}]}}
        retry = {"results": {"state": [{"enabled": True}, {"enabled": 0}]}}
        merge_repeat(first, retry, golden)
        self.assertEqual(differences(retry, golden), ["state"])
        self.assertIs(type(retry["first_differences"]["state"][0]["enabled"]), int)
        self.assertIs(type(retry["results"]["state"][1]["enabled"]), int)
        self.assertFalse(same_value(False, 0.0))
        self.assertTrue(same_value({"a": True, "b": [1]}, {"b": [1.0], "a": True}))

    def test_script_errors_keep_the_original_assertion_and_the_outer_traceback(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "script.log"
            path.write_text("assertion\n" + "x" * 40 + "\ntraceback", encoding="utf-8")
            self.assertEqual(failure_log(path, 60), path.read_text(encoding="utf-8"))
            self.assertEqual(failure_log(path, 20), "assertion\n\n... 40 characters omitted ...\n\ntraceback")

    def test_both_observations_survive_a_successful_repeat(self):
        golden = {"a": 1, "b": None}
        first = {"results": {"a": 2, "b": None}}
        retry = {"results": {"a": 1, "b": 3}}
        merge_repeat(first, retry, golden)
        self.assertEqual(retry["results"], golden)
        self.assertEqual(retry["first_differences"], {"a": 2})
        self.assertEqual(retry["retry_differences"], {"b": 3})
        self.assertEqual(first["results"], {"a": 2, "b": None})

    def test_missing_key_is_not_a_null_result(self):
        golden = {"a": True, "b": None}
        first = {"results": {"a": False}}
        retry = {"results": {"a": True, "b": 1}}
        merge_repeat(first, retry, golden)
        self.assertEqual(differences(retry, golden), ["b"])
        self.assertEqual(retry["results"]["b"], 1)

    def test_second_difference_is_not_hidden(self):
        golden = {"a": 1}
        first = {"results": {"a": 2}}
        retry = {"results": {"a": 3}}
        merge_repeat(first, retry, golden)
        self.assertEqual(differences(retry, golden), ["a"])
        self.assertEqual(retry["first_differences"], {"a": 2})
        self.assertEqual(retry["results"], {"a": 3})

    def test_interrupted_runs_have_no_observations(self):
        golden = {"a": 1}
        retry = {"results": {"a": 2}}
        merge_repeat({"error": "timeout"}, retry, golden)
        self.assertEqual(differences(retry, golden), ["a"])
        error = {"error": "timeout"}
        merge_repeat(retry, error, golden)
        self.assertEqual(differences(error, golden), ["timeout"])
        self.assertEqual(error["first_differences"], {"a": 2})


class RecordingTests(unittest.TestCase):
    def test_peers_are_prepared_before_network_isolation(self):
        for groups, complete, calls in [
            ({"exercise_tailscale_config"}, False, (0, 0, 0)),
            ({"script:easytier_dialer_cases"}, False, (1, 0, 0)),
            ({"exercise_tailscale_direct", "exercise_zerotier_transport"}, False, (0, 1, 1)),
            ({"exercise_easytier", "exercise_tailscale", "exercise_zerotier"}, False, (1, 1, 1)),
            (set(), True, (1, 1, 1)),
        ]:
            with self.subTest(groups=groups, complete=complete), \
                    patch("easytier_cases.peer_archive") as easytier, \
                    patch("tailscale_cases.packages") as tailscale, \
                    patch("zerotier_cases.node_package") as zerotier:
                behavior.prepare_peers(groups, complete=complete)
                self.assertEqual((easytier.call_count, tailscale.call_count, zerotier.call_count), calls)

    def replay(self, phases, *, require_reference=False):
        with TemporaryDirectory() as directory, patch.object(behavior, "ROOT", Path(directory)):
            (behavior.ROOT / "expected.json").write_text('{"a":true}', encoding="utf-8")
            path = behavior.ROOT / "recording.json"
            data = {"shard": "1/1", "keys": ["one"], "seconds": 1, "repeated": {}, "records": phases}
            path.write_text(json.dumps(data), encoding="utf-8")
            args = SimpleNamespace(recordings=[path], require_reference=require_reference,
                                   durations=behavior.ROOT / "durations.json")
            with redirect_stdout(io.StringIO()):
                behavior.compare(args)

    def test_recordings_need_candidate_and_optional_pair_of_references(self):
        entries = {"one": {"seconds": 1, "results": {"a": True}}}
        self.replay({"candidate": entries})
        self.replay({"candidate": entries, "reference-1": entries, "reference-2": entries}, require_reference=True)
        for phases in ({}, {"reference-1": entries, "reference-2": entries},
                       {"candidate": entries, "reference-2": entries}):
            with self.subTest(phases=phases), self.assertRaises(SystemExit):
                self.replay(phases)
        with self.assertRaises(SystemExit):
            self.replay({"candidate": entries}, require_reference=True)

    def test_deviations_are_limited_to_the_candidate_and_selected_cases(self):
        reference = {"one": {"seconds": 1, "results": {"a": True}}}
        candidate = {"one": {"seconds": 1, "results": {"a": False}}}
        with patch.dict(DEVIATIONS, {"a": False, "another-case": 1}):
            golden = {"a": True}
            self.assertEqual(candidate_baseline(golden), {"a": False})
            self.assertEqual(golden, {"a": True})
            phases = {"candidate": candidate, "reference-1": reference, "reference-2": reference}
            self.replay(phases, require_reference=True)
            for phase in phases:
                wrong = reference if phase == "candidate" else candidate
                with self.subTest(phase=phase), self.assertRaises(SystemExit):
                    self.replay(phases | {phase: wrong}, require_reference=True)

    def test_deviations_refer_to_distinct_pinned_observations(self):
        golden = json.loads((behavior.ROOT / "expected.json").read_text(encoding="utf-8"))
        for name, result in DEVIATIONS.items():
            with self.subTest(name=name):
                self.assertIn(name, golden)
                self.assertFalse(same_value(golden[name], result))

    def test_padded_legacy_ss_links_keep_all_fields_of_the_unpadded_node(self):
        golden = json.loads((behavior.ROOT / "expected.json").read_text(encoding="utf-8"))
        candidate = candidate_baseline(golden)
        [raw] = golden["leniency-share-76"]
        for key, name in (("leniency-share-01", "ss-legacy"), ("leniency-share-77", "ss-legacy-padded")):
            with self.subTest(key=key):
                self.assertEqual(golden[key], [raw | {"name": name}])
                self.assertTrue(same_value(candidate[key], [raw | {"name": name}]))

    def test_final_comparison_also_checks_types_and_unplanned_groups(self):
        with self.assertRaises(SystemExit):
            self.replay({"candidate": {"one": {"seconds": 1, "results": {"a": 1}}}})
        with self.assertRaises(SystemExit):
            self.replay({"candidate": {"one": {"seconds": 1, "results": {"a": True}},
                                       "extra": {"seconds": 1, "results": {}}}})


if __name__ == "__main__":
    unittest.main()
