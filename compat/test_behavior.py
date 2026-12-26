"""确认差分重跑保留原始观测和错误信息。"""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from behavior import differences, failure_log, merge_repeat


class RepeatTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
