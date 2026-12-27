"""启动内存诊断只统计主程序的可执行文件映射。"""

from pathlib import Path
import unittest
from unittest.mock import patch

from bench_idle_rss import configuration
from bench_memory import executable_pages, scenarios


class MappingTests(unittest.TestCase):
    binary = Path("/test directory/oxidepath")

    @patch("bench_memory.rule_files", return_value={})
    def test_same_configurations_as_memory_suite(self, _files):
        suite = scenarios(None)
        for scenario in ("minimal", "nodes"):
            self.assertEqual((configuration(scenario), {}), suite[scenario])
        group = configuration("nodes")
        self.assertEqual(len(group["proxies"]), 300)
        self.assertEqual(group["proxy-groups"][0]["proxies"], [n["name"] for n in group["proxies"]])

    def test_sums_only_executable_mappings_and_accounts_for_file_offset(self):
        lines = f"""00400000-00401000 r--p 00000000 00:05 10 {self.binary}
Rss: 4 kB
00401000-00601000 r-xp 00001000 00:05 10 {self.binary}
Rss: 2048 kB
FilePmdMapped: 2048 kB
00601000-00602000 r-xp 00201000 00:05 10 {self.binary}
Rss: 4 kB
00602000-00604000 r-xp 00000000 00:05 12 /other/oxidepath
Rss: 8 kB
00604000-00605000 rw-p 00000000 00:00 0
Rss: 4 kB
"""
        info = executable_pages(lines.splitlines(), self.binary)
        self.assertTrue(info["aligned_2m"])
        self.assertEqual(info["code_kib"]["Rss"], 2052)
        self.assertEqual(info["code_kib"]["FilePmdMapped"], 2048)

    def test_distinguishes_unaligned_and_absent(self):
        sample = [f"00010000-00011000 r-xp 00000000 00:01 1 {self.binary}"]
        self.assertFalse(executable_pages(sample, self.binary)["aligned_2m"])
        with self.assertRaisesRegex(ValueError, "no executable mapping"):
            executable_pages([], self.binary)


if __name__ == "__main__":
    unittest.main()
