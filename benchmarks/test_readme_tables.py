"""回放 README 所需的最小完整四方快照，并逐一使结果失效。"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from readme_tables import DEFAULT, PHASES, calculate, check_lines, table_row


class ReadmeTableTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.builds = {name: {"sha256": str(i) * 64}
                       for i, name in enumerate(["mihomo", "meow", "previous", "candidate"])}
        header = {"machine": "aarch64", "binaries": self.builds}
        memory = {name: {phase: {"rss_mib": value} for phase in PHASES if phase != "minimal"}
                  for value, name in enumerate(self.builds, 1)}
        self.write("memory.json", [header | {"failures": [], "scenarios": {"all": memory}}])
        for num, path in enumerate(["idle.jsonl", "idle-repeat.jsonl"]):
            data = [{"name": name, "round": i, "observations": [{"after": 8, "rss_mib": 5 + num}]}
                    for name in self.builds for i in range(1, 6)]
            self.write(path, [header, *data])
        self.rows = [
            {"prog": name, "role": role, "dir": direction, "proto": protocol, "round": i,
             "sha256": build["sha256"], "ok": "ok", "cpu": 1, "idle": 7, "peak": 9, "settled": 8,
             "gbit": i if name != "candidate" else i * 2, "settle_seconds": 3}
            for name, build in self.builds.items() for protocol in DEFAULT.split(",")
            for role in ("client", "server") for direction in ("upload", "download") for i in range(1, 4)
        ]
        self.write("transports.jsonl", self.rows)

    def write(self, name, rows):
        (self.root / name).write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_tables_and_shared_display_precision(self):
        docs, ratios = calculate(self.root)
        self.assertEqual(ratios, [2] * 48)
        for rows in docs.values():
            self.assertEqual(len(rows), 11)
            self.assertIn("| **5.5** | **5.5** | **5.5** |", rows[0])
            self.assertIn("| 2.00 | 2.00 | **4.00** |", rows[-1])
            check_lines("\n".join(rows), rows)
            for wrong in (rows + rows[:1], rows[1:], [rows[0].replace("5.5", "5.6"), *rows[1:]]):
                with self.assertRaises(ValueError):
                    check_lines("\n".join(wrong), rows)
        self.assertEqual(table_row("n", [1.11, 1.12, 2.7], min, 1), "| n | **1.1** | **1.1** | 2.7 |")

    def test_node_configuration_is_not_minimal(self):
        path = "idle-repeat.jsonl"
        header, *samples = map(json.loads, (self.root / path).read_text().splitlines())
        self.write(path, [header | {"scenario": "minimal"}, *samples])
        calculate(self.root)
        self.write(path, [header | {"scenario": "nodes"}, *samples])
        with self.assertRaisesRegex(ValueError, "minimal configuration"):
            calculate(self.root)

    def test_wrong_binary_or_missing_measurements(self):
        for row in self.rows:
            if row["prog"] == "candidate":
                row["sha256"] = "a" * 64
        self.write("transports.jsonl", self.rows)
        with self.assertRaisesRegex(ValueError, "same four"):
            calculate(self.root)
        path = self.root / "idle-repeat.jsonl"
        path.write_text("\n".join(path.read_text().splitlines()[:-1]))
        with self.assertRaisesRegex(ValueError, "5 starts"):
            calculate(self.root)
