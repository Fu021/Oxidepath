"""回放 README 所需的最小完整四方快照，并逐一使结果失效。"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from readme_tables import (
    DEFAULT, PHASES, calculate, check_lines, check_transport_table, table_row, transport_table,
)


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

    def test_full_rotations_include_the_first_measurement(self):
        header = {"machine": "aarch64", "binaries": self.builds, "geosite_sha256": "a"*64, "failures": []}
        order = list(self.builds)

        def samples(offset, value):
            phases = ["idle", "connected", "download_peak", "downloaded", "disconnected", "reloaded-1", "reloaded-10"]
            return {name: {phase: {"rss_mib": value} for phase in phases}
                    for name in order[offset:] + order[:offset]}

        self.write("memory.json", [header | {"scenarios": {"all": samples(0, 13)}}])
        rounds = [samples(i, v) for i, v in enumerate((10, 15, 17, 11))]
        full = {"connections": 1000, "download_bytes": 2_000_000, "rounds": rounds}
        self.write("memory-full.json", [header | {"full": full}])
        docs, _ = calculate(self.root)
        for row in docs["README.md"][1:5]:
            self.assertIn("| **13.0** | **13.0** | **13.0** |", row)
        for bad in ({"connections": 999}, {"download_bytes": 10}, {"rounds": rounds[1:]}, {"rounds": rounds[::-1]}):
            self.write("memory-full.json", [header | {"full": full | bad}])
            with self.assertRaises(ValueError):
                calculate(self.root)
        for bad in ({"machine": "x86_64"}, {"geosite_sha256": "b"*64}, {"failures": ["lost"]}, {"binaries": {}}):
            self.write("memory-full.json", [header | {"full": full} | bad])
            with self.assertRaises(ValueError):
                calculate(self.root)
        del rounds[-1]["candidate"]["reloaded-10"]
        self.write("memory-full.json", [header | {"full": full}])
        with self.assertRaisesRegex(ValueError, "missing full memory phase"):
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

    def test_transport_table_role_order_peak_and_version(self):
        peaks = {("client", "download"): [10, 11, 12], ("client", "upload"): [8, 14, 15],
                 ("server", "download"): [8, 25, 40], ("server", "upload"): [8, 55, 60]}
        for row in self.rows:
            if row["prog"] == "candidate" and row["proto"] == "vless-vision":
                row["peak"] = peaks[row["role"], row["dir"]][row["round"] - 1]
                row["gbit"] = row["peak"] / 10
        self.write("transports.jsonl", self.rows)
        table = transport_table(self.root)
        self.assertEqual(len(table), 14)
        self.assertEqual(table[2], "| VLESS Vision | 2.00 / 2.00 / 2.00 / 1.10 | 2.00 / 2.00 / 2.00 / 1.40 "
                         "| 2.00 / 2.00 / 2.00 / 2.50 | 2.00 / 2.00 / 2.00 / 5.50 | 9 / 9 / 9 / 13 |")
        section = "##### alpha.11\n\n说明\n\n" + "\n".join(table) + "\n"
        doc = section.replace("alpha.11", "alpha.10") + "\n" + section
        check_transport_table(doc, "alpha.11", table)
        for bad in (doc.replace("5.50", "5.49"), doc + table[-1], doc + section, doc.replace("alpha.11", "other")):
            with self.assertRaises(ValueError):
                check_transport_table(bad, "alpha.11", table)

    def test_transport_table_requires_samples_or_recorded_failures(self):
        def skipped(row):
            return row["prog"] == "meow" and row["proto"] == "vmess" and row["role"] == "server"

        kept = [row for row in self.rows if not skipped(row)]
        self.write("transports.jsonl", kept)
        with self.assertRaisesRegex(SystemExit, "meow vmess server"):
            transport_table(self.root)
        errors = [{"prog": "meow", "role": "server", "proto": "vmess", "error": "did not start",
                   "round": i, "sha256": self.builds["meow"]["sha256"]} for i in range(1, 4)]
        self.write("transports.jsonl", kept + errors)
        vmess = next(line for line in transport_table(self.root) if line.startswith("| VMess |"))
        self.assertEqual(vmess.count(" / — / "), 2)
        self.assertTrue(vmess.endswith("| 9 / 9 / 9 / 9 |"))
        for invalid in (errors[:2], [*errors, errors[-1]], [*errors, next(filter(skipped, self.rows))]):
            self.write("transports.jsonl", kept + invalid)
            with self.assertRaisesRegex(ValueError, "inconsistent meow failures"):
                transport_table(self.root)
