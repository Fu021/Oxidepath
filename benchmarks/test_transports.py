"""核对吞吐统计只配对相同的成功轮次，且不同方向权重相同。"""

from contextlib import redirect_stderr, redirect_stdout
import argparse
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from bench_transports import BLOCK, DEFAULT, Usage, cases, measure, receive, schedule, send, summarize
from bench_transport_syscalls import UDP_CALLS, counts, main as trace_main, point, udp_echo
import quic_delay


class DelayTests(unittest.TestCase):
    def test_udp_counters_follow_named_ipv4_fields(self):
        lines = ("UdpLite: NoPorts\nUdpLite: 30\n"
                 "Udp: InErrors Other InDatagrams NoPorts RcvbufErrors SndbufErrors OutDatagrams\n"
                 "Udp: 3 80 21 1 2 0 37\n")
        with patch.object(Path, "read_text", return_value=lines):
            self.assertEqual(quic_delay.udp_counters(), dict(zip(quic_delay.UDP_FIELDS, (21, 37, 1, 3, 2, 0))))
        for bad in ("", lines + lines, lines.replace("Other", "NoPorts"), lines.replace(" 80", ""),
                    lines.replace("InErrors", "OtherField")):
            with self.subTest(bad=bad), patch.object(Path, "read_text", return_value=bad), self.assertRaises(ValueError):
                quic_delay.udp_counters()

    def test_udp_counter_reset_is_not_a_sample(self):
        counts = dict.fromkeys(quic_delay.UDP_FIELDS, 3)
        with self.assertRaises(ValueError):
            quic_delay.udp_delta(counts, counts | {"NoPorts": 1})

    def test_shadowquic_defaults_and_explicit_controllers(self):
        pairs = cases.transfer_protocols("", "", fallback_port=3456)
        self.assertNotIn("shadowquic", DEFAULT.split(","))
        self.assertLessEqual(quic_delay.PROTOCOLS, pairs.keys())
        for controller in ("", "bbr", "cubic", "new_reno"):
            name = f"shadowquic-{controller}" if controller else "shadowquic"
            self.assertIn(name, quic_delay.PROTOCOLS)
            listener, node = pairs[name]
            self.assertEqual(listener["jls-upstream"], {"addr": "127.0.0.1:3456", "sni": node["sni"]})
            self.assertEqual(listener["users"], [{key: node[key] for key in ("username", "password")}])
            for config in (listener, node):
                self.assertEqual(config["type"], "shadowquic")
                self.assertEqual(config.get("congestion-controller"), controller or None)

    def test_multiple_payload_sizes(self):
        sock = Mock()
        send(sock, total=2 * len(BLOCK))
        self.assertEqual(sock.sendall.call_count, 2)
        sock.recv_into.side_effect = (7, 3, 4, 0, 11)
        self.assertEqual(receive(sock, total=10), "ok")
        self.assertEqual(receive(sock, total=10), "closed at 4")
        self.assertIn("expected 10", receive(sock, total=10))

    def test_only_count_measured_queue_traffic(self):
        binary = Path(sys.executable).resolve()
        with subprocess.Popen([binary, "-B", "-c", "input()"], stdin=subprocess.PIPE, text=True) as child:
            try:
                output = io.StringIO()
                link = quic_delay.Delay(50, 50.1)
                udp = dict.fromkeys(quic_delay.UDP_FIELDS, 10)
                after = udp | {"InDatagrams": 45, "OutDatagrams": 52, "RcvbufErrors": 12, "InErrors": 12}
                with (
                    patch("quic_delay.counters", side_effect=[(16, 2), (86, 3)]),
                    patch("quic_delay.udp_counters", side_effect=[udp, after]),
                    redirect_stdout(output),
                ):
                    measured = measure(lambda *_: "ok", binary, {}, 0, link=link)
                    self.assertEqual(measured(0, 0, "upload"), "ok")
                row = json.loads(output.getvalue())
                self.assertEqual((row["packets"], row["drops"]), (70, 1))
                self.assertEqual(row["udp_counts"], dict(zip(quic_delay.UDP_FIELDS, (35, 42, 0, 2, 2, 0))))
                self.assertEqual(set(row["rss_kib"]), {"idle", "peak"})
                self.assertEqual(set(row["executable"]), {"idle"})
            finally:
                child.communicate("\n", timeout=5)


class CallTests(unittest.TestCase):
    def test_udp_counts_and_session(self):
        summary = """
 50.00    0.000016           2         8           getsockname
 25.00    0.000008           2         4         1 recvfrom
 25.00    0.000008           2         4           read
"""
        self.assertEqual(counts(summary, UDP_CALLS), {
            "getsockname": {"calls": 8, "errors": 0},
            "recvfrom": {"calls": 4, "errors": 1},
        })
        with patch("bench_transport_syscalls.udp_pass", side_effect=[[1], [1], [2]]) as send_one:
            with self.assertRaisesRegex(RuntimeError, "source changed"):
                udp_echo(None, None, 4)
            self.assertEqual([call.args[-1] for call in send_one.call_args_list], [0, 1, 2])

    def test_invalid_udp_options_do_not_start_process(self):
        for args in (["--udp-passes", "0"], ["--udp-passes", "8", "--udp-passes", "8"],
                     ["--udp-passes", "4", "--mib", "1"],
                     ["--udp-passes", "4", "--point", "vmess:client:download"]):
            with self.subTest(args=args), patch.object(sys, "argv", ["calls", *args, f"x={sys.executable}"]):
                with redirect_stderr(io.StringIO()) as errors, patch("shutil.which", return_value="strace"):
                    with self.assertRaises(SystemExit) as caught:
                        trace_main()
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("UDP" if len(args) == 2 or args[2] == "--udp-passes" else "incompatible",
                              errors.getvalue())

    def test_skip_headers_and_totals_and_keep_errors(self):
        self.assertEqual(counts("""
% time     seconds  usecs/call     calls    errors syscall
 56.42    0.000101           2        49           sendto
 43.58    0.000078           2        36         2 recvfrom
100.00    0.000179           2        85         2 total
"""), {"sendto": {"calls": 49, "errors": 0}, "recvfrom": {"calls": 36, "errors": 2}})

    def test_invalid_point_must_not_skip_a_transfer(self):
        self.assertEqual(point("vmess:client:download"), ("vmess", "client", "download"))
        for key in ("vmess:server", "unknown:server:upload", "vmess:both:download", "tuic:client:echo"):
            with self.subTest(key=key), self.assertRaises(argparse.ArgumentTypeError):
                point(key)


class SummaryTests(unittest.TestCase):
    def test_peak_keeps_components_of_one_sample(self):
        peak = {"VmRSS": 15360, "RssAnon": 5120, "RssFile": 10240}
        later = {"VmRSS": 12288, "RssAnon": 9216, "RssFile": 3072}
        samples = iter([later, peak])
        observed = threading.Event()

        def memory():
            point = next(samples, None)
            if point is None:
                observed.set()
                return later
            return point

        with patch("bench_transports.Usage") as usage, redirect_stdout(io.StringIO()) as output:
            usage.return_value.memory.side_effect = memory
            usage.return_value.executable.return_value = {}
            usage.return_value.cpu.return_value = 0
            run = measure(lambda *_: "ok" if observed.wait(3) else "timeout", Path("unused"), {}, 0)
            self.assertEqual(run(0, 0, "upload"), "ok")
            row = json.loads(output.getvalue())
            self.assertEqual(row["rss_kib"]["peak"], peak)
            self.assertEqual(row["peak"], 15)
            usage.return_value.executable.assert_called_once()

    def test_rss_matches_the_measured_child(self):
        program = Path(sys.executable).resolve()
        with subprocess.Popen(
            [program, "-B", "-c", "print('ready', flush=True); input()"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), "ready")
                usage = Usage(program)
                self.assertEqual(usage.process.name, str(child.pid))
                output = io.StringIO()
                with redirect_stdout(output):
                    measured = measure(lambda *_: "ok", program, {"proto": "test"}, 0.01)
                    self.assertEqual(measured(0, 0, "upload"), "ok")
                row = json.loads(output.getvalue())
                self.assertGreater(row["settled"], 0)
                self.assertGreaterEqual(row["peak"], row["idle"])
                self.assertGreater(row["started_at"], 0)
                self.assertEqual(set(row["rss_kib"]), {"idle", "peak", "settled"})
                for key, sample in row["rss_kib"].items():
                    self.assertEqual(row[key], round(sample["VmRSS"] / 1024, 1))
                    self.assertGreater(sample["RssFile"], 0)
                    self.assertGreater(sample["RssAnon"], 0)
                self.assertEqual(set(row["executable"]), {"idle", "settled"})
                for sample in row["executable"].values():
                    self.assertGreater(sample["code_kib"]["Rss"], 0)
                    self.assertIsInstance(sample["aligned_2m"], bool)
                self.assertNotIn(str(program), output.getvalue())
            finally:
                child.communicate("\n", timeout=5)

    def summarize(self, rows, baseline="reference", **checks):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "samples.jsonl"
            path.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                summarize([path], baseline, **checks)
            return output.getvalue()

    def row(self, name, iteration, speed, direction="upload", **fields):
        return {
            "prog": name, "proto": "vmess", "role": "client", "dir": direction,
            "round": iteration, "gbit": speed, "peak": 8, "cpu": 1, "ok": "ok",
            **fields,
        }

    def test_pair_by_round_numbers(self):
        rows = [
            self.row(name, r, r * scale)
            for name, rounds, scale in (
                ("reference", (1, 2), 1), ("candidate", (2, 1), 2),
                ("partial", (1,), 1), ("shifted", (2, 3), 1),
            )
            for r in rounds
        ]
        rows.append(self.row("candidate", 3, 0, ok="closed"))
        text = self.summarize(rows)
        self.assertIn("candidate/reference pairs=1/1 speed=200.00% peak=100.00% speed>=90%=1", text)
        self.assertIn("partial/reference pairs=0/1", text)
        self.assertIn("shifted/reference pairs=0/1", text)

    def test_do_not_combine_different_binaries_under_one_name(self):
        row = self.row("reference", 1, 1, sha256="a" * 64)
        second = self.row("reference", 2, 1)
        self.assertIn("reference", self.summarize([row, second | {"sha256": "a" * 64}]))
        for different in (second, second | {"sha256": "b" * 64}, second | {"sha256": "not-a-hash"},
                          {"prog": "reference", "sha256": "b" * 64, "error": "unsupported"}):
            with self.subTest(different=different), self.assertRaisesRegex(SystemExit, "sha256"):
                self.summarize([row, different])

    def test_require_isolated_and_verified_udp_delay(self):
        row = self.row("reference", 1, 0.4, proto="hysteria2", udp_rtt_ms=50, measured_rtt_ms=50.2,
                       mib=64, packets=60000, drops=0)
        self.assertIn("payload=64MiB udp_rtt_ms=50", self.summarize([row]))
        for change in ({"drops": 1}, {"drops": False}, {"packets": 0}, {"measured_rtt_ms": 0}, {"measured_rtt_ms": float("nan")},
                       {"proto": "vmess"}, {"udp_rtt_ms": None}, {"mib": -1}):
            with self.subTest(change=change), self.assertRaises(SystemExit):
                self.summarize([row | change])

    def test_optional_udp_counters_are_reported_separately_from_queue_drops(self):
        row = self.row("reference", 1, 0.4, proto="hysteria2")
        counts = dict(zip(quic_delay.UDP_FIELDS, (96, 100, 1, 3, 3, 0)))
        with self.assertRaisesRegex(SystemExit, "missing configured UDP RTT"):
            self.summarize([row | {"udp_counts": counts}])
        row.update(udp_rtt_ms=5, measured_rtt_ms=5.1, mib=64, packets=60000, drops=0)
        new = row | {"udp_counts": counts, "round": 2}
        report = self.summarize([row, new, new | {"round": 3}])
        self.assertIn("UDP totals (2/3) InDatagrams=192 OutDatagrams=200 NoPorts=2 InErrors=6 RcvbufErrors=6", report)
        for bad in (None, {}, counts | {"InDatagrams": 0}, counts | {"NoPorts": -1},
                    counts | {"InErrors": True}, counts | {"Extra": 0}):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                self.summarize([row | {"udp_counts": bad}])

    def test_do_not_combine_different_workloads(self):
        plain = self.row("reference", 1, 1, proto="tuic")
        shaped = dict(udp_rtt_ms=0, measured_rtt_ms=0.1, packets=100, drops=0)
        for change in ({"mib": 64}, shaped, shaped | {"udp_rtt_ms": 25, "measured_rtt_ms": 25.2}):
            with self.subTest(change=change), self.assertRaisesRegex(SystemExit, "cannot mix"):
                self.summarize([plain, plain | change | {"round": 2}])

    def test_equal_weight_for_directions(self):
        rows = [self.row(name, r, speed) for r in (1, 2, 3) for name, speed in (("reference", 1), ("candidate", 2))]
        # 旧数据没有轮次号，仍可以比较样本数相同的记录。
        for name, speed in (("reference", 4), ("candidate", 2)):
            row = self.row(name, 1, speed, direction="download")
            del row["round"]
            rows.append(row)
        self.assertIn("candidate/reference pairs=2/2 speed=100.00% peak=100.00% speed>=90%=1", self.summarize(rows))

    def test_missing_baseline(self):
        with self.assertRaisesRegex(SystemExit, "no measurements"):
            self.summarize([self.row("candidate", 1, 1)])

    def full_round(self):
        return [
            self.row(name, 3, 4, direction, role=role, idle=1, cpu=cpu, settled=rss, settle_seconds=3)
            for name, cpu, rss in (("reference", 2, 8), ("candidate", 1, 6))
            for role in ("server", "client") for direction in ("upload", "download")
        ]

    def checked(self, rows):
        return self.summarize(rows, require=["candidate"], protocols=["vmess"], rounds=range(3, 4), delay=3)

    def test_require_complete_detects_same_gap_on_both_sides(self):
        rows = self.full_round()
        self.assertIn("cpu=50.00% settled@3s=75.00%", self.checked(rows))
        partial = [r for r in rows if not (r["dir"] == "upload" and r["role"] == "client")]
        self.assertIn("pairs=3/3", self.summarize(partial))
        with self.assertRaisesRegex(SystemExit, "client upload: expected rounds"):
            self.checked(partial)
        rows[0]["ok"] = "closed"
        with self.assertRaisesRegex(SystemExit, "reference vmess server upload"):
            self.checked(rows)

    def test_settled_requires_same_wait(self):
        rows = self.full_round()
        rows[0]["settle_seconds"] = 10
        self.assertNotIn("settled@", self.summarize(rows))
        with self.assertRaisesRegex(SystemExit, "expected settled RSS"):
            self.checked(rows)

    def test_invalid_release_metrics(self):
        for fields, message in (
            ({"peak": 0.5}, "below idle"), ({"cpu": float("nan")}, "invalid cpu"),
            ({"gbit": 0}, "invalid gbit"), ({"round": 4}, "expected rounds"),
            ({"proto": "other"}, "unexpected measurements"),
        ):
            rows = self.full_round()
            rows[0].update(fields)
            with self.subTest(**fields), self.assertRaisesRegex(SystemExit, message):
                self.checked(rows)

    def test_round_one_is_not_a_boolean_or_float(self):
        for number in (True, 1.0, 0):
            rows = self.full_round()
            for row in rows:
                row["round"] = number
            with self.subTest(number=number), self.assertRaisesRegex(SystemExit, "integer round"):
                self.summarize(rows, require=["candidate"], protocols=["vmess"], rounds=[1], delay=3)

    def test_replay_reconciles_simultaneous_rss_components(self):
        rows = self.full_round()
        row = rows[0]
        row["rss_kib"] = {
            key: {"VmRSS": row[key] * 1024, "RssAnon": row[key] * 1024 - 512, "RssFile": 512, "RssShmem": 0}
            for key in ("idle", "peak", "settled")
        }
        row["executable"] = {
            key: {"aligned_2m": False, "code_kib": {"Rss": 256}} for key in ("idle", "settled")
        }
        self.assertIn("pairs=4/4", self.checked(rows))
        for target, field, value, message in (
            (row, "peak", 7, "inconsistent RSS"),
            (row["rss_kib"]["peak"], "RssAnon", 123, "inconsistent RSS"),
            (row["rss_kib"]["peak"], "RssShmem", False, "invalid RSS"),
            (row["executable"]["settled"], "aligned_2m", True, "alignment changed"),
            (row["executable"]["idle"], "aligned_2m", 0, "invalid executable"),
            (row["executable"]["idle"]["code_kib"], "Rss", 0, "invalid executable"),
            (row, "executable", {}, "incomplete RSS"),
        ):
            with (self.subTest(field=field), patch.dict(target, {field: value}),
                  self.assertRaisesRegex(SystemExit, message)):
                self.checked(rows)

    def test_resumed_order_and_duplicate_rows(self):
        programs = ["reference", "baseline", "candidate"]
        full = list(schedule(programs, 1, 5))
        self.assertEqual(list(schedule(programs, 3, 3)), full[2:])
        self.assertEqual(full[2], (3, ["candidate", "reference", "baseline"]))
        with self.assertRaisesRegex(SystemExit, "duplicate sample"):
            self.summarize([self.row("reference", 2, 1)] * 2)


if __name__ == "__main__":
    unittest.main()
