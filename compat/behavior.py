"""并发记录被测程序的行为，再与固定版的基线比较。

`record` 把全部用例组和独立脚本交给多个工作进程。每个进程有独立的网络和进程命名空间，端口与进程表互不影响，因此可以同时运行。
`--shard 2/4` 只运行分给第 2 台机器的部分，分配依据是 `durations.json` 中的耗时，各机器算出的结果相同。
输出文件记下每组用例的行为、耗时和重跑情况。

`compare` 汇总各分片的记录，核对没有漏跑或重复的用例组，再与 `expected.json` 逐项比较。
已登记的差异仅用于候选，固定版的两轮观测始终与原始基线比较。
它不启动任何程序，修改基线后可以用同一份记录重新比较。

加上 `--reference` 时另对固定版记录两轮，用于基线、用例或测试夹具有改动的场合。
"""

import argparse
import fcntl
import json
import os
from pathlib import Path
import pickle
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from observations import candidate_baseline, same_value

DURATIONS = ROOT / "durations.json"
SCRIPT = "script:"
INTEROP = "http-interop"
SCRIPT_DEADLINE = 1500
# 依次认领耗时不低于该值的用例组，长的先跑，避免收尾时只剩一个进程在忙。
THRESHOLDS = (60, 30, 15, 5, 0)
DEFAULT_DURATION = 10
# HTTP/3 夹具自身已并发运行多个连接，观察窗口只有 80 和 120 ms。
# WireGuard 两组在启动和定时换会话时检查每个包所属的阶段。
# 等同分片的其他工作进程结束，保留全部首轮记录和断言。
SERIAL_GROUPS = {
    SCRIPT + "http3_probe_cases",
    "exercise_wireguard_confirmation",
    "exercise_wireguard_peer_reserved",
}


def scripts():
    """带 `--candidate` 参数的独立脚本。按内容发现，新增脚本不必登记。"""
    return sorted(
        path.stem for path in ROOT.glob("*_cases.py")
        if '"--candidate"' in (text := path.read_text(encoding="utf-8")) and "def main(" in text
    )


def assign(keys, shards, durations):
    """把用例组按耗时从长到短依次交给当前负担最轻的分片。"""
    loads, owners = [0.0] * shards, {}
    for key in sorted(keys, key=lambda key: (-durations.get(key, DEFAULT_DURATION), key)):
        shard = min(range(shards), key=lambda index: (loads[index], index))
        loads[shard] += durations.get(key, DEFAULT_DURATION)
        owners[key] = shard
    return owners


def prepare_peers(wanted, *, complete=False):
    """工作进程只有回环网络。下载和校验互通用的对端程序必须在父进程完成。"""
    from easytier_cases import peer_archive
    from tailscale_cases import packages
    from zerotier_cases import node_package

    if complete or wanted & {"exercise_easytier", SCRIPT + "easytier_dialer_cases"}:
        peer_archive()
    if complete or wanted & {"exercise_tailscale", "exercise_tailscale_direct"}:
        packages()
    if complete or wanted & {"exercise_zerotier", "exercise_zerotier_transport"}:
        node_package()


# --- 隔离 ---------------------------------------------------------------------------------------

SYSCTLS = ("net/ipv4/ping_group_range", "net/ipv4/ip_unprivileged_port_start", "net/ipv4/ip_local_port_range")


def isolated(plan):
    """工作进程的启动命令。先以命名空间内的 root 配置网络，再换回普通用户，使被测程序的权限与直接运行时相同。

    命名空间由 `unshare` 创建：启用 AppArmor 限制的系统只对个别程序放行。
    """
    worker = [sys.executable, "-B", str(ROOT / "behavior.py"), "worker", str(plan)]
    inner = [
        "unshare", f"--map-user={os.getuid()}", f"--map-group={os.getgid()}",
        "--mount", "--pid", "--fork", "--mount-proc", "--kill-child", *worker,
    ]
    settings = json.dumps({name: Path("/proc/sys", name).read_text() for name in SYSCTLS})
    return ["unshare", "--map-root-user", "--net", *worker[:3], "network", settings, *inner]


def network(args):
    for name, value in json.loads(args.settings).items():
        try:
            Path("/proc/sys", name).write_text(value)
        except OSError as error:
            print(f"{name}: {error}")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        up_and_running = struct.pack("16sH", b"lo", 0x41)
        fcntl.ioctl(control, 0x8914, up_and_running.ljust(40, b"\0"))
    os.execvp(args.command[0], args.command)


def worker(args):
    plan = pickle.loads(args.plan.read_bytes())
    session = Session.__new__(Session)
    session.__dict__.update(plan.pop("session"))
    session.load()
    work(session, **plan)


# --- 记录 ---------------------------------------------------------------------------------------


class Session:
    """准备好的夹具，以及遍历全部用例组的方法。"""

    def __init__(self, candidate, directory):
        self.load()
        run = self.run
        examples = ROOT.parent / "target/debug/examples"
        self.wireguard = ROOT.parent / "target/debug/wireguard_fixture"
        names = ("xhttp_h3_fixture", "doq_fixture", "doh_h2_fixture")
        self.fixtures = [examples / name for name in names]
        required = [*self.fixtures, self.wireguard, *(
            examples / name for name in ("trusttunnel_fixture", "masque_ip_fixture", "shadowquic_fixture", "ssh_fixture")
        )]
        if missing := [str(path) for path in required if not path.is_file()]:
            raise SystemExit(f"build the compatibility fixtures first: {', '.join(missing)}")
        self.candidate = candidate
        self.reference = run.install_reference(None, directory, loopback_fixture=True)
        self.mrs = run.mrs_fixtures(self.reference, directory)
        self.hysteria = run.install_hysteria_v1(None, directory)

    def load(self):
        import run

        self.run = run

    def walk(self, phase, handle):
        """依次把每个用例组交给 `handle(键, 执行函数)`，同名的组按出现顺序编号。"""
        seen = {}

        def dispatch(name, execute):
            seen[name] = seen.get(name, 0) + 1
            return handle(f"{name}#{seen[name]}" if seen[name] > 1 else name, execute) or {}

        candidate = self.candidate if phase.startswith("candidate") else self.reference
        self.run.dispatch = dispatch
        try:
            self.run.exercise(candidate, self.mrs, self.reference, *self.fixtures, self.hysteria, self.wireguard)
        finally:
            self.run.dispatch = None
        if phase.startswith("candidate"):
            dispatch(INTEROP, self.interop)
            for name in scripts():
                dispatch(SCRIPT + name, lambda name=name: self.script(name))

    def interop(self):
        self.run.verify_http_interop(self.candidate, self.reference)
        self.run.verify_http_interop(self.reference, self.candidate)
        return {}

    def script(self, name):
        command = [sys.executable, "-B", str(ROOT / f"{name}.py"), "--candidate", str(self.candidate)]
        subprocess.run(command, check=True, cwd=ROOT.parent, stdin=subprocess.DEVNULL, timeout=SCRIPT_DEADLINE)
        return {}


def execute(key, phase, run):
    started = time.monotonic()
    entry = {}
    try:
        entry["results"] = run()
    except BaseException as error:  # noqa: BLE001 失败也要记录，不能中断同一进程的其他用例组。
        if isinstance(error, KeyboardInterrupt):
            raise
        traceback.print_exc()
        entry["error"] = repr(error)
    entry["seconds"] = round(time.monotonic() - started, 1)
    return entry


def failure_log(path, limit):
    """独立脚本先报告断言，清理代理时还会输出连接日志和外层异常。"""
    text = path.read_text(encoding="utf-8", errors="replace")
    if len(text) <= limit:
        return text
    half = limit // 2
    return f"{text[:half]}\n... {len(text) - 2 * half} characters omitted ...\n{text[-half:]}"


def work(session, phases, wanted, durations, claims, output):
    """反复遍历用例组，用独占创建的文件认领，认领到才执行。"""
    records = {}
    for threshold in THRESHOLDS:
        for phase in phases:
            def handle(key, run, phase=phase, threshold=threshold):
                if key not in wanted or durations.get(key, DEFAULT_DURATION) < threshold:
                    return None
                marker = claims / f"{phase}@{key.replace('/', '_')}"
                try:
                    os.close(os.open(marker, os.O_CREAT | os.O_EXCL))
                except FileExistsError:
                    return None
                log = output.parent / f"{marker.name}.log"
                with redirected(log):
                    entry = execute(key, phase, run)
                records.setdefault(phase, {})[key] = entry
                failure = "error" in entry
                print(f"{entry['seconds']:7.1f}s {phase} {key}{' FAILED' if failure else ''}", flush=True)
                return entry.get("results")

            session.walk(phase, handle)
    output.write_text(json.dumps(records, ensure_ascii=False), encoding="utf-8")


class redirected:
    """把当前进程及其子进程的输出写入文件，各用例组的日志互不穿插。"""

    def __init__(self, path):
        self.path = path

    def __enter__(self):
        sys.stdout.flush()
        sys.stderr.flush()
        self.saved = os.dup(1), os.dup(2)
        with open(self.path, "ab") as log:
            os.dup2(log.fileno(), 1)
            os.dup2(log.fileno(), 2)

    def __exit__(self, *_):
        sys.stdout.flush()
        sys.stderr.flush()
        for target, saved in zip((1, 2), self.saved):
            os.dup2(saved, target)
            os.close(saved)


def pool(session, phases, wanted, durations, jobs, directory):
    """启动 `jobs` 个工作进程，合并各自的记录。"""
    directory.mkdir()
    claims = directory / "claims"
    claims.mkdir()
    children = {}
    state = {name: value for name, value in vars(session).items() if name != "run"}
    for index in range(jobs):
        output = directory / f"worker-{index}.json"
        plan = directory / f"worker-{index}.plan"
        plan.write_bytes(pickle.dumps({
            "session": state, "phases": phases, "wanted": wanted, "durations": durations,
            "claims": claims, "output": output,
        }))
        children[subprocess.Popen(isolated(plan), cwd=ROOT.parent)] = output
    records = {phase: {} for phase in phases}
    failed = False
    for child, output in children.items():
        if child.wait() or not output.is_file():
            failed = True
            continue
        for phase, entries in json.loads(output.read_text(encoding="utf-8")).items():
            records[phase].update(entries)
    if failed:
        raise SystemExit("a worker process stopped before finishing its cases")
    return records


def baseline(golden, phase):
    return candidate_baseline(golden) if phase.startswith("candidate") else golden


def first_pass(session, phases, wanted, durations, jobs, directory):
    """同一分片内先完成并行组，再运行对调度延迟敏感的组。"""
    serial = wanted & SERIAL_GROUPS
    other = wanted - serial
    if not serial or not other or jobs == 1:
        return pool(session, phases, wanted, durations, jobs if other else 1, directory)
    records = pool(session, phases, other, durations, jobs, directory)
    separate = directory / "serial"
    # 独立脚本只属于候选。主对照组必须保留安排的每一轮固定版观测。
    selected = ["candidate"] if all(key.startswith(SCRIPT) for key in serial) else phases
    observed = pool(session, selected, serial, durations, 1, separate)
    for phase, entries in observed.items():
        records[phase].update(entries)
    # 首轮日志仍在同一目录，异常时保留完整的首次差异及重跑记录。
    for log in separate.glob("*.log"):
        log.rename(directory / log.name)
    return records


def differences(entry, golden):
    if "error" in entry:
        return [entry["error"]]
    return [name for name, value in entry["results"].items()
            if name not in golden or not same_value(golden[name], value)]


def merge_repeat(first, retry, golden):
    """保留两轮有差异的实测值，便于复查已经重跑通过的用例。"""
    if "results" in first:
        retry["first_differences"] = {name: first["results"][name] for name in differences(first, golden)}
    if "results" not in first or "results" not in retry:
        return
    # 逐项判定。首次未返回某项与明确返回 null 是两种不同的结果。
    for name in differences(retry, golden):
        if name in golden and name in first["results"] and same_value(first["results"][name], golden[name]):
            retry.setdefault("retry_differences", {})[name] = retry["results"][name]
            retry["results"][name] = first["results"][name]


def record(args):
    golden = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))
    durations = json.loads(DURATIONS.read_text(encoding="utf-8")) if DURATIONS.is_file() else {}
    shard, shards = (int(part) for part in args.shard.split("/"))
    phases = ["candidate", *(("reference-1", "reference-2") if args.reference else ())]
    started = time.monotonic()
    with tempfile.TemporaryDirectory() as temporary:
        temporary = Path(temporary)
        session = Session(args.candidate.resolve(), temporary)
        keys = []
        session.walk("candidate", lambda key, _: keys.append(key))
        owners = assign(keys, shards, durations)
        wanted = {key for key in keys if owners[key] == shard - 1 and (not args.only or key in args.only)}
        # CI 只保存第一个分片的缓存，需覆盖其余分片用到的程序。
        prepare_peers(wanted, complete=shard == 1 and not args.only)
        print(f"Recording {len(wanted)} of {len(keys)} groups with {args.jobs} workers", flush=True)
        logs = temporary / "first"
        records = first_pass(session, phases, wanted, durations, args.jobs, logs)
        # 并发时的负载可能打乱对时间敏感的用例，与基线不符的组等其他进程结束后单独重跑一次。
        repeated = {}
        for phase in phases:
            wanted_results = baseline(golden, phase)
            suspects = {key for key, entry in records[phase].items() if differences(entry, wanted_results)}
            if not suspects:
                continue
            print(f"Repeating {len(suspects)} {phase} groups alone: {', '.join(sorted(suspects))}", flush=True)
            again = pool(session, [phase], suspects, durations, 1, temporary / f"again-{phase}")[phase]
            for key, entry in again.items():
                first = records[phase][key]
                repeated[f"{phase}@{key}"] = differences(first, wanted_results)
                if "error" in first:
                    # 独立脚本不记录逐项结果，重跑通过后只能从首次的日志查原因。
                    log = logs / f"{phase}@{key.replace('/', '_')}.log"
                    print(f"::group::{phase} {key} at first")
                    print(failure_log(log, 8000))
                    print("::endgroup::", flush=True)
                merge_repeat(first, entry, wanted_results)
                records[phase][key] = entry
                if differences(entry, wanted_results):
                    print(f"::group::{phase} {key}")
                    log = temporary / f"again-{phase}" / f"{phase}@{key.replace('/', '_')}.log"
                    print(failure_log(log, 40000))
                    print("::endgroup::", flush=True)
    seconds = round(time.monotonic() - started)
    args.output.write_text(json.dumps({
        "shard": args.shard, "keys": keys, "seconds": seconds, "repeated": repeated, "records": records,
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"Recorded {len(wanted)} groups in {seconds} s, repeated {len(repeated)}")


# --- 比较 ---------------------------------------------------------------------------------------


def compare(args):
    golden = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))
    recordings = [json.loads(path.read_text(encoding="utf-8")) for path in args.recordings]
    failures = []
    keys = recordings[0]["keys"]
    if any(recording["keys"] != keys for recording in recordings):
        failures.append("the shards were recorded from different case lists")
    if len(set(keys)) != len(keys):
        failures.append("duplicate groups in the case list")
    phases = sorted({phase for recording in recordings for phase in recording["records"]})
    required = ["candidate"]
    if args.require_reference or any(phase.startswith("reference-") for phase in phases):
        required.extend(["reference-1", "reference-2"])
    for recording in recordings:
        found = sorted(recording["records"])
        if found != required:
            failures.append(f"shard {recording['shard']} expected phases {required}, got {found}")
    for phase in phases:
        groups, observed = {}, {}
        for recording in recordings:
            for key, entry in recording["records"].get(phase, {}).items():
                if key in groups:
                    failures.append(f"{phase} {key} was recorded twice")
                groups[key] = entry
                for name, value in entry.get("results", {}).items():
                    if name in observed:
                        failures.append(f"{phase} {name} appears in more than one group")
                    observed[name] = value
        expected = [key for key in keys if phase == "candidate" or not (key == INTEROP or key.startswith(SCRIPT))]
        failures += [f"{phase} {key} was not recorded" for key in expected if key not in groups]
        failures += [f"{phase} {key} was not planned" for key in sorted(groups.keys() - set(expected))]
        failures += [f"{phase} {key} failed: {entry['error']}" for key, entry in groups.items() if "error" in entry]
        wanted_results = baseline(golden, phase)
        for name in sorted(wanted_results.keys() | observed.keys()):
            if name not in observed:
                failures.append(f"{phase} {name} is missing")
            elif name not in wanted_results or not same_value(wanted_results[name], observed[name]):
                failures.append(f"{phase} {name}\n  expected {wanted_results.get(name)}\n  observed {observed[name]}")
        extra = sum(key.startswith(SCRIPT) for key in groups)
        print(f"{phase}: {len(observed)} scenarios in {len(groups)} groups, {extra} scripts")
    for recording in recordings:
        for key, names in recording["repeated"].items():
            print(f"::warning::{key} differed at first and was judged by a separate repeat: {str(names[:5])[:300]}")
            phase, group = key.split("@", 1)
            entry = recording["records"].get(phase, {}).get(group, {})
            for name, observed in list(entry.get("first_differences", {}).items())[:5]:
                print(f"  {name} first observed {json.dumps(observed, ensure_ascii=False)[:300]}")
        print(f"shard {recording['shard']}: {recording['seconds']} s")
    if args.durations:
        totals = {
            key: entry["seconds"]
            for recording in recordings for key, entry in recording["records"].get("candidate", {}).items()
        }
        args.durations.write_text(json.dumps(dict(sorted(totals.items())), indent=1) + "\n", encoding="utf-8")
    for failure in failures:
        print(failure)
    if failures:
        raise SystemExit(f"{len(failures)} differences")
    print("Recorded behavior matches the expected results for each phase.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("record")
    command.add_argument("--candidate", type=Path, required=True)
    command.add_argument("--output", type=Path, required=True)
    command.add_argument("--shard", default="1/1", help="INDEX/COUNT, starting at 1.")
    command.add_argument("--jobs", type=int, default=2 * os.cpu_count(), help="Cases mostly wait, so the default is twice the CPU count.")
    command.add_argument("--reference", action="store_true", help="Also record the reference twice.")
    command.add_argument("--only", nargs="*", help="Groups to run.")
    command.set_defaults(function=record)
    command = commands.add_parser("compare")
    command.add_argument("recordings", type=Path, nargs="+")
    command.add_argument("--require-reference", action="store_true")
    command.add_argument("--durations", type=Path, help="Write the measured durations for the next assignment.")
    command.set_defaults(function=compare)
    command = commands.add_parser("network")
    command.add_argument("settings")
    command.add_argument("command", nargs=argparse.REMAINDER)
    command.set_defaults(function=network)
    command = commands.add_parser("worker")
    command.add_argument("plan", type=Path)
    command.set_defaults(function=worker)
    args = parser.parse_args()
    args.function(args)


if __name__ == "__main__":
    main()
