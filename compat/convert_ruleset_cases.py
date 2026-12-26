import os
import re
import subprocess
import tempfile
from pathlib import Path

TIMEOUT = 20

DOMAINS = (
    "# comment\n// premium comment\n\nexample.com\n+.Example.org\n.suffix.net\n*.wild.io\na.*.b.com\n"
    "UPPER.Case.COM\nexample.com\nexample.org\nonly.suffix.net\n阻断.test\nxn--fiqs8s.cn\n"
    "invalid/slash\nbad..dot\ntrailing.\n+\na*b.com\n+.\n *.space.test \r\n"
)
NETWORKS = (
    "10.0.0.0/24\n10.0.1.0/25\n10.0.0.5/32\n192.168.1.7/24\n2001:db8::/48\n2001:db8:1::/48\n"
    "::ffff:1.2.3.0/120\n1.2.3.4\n1.2.3.0/33\n1.2.3.0/024\n100.64.0.0/10\n198.51.100.0/23\n198.51.102.0/24\n"
    " 203.0.113.9/32 \nfe80::/10\n10.0.1.128/25\n10.0.2.0/23\n"
)
YAML_DOMAINS = (
    "# head\npayload:\n  - example.com\n  - '+.yaml.test'\n  - \"quoted.test\"\n  -   spaced.test\n"
    "  - [broken\n  - after.broken.test\n  # inner comment\n  - .dot.test\n"
)
CASES = (
    # label, behavior, format, source text, extra arguments
    ("domain-text", "domain", "text", DOMAINS, ()),
    ("domain-yaml", "domain", "yaml", YAML_DOMAINS, ()),
    ("domain-empty-format", "domain", "", YAML_DOMAINS, ()),
    ("domain-yaml-rules-key", "domain", "yaml", "rules:\n  - rules.key.test\n  - second.test\n", ()),
    ("domain-yaml-no-head", "domain", "yaml", "- a.test\n- b.test\n", ()),
    ("domain-yaml-one-line", "domain", "yaml", "payload: ['one.test']", ()),
    ("domain-yaml-late-head", "domain", "yaml", "other: 1\nfoo:\n  - x.test\npayload:\n  - late.test\n", ()),
    ("domain-yaml-flow", "domain", "yaml", "payload: ['flow.test', 'two.test']\n", ()),
    ("domain-yaml-crlf", "domain", "yaml", "payload:\r\n  - crlf.test\r\n  - '+.crlf2.test'\r\n", ()),
    ("domain-invalid-only", "domain", "text", "bad/slash\nbad..dot\n", ()),
    ("domain-extra-argument", "domain", "text", "extra.test\n", ("ignored",)),
    ("ipcidr-text", "ipcidr", "text", NETWORKS, ()),
    ("ipcidr-yaml", "ipcidr", "yaml", "payload:\n  - 10.9.0.0/16\n  - 10.8.0.0/16\n  - fd00::/8\n", ()),
    ("ipcidr-invalid-only", "ipcidr", "text", "1.2.3.4\nexample.com\n", ()),
    ("classical-text", "classical", "text", "DOMAIN,classical.test\nIP-CIDR,10.0.0.0/8\n", ()),
    ("classical-empty", "classical", "text", "# nothing\n", ()),
    ("bad-behavior", "domains", "text", "a.test\n", ()),
    ("bad-format", "domain", "txt", "a.test\n", ()),
)


def run_tool(binary, *arguments, cwd):
    return subprocess.run(
        [binary, *map(str, arguments)], cwd=cwd, capture_output=True, text=True, timeout=TIMEOUT,
        # Fixed so that created file modes do not depend on the caller.
        preexec_fn=lambda: os.umask(0o022),
    )


def failure(result, directory=None):
    lines = result.stderr.splitlines()
    if not lines or not lines[0].startswith("panic: "):
        return None
    return lines[0].replace(str(directory), "<dir>") if directory else lines[0]


def warnings(stdout):
    # Timestamps vary between runs; keep the level and message.
    return [
        [match.group(1), match.group(2).encode().decode("unicode_escape").encode("latin-1").decode()]
        for match in re.finditer(r'^time="[^"]*" level=(\w+) msg="((?:[^"\\]|\\.)*)"$', stdout, re.M)
    ] + [line for line in stdout.splitlines() if not line.startswith("time=")]


def decompress(data):
    result = subprocess.run(["zstd", "-dcq"], input=data, capture_output=True, timeout=TIMEOUT)
    return result.stdout.hex() if result.returncode == 0 else None


def check_conversions(binary):
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)

        def convert(label, *arguments, keep_target=False):
            target = directory / f"{label}.out"
            if not keep_target:
                target.write_bytes(b"stale contents\n")
                # Truncation keeps an existing file's mode.
                target.chmod(0o640)
            result = run_tool(binary, "convert-ruleset", *arguments[:2], *arguments[2:], cwd=directory)
            outcome = {"exit": result.returncode, "panic": failure(result), "log": warnings(result.stdout)}
            if arguments[0] == "classical" and arguments[1] != "mrs" and result.returncode:
                # mihomo dereferences a nil parser here; only the failure is compared.
                outcome["panic"] = "classical"
            if target.exists():
                data = target.read_bytes()
                outcome["mode"] = oct(target.stat().st_mode & 0o777)
                outcome["size-zero"] = not data
                outcome["stale"] = data == b"stale contents\n"
                if data.startswith(b"\x28\xb5\x2f\xfd"):
                    outcome["mrs"] = decompress(data)
                else:
                    outcome["text"] = data.decode("utf-8", "replace")
            else:
                outcome["target"] = None
            return outcome, target

        for label, behavior, form, source, extra in CASES:
            path = directory / f"{label}.src"
            path.write_text(source, encoding="utf-8")
            outcome, target = convert(label, behavior, form, path.name, f"{label}.out", *extra)
            results[f"convert-ruleset-{label}"] = outcome
            if outcome.get("mrs"):
                back, _ = convert(f"{label}-dump", behavior, "mrs", target.name, f"{label}-dump.out")
                results[f"convert-ruleset-{label}-dump"] = back
                mismatch, _ = convert(
                    f"{label}-mismatch", "ipcidr" if behavior == "domain" else "domain", "mrs",
                    target.name, f"{label}-mismatch.out",
                )
                results[f"convert-ruleset-{label}-mismatch"] = mismatch

        (directory / "garbage.mrs").write_bytes(b"not zstd at all")
        results["convert-ruleset-garbage-mrs"] = convert("garbage", "domain", "mrs", "garbage.mrs", "garbage.out")[0]
        (directory / "plain.mrs").write_bytes(subprocess.run(
            ["zstd", "-cq"], input=b"XXXX\x00", capture_output=True, check=True,
        ).stdout)
        results["convert-ruleset-bad-magic"] = convert("bad-magic", "domain", "mrs", "plain.mrs", "bad-magic.out")[0]
        results["convert-ruleset-classical-mrs"] = convert(
            "classical-mrs", "classical", "mrs", "domain-text.out", "classical-mrs.out",
        )[0]
        results["convert-ruleset-missing-source"] = convert(
            "missing", "domain", "text", "missing.src", "missing.out",
        )[0]
        missing_target = directory / "absent-dir" / "x.out"
        result = run_tool(binary, "convert-ruleset", "domain", "text", "domain-text.src", missing_target, cwd=directory)
        results["convert-ruleset-missing-target-dir"] = {"exit": result.returncode, "panic": failure(result, directory)}
        for count in range(4):
            args = ("domain", "text", "domain-text.src")[:count]
            result = run_tool(binary, "convert-ruleset", *args, cwd=directory)
            results[f"convert-ruleset-usage-{count}"] = {"exit": result.returncode, "panic": failure(result)}
        (directory / "fresh.out").unlink(missing_ok=True)
        result = run_tool(binary, "convert-ruleset", "domain", "text", "domain-text.src", "fresh.out", cwd=directory)
        results["convert-ruleset-fresh-target"] = {
            "exit": result.returncode, "mode": oct((directory / "fresh.out").stat().st_mode & 0o777),
        }
    return results


def check_rule_files(binary):
    """Rule-provider files share the converter's parser and MRS reader."""
    import json
    import signal
    import time
    import urllib.request

    import run
    from reload_cases import available_ports

    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        rules = directory / "rules"
        rules.mkdir()
        files = {
            "flow.yaml": "payload: ['flow.test', 'two.test']\n",
            "block.yaml": "# head\npayload:\n  - block.test\n  - [broken\n  - after.test\n",
            "crlf.yaml": "payload:\r\n  - crlf.test\r\n",
            "nohead.yaml": "payload: ['one.test']",
            "networks.txt": "10.0.0.0/24\n::ffff:1.2.3.0/120\n198.51.100.0/24\n",
        }
        for name, text in files.items():
            (rules / name).write_text(text, encoding="utf-8")
        converted = run_tool(
            binary, "convert-ruleset", "ipcidr", "text", "rules/networks.txt", "rules/networks.mrs", cwd=directory,
        )
        results["rule-file-convert"] = converted.returncode
        controller, = available_ports(1, udp=False)
        providers = {
            name.split(".")[0]: {"type": "file", "behavior": "domain", "format": "yaml", "path": f"./rules/{name}"}
            for name in ("flow.yaml", "block.yaml", "crlf.yaml", "nohead.yaml")
        }
        providers["networks"] = {
            "type": "file", "behavior": "ipcidr", "format": "mrs", "path": "./rules/networks.mrs",
        }
        interval = 73  # 区分本次配置与控制器启动时的默认值。
        config = (
            f"mixed-port: 0\nexternal-controller: '127.0.0.1:{controller}'\nlog-level: silent\n"
            f"geo-update-interval: {interval}\nrule-providers: {json.dumps(providers)}\n"
            "rules:\n" + "".join(f"  - RULE-SET,{name},DIRECT\n" for name in providers) + "  - MATCH,DIRECT\n"
        )
        (directory / "config.yaml").write_text(config, encoding="utf-8")
        process = subprocess.Popen(
            [binary, "-d", directory, "-f", directory / "config.yaml"], cwd=directory,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=run.binary_env(directory),
        )
        try:
            deadline = time.monotonic() + TIMEOUT
            listing = None
            base = f"http://127.0.0.1:{controller}"
            while time.monotonic() < deadline and process.poll() is None:
                try:
                    # 规则文件并发加载，有的合法文件本就没有规则。等配置应用结束再读整份列表。
                    with urllib.request.urlopen(f"{base}/configs", timeout=2) as response:
                        applied = json.load(response).get("geo-update-interval")
                    if applied != interval:
                        time.sleep(0.02)
                        continue
                    with urllib.request.urlopen(f"{base}/providers/rules", timeout=2) as response:
                        listing = json.load(response)["providers"]
                    break
                except OSError:
                    time.sleep(0.1)
            results["rule-file-exit"] = process.poll()
            results["rule-file-counts"] = {
                name: (listing or {}).get(name, {}).get("ruleCount") for name in providers
            }
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(TIMEOUT)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    return results


def exercise_convert_ruleset(binary):
    return check_conversions(binary) | check_rule_files(binary)
