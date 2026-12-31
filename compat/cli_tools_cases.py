"""Command-line tools: `generate` keys and secrets, flag parsing and post-up/post-down scripts."""

import base64
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

TIMEOUT = 10
# Fixed inputs give byte-identical output across implementations.
MLKEM_SEED = base64.urlsafe_b64encode(bytes(range(64))).rstrip(b"=").decode()
X25519_KEY = base64.urlsafe_b64encode(bytes(range(1, 33))).rstrip(b"=").decode()


def raw_url(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def x25519_public(private):
    key = X25519PrivateKey.from_private_bytes(private)
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def clamped(private):
    return private[0] & 7 == 0 and private[31] & 0x80 == 0 and private[31] & 0x40 == 0x40


# Minimal Ed25519 arithmetic to check that a split Sudoku key adds up to its public key.
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * I % P
    if x % 2 != sign:
        x = P - x
    return x


BASE = (_recover_x(4 * pow(5, P - 2, P) % P, 0), 4 * pow(5, P - 2, P) % P)


def _add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2
    return ((x1 * y2 + x2 * y1) * pow(1 + t, P - 2, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, P - 2, P) % P)


def _multiply(scalar, point=BASE):
    result = (0, 1)
    while scalar:
        if scalar & 1:
            result = _add(result, point)
        point = _add(point, point)
        scalar >>= 1
    return result


def _encode(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def run_tool(binary, *arguments, environment=None, input_text=""):
    import run

    with tempfile.TemporaryDirectory() as directory:
        result = subprocess.run(
            [binary, *arguments], capture_output=True, text=True, timeout=TIMEOUT, cwd=directory,
            input=input_text, env=run.binary_env(Path(directory)) | (environment or {}),
        )
    return result


def panic_line(result):
    lines = result.stderr.splitlines()
    return lines[0] if lines else ""


def check_generate(binary):
    results = {}

    uuid = run_tool(binary, "generate", "uuid")
    results["generate-uuid"] = {
        "exit": uuid.returncode,
        "v4": bool(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n",
                                uuid.stdout)),
    }

    for bits in ("128", "256", "512"):
        result = run_tool(binary, "generate", "ss-password", bits)
        line = result.stdout.rstrip("\n")
        results[f"generate-ss-password-{bits}"] = {
            "exit": result.returncode,
            "bytes": len(base64.b64decode(line, validate=True)),
            "lines": result.stdout.count("\n"),
        }
    for label, arguments in (("missing", ()), ("odd", ("100",)), ("text", ("abc",)), ("extra", ("128", "1"))):
        result = run_tool(binary, "generate", "ss-password", *arguments)
        results[f"generate-ss-password-{label}"] = {
            "exit": result.returncode, "stdout": result.stdout, "panic": panic_line(result),
        }

    for name, decode in (("reality-keypair", raw_url), ("wg-keypair", base64.b64decode)):
        result = run_tool(binary, "generate", name)
        lines = result.stdout.splitlines()
        shape = [line.split(": ")[0] for line in lines]
        private = decode(lines[0].split(": ", 1)[1])
        public = decode(lines[1].split(": ", 1)[1])
        results[f"generate-{name}"] = {
            "exit": result.returncode, "shape": shape, "clamped": clamped(private),
            "matches": x25519_public(private) == public,
            "encoded": [lines[0].split(": ", 1)[1].endswith("="), len(lines[0].split(": ", 1)[1])],
        }

    for label, public_name in (("plain", "ech.example"), ("empty", "")):
        result = run_tool(binary, "generate", "ech-keypair", public_name)
        lines = result.stdout.split("\n")
        config = base64.b64decode(lines[0].removeprefix("Config: "))
        pem = "\n".join(lines[1:]).removeprefix("Key: ")
        body = "".join(pem.strip().splitlines()[1:-1])
        keys = base64.b64decode(body)
        private_length = int.from_bytes(keys[:2], "big")
        private = keys[2:2 + private_length]
        echo = keys[2 + private_length + 2:]
        inner = config[2:]
        # Extension type, length, config id, KEM id and key length precede the key.
        public = inner[9:9 + 32]
        results[f"generate-ech-keypair-{label}"] = {
            "exit": result.returncode,
            "list-length": int.from_bytes(config[:2], "big") == len(inner),
            "config-without-key": (inner[:9] + inner[41:]).hex(),
            "pem": [pem.strip().splitlines()[0], pem.strip().splitlines()[-1], pem.endswith("\n\n")],
            "key-config-equal": echo == inner,
            "matches": x25519_public(private) == public,
        }
    for label, arguments in (("missing", ()), ("long", ("x" * 256,))):
        result = run_tool(binary, "generate", "ech-keypair", *arguments)
        results[f"generate-ech-keypair-{label}"] = {
            "exit": result.returncode, "stdout": result.stdout,
            "panic": panic_line(result) if label == "missing" else panic_line(result).startswith("panic: "),
        }

    for name, fixed in (("vless-mlkem768", MLKEM_SEED), ("vless-x25519", X25519_KEY)):
        result = run_tool(binary, "generate", name, fixed)
        results[f"generate-{name}-fixed"] = {"exit": result.returncode, "stdout": result.stdout}
        random = run_tool(binary, "generate", name)
        first = random.stdout.splitlines()[0].split(": ", 1)[1]
        again = run_tool(binary, "generate", name, first)
        results[f"generate-{name}-random"] = {
            "exit": random.returncode, "lines": len(random.stdout.splitlines()),
            "reproducible": again.stdout == random.stdout,
        }
        for label, value in (("short", "AAAA"), ("padded", fixed + "=="), ("invalid", "!" * 10)):
            bad = run_tool(binary, "generate", name, value)
            results[f"generate-{name}-{label}"] = {
                "exit": bad.returncode, "stdout": bad.stdout if bad.returncode else bad.stdout == "",
                "panic": panic_line(bad),
            }

    sudoku = run_tool(binary, "generate", "sudoku-keypair")
    lines = sudoku.stdout.splitlines()
    split = bytes.fromhex(lines[0].removeprefix("PrivateKey: "))
    public = bytes.fromhex(lines[1].removeprefix("PublicKey: "))
    r, k = int.from_bytes(split[:32], "little"), int.from_bytes(split[32:], "little")
    results["generate-sudoku-keypair"] = {
        "exit": sudoku.returncode, "shape": [line.split(": ")[0] for line in lines],
        "lengths": [len(split), len(public)], "canonical": r < L and k < L,
        "matches": _encode(_multiply((r + k) % L)) == public,
    }

    for action in ("sudoku-v2-keypair", "sudoku-v2-user"):
        result = run_tool(binary, "generate", action)
        lines = result.stdout.splitlines()
        private = lines[0].removeprefix("PrivateKey: ")
        secret = raw_url(private)
        public = x25519_public(secret)
        if action == "sudoku-v2-user":
            public = hashlib.sha256(secret).digest()[:8] + public
        encoded = base64.urlsafe_b64encode(public).decode().rstrip("=")
        results[f"generate-{action}"] = {
            "exit": result.returncode,
            "layout": result.stdout.replace(private, "<private>").replace(encoded, "<public>"),
            "private-format": len(secret) == 32 and "=" not in private,
            "matches": lines[1].split(": ", 1)[1] == encoded,
        }

    for label, arguments in (("none", ()), ("unknown", ("unknown",))):
        result = run_tool(binary, "generate", *arguments)
        results[f"generate-{label}"] = {
            "exit": result.returncode, "stdout": result.stdout,
            "panic": panic_line(result),
        }
    return results


def check_flags(binary):
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        config = directory / "config.yaml"
        config.write_text("rules: ['MATCH,DIRECT']\n", encoding="utf-8")
        for label, arguments in (
            ("geodata-mode", ("-m", "-t")),
            ("pipe", ("-ext-ctl-pipe", r"\\.\pipe\mihomo", "-t")),
            ("age-key-invalid", ("-age-secret-key", "AGE-SECRET-KEY-INVALID", "-t")),
            ("post-up", ("-post-up", "exit 3", "-t")),
            ("unknown", ("-unknown", "-t")),
            ("missing-value", ("-post-up",)),
            ("stop-at-argument", ("-t", "extra", "-d", "/nonexistent/oxidepath")),
            ("double-dash", ("--t",)),
            ("bool-value", ("-t=false", "-v")),
        ):
            result = run_tool(binary, "-d", str(directory), "-f", str(config), *arguments)
            results[f"cli-flag-{label}"] = {"exit": result.returncode}
    return results


def check_scripts(binary):
    import run

    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        (directory / "config.yaml").write_text(
            f"mixed-port: {port}\nlog-level: silent\nrules: ['MATCH,DIRECT']\n", encoding="utf-8",
        )
        probe = (
            f"python3 -c \"import socket,sys; s=socket.socket(); r=s.connect_ex(('127.0.0.1',{port})); "
            "print('listening' if r == 0 else 'closed')\""
        )
        for label, arguments, environment in (
            ("flags", ("-post-up", f"{probe} > up.txt; echo $0 >> up.txt",
                       "-post-down", f"{probe} > down.txt"), {}),
            ("environment", (), {"CLASH_POST_UP": f"{probe} > up.txt", "CLASH_POST_DOWN": f"{probe} > down.txt"}),
            ("failing-up", ("-post-up", "echo failed > up.txt; exit 4",
                            "-post-down", "echo ran > down.txt"), {}),
            ("check-only", ("-t", "-post-up", "echo ran > up.txt", "-post-down", "echo ran > down.txt"), {}),
        ):
            for name in ("up.txt", "down.txt"):
                (directory / name).unlink(missing_ok=True)
            process = subprocess.Popen(
                [binary, "-d", directory, "-f", directory / "config.yaml", *arguments],
                cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env=run.binary_env(directory) | environment,
            )
            deadline = time.monotonic() + TIMEOUT
            while process.poll() is None and not (directory / "up.txt").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            time.sleep(0.5)
            early = process.poll()
            if early is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(TIMEOUT)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            read = {
                name: (directory / name).read_text().strip() if (directory / name).exists() else None
                for name in ("up.txt", "down.txt")
            }
            results[f"cli-scripts-{label}"] = {
                "exited-early": early, "exit": process.returncode, "up": read["up.txt"], "down": read["down.txt"],
            }
    return results


def exercise_cli_tools(binary):
    return check_generate(binary) | check_flags(binary) | check_scripts(binary)
