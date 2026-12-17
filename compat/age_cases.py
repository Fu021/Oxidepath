"""age encryption: the `age` subcommand, encrypted configurations and encrypted proxy providers.

Keys and hybrid (ML-KEM-768 + X25519) ciphertexts in age_fixtures.json come from the reference
binary; regenerate them with `python3 compat/age_cases.py --fixtures <mihomo>`. X25519 files are
also built and opened here with an independent implementation of age-encryption.org/v1.
"""

import base64
import calendar
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cli_tools_cases import panic_line
from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller

TIMEOUT = 10
FIXTURES = Path(__file__).with_name("age_fixtures.json")
HEADER = "-----BEGIN AGE ENCRYPTED FILE-----"
FOOTER = "-----END AGE ENCRYPTED FILE-----"
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CONFIG_OK = "rules: ['MATCH,DIRECT']\n"
CONFIG_BAD = "rules: ['MATCH,missing']\n"


def proxies(*names):
    return "proxies:\n" + "".join(
        f"- {{name: {name}, type: socks5, server: 127.0.0.1, port: 9}}\n" for name in names
    )


# --- Bech32 and age-encryption.org/v1 with X25519 recipients -------------------------------------

def _polymod(values):
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for index in range(5):
            checksum ^= generator[index] if top >> index & 1 else 0
    return checksum


def _expand(hrp):
    hrp = hrp.lower()
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32_decode(text):
    position = text.rfind("1")
    hrp, data = text[:position], [CHARSET.index(c) for c in text[position + 1:].lower()]
    assert _polymod(_expand(hrp) + data) == 1, text
    accumulator, bits, output = 0, 0, bytearray()
    for value in data[:-6]:
        accumulator, bits = accumulator << 5 | value, bits + 5
        if bits >= 8:
            bits -= 8
            output.append(accumulator >> bits & 0xFF)
    return hrp, bytes(output)


def bech32_encode(hrp, data):
    accumulator, bits, values = 0, 0, []
    for byte in data:
        accumulator, bits = accumulator << 8 | byte, bits + 8
        while bits >= 5:
            bits -= 5
            values.append(accumulator >> bits & 31)
    if bits:
        values.append(accumulator << (5 - bits) & 31)
    checksum = _polymod(_expand(hrp) + values + [0] * 6) ^ 1
    values += [checksum >> 5 * (5 - index) & 31 for index in range(6)]
    encoded = hrp.lower() + "1" + "".join(CHARSET[value] for value in values)
    return encoded.upper() if hrp.isupper() else encoded


def _hkdf(ikm, salt, info):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def _raw64(data):
    return base64.b64encode(data).decode().rstrip("=")


def _unraw64(text):
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def _wrap(text):
    return [text[index:index + 64] for index in range(0, len(text), 64)]


def _x25519(secret, public):
    return X25519PrivateKey.from_private_bytes(secret).exchange(X25519PublicKey.from_public_bytes(public))


def _x25519_public(secret):
    return X25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _payload_nonce(counter, last):
    return counter.to_bytes(11, "big") + bytes([last])


def encrypt_x25519(data, recipient):
    _, public = bech32_decode(recipient)
    file_key, ephemeral = os.urandom(16), os.urandom(32)
    share = _x25519_public(ephemeral)
    wrap_key = _hkdf(_x25519(ephemeral, public), share + public, b"age-encryption.org/v1/X25519")
    body = ChaCha20Poly1305(wrap_key).encrypt(bytes(12), file_key, None)
    header = f"age-encryption.org/v1\n-> X25519 {_raw64(share)}\n{_raw64(body)}\n---"
    mac = hmac.new(_hkdf(file_key, b"", b"header"), header.encode(), hashlib.sha256).digest()
    nonce = os.urandom(16)
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    chunks = [data[index:index + 65536] for index in range(0, len(data), 65536)] or [b""]
    payload = b"".join(
        cipher.encrypt(_payload_nonce(counter, counter == len(chunks) - 1), chunk, None)
        for counter, chunk in enumerate(chunks)
    )
    binary = f"{header} {_raw64(mac)}\n".encode() + nonce + payload
    return "\n".join([HEADER, *_wrap(base64.b64encode(binary).decode()), FOOTER]) + "\n"


def decrypt_x25519(armored, identity):
    """Opens an armored file for one X25519 identity and describes its structure."""
    _, secret = bech32_decode(identity)
    public = _x25519_public(secret)
    lines = armored.rstrip("\n").split("\n")
    assert lines[0] == HEADER and lines[-1] == FOOTER and all(len(line) <= 64 for line in lines)
    binary = base64.b64decode("".join(lines[1:-1]), validate=True)
    header, _, rest = binary.partition(b"\n---")
    mac_line, _, payload = rest.partition(b"\n")
    header_lines = header.decode().split("\n")
    assert header_lines[0] == "age-encryption.org/v1"
    stanzas, index = [], 1
    while index < len(header_lines):
        arguments = header_lines[index].split(" ")
        assert arguments[0] == "->"
        body = b""
        while True:
            index += 1
            chunk = _unraw64(header_lines[index])
            body += chunk
            if len(chunk) < 48:
                break
        stanzas.append((arguments[1:], body))
        index += 1
    file_key = None
    for arguments, body in stanzas:
        if arguments[0] != "X25519":
            continue
        share = _unraw64(arguments[1])
        wrap_key = _hkdf(_x25519(secret, share), share + public, b"age-encryption.org/v1/X25519")
        try:
            file_key = ChaCha20Poly1305(wrap_key).decrypt(bytes(12), body, None)
        except Exception:
            continue
    assert file_key is not None
    expected = hmac.new(_hkdf(file_key, b"", b"header"), header + b"\n---", hashlib.sha256).digest()
    assert _unraw64(mac_line.decode().strip()) == expected
    nonce, payload = payload[:16], payload[16:]
    cipher = ChaCha20Poly1305(_hkdf(file_key, nonce, b"payload"))
    plaintext, counter = b"", 0
    while True:
        chunk, payload = payload[:65536 + 16], payload[65536 + 16:]
        last = not payload
        plaintext += cipher.decrypt(_payload_nonce(counter, last), chunk, None)
        counter += 1
        if last:
            break
    return plaintext, [[arguments[0], len(arguments), len(body)] for arguments, body in stanzas]


def stanza_shape(armored):
    """Stanza types, argument counts, and argument and body sizes, without decrypting."""
    lines = armored.rstrip("\n").split("\n")
    binary = base64.b64decode("".join(lines[1:-1]), validate=True)
    header = binary.partition(b"\n---")[0].decode().split("\n")[1:]
    shape, index = [], 0
    while index < len(header):
        arguments = header[index].split(" ")[1:]
        body = b""
        while True:
            index += 1
            chunk = _unraw64(header[index])
            body += chunk
            if len(chunk) < 48:
                break
        shape.append([arguments[0], [len(_unraw64(argument)) for argument in arguments[1:]], len(body)])
        index += 1
    return {
        "lines": [len(line) for line in lines[1:-1]][:-1] == [64] * (len(lines) - 3),
        "stanzas": shape,
    }


# --- Cases ---------------------------------------------------------------------------------------

def load_fixtures():
    return json.loads(FIXTURES.read_text(encoding="utf-8"))


def tool(binary, *arguments, input_text="", files=None, environment=None):
    """Runs the binary in a scratch directory and reports status, output and written files."""
    import run

    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for name, contents in (files or {}).items():
            (directory / name).write_text(contents, encoding="utf-8")
        result = subprocess.run(
            [binary, *arguments], capture_output=True, text=True, timeout=TIMEOUT, cwd=directory,
            input=input_text, env=run.binary_env(directory) | (environment or {}),
        )
        written = {}
        for path in sorted(directory.iterdir()):
            if path.name not in (files or {}) and path.is_file():
                written[path.name] = {
                    "contents": path.read_text(encoding="utf-8"),
                    "mode": oct(stat.S_IMODE(path.stat().st_mode)),
                }
    return result, written


def outcome(result, *, stdout=True):
    observed = {"exit": result.returncode, "panic": panic_line(result) if result.returncode else ""}
    if stdout:
        observed["stdout"] = result.stdout
    return observed


def exercise_age_tool(binary):
    fixtures = load_fixtures()
    x_secret, x_public = fixtures["x25519"]["secret"], fixtures["x25519"]["public"]
    pq_secret, pq_public = fixtures["hybrid"]["secret"], fixtures["hybrid"]["public"]
    sealed_x, sealed_pq = fixtures["files"]["hello-x25519"], fixtures["files"]["config-hybrid"]
    results = {}

    for label in ("", "unknown"):
        result, _ = tool(binary, "age", *([label] if label else []))
        results[f"age-cli-{label or 'empty'}"] = outcome(result)

    for action, hrp, secret_prefix in (
        ("keygen", "age", "AGE-SECRET-KEY-1"), ("keygen-pq", "age1pq", "AGE-SECRET-KEY-PQ-1"),
    ):
        result, _ = tool(binary, "age", action)
        lines = result.stdout.split("\n")
        created = re.fullmatch(r"# created: (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)", lines[0])
        public = lines[1].removeprefix("# public key: ") if len(lines) > 2 else ""
        converted, _ = tool(binary, "age", "convert", lines[2] if len(lines) > 2 else "")
        results[f"age-cli-{action}"] = {
            "exit": result.returncode,
            "lines": len(lines),
            "created": bool(created) and abs(
                time.time() - calendar.timegm(time.strptime(created[1], "%Y-%m-%dT%H:%M:%SZ"))
            ) < 60,
            "public": bech32_decode(public)[0] if public.startswith(hrp + "1") else public[:8],
            "public-bytes": len(bech32_decode(public)[1]) if public.startswith(hrp + "1") else 0,
            "secret": len(bech32_decode(lines[2])[1]) if lines[2].startswith(secret_prefix) else lines[2][:8],
            "convert": converted.stdout == public + "\n",
        }

    for label, arguments in (
        ("x25519", [x_secret]),
        ("hybrid", [pq_secret]),
        ("both", [f"# keys\r\n{x_secret}\r\n\r\n{pq_secret}\n"]),
        ("lowercase", [x_secret.lower()]),
        ("missing", []),
        ("empty", [""]),
        ("comment", ["# nothing"]),
        ("unknown", ["AGE-PLUGIN-FOO-1QQQQQQ"]),
        ("public", [x_public]),
        ("checksum", [x_secret[:-1] + ("q" if x_secret[-1] != "q" else "p")]),
        ("short", ["AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQ"]),
        ("mixed-case", [x_secret[:20] + x_secret[20:].lower()]),
    ):
        result, _ = tool(binary, "age", "convert", *arguments)
        results[f"age-cli-convert-{label}"] = outcome(result)

    hello = "hello age\n"
    plain = "proxies: []\n"
    for label, arguments, stdin, files in (
        ("x25519", [x_secret, "in.age", "-"], "", {"in.age": sealed_x}),
        ("hybrid", [pq_secret, "in.age", "-"], "", {"in.age": sealed_pq}),
        ("both-keys", [f"{pq_secret}\n{x_secret}", "in.age", "-"], "", {"in.age": sealed_x}),
        ("stdin", [x_secret, "-", "-"], sealed_x, None),
        ("wrong-key", [pq_secret, "in.age", "-"], "", {"in.age": sealed_x}),
        ("wrong-keys", [f"{pq_secret}\n{bech32_encode('AGE-SECRET-KEY-', bytes(range(32)))}", "in.age", "-"],
         "", {"in.age": sealed_x}),
        ("empty-key", ["", "in.age", "-"], "", {"in.age": sealed_x}),
        ("invalid-key", ["nonsense", "in.age", "-"], "", {"in.age": sealed_x}),
        ("plain-invalid-key", ["nonsense", "in.txt", "-"], "", {"in.txt": plain}),
        ("missing-file", [x_secret, "absent.age", "-"], "", None),
        ("three-arguments", [x_secret, "in.age"], "", {"in.age": sealed_x}),
        ("two-arguments", [x_secret], "", None),
        ("crlf", [x_secret, "in.age", "-"], "", {"in.age": sealed_x.replace("\n", "\r\n")}),
        ("leading-space", [x_secret, "in.age", "-"], "", {"in.age": " \n" + sealed_x}),
        ("trailing-space", [x_secret, "in.age", "-"], "", {"in.age": sealed_x + "\n \n"}),
        ("trailing-data", [x_secret, "in.age", "-"], "", {"in.age": sealed_x + "x\n"}),
        ("no-final-newline", [x_secret, "in.age", "-"], "", {"in.age": sealed_x.rstrip("\n")}),
        ("blank-line", [x_secret, "in.age", "-"], "", {"in.age": sealed_x.replace("\n", "\n\n", 2)}),
        ("missing-footer", [x_secret, "in.age", "-"], "", {"in.age": sealed_x.replace(FOOTER + "\n", "")}),
        ("long-line", [x_secret, "in.age", "-"], "", {
            "in.age": sealed_x.replace("\n", "", 2).replace(HEADER, HEADER + "\n", 1),
        }),
    ):
        result, written = tool(binary, "age", "decrypt", *arguments, input_text=stdin, files=files)
        results[f"age-cli-decrypt-{label}"] = outcome(result)

    lines = sealed_x.split("\n")
    binary_data = base64.b64decode("".join(lines[1:-2]))
    for label, change in (
        ("tampered-payload", lambda data: data[:-1] + bytes([data[-1] ^ 1])),
        ("truncated-payload", lambda data: data[:-5]),
        ("tampered-mac", lambda data: data.replace(b"--- ", b"--- A", 1)),
        ("no-payload", lambda data: data[:data.index(b"\n", data.index(b"\n---")) + 1]),
        ("bad-intro", lambda data: data.replace(b"v1", b"v2", 1)),
    ):
        armored = "\n".join([HEADER, *_wrap(base64.b64encode(change(binary_data)).decode()), FOOTER]) + "\n"
        result, _ = tool(binary, "age", "decrypt", x_secret, "in.age", "-", files={"in.age": armored})
        results[f"age-cli-decrypt-{label}"] = outcome(result)

    result, written = tool(binary, "age", "decrypt", x_secret, "in.age", "out.yaml", files={"in.age": sealed_x})
    results["age-cli-decrypt-file"] = outcome(result) | {"written": written}

    large = "".join(f"line {index:06d}\n" for index in range(15000))
    for label, recipients, data in (
        ("x25519", x_public, hello),
        ("x25519-empty", x_public, ""),
        ("x25519-large", x_public, large),
        ("x25519-twice", f"{x_public}\n{x_public}", hello),
    ):
        result, _ = tool(binary, "age", "encrypt", recipients, "-", "-", input_text=data)
        observed = outcome(result, stdout=False)
        if result.returncode == 0:
            plaintext, stanzas = decrypt_x25519(result.stdout, x_secret)
            observed |= {"plaintext": plaintext.decode() == data, "stanzas": stanzas}
            observed |= {"shape": stanza_shape(result.stdout)}
        results[f"age-cli-encrypt-{label}"] = observed

    for label, recipients, data in (("hybrid", pq_public, hello), ("hybrid-large", pq_public, large)):
        result, _ = tool(binary, "age", "encrypt", recipients, "-", "-", input_text=data)
        observed = outcome(result, stdout=False) | {"shape": stanza_shape(result.stdout)}
        opened, _ = tool(binary, "age", "decrypt", pq_secret, "-", "-", input_text=result.stdout)
        observed["round-trip"] = opened.stdout == data
        results[f"age-cli-encrypt-{label}"] = observed

    for label, arguments, stdin, files in (
        ("mixed", [f"{x_public}\n{pq_public}", "-", "-"], hello, None),
        ("invalid", ["age1nonsense", "-", "-"], hello, None),
        ("secret", [x_secret, "-", "-"], hello, None),
        ("empty-recipient", ["", "-", "-"], hello, None),
        ("three-arguments", [x_public, "in.txt"], "", {"in.txt": hello}),
        ("two-arguments", [x_public], "", None),
    ):
        result, _ = tool(binary, "age", "encrypt", *arguments, input_text=stdin, files=files)
        results[f"age-cli-encrypt-{label}"] = outcome(result, stdout=False)

    result, written = tool(binary, "age", "encrypt", x_public, "in.txt", "out.age", files={"in.txt": hello})
    results["age-cli-encrypt-file"] = outcome(result, stdout=False) | {
        "mode": written.get("out.age", {}).get("mode"),
        "plaintext": decrypt_x25519(written["out.age"]["contents"], x_secret)[0].decode() == hello
        if "out.age" in written else False,
    }
    return results


def check(binary, arguments, *, environment=None, files=None, stdin=""):
    import run

    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for name, contents in (files or {}).items():
            (directory / name).write_text(contents, encoding="utf-8")
        result = subprocess.run(
            [binary, "-d", directory, "-t", *arguments], capture_output=True, text=True, timeout=TIMEOUT,
            cwd=directory, input=stdin, env=run.binary_env(directory) | (environment or {}),
        )
    return result.returncode


def exercise_age_config(binary, running_service):
    fixtures = load_fixtures()
    x_secret, x_public = fixtures["x25519"]["secret"], fixtures["x25519"]["public"]
    pq_secret = fixtures["hybrid"]["secret"]
    sealed_ok = encrypt_x25519(CONFIG_OK.encode(), x_public)
    sealed_bad = encrypt_x25519(CONFIG_BAD.encode(), x_public)
    sealed_pq = fixtures["files"]["config-hybrid"]
    results = {}
    for label, arguments, environment, files, stdin in (
        ("flag", ["-age-secret-key", x_secret, "-f", "c.yaml"], None, {"c.yaml": sealed_ok}, ""),
        ("flag-equals", [f"-age-secret-key={x_secret}", "-f", "c.yaml"], None, {"c.yaml": sealed_ok}, ""),
        ("environment", ["-f", "c.yaml"], {"CLASH_AGE_SECRET_KEY": x_secret}, {"c.yaml": sealed_ok}, ""),
        ("flag-over-environment", ["-age-secret-key", x_secret, "-f", "c.yaml"],
         {"CLASH_AGE_SECRET_KEY": "nonsense"}, {"c.yaml": sealed_ok}, ""),
        ("empty-flag-environment", ["-age-secret-key", "", "-f", "c.yaml"],
         {"CLASH_AGE_SECRET_KEY": x_secret}, {"c.yaml": sealed_ok}, ""),
        ("hybrid", ["-age-secret-key", pq_secret, "-f", "c.yaml"], None, {"c.yaml": sealed_pq}, ""),
        ("multiple-keys", ["-age-secret-key", f"{pq_secret}\n{x_secret}", "-f", "c.yaml"], None,
         {"c.yaml": sealed_ok}, ""),
        ("no-key", ["-f", "c.yaml"], None, {"c.yaml": sealed_ok}, ""),
        ("wrong-key", ["-age-secret-key", pq_secret, "-f", "c.yaml"], None, {"c.yaml": sealed_ok}, ""),
        ("invalid-key", ["-age-secret-key", "nonsense", "-f", "c.yaml"], None, {"c.yaml": sealed_ok}, ""),
        ("invalid-key-plain", ["-age-secret-key", "nonsense", "-f", "c.yaml"], None, {"c.yaml": CONFIG_OK}, ""),
        ("invalid-config", ["-age-secret-key", x_secret, "-f", "c.yaml"], None, {"c.yaml": sealed_bad}, ""),
        ("stdin", ["-age-secret-key", x_secret, "-f", "-"], None, None, sealed_ok),
        ("config-string", ["-age-secret-key", x_secret, "-config",
                           base64.b64encode(sealed_ok.encode()).decode()], None, None, ""),
        ("config-environment", ["-age-secret-key", x_secret],
         {"CLASH_CONFIG_STRING": base64.b64encode(sealed_ok.encode()).decode()}, None, ""),
        ("default-file", ["-age-secret-key", x_secret], None, {"config.yaml": sealed_ok}, ""),
        ("leading-newline", ["-age-secret-key", x_secret, "-f", "c.yaml"], None, {"c.yaml": "\n" + sealed_ok}, ""),
    ):
        results[f"age-config-{label}"] = check(
            binary, arguments, environment=environment, files=files, stdin=stdin,
        )

    proxy, controller = available_ports(2, udp=False)
    base = f"mixed-port: {proxy}\nexternal-controller: {LOOPBACK}:{controller}\nsecret: {SECRET}\n"
    with running_service(
        binary, encrypt_x25519((base + "mode: rule\n" + CONFIG_OK).encode(), x_public), proxy,
        environment={"CLASH_AGE_SECRET_KEY": x_secret},
    ) as directory:
        wait_for_controller(controller)
        results["age-config-running-mode"] = request(controller, "/configs")["body"]["mode"]
        for label, payload in (
            ("payload", encrypt_x25519((base + "mode: global\n" + CONFIG_OK).encode(), x_public)),
            ("payload-wrong-key", encrypt_x25519((base + "mode: direct\n").encode(), bech32_encode(
                "age", _x25519_public(bytes(range(32)))))),
            ("payload-plain", base + "mode: direct\n" + CONFIG_OK),
        ):
            status = request(controller, "/configs?force=true", "PUT", value={"payload": payload})["status"]
            results[f"age-config-reload-{label}"] = [status, request(controller, "/configs")["body"]["mode"]]
        (directory / "sealed.yaml").write_text(
            encrypt_x25519((base + "mode: global\n" + CONFIG_OK).encode(), x_public), encoding="utf-8",
        )
        status = request(controller, "/configs?force=true", "PUT", value={"path": str(directory / "sealed.yaml")})
        results["age-config-reload-path"] = [status["status"], request(controller, "/configs")["body"]["mode"]]
    return results


def exercise_age_provider(binary, running_service):
    fixtures = load_fixtures()
    x_secret, x_public = fixtures["x25519"]["secret"], fixtures["x25519"]["public"]
    pq_secret = fixtures["hybrid"]["secret"]
    results = {}
    for label, provider_key in (
        ("valid", x_secret), ("hybrid", pq_secret), ("both", f"{x_secret}\n{pq_secret}"),
        ("empty", ""), ("invalid", "nonsense"), ("comment", "# none"), ("public", x_public),
    ):
        contents = json.dumps({"proxy-providers": {"Sealed": {
            "type": "file", "path": "sealed.yaml", "age-secret-key": provider_key,
        }}})
        results[f"age-provider-config-{label}"] = check(
            binary, ["-f", "c.yaml"], files={"c.yaml": contents},
        )

    files = {
        "own.yaml": fixtures["files"]["provider-hybrid"],
        "global.yaml": encrypt_x25519(proxies("global-1", "global-2").encode(), x_public),
        "wrong.yaml": fixtures["files"]["provider-hybrid"],
        "plain.yaml": proxies("plain-1"),
        "link.txt": encrypt_x25519(
            b"socks://MTIzOjQ1Ng@127.0.0.1:9#link-1\n", x_public,
        ),
    }
    providers = {
        "Own": {"type": "file", "path": "own.yaml", "age-secret-key": pq_secret},
        "Global": {"type": "file", "path": "global.yaml"},
        "Wrong": {"type": "file", "path": "wrong.yaml", "age-secret-key": x_secret},
        "Plain": {"type": "file", "path": "plain.yaml", "age-secret-key": pq_secret},
        "Link": {"type": "file", "path": "link.txt"},
    }
    for label, environment in (
        ("global", {"CLASH_AGE_SECRET_KEY": x_secret}),
        ("no-global", None),
        ("invalid-global", {"CLASH_AGE_SECRET_KEY": "nonsense"}),
    ):
        proxy, controller = available_ports(2, udp=False)
        contents = {
            "mixed-port": proxy, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
            "proxy-providers": providers, "rules": ["MATCH,DIRECT"],
        }
        with running_service(binary, json.dumps(contents), proxy, files=files, environment=environment):
            wait_for_controller(controller)
            for name in providers:
                response = request(controller, f"/providers/proxies/{name}")
                results[f"age-provider-{label}-{name}"] = (
                    [entry["name"] for entry in response["body"]["proxies"]]
                    if response["status"] == 200 else response["status"]
                )
    return results


def exercise_age(binary, running_service):
    results = exercise_age_tool(binary)
    results.update(exercise_age_config(binary, running_service))
    results.update(exercise_age_provider(binary, running_service))
    return results


def generate_fixtures(reference):
    """Records reference-generated keys and hybrid ciphertexts."""
    def call(*arguments, stdin=""):
        result = subprocess.run(
            [reference, "age", *arguments], capture_output=True, text=True, input=stdin, timeout=TIMEOUT,
            check=True,
        )
        return result.stdout

    def pair(action):
        lines = call(action).split("\n")
        return {"secret": lines[2], "public": lines[1].removeprefix("# public key: ")}

    x25519, hybrid = pair("keygen"), pair("keygen-pq")
    fixtures = {
        "x25519": x25519,
        "hybrid": hybrid,
        "files": {
            "hello-x25519": call("encrypt", x25519["public"], "-", "-", stdin="hello age\n"),
            "config-hybrid": call("encrypt", hybrid["public"], "-", "-", stdin=CONFIG_OK),
            "provider-hybrid": call("encrypt", hybrid["public"], "-", "-", stdin=proxies("own-1", "own-2")),
        },
    }
    FIXTURES.write_text(json.dumps(fixtures, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixtures"] and len(sys.argv) == 3:
        generate_fixtures(sys.argv[2])
    else:
        sys.exit("usage: age_cases.py --fixtures <mihomo binary>")
