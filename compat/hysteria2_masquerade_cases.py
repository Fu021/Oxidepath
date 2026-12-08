from contextlib import ExitStack, contextmanager
from email import policy
from email.parser import BytesParser
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import ssl
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread

from controller_cases import LOOPBACK, SECRET, TIMEOUT
from hysteria2_cases import PASSWORD
from reload_cases import available_ports, wait_for_controller
from shadowsocks_cases import stream_origin
from tls_fixtures import certificate_authority, issue_certificate


NAME = "hysteria2-site.test"
AUTH = {"hysteria-auth": PASSWORD, "hysteria-cc-rx": "0"}
MODIFIED = 1700000000
EARLIER = formatdate(MODIFIED - 60, usegmt=True)
CURRENT = formatdate(MODIFIED, usegmt=True)


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.serve(b"")

    def do_POST(self):
        self.serve(self.rfile.read(int(self.headers.get("Content-Length", "0"))))

    def serve(self, body):
        result = json.dumps({
            "method": self.command, "path": self.path,
            "host": self.headers["Host"], "request": self.headers.get("X-Fixture"),
            "body": body.decode("utf-8"),
        }).encode("utf-8")
        self.send_response(201 if self.command == "POST" else 200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(result)))
        self.send_header("X-Fixture-Origin", "loopback")
        self.end_headers()
        self.wfile.write(result)

    def log_message(self, *args):
        pass


@contextmanager
def origin_server(tls=None):
    with ThreadingHTTPServer((LOOPBACK, 0), Origin) as origin:
        if tls is not None:
            origin.socket = tls.wrap_socket(origin.socket, server_side=True)
        worker = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()
        try:
            yield origin.server_port
        finally:
            origin.shutdown()
            worker.join()


def probe(fixture, port, authority, requests):
    result = subprocess.run(
        [fixture, "--request", f"{LOOPBACK}:{port}", authority, NAME],
        input=json.dumps(requests), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, timeout=2 * TIMEOUT,
    )
    assert result.returncode == 0, result.stderr
    observed = json.loads(result.stdout)
    for response in observed:
        headers = response["headers"]
        response["headers"] = {
            key: value for key, value in headers.items()
            if key in {"content-type", "content-range", "location", "allow", "hysteria-udp", "hysteria-cc-rx", "x-fixture-origin", "x-fixture-tcp-echo"}
        }
        if headers.get("content-type") == "application/json":
            response["body"] = json.loads(response["body"])
        elif headers.get("content-type", "").startswith("multipart/byteranges;"):
            multipart = BytesParser(policy=policy.default).parsebytes(
                f"Content-Type: {headers['content-type']}\r\n\r\n{response['body']}".encode("utf-8"),
            )
            response["headers"]["content-type"] = "multipart/byteranges"
            response["body"] = [
                {"range": part["Content-Range"], "type": part["Content-Type"], "body": part.get_content()}
                for part in multipart.iter_parts()
            ]
    return observed


def request(path, *, authority=NAME, method="GET", headers=None, body=""):
    return {"method": method, "url": f"https://{authority}{path}", "headers": headers or {}, "body": body}


def exercise_hysteria2_masquerade(binary, fixture, running_service):
    results = {}
    with TemporaryDirectory() as temp, origin_server() as origin, stream_origin() as tcp_origin, ExitStack() as stack:
        directory = Path(temp)
        authority = certificate_authority(directory)
        certificate, key = issue_certificate(
            directory, authority, "hysteria2-site",
            f"subjectAltName=DNS:{NAME}\nextendedKeyUsage=serverAuth\n",
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        secure = stack.enter_context(origin_server(tls))
        site = directory / "www"
        site.mkdir()
        (site / "index.html").write_text("<h1>Hysteria2 loopback</h1>\n", encoding="utf-8")
        (site / "hello.txt").write_text("abcdefghij", encoding="utf-8")
        os.utime(site / "hello.txt", ns=(MODIFIED * 10**9, MODIFIED * 10**9 + 500000000))
        (site / "empty.txt").touch()
        (site / "nested").mkdir()
        (site / "nested" / "index.html").write_text("<p>Nested</p>\n", encoding="utf-8")
        (site / "listing").mkdir()
        (site / "listing" / "alpha.txt").write_text("alpha", encoding="utf-8")
        (site / "listing" / "z & b.txt").write_text("z", encoding="utf-8")
        unreachable, = available_ports(1)
        for label, masquerade, cases in (
            ("default", "", {
                "missing": request("/missing"),
                "wrong-method": request("/auth", authority="hysteria", headers=AUTH),
                "bad-password": request("/auth", authority="hysteria", method="POST", headers=AUTH | {"hysteria-auth": "wrong"}),
            }),
            ("file", site.as_uri(), {
                "index": request("/"), "text": request("/hello.txt"),
                "head": request("/hello.txt", method="HEAD"),
                "range": request("/hello.txt", headers={"range": "bytes=2-4"}),
                "range-outside": request("/hello.txt", headers={"range": "bytes=12-14"}),
                "range-suffix": request("/hello.txt", headers={"range": "bytes=-2"}),
                "ranges-multipart": request("/hello.txt", headers={"range": "bytes=0-1,6-8"}),
                "ranges-ignore-outside": request("/hello.txt", headers={"range": "bytes=8-9,12-14"}),
                "ranges-overlap-exceeds-length": request("/hello.txt", headers={"range": "bytes=0-7,0-8"}),
                "range-malformed": request("/hello.txt", headers={"range": "bytes=5-2"}),
                "range-empty-content": request("/empty.txt", headers={"range": "bytes=0-"}),
                "if-modified-unchanged": request("/hello.txt", headers={"if-modified-since": CURRENT}),
                "if-modified-changed": request("/hello.txt", headers={"if-modified-since": EARLIER}),
                "if-unmodified-failed": request("/hello.txt", headers={"if-unmodified-since": EARLIER}),
                "if-none-match": request("/hello.txt", headers={"if-none-match": "*"}),
                "if-match-failed": request("/hello.txt", headers={"if-match": '"fixture"'}),
                "if-range-unchanged": request("/hello.txt", headers={"range": "bytes=2-4", "if-range": CURRENT}),
                "if-range-changed": request("/hello.txt", headers={"range": "bytes=2-4", "if-range": EARLIER}),
                "listing": request("/listing/"),
                "post-file": request("/hello.txt", method="POST"),
                "directory-redirect": request("/nested"),
                "existing-index-redirect": request("/nested/index.html"),
                "missing": request("/missing"),
            }),
            ("reverse", f"http://{LOOPBACK}:{origin}/prefix?base=1", {
                "path-host-query": request("/hello?q=7", headers={"x-fixture": "get"}),
                "post-body": request("/submit", method="POST", headers={"x-fixture": "post", "content-length": "13"}, body="through-http3"),
                "bad-auth-forwarded": request("/auth", authority="hysteria", method="POST", headers=AUTH | {"hysteria-auth": "wrong"}),
            }),
            ("reverse-tls", f"https://{LOOPBACK}:{secure}/prefix", {
                "certificate-ignored": request("/hello"),
            }),
            ("blocked-route", f"http://{LOOPBACK}:{origin}/prefix", {
                "rule-rejected": request("/hello"),
            }),
            ("upstream-error", f"http://{LOOPBACK}:{unreachable}", {"bad-gateway": request("/")}),
        ):
            upstream, controller = available_ports(2, udp=True)
            listener = {
                "name": "Site", "type": "hysteria2", "listen": LOOPBACK, "port": upstream,
                "users": {"echo": PASSWORD}, "certificate": certificate.read_text(),
                "private-key": key.read_text(), "masquerade": masquerade,
            }
            config = {
                "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
                "listeners": [listener],
                "rules": ([f"DST-PORT,{origin},REJECT"] if label == "blocked-route" else []) + ["MATCH,DIRECT"],
            }
            with running_service(binary, json.dumps(config), controller):
                wait_for_controller(controller)
                cases["auth"] = request("/auth", authority="hysteria", method="POST", headers=AUTH)
                if label in ("default", "file", "reverse", "reverse-tls"):
                    cases["post-auth-page"] = request("/hello.txt")
                    cases["repeat-auth"] = request("/auth", authority="hysteria", method="POST", headers=AUTH | {"hysteria-auth": "wrong"})
                if label in ("file", "reverse"):
                    cases["site-and-tcp"] = {
                        "target": f"{LOOPBACK}:{tcp_origin}", "payload": "same-connection-tcp",
                        "page": request("/hello.txt"),
                    }
                observed = probe(fixture, upstream, authority[0], list(cases.values()))
                for scenario, response in zip(cases, observed, strict=True):
                    results[f"hysteria2-masquerade-{label}-{scenario}"] = response
    return results
