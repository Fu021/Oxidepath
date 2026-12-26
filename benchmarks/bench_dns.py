from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import socket
import socketserver
import struct
import time

from dns_cases import LOOPBACK, read_name, wire_name


HOT_NAME = "cached.benchmark.test."
ANSWER = socket.inet_aton("192.0.2.7")
FAKE_IP_PREFIX = socket.inet_aton("198.18.0.0")[:2]
QUESTION_TYPE = struct.pack("!HH", 1, 1)
QUERY_TIMEOUT = 0.5
CACHE_TTL = 300


class DnsOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        packet, transport = self.request
        _, offset = read_name(packet, 12)
        question = packet[12:offset + 4]
        if question[-4:] != QUESTION_TYPE:
            return
        header = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        record = b"\xc0\x0c" + QUESTION_TYPE + struct.pack("!IH", CACHE_TTL, len(ANSWER)) + ANSWER
        self.server.queries += 1
        transport.sendto(header + question + record, self.client_address)


class DnsServer(socketserver.UDPServer):
    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.queries = 0


def dns_exchange(client, name, identifier, fake_ip):
    question = wire_name(name) + QUESTION_TYPE
    packet = struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0) + question
    client.send(packet)
    check_reply(client.recv(512), name, question, identifier, fake_ip)


def check_reply(response, name, question, identifier, fake_ip):
    if len(response) < 12:
        raise ValueError("truncated DNS response")
    received_id, flags, questions, answers, _, _ = struct.unpack_from("!6H", response)
    if (received_id != identifier or flags & 0x820F != 0x8000 or questions != 1
            or answers != 1 or response[12:12 + len(question)] != question):
        raise ValueError("unexpected DNS response")
    answer_name, offset = read_name(response, 12 + len(question))
    kind, record_class, _, length = struct.unpack_from("!HHIH", response, offset)
    answer = response[offset + 10:offset + 10 + length]
    expected = answer.startswith(FAKE_IP_PREFIX) if fake_ip else answer == ANSWER
    if (answer_name != name or (kind, record_class, length, len(answer)) != (1, 1, 4, 4)
            or not expected):
        raise ValueError("unexpected DNS answer")


def dns_burst(clients, name, first_id):
    """每个端口发送相同的问题，校验每份应答是否带回了各自的请求编号。"""
    question = wire_name(name) + QUESTION_TYPE
    start = time.monotonic()
    for index, client in enumerate(clients):
        identifier = (first_id + index) & 0xFFFF
        client.send(struct.pack("!6H", identifier, 0x0100, 1, 0, 0, 0) + question)
    for index, client in enumerate(clients):
        check_reply(client.recv(512), name, question, (first_id + index) & 0xFFFF, False)
    return (time.monotonic() - start) * 1e3


def burst_load(port, seconds, workers, phase):
    """同名并发查询。上一批全部完成才换域名，超时或错误让本次测量失效。"""
    samples = []
    with ExitStack() as stack:
        clients = [stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) for _ in range(workers)]
        for client in clients:
            client.settimeout(QUERY_TIMEOUT)
            client.connect((LOOPBACK, port))
        start = time.monotonic()
        while not samples or time.monotonic() - start < seconds:
            name = f"{phase}-{len(samples)}.benchmark.test."
            samples.append(dns_burst(clients, name, len(samples) * workers))
        duration = time.monotonic() - start
    count = len(samples) * workers
    return {
        "seconds": duration, "bursts": len(samples), "attempted": count, "completed": count,
        "queries_per_second": count / duration, "errors": 0, "timeouts": 0,
    }, samples


def dns_load(port, seconds, workers, phase, fake_ip, *, cache_only=False):
    def query(worker, deadline):
        samples = []
        attempted = errors = timeouts = 0
        with socket.socket(type=socket.SOCK_DGRAM) as client:
            client.settimeout(QUERY_TIMEOUT)
            client.connect((LOOPBACK, port))
            while (started := time.monotonic()) < deadline:
                name = HOT_NAME if cache_only or attempted % 2 == 0 else f"{phase}-{worker}-{attempted}.benchmark.test."
                try:
                    dns_exchange(client, name, attempted & 0xFFFF, fake_ip)
                except TimeoutError:
                    timeouts += 1
                except (OSError, ValueError, IndexError, struct.error):
                    errors += 1
                else:
                    samples.append((time.monotonic() - started) * 1e3)
                attempted += 1
        return attempted, errors, timeouts, samples

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(query, worker, start + seconds) for worker in range(workers)]
        results = [future.result() for future in futures]
    duration = time.monotonic() - start
    samples = [sample for _, _, _, worker_samples in results for sample in worker_samples]
    return {
        "seconds": duration,
        "attempted": sum(attempted for attempted, _, _, _ in results),
        "completed": len(samples),
        "queries_per_second": len(samples) / duration,
        "errors": sum(errors for _, errors, _, _ in results),
        "timeouts": sum(timeouts for _, _, timeouts, _ in results),
    }, samples
