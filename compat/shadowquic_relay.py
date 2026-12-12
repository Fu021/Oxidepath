"""Loopback UDP relay for ShadowQUIC handshake and extension observations."""

from contextlib import ExitStack, contextmanager
from select import select
from threading import Event, Thread
import time

from controller_cases import LOOPBACK
from udp_cases import udp_socket


class FixedBit:
    """Observe both directions without delaying or modifying packets."""

    release = None

    def __init__(self, upstream):
        self.upstream = upstream
        self.client = set()
        self.server = set()

    def capture(self, packet):
        self.client.add(bool(packet[0] & 0x40))
        return True

    def capture_reply(self, packet):
        self.server.add(bool(packet[0] & 0x40))

    def observed(self):
        return {"client": self.client == {True}, "server": self.server == {True}}


@contextmanager
def relay(flight):
    with udp_socket() as sock, ExitStack() as sockets:
        stop = Event()

        def forward():
            # The proxy address seen by the client stays constant. Use a
            # distinct return path for each source socket, so a late close
            # from the previous connection cannot redirect handshake replies.
            links, peers = {}, {}
            pending = []
            while not stop.is_set():
                wait = 0.04
                if flight.release is not None:
                    left = flight.release - time.monotonic()
                    if left <= 0:
                        flight.before_reply = flight.delivered.is_set()
                        flight.release = None
                        for reply, peer in pending:
                            sock.sendto(reply, peer)
                        pending.clear()
                    else:
                        wait = min(wait, left)
                for ready in select([sock, *peers], [], [], wait)[0]:
                    data, source = ready.recvfrom(65535)
                    if ready is sock:
                        if not flight.capture(data):
                            continue
                        if source not in links:
                            link = sockets.enter_context(udp_socket())
                            links[source] = link
                            peers[link] = source
                        links[source].sendto(data, (LOOPBACK, flight.upstream))
                    elif source == (LOOPBACK, flight.upstream):
                        flight.capture_reply(data)
                        if flight.release is not None:
                            pending.append((data, peers[ready]))
                        else:
                            sock.sendto(data, peers[ready])

        worker = Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield sock.getsockname()[1]
        finally:
            stop.set()
            worker.join()
