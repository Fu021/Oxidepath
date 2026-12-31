"""内存基准必须完整读取握手和双向负载，不能将断流当成一次有效采样。"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
import argparse
import json
import os
import socket
import unittest
from unittest.mock import patch

import bench_memory as bench
import bench_memory_inbound as inbound
import bench_memory_tun as tun
import bench_udp


class MappingTests(unittest.TestCase):
    @patch("bench_memory.time.sleep")
    @patch("bench_memory.dns_query")
    def test_mapping_uses_distinct_addresses_and_samples_beyond_capacity(self, query, sleep):
        answers = bench.mapping_answers(bench.MAPPING_QUERIES)
        self.assertEqual(len(answers), 8192)
        self.assertEqual(len(set(answers.values())), len(answers))
        query.side_effect = lambda port, name, kind: {
            "flags": "8580", "answers": [[name, kind, 1, 1, answers[name, kind][0]]],
        }
        samples, ttls = bench.query_mappings(53, answers, lambda: query.call_count)
        self.assertEqual(ttls, {1: 8192})
        self.assertEqual(samples["idle"], 0)
        self.assertEqual(samples["queries-4096"], 4096)
        self.assertEqual([samples[key] for key in ("queries-8192", "idle-10", "idle-70")], [8192] * 3)
        self.assertEqual(sleep.call_count, 2)

    @patch("bench_memory.dns_query", return_value={"flags": "8580", "answers": [["n0", 1, 1, 1, "127.0.0.1"]]})
    def test_mapping_rejects_incorrect_answers(self, query):
        with self.assertRaisesRegex(RuntimeError, "did not return"):
            bench.query_mappings(53, bench.mapping_answers(1), lambda: None)


class ReloadTests(unittest.TestCase):
    @patch("bench_memory.time.sleep")
    @patch("bench_memory.urllib.request.urlopen")
    def test_reload_samples_preserve_the_default_and_the_last_interval(self, urlopen, sleep):
        def sample():
            return urlopen.call_count

        default = bench.measure_reloads(1080, "config.yaml", sample)
        self.assertEqual(default, {"reloaded-1": 1, "reloaded-10": 10})
        self.assertEqual(urlopen.call_count, 10)
        self.assertEqual(sleep.call_count, 10)
        urlopen.reset_mock()
        sleep.reset_mock()
        samples = bench.measure_reloads(1080, "config.yaml", sample, 23, 60)
        self.assertEqual(samples, {"reloaded-1": 1, "reloaded-10": 10, "reloaded-20": 20,
                                   "reloaded-23": 23, "reload_settled": 23})
        self.assertEqual(urlopen.call_count, 23)
        self.assertEqual(sleep.call_count, 24)
        sleep.assert_called_with(60)
        request, = urlopen.call_args.args
        self.assertEqual(request.get_method(), "PUT")
        self.assertEqual(json.loads(request.data), {"path": "config.yaml"})


class RelayConfigTests(unittest.TestCase):
    def test_naive_memory_partitions_apply_to_both_directions(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as directory:
            credentials = bench.server_credentials(Path(directory))
            for protocol, count in (("naive-http", None), ("naive-https", 5), ("naive-quic", 5)):
                for make in (bench.tunnel_config, inbound.relay_config):
                    with self.subTest(protocol=protocol, config=make.__name__):
                        service, config, _, _ = make(protocol, credentials, {}, bench.LOOPBACK)
                        self.assertNotIn("insecure-concurrency", service["listeners"][0])
                        self.assertEqual(config["proxies"][0].get("insecure-concurrency"), count)


class UnsupportedTransportTests(unittest.TestCase):
    def test_rejects_must_match_the_exact_transport_and_role(self):
        for protocol, kind in (("naive-https", "naive"), ("sudoku-v2-quic", "sudoku")):
            with self.subTest(protocol=protocol):
                error = RuntimeError(f"unknown listener type '{kind}'")
                self.assertTrue(bench.unsupported_transport("meow", protocol, error, inbound=True))
                self.assertIsNone(bench.unsupported_transport("candidate", protocol, error, inbound=True))
                self.assertIsNone(bench.unsupported_transport("meow", protocol, error))
                reset = ConnectionResetError("connection reset by peer")
                self.assertIsNone(bench.unsupported_transport("meow", protocol, reset))
                reset.add_note(f"dial failed: unsupported proxy type: {kind}")
                self.assertTrue(bench.unsupported_transport("meow", protocol, reset))
                self.assertIsNone(bench.unsupported_transport("meow", "shadowquic", reset))

    def test_only_explicit_unsupported_protocol_can_be_skipped(self):
        listener = RuntimeError("meow did not start: unknown listener type 'shadowquic'")
        failed = ConnectionResetError("peer closed")
        check = bench.unsupported_transport
        self.assertIsNone(check("meow", "shadowquic", failed))
        self.assertIsNone(check("meow", "shadowquic", listener))
        self.assertIsNone(check("candidate", "shadowquic", listener, inbound=True))
        self.assertEqual(check("meow", "shadowquic", listener, inbound=True)["binary"], "meow")
        failed.add_note("dial failed: unsupported proxy type: shadowquic")
        self.assertIsNone(check("candidate", "shadowquic", failed))
        self.assertIsNone(check("meow", "tuic", failed))
        self.assertIsNone(check("meow", "shadowquic", failed, inbound=True))
        self.assertEqual(check("meow", "shadowquic-bbr", failed), {
            "protocol": "shadowquic-bbr", "binary": "meow", "reason": "unsupported proxy type: shadowquic",
        })


class UdpRouteTests(unittest.TestCase):
    def test_xudp_uses_matching_single_hop_listener(self):
        parser = argparse.ArgumentParser()
        bench_udp.add_udp_routes(parser)
        self.assertEqual(bench_udp.udp_selection(parser.parse_args([])), ("socks5", None, "--udp-socks5-via"))
        for protocol in ("vless", "vmess"):
            args = parser.parse_args(["--udp-xudp", protocol])
            destination, via, flag = bench_udp.udp_selection(args)
            self.assertEqual((destination, via, flag), (protocol, "direct", "--udp-xudp"))
            with (
                self.subTest(protocol=protocol),
                patch.object(bench_udp, "available_ports", return_value=range(1000, 1006)),
                patch.object(bench_udp, "running_service", autospec=True, return_value=nullcontext()) as serve,
                patch.object(bench_udp, "wait_for_controller"),
                bench.udp_route(None, via, destination) as (route, hops),
            ):
                node, = route["proxies"]
                self.assertEqual(serve.call_count, 1)
                self.assertEqual(serve.call_args.kwargs["environment"], {"DISABLE_LOOPBACK_DETECTOR": "true"})
                inbound, = json.loads(serve.call_args.args[1])["listeners"]
                self.assertEqual(node["type"], protocol)
                self.assertEqual(inbound["type"], protocol)
                self.assertEqual(node["packet-encoding"], "xudp")
                self.assertEqual(node["uuid"], inbound["users"][0]["uuid"])
                self.assertEqual(inbound["port"], node["port"])
                self.assertEqual(hops, {"last": (1001, None)})

    def test_default_uses_direct_without_hop_checks(self):
        with bench.udp_route(None, None) as (route, hops):
            self.assertEqual(route, {"rules": ["MATCH,DIRECT"]})
            self.assertFalse(hops)

    def test_explicit_last_hop_and_first_node(self):
        for destination in ("socks5", "ss"):
            for via in ("direct", "socks5", "ss"):
                with (
                    self.subTest(via=via, last=destination),
                    patch.object(bench_udp, "available_ports", return_value=range(1000, 1006)),
                    patch.object(bench_udp, "running_service", autospec=True, return_value=nullcontext()) as serve,
                    patch.object(bench_udp, "wait_for_controller"),
                    bench.udp_route(None, via, destination) as (route, hops),
                ):
                    node, *first = route["proxies"]
                    for call in serve.call_args_list:
                        self.assertIsNone(call.kwargs.get("environment"))
                    self.assertEqual(node["type"], destination)
                    self.assertEqual(hops["last"], (1001, None))
                    self.assertEqual(serve.call_args_list[0].args[2], 1000 if destination == "socks5" else 1005)
                    if via == "direct":
                        self.assertNotIn("dialer-proxy", node)
                        self.assertFalse(first)
                        self.assertNotIn("first", hops)
                    else:
                        self.assertEqual(node["dialer-proxy"], first[0]["name"])
                        self.assertEqual(first[0]["type"], via)
                        self.assertEqual(hops["first"], (1003, node["port"]))

    def test_each_hop_tracks_only_udp_to_the_expected_port(self):
        def entry(network, port):
            return {"metadata": {"network": network, "destinationPort": port}}

        rows = {
            1: {"connections": [entry("tcp", 80), entry("udp", 80), entry("udp", "80"), entry("udp", 443)]},
            2: {"connections": [entry("udp", "443"), entry("udp", "443"), entry("tcp", 443)]},
        }
        hops = {"last": (1, None), "first": (2, 443)}
        with patch.object(bench_udp, "snapshot", side_effect=rows.get):
            self.assertEqual(bench.udp_hop_counts(hops, 80, 2), {"last": 2, "first": 2})
            rows[2] = {"connections": None}
            with self.assertRaisesRegex(RuntimeError, "first has 0 UDP sessions"):
                bench.udp_hop_counts(hops, 80, 2)
            with self.assertRaisesRegex(RuntimeError, "last has 1 UDP sessions"):
                bench.udp_hop_counts(hops, 443, 2)


class UdpCloseTests(unittest.TestCase):
    def test_single_echo_precedes_sample_and_does_not_shift_later_samples(self):
        for mode in (None, "quiet", "echo"):
            now = 100
            calls = []

            def advance(seconds):
                nonlocal now
                now += seconds

            def probe(port):
                calls.append((now, port))
                advance(0.25)

            with (
                self.subTest(mode=mode),
                patch.object(bench.time, "monotonic", lambda: now),
                patch.object(bench.time, "sleep", advance),
                patch.object(bench, "additional_echo", probe),
            ):
                records = bench.observe_udp_close(1234, lambda: {"count": len(calls)}, mode)
                self.assertEqual(calls, [(166, 1234)] if mode == "echo" else [])
                self.assertEqual(records["closed-70"]["elapsed_seconds"], 70)
                if mode:
                    self.assertEqual(records["closed-65"]["count"], 0)
                    self.assertEqual(records["closed-66"]["count"], int(mode == "echo"))
                    self.assertEqual(records["closed-66"]["elapsed_seconds"], 66.25 if mode == "echo" else 66)
                    self.assertEqual(records["closed-91"]["elapsed_seconds"], 91)
                else:
                    self.assertEqual(list(records), ["closed-10", "closed-70"])

    def test_an_extra_echo_must_succeed(self):
        with patch.object(bench.time, "sleep"), patch.object(bench, "additional_echo", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                bench.observe_udp_close(1234, dict, "echo")


class TransferTests(unittest.TestCase):
    def test_tun_upload_checks_content_and_preserves_the_next_request(self):
        for corrupt in (False, True):
            client, peer = socket.socketpair()
            with self.subTest(corrupt=corrupt), ThreadPoolExecutor(1) as pool, client:
                client.settimeout(5)
                peer.settimeout(5)
                worker = pool.submit(tun.serve, peer)
                client.sendall(b"\x05\x01\x00")
                self.assertEqual(tun.receive(client, 2), b"\x05\x00")
                client.sendall(b"\x05\x01\x00\x01\xcb\x00\x71\x01\x00\x50")
                self.assertEqual(tun.receive(client, 10), b"\x05\x00\x00\x01" + bytes(6))
                tun.upload(client, 65537)
                tun.checked_download(client, 37)
                if corrupt:
                    client.sendall(bytes(7) + b"\x04xxxy")
                    self.assertEqual(client.recv(1), b"")
                else:
                    tun.upload(client, 37)
            worker.result()

    def test_tun_upload_rejects_cut_off_transfers(self):
        client, peer = socket.socketpair()
        with client, peer:
            peer.sendall(b"xxx")
            peer.shutdown(socket.SHUT_WR)
            with self.assertRaises(ConnectionError):
                tun.checked_payload(client, 4)

    def test_tun_reuse_rejects_truncated_and_incorrect_responses(self):
        for response in (b"xxx", b"xxxy", b"xxxx"):
            client, peer = socket.socketpair()
            with self.subTest(response=response), client, peer:
                client.settimeout(5)
                peer.sendall(response)
                peer.shutdown(socket.SHUT_WR)
                with nullcontext() if response == b"xxxx" else self.assertRaises(ConnectionError):
                    tun.checked_download(client, 4)
                self.assertEqual(peer.recv(4), b"\0\0\0\4")

    def test_tun_reuse_preserves_clients_and_records_each_peak(self):
        clients = [object(), object()]
        samples = {}
        with patch.object(tun.time, "sleep") as sleep, \
                patch.object(tun.time, "monotonic", side_effect=[1, 2, 7, 8, 23, 24]), \
                patch.object(tun, "memory", return_value={"rss_mib": 10}), \
                patch.object(tun, "transfer_all", return_value={"rss_mib": 12}) as transfer:
            tun.reuse_connections(clients, 123, samples)
        self.assertEqual([call.args for call in sleep.call_args_list], [(5,), (15,)])
        self.assertEqual(transfer.call_count, 3)
        for call in transfer.call_args_list:
            self.assertIs(call.args[0], clients)
        for pause in (1, 5, 15):
            self.assertEqual(samples[f"open-idle-{pause}s"]["rss_mib"], 10)
            self.assertEqual(samples[f"resumed-{pause}s-peak"]["payload_mbit_s"], 16)

    def handshake(self, listener, address):
        peer, _ = listener.accept()
        with peer:
            peer.settimeout(5)
            self.assertEqual(peer.recv(3, socket.MSG_WAITALL), b"\x05\x01\x00")
            peer.sendall(b"\x05\x00")
            request = peer.recv(10, socket.MSG_WAITALL)
            self.assertEqual(request, b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
            peer.sendall(b"\x05\x00\x00")
            peer.sendall(address)
            if len(address) > 6:
                bench.serve(peer)

    def test_both_address_families_and_bidirectional_load(self):
        for address in (b"\x01" + bytes(6), b"\x04" + bytes(18)):
            with self.subTest(atyp=address[0]), socket.create_server((bench.LOOPBACK, 0)) as listener, \
                    ThreadPoolExecutor(max_workers=1) as worker:
                listener.settimeout(5)
                handler = worker.submit(self.handshake, listener, address)
                with bench.connect(listener.getsockname()[1], 80, initial_download=1000) as client:
                    for transfer in (bench.download, bench.upload, bench.download):
                        peak = bench.transfer_all([client], 65537, os.getpid(), transfer)
                        self.assertGreater(peak["rss_mib"], 0)
                handler.result()

    def test_truncated_socks_reply(self):
        with socket.create_server((bench.LOOPBACK, 0)) as listener, ThreadPoolExecutor(max_workers=1) as worker:
            listener.settimeout(5)
            handler = worker.submit(self.handshake, listener, b"\x01" + bytes(5))
            with self.assertRaises(ConnectionError):
                with bench.connect(listener.getsockname()[1], 80):
                    self.fail("accepted a partial bound port")
            handler.result()

    def test_incomplete_transfer_fails_the_batch(self):
        for transfer in (bench.download, bench.upload):
            client, peer = socket.socketpair()
            with self.subTest(direction=transfer.__name__), client, peer:
                client.settimeout(5)
                peer.shutdown(socket.SHUT_WR)
                with self.assertRaises(ConnectionError):
                    bench.transfer_all([client], 32, os.getpid(), transfer)

    def test_transfer_peak_includes_every_batch_and_partial_last_batch(self):
        seen = []

        def transfer(client, size):
            seen.append((client, size))

        # 每批一个任务，固定采样顺序。单独覆盖尾批不足一整批的情况。
        with patch.object(bench, "memory", side_effect=lambda _: {"rss_mib": (10, 11, 15, 12)[len(seen)]}):
            peak = bench.transfer_all(range(3), 32, 1, transfer, batch=1)
        self.assertEqual(peak["rss_mib"], 15)
        self.assertEqual(seen, [(0, 32), (1, 32), (2, 32)])
        seen.clear()
        bench.transfer_all(range(5), 16, os.getpid(), transfer, batch=2)
        self.assertCountEqual(seen, [(index, 16) for index in range(5)])

    def test_record_retries_without_changing_connection_count(self):
        outcomes = [nullcontext(), TimeoutError("first"), ConnectionError("second"), nullcontext()]
        with (
            patch.object(bench, "warm_up"), patch.object(bench.time, "sleep"),
            patch.object(bench, "connect", side_effect=outcomes),
            patch.object(bench, "memory", side_effect=[{"anonymous_mib": v} for v in (2, 4, 3)]),
        ):
            row = bench.measure_connections(0, 0, 0, 2, 0, attempts=3)
        self.assertEqual(row["kib_per_connection"], 1024)
        self.assertEqual(row["connection_retries"], 2)
        self.assertEqual(row["retry_details"], [
            {"connection": 2, "attempt": 1, "error": "TimeoutError('first')"},
            {"connection": 2, "attempt": 2, "error": "ConnectionError('second')"},
        ])

    def test_failed_setup_identifies_the_incomplete_connection(self):
        with (
            patch.object(bench, "warm_up"), patch.object(bench.time, "sleep"), patch.object(bench, "memory"),
            patch.object(bench, "connect", side_effect=[nullcontext(), TimeoutError(), TimeoutError()]),
        ):
            with self.assertRaisesRegex(ConnectionError, "connection 2/3 attempt 2: TimeoutError"):
                bench.measure_connections(0, 0, 0, 3, 0, attempts=2)


if __name__ == "__main__":
    unittest.main()
