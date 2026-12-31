"""回环基准应区分首传失败、源站连接与复传，不把不同连接的日志拼成一次回环判定。"""

from contextlib import nullcontext
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import bench_memory as bench
import bench_memory_inbound as inbound
import check_tunnel_retries as check


class TunnelTests(unittest.TestCase):
    def test_only_middle_hop_uses_ipv6(self):
        for module, setup in ((bench, bench.tunnel_config), (inbound, inbound.relay_config)):
            for host in ("127.0.0.1", "::1"):
                with self.subTest(module=module.__name__, host=host), patch.object(
                    module, "available_ports", return_value=(1234, 1235, 1236)
                ) as ports:
                    server, client, ready, proxy = setup("vmess", (None, Mock(), Mock()), {}, host)
                    ports.assert_called_once_with(3, dualstack=host == "::1")
                    self.assertEqual((ready, proxy), (1235, 1236))
                    self.assertEqual(server["listeners"][0]["listen"], host)
                    self.assertEqual(client["proxies"][0]["server"], host)
                    self.assertEqual(server["rules"], ["MATCH,DIRECT"])
                    self.assertEqual(client["rules"], ["MATCH,node"])

    def test_naive_relays_use_the_test_ca_and_matching_transport(self):
        ca, cert, key = Mock(), Mock(), Mock()
        ca.read_text.return_value = "test-root"
        for setup in (bench.tunnel_config, inbound.relay_config):
            for protocol in ("http", "https", "quic"):
                with self.subTest(setup=setup.__name__, protocol=protocol):
                    server, client, _, _ = setup("naive-" + protocol, ((ca, None), cert, key), {}, "127.0.0.1")
                    node, listener = client["proxies"][0], server["listeners"][0]
                    self.assertEqual(node["protocol"], protocol)
                    self.assertEqual(node["sni"], "anytls.test")
                    self.assertNotIn("skip-cert-verify", node)
                    self.assertEqual(node["ca"], "test-root")
                    self.assertEqual("certificate" in listener, protocol != "http")
                    self.assertEqual(listener.get("network", ["tcp"]), ["udp" if protocol == "quic" else "tcp"])

    def test_rejected_source_must_be_active_on_the_same_line(self):
        peers = {("127.0.0.1", 4000)}
        hit = "[TCP] dial DIRECT 127.0.0.1:4000 --> 127.0.0.1:5000 error: reject loopback connection to: t"
        self.assertEqual(check.rejection(hit, peers), {"rejected": True, "active_source": True})
        unrelated = hit.replace(":4000", ":3000").replace(":5000", ":4000")
        other = hit.replace("reject loopback connection", "timeout")
        for text in (unrelated, other + "\n" + unrelated, hit.replace("127.", "::ffff:127.")):
            self.assertEqual(check.rejection(text, peers), {"rejected": True, "active_source": False})
        self.assertEqual(check.rejection(other, peers), {"rejected": False, "active_source": False})

    def test_keep_good_connections_when_opening_stops_early(self):
        contacts = check.Contacts()
        with tempfile.TemporaryDirectory() as root, patch.object(bench, "warm_up"), patch.object(
            check.time, "sleep"
        ), patch.object(bench, "connect", side_effect=[nullcontext(1), nullcontext(2),
                                                      nullcontext(3), ConnectionResetError()]), patch.object(
            bench, "download", side_effect=[None, ConnectionError(), None, OSError(), None]
        ) as transfer:
            log = Path(root) / "proxy.log"
            log.write_text("127.0.0.1:4000 --> t reject loopback connection to: t")
            row = check.exercise(0, 0, log, contacts, 5, 2)
        self.assertEqual((row["attempted"], row["held"], row["repeated"]), (4, 2, 1))
        self.assertEqual([(e["index"], e["stage"]) for e in row["events"]],
                         [(2, "first"), (4, "handshake"), (1, "repeat")])
        self.assertFalse(row["events"][0]["rejected"])  # 本次尝试开始前的日志无效。
        self.assertEqual([c.args for c in transfer.call_args_list],
                         [(1, 1000), (2, 1000), (3, 1000), (1, 32), (3, 32)])


if __name__ == "__main__":
    unittest.main()
