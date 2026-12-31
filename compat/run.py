import argparse
import base64
from contextlib import contextmanager, nullcontext
import gzip
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import socketserver
import stat
import struct
import subprocess
import tempfile
import threading
import time
import traceback

from amnezia_keepalive_cases import exercise_amnezia_keepalive
from amnezia_wireguard_cases import exercise_amnezia_wireguard, exercise_amnezia_wireguard_cookie
from amnezia_wireguard_handshake_cases import exercise_amnezia_wireguard_handshake
from amnezia_wireguard_timing_cases import exercise_amnezia_wireguard_timing
from amnezia_wireguard_v3_cases import exercise_amnezia_wireguard_v3
from anytls_cases import exercise_anytls, exercise_anytls_wire
from anytls_dialer_cases import exercise_dialer_proxy_anytls
from anytls_ech_cases import exercise_anytls_ech
from anytls_fingerprint_cases import exercise_anytls_fingerprints
from anytls_idle_cases import exercise_anytls_idle
from anytls_inbound_cases import exercise_anytls_inbound
from anytls_options_cases import exercise_anytls_options
from anytls_shadowtls_cases import exercise_anytls_shadowtls
from session_log_cases import exercise_session_logs, exercise_sudoku_logs
from shadowtls_log_cases import exercise_shadowtls_logs
from health_log_cases import exercise_health_log
from provider_group_cases import exercise_provider_group_changes
from provider_health_cases import exercise_provider_health_batch, exercise_provider_health_refresh
from asn_cases import exercise_asn
from assets import cached_archive, verify_archive
from observations import candidate_baseline, same_value
from datagram_socket_cases import exercise_datagram_socket_options
from dial_families_cases import exercise_dial_families
from dial_retry_cases import exercise_dial_retry
from datagram_chain_cases import exercise_datagram_chain, exercise_quic_chain
from socks5_dialer_cases import exercise_socks5_dialer
from dialer_proxy_cases import (
    exercise_dialer_provider, exercise_dialer_proxy, exercise_dialer_proxy_metadata,
    exercise_dialer_proxy_udp,
)
from dialer_proxy_shadowsocks_cases import (
    exercise_dialer_proxy_shadowsocks, exercise_dialer_proxy_ss_plugins, exercise_dialer_proxy_ss_udp,
)
from direct_node_cases import exercise_direct_node
from dns_cases import (
    dns_config, dns_query, dns_upstream, exercise_dns, exercise_dns_rcode, exercise_fake_dns,
    exercise_dns_debug_log, exercise_dns_stale, exercise_named_plain_upstream, upstream_config,
)
from dns_fake_ip_rule_cases import exercise_fake_ip_lists, exercise_fake_ip_rules
from dns_direct_cases import exercise_dns_direct
from dns_fallback_cases import exercise_dns_fallback
from dns_listen_cases import exercise_dns_listen
from dns_policy_cases import exercise_dns_policy
from dns_quic_route_cases import exercise_dns_quic_routes
from dns_reuse_h3_cases import exercise_dns_reuse_h3
from dns_ipv6_timeout_cases import exercise_dns_ipv6_timeout
from doh_redirect_and_override_cases import exercise_doh_redirect_and_overrides
from dns_bootstrap_proxy_cases import exercise_dns_bootstrap_proxy
from dns_upstream_params_cases import exercise_dns_upstream_params
from dns_wire_cases import exercise_dns_wire
from proxy_leniency_cases import exercise_proxy_leniency
from group_resilience_cases import exercise_group_resilience
from tls_ca_and_experimental_cases import exercise_tls_ca_and_experimental
from legacy_inbound_cases import exercise_legacy_inbound
from ntp_cases import exercise_clock_skew, exercise_ntp, exercise_ntp_log
from provider_log_cases import exercise_provider_file_modes, exercise_provider_log
from cli_tools_cases import exercise_cli_tools
from age_cases import exercise_age
from yq_cases import exercise_yq
from easytier_cases import exercise_easytier, exercise_easytier_config
from dns_rule_set_cases import exercise_dns_rule_sets
from dns_upstream_route_cases import exercise_dns_upstream_routes
from controller_body_cases import exercise_controller_body
from controller_route_cases import exercise_controller_routes
from controller_name_cases import exercise_controller_names
from controller_list_cases import exercise_controller_lists
from controller_cases import (
    controller_proxy, exercise_controller, exercise_controller_dns, exercise_controller_runtime_settings,
    exercise_lan_configs, request as controller_request,
)
from controller_unix_cases import exercise_controller_unix
from controller_tls_cases import exercise_controller_tls
from controller_doh_cases import exercise_controller_doh
from controller_ui_cases import exercise_controller_ui
from controller_ui_update_cases import exercise_controller_ui_update
from controller_storage_cases import exercise_controller_storage
from controller_mark_cases import exercise_controller_mark
from controller_address_cases import exercise_controller_address
from controller_restart_cases import exercise_controller_restart
from controller_geo_upgrade_cases import exercise_controller_geo_upgrade
from reload_window_cases import exercise_reload_window
from signal_reload_cases import exercise_signal_reload
from connection_cases import exercise_connections, exercise_logs, exercise_memory
from doh_cases import exercise_doh, exercise_doh_h3, exercise_doh_tls
from doq_cases import exercise_doq
from dot_cases import exercise_dot, exercise_dot_sessions
from fakeip_cache_cases import exercise_fakeip_and_cache
from general_options_cases import exercise_general_options
from geodata_update_cases import (
    exercise_geodata_load_log, exercise_geodata_option_log, exercise_geodata_updates,
)
from geoip_cases import exercise_geodata_reload, exercise_geoip
from geosite_cases import exercise_geosite
from grpc_pool_cases import exercise_grpc_config, exercise_grpc_pool
from group_cases import exercise_groups, exercise_group_udp
from health_cases import (
    exercise_automatic_health, exercise_health_controller, exercise_health_failover,
    exercise_lazy_provider, exercise_provider_group_url,
)
from http_inbound_cases import (
    exercise_http_auth_log,
    exercise_http_inbound, exercise_http_inbound_outbound, exercise_http_inbound_tls,
)
from http_outbound_cases import exercise_http_outbound, exercise_http_outbound_tls
from hysteria2_cases import exercise_hysteria2
from hysteria2_congestion_cases import exercise_hysteria2_congestion
from hysteria2_handshake_cases import exercise_hysteria2_handshake
from hysteria2_hop_cases import exercise_hysteria2_hop
from hysteria2_realm_cases import exercise_hysteria2_realm, exercise_hysteria2_realm_interop
from hysteria2_realm_client_cases import exercise_hysteria2_realm_client
from hysteria2_realm_inbound_cases import exercise_hysteria2_realm_inbound
from hysteria2_realm_link_cases import exercise_hysteria2_realm_links
from hysteria2_inbound_cases import exercise_hysteria2_inbound
from hysteria2_masquerade_cases import exercise_hysteria2_masquerade
from hysteria2_obfs_cases import exercise_hysteria2_obfs
from hysteria2_upload_cases import exercise_hysteria2_upload
from hysteria2_window_cases import exercise_hysteria2_windows
from hysteria_v1_cases import exercise_hysteria_v1, install_hysteria_v1
from hysteria_v1_dialer_cases import exercise_hysteria_v1_dialer
from hysteria_v1_faketcp_cases import exercise_hysteria_v1_faketcp
from hysteria_v1_hop_cases import exercise_hysteria_v1_hop
from hysteria_v1_link_cases import exercise_hysteria_v1_links
from inbound_cases import exercise_inbound, exercise_inbound_rules, exercise_socks4
from inbound_patch_cases import exercise_inbound_patch
from inbound_tcp_options_cases import exercise_inbound_tcp_options
from local_node_cases import exercise_local_nodes
from linux_daily_cases import exercise_linux_daily
from load_balance_cases import exercise_load_balance
from logical_rule_cases import exercise_classical_logical_rules, exercise_logical_rules
from mrs_cases import exercise_mrs, mrs_fixtures
from convert_ruleset_cases import exercise_convert_ruleset
from named_switch_cases import exercise_named_switch, verify_partial_removal
from named_listener_cases import exercise_named_listeners
from named_listener_tls_cases import exercise_named_listener_tls
from outbound_cases import exercise_outbound, exercise_outbound_tls, exercise_outbound_udp
from policy_cases import exercise_pass_policies, exercise_rematch, exercise_rule_resolve
from port_rule_cases import exercise_port_rules
from process_cases import exercise_process_log, exercise_process_rules
from quic_ech_cases import exercise_quic_ech
from tls_fingerprint_outbound_cases import exercise_outbound_tls_fingerprints
from tls_log_cases import exercise_tls_logs
from tls_fingerprint_extra_cases import exercise_tls_fingerprint_extra
from tls_proxy_socket_cases import exercise_tls_proxy_socket_options
from transport_shadowtls_cases import exercise_transport_shadowtls
from trojan_cases import exercise_trojan
from trojan_dialer_cases import exercise_dialer_proxy_trojan
from trojan_ech_cases import exercise_trojan_ech
from trojan_transport_cases import exercise_trojan_transports
from trojan_inbound_cases import exercise_trojan_inbound
from tcp_proxy_options_cases import exercise_tcp_proxy_options
from trojan_ss_cases import exercise_trojan_ss
from trojan_transport_inbound_cases import exercise_trojan_transport_inbound
from ssh_cases import exercise_ssh, exercise_ssh_composite, exercise_ssh_dialer
from mieru_cases import exercise_mieru, exercise_mieru_dialer, exercise_mieru_idle
from mieru_sub_cases import exercise_mierus_links
from ssr_cases import exercise_ssr
from jls_cases import exercise_jls
from jls_wire_cases import exercise_jls_wire
from kcptun_cases import exercise_kcptun
from restls_cases import exercise_restls
from tlsmirror_cases import exercise_tlsmirror
from tlsmirror_extra_cases import exercise_tlsmirror_extra
from mkcp_cases import exercise_mkcp
from mekya_cases import exercise_mekya
from shadowquic_cases import exercise_shadowquic, exercise_shadowquic_extension, exercise_shadowquic_inbound
from shadowquic_resumption_cases import exercise_shadowquic_resumption
from quic_window_cases import exercise_shadowquic_windows, exercise_trusttunnel_windows, exercise_tuic_windows
from gost_relay_cases import exercise_gost_relay
from shadowsocks_gost_plugin_cases import exercise_gost_plugin
from masque_l4_cases import exercise_masque_l4, exercise_masque_l4_dns
from masque_ip_cases import exercise_masque_ip
from openvpn_cases import exercise_openvpn
from masque_quic_cases import exercise_masque_quic
from masque_dns_cases import exercise_masque_dns
from remote_dns_cache_cases import exercise_masque_dns_cache, exercise_masque_dns_families, exercise_wireguard_dns_cache
from masque_dialer_cases import exercise_masque_dialer
from node_failure_cases import exercise_dial_attempts, exercise_node_failures, exercise_quic_failures
from sudoku_cases import exercise_sudoku, exercise_sudoku_mux, exercise_sudoku_sing
from sudoku_split_cases import exercise_sudoku_http
from sudoku_ws_cases import exercise_sudoku_websocket
from sudoku_v2_cases import (
    exercise_sudoku_v2, exercise_sudoku_v2_chain, exercise_sudoku_v2_config, exercise_sudoku_v2_edges,
    exercise_sudoku_v2_fallback, exercise_sudoku_v2_front,
)
from naive_cases import exercise_naive, exercise_naive_client, exercise_naive_config, exercise_naive_wire
from trusttunnel_cases import exercise_trusttunnel
from trusttunnel_inbound_cases import exercise_trusttunnel_inbound
from trusttunnel_wire_cases import exercise_trusttunnel_wire
from tuic_cases import exercise_tuic
from tuic_inbound_cases import exercise_tuic_inbound
from tuic_uot_cases import exercise_tuic_uot
from tuic_v4_cases import exercise_tuic_v4
from tuic_pool_0rtt_cases import exercise_tuic_pool_0rtt
from proxy_provider_cases import (
    exercise_hysteria2_provider_links,
    exercise_proxy_provider_bandwidth, exercise_proxy_provider_cache, exercise_proxy_provider_https,
    exercise_proxy_provider_links,
    exercise_proxy_provider_outbound_tls, exercise_proxy_provider_override_expr,
    exercise_proxy_provider_overrides, exercise_proxy_providers,
    exercise_proxy_provider_subscription_info,
    exercise_trojan_provider_links,
    exercise_tuic_provider_links,
    exercise_vless_provider_links,
    exercise_vmess_provider_links,
    exercise_xhttp_provider_download,
)
from provider_link_fields import exercise_provider_link_fields
from provider_text_cases import exercise_provider_text
from provider_route_cases import exercise_provider_routes, exercise_provider_user_agent
from reality_cases import exercise_vless_reality, exercise_vmess_trojan_reality
from quic_dialer_cases import exercise_quic_dialer
from quic_hop_cases import exercise_quic_hop_ports, exercise_quic_hop_sessions
from quic_socket_cases import exercise_quic_socket_options
from reject_drop_cases import exercise_reject_drop
from reload_cases import available_ports, exercise_reload
from remote_provider_cases import (
    exercise_cancelled_reload, exercise_https_certificate_validation, exercise_remote_providers,
)
from rule_provider_cases import exercise_rule_providers
from safe_paths_cases import exercise_safe_paths
from provider_etag_redirect_cases import exercise_provider_etag_and_redirects
from ss2022_datagram_cases import exercise_ss2022_datagrams
from shadowsocks2022_cases import exercise_shadowsocks2022
from shadowsocks_uot_cases import exercise_shadowsocks_uot
from shadowsocks_cases import exercise_shadowsocks
from shadowsocks_early_cases import exercise_shadowsocks_early
from shadowsocks_inbound_cases import exercise_shadowsocks_inbound
from ss_legacy_multi_cases import exercise_ss_legacy_multi_user
from vmess_inbound_cases import exercise_vmess_inbound
from shadowsocks_plugin_cases import exercise_shadowsocks_plugins
from shadowsocks_v2ray_plugin_cases import exercise_shadowsocks_v2ray_plugin
from smux_cases import exercise_smux
from snell_cases import exercise_snell
from snell_dialer_cases import exercise_dialer_proxy_snell
from snell_inbound_cases import exercise_snell_inbound
from snell_obfs_cases import exercise_snell_obfs
from snell_profile_cases import exercise_snell_profiles
from shadowtls_inbound_cases import exercise_shadowtls_inbound
from snell_shadowtls_cases import exercise_snell_shadowtls
from snell_socket_cases import exercise_snell_socket_options
from ss_socket_cases import exercise_ss_socket_options
from sniffer_cases import exercise_sniffer, exercise_sniffer_named
from sniffer_quic_cases import exercise_sniffer_quic
from system_hosts_cases import exercise_system_hosts
from tunnel_cases import exercise_tunnels
from udp_cases import exercise_udp
from unified_delay_cases import exercise_unified_delay
from v2ray_dialer_cases import exercise_v2ray_dialer
from v2ray_ech_cases import exercise_v2ray_ech
from v2ray_h2_cases import exercise_v2ray_h2
from v2ray_http_cases import exercise_v2ray_http
from v2ray_transport_dialer_cases import exercise_v2ray_transport_dialer
from vless_cases import exercise_vless
from vless_addons_inbound_cases import exercise_vless_addons_inbound
from vless_grpc_cases import exercise_vless_grpc
from vless_inbound_cases import exercise_vless_inbound
from vless_mtls_inbound_cases import exercise_vless_mtls_inbound
from v2ray_mux_inbound_cases import exercise_vless_mux_inbound, exercise_vmess_mux_inbound
from vless_reality_inbound_cases import exercise_vless_reality_inbound
from vless_udp_inbound_cases import exercise_udp_inbound as exercise_vless_udp_inbound
from vless_encryption_cases import exercise_vless_encryption
from vless_vision_cases import exercise_vless_vision
from vless_vision_inbound_cases import exercise_vless_vision_inbound
from vless_vision_dialer_cases import exercise_vision_dialer
from vless_websocket_cases import exercise_vless_websocket
from vless_websocket_inbound_cases import exercise_vless_websocket_inbound
from vless_xhttp_cases import exercise_vless_xhttp
from vless_xhttp_ech_cases import exercise_xhttp_ech
from vless_xhttp_h3_cases import exercise_vless_xhttp_h3, exercise_xhttp_h3_download
from vless_xhttp_inbound_cases import exercise_vless_xhttp_inbound
from xhttp_h3_socket_cases import exercise_xhttp_h3_socket_options
from vless_xhttp_reuse_cases import exercise_xhttp_reuse
from vless_xhttp_shared_cases import exercise_vless_xhttp_shared
from vless_xhttp_upload_cases import exercise_vless_xhttp_upload
from xudp_global_cases import exercise_xudp_global_id
from udp_dual_stack_cases import exercise_udp_dual_stack
from vmess_cases import exercise_vmess
from vmess_options_cases import exercise_vmess_options
from websocket_header_cases import exercise_websocket_headers
from xhttp_dialer_cases import exercise_xhttp_dialer
from wireguard_cases import exercise_wireguard
from wireguard_confirmation_cases import exercise_wireguard_confirmation
from wireguard_activation_cases import exercise_wireguard_activation
from wireguard_resilience_cases import exercise_wireguard_resilience
from wireguard_bind_cases import exercise_wireguard_bind
from wireguard_worker_cases import exercise_wireguard_workers
from wireguard_staging_cases import exercise_wireguard_staging
from wireguard_dns_cases import exercise_wireguard_dns
from wireguard_peer_endpoint_cases import exercise_wireguard_peer_endpoint
from wireguard_encrypted_dns_cases import exercise_wireguard_encrypted_dns
from wireguard_options_cases import exercise_wireguard_options
from wireguard_peer_reserved_cases import exercise_wireguard_peer_reserved
from wireguard_refresh_cases import exercise_wireguard_refresh
from zerotier_cases import exercise_zerotier, exercise_zerotier_config
from zerotier_transport_cases import exercise_zerotier_transport
from tailscale_cases import exercise_tailscale, exercise_tailscale_config
from tailscale_direct_cases import exercise_tailscale_direct
from tailscale_doh_cases import exercise_tailscale_doh


ROOT = Path(__file__).resolve().parent
LOOPBACK = "127.0.0.1"
TIMEOUT = 5
PAYLOAD = b"oxidepath\x00\xff\r\n"
REPLY = b"origin\x00" + PAYLOAD
CONFIG = "allow-lan: false\nmode: rule\nlog-level: debug\n"


def install_reference(archive, directory, *, loopback_fixture=False):
    lock = json.loads((ROOT / "reference.json").read_text(encoding="utf-8"))
    machine = f"{platform.system().lower()}-{platform.machine().lower()}"
    asset = lock["assets"].get(machine)
    if asset is None:
        raise ValueError(f"No locked reference asset for {machine}")
    if archive is None:
        cache = ROOT.parent / ".cache" / "mihomo"
        url = (
            f'https://github.com/{lock["repository"]}/releases/download/'
            f'{lock["version"]}/{asset["name"]}'
        )
        archive = cached_archive(cache, asset["name"], url, asset["sha256"])
    else:
        verify_archive(archive, asset["sha256"])
    reference = directory / "mihomo"
    with gzip.open(archive, "rb") as compressed, reference.open("wb") as binary:
        shutil.copyfileobj(compressed, binary)
    reference.chmod(0o700)
    version = subprocess.check_output([reference, "-v"], text=True, timeout=TIMEOUT)
    if version.split()[:3] != ["Mihomo", "Meta", lock["version"]]:
        raise ValueError(f"Unexpected reference version: {version}")
    if not loopback_fixture:
        return reference
    launcher = directory / "mihomo-loopback"
    launcher.write_text(
        '#!/bin/sh\nexport DISABLE_LOOPBACK_DETECTOR=true\nexec "${0%/*}/mihomo" "$@"\n',
        encoding="utf-8",
    )
    launcher.chmod(0o700)
    return launcher


def binary_env(directory):
    environment = {
        key: value for key, value in os.environ.items()
        if not key.startswith("CLASH_")
    }
    environment.update(
        HOME=str(directory),
        XDG_CONFIG_HOME=str(directory),
        TZ="UTC",
        SKIP_SYSTEM_IPV6_CHECK="true",
    )
    return environment


def check_config(binary, contents, stdin=False, *, files=None, diagnostic=None, timeout=TIMEOUT):
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        path = directory / "config.yaml"
        if not stdin:
            path.write_text(contents, encoding="utf-8")
        for name, value in (files or {}).items():
            (directory / name).write_bytes(value)
        result = subprocess.run(
            [binary, "-d", directory, "-t", "-f", "-" if stdin else path],
            input=contents if stdin else "",
            capture_output=True,
            text=True,
            timeout=timeout,
            env=binary_env(directory),
        )
        observed = {"exit": result.returncode}
        if diagnostic is not None:
            observed["diagnostic"] = diagnostic in result.stdout + result.stderr
        return observed


def exercise_config_paths(binary):
    valid = "rules: ['MATCH,DIRECT']\n"
    invalid = "rules: ['MATCH,missing']\n"
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for name, contents in (
            ("good-home/config.yaml", valid),
            ("bad-home/config.yaml", invalid),
            ("good-home/relative.yaml", invalid),
            ("relative.yaml", valid),
            ("invalid.yaml", invalid),
            ("mihomo/config.yaml", valid),
            ("oxidepath/config.yaml", valid),
        ):
            path = directory / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(contents, encoding="utf-8")
        results = {}
        for label, arguments, variables, stdin in (
            ("env-directory", ["-t"], {"CLASH_HOME_DIR": "good-home"}, ""),
            ("env-file", ["-t"], {"CLASH_HOME_DIR": "good-home", "CLASH_CONFIG_FILE": "invalid.yaml"}, ""),
            ("explicit-directory", ["-t", "-d", "good-home"], {"CLASH_HOME_DIR": "bad-home"}, ""),
            ("relative-file", ["-t", "-d", "good-home", "-f", "relative.yaml"], {}, ""),
            ("equals", ["-t", "-d=good-home", "-f=relative.yaml"], {}, ""),
            ("long-form", ["--t", "--d", "bad-home", "--f", "relative.yaml"], {}, ""),
            ("long-equals", ["--t=TRUE", "--d=bad-home", "--f=relative.yaml"], {}, ""),
            ("empty-directory", ["-t=1", "-d="], {"CLASH_HOME_DIR": "bad-home"}, ""),
            ("empty-file", ["-t", "-d", "good-home", "-f="], {"CLASH_CONFIG_FILE": "invalid.yaml"}, ""),
            ("repeated-file", ["-t", "-d", "good-home", "-f", "invalid.yaml", "-f=relative.yaml"], {}, ""),
            ("stdin", ["-t", "-d=good-home", "--f=-"], {"CLASH_CONFIG_FILE": "invalid.yaml"}, valid),
            ("end-of-options", ["-t", "-d=good-home", "--", "-f=invalid.yaml"], {}, ""),
        ):
            process = subprocess.run(
                [binary, *arguments], input=stdin, cwd=directory,
                env=binary_env(directory) | variables, capture_output=True, text=True, timeout=TIMEOUT,
            )
            results[f"config-path-{label}"] = {"exit": process.returncode}
        return results


def exercise_config_creation(binary):
    valid = b"rules: ['MATCH,DIRECT']\n"
    encoded = base64.b64encode(valid).decode()
    observed = {}
    for label, existing, directories, arguments, data in (
        ('default', {}, (), ['-t'], b''),
        ('create-home', {}, (), ['-t', '-d', 'new/home'], b''),
        ('existing-home', {}, ('already',), ['-t', '-d', 'already'], b''),
        ('explicit-file', {}, ('selected',), ['-t', '-d', 'new/home', '-f', 'selected/relay.yaml'], b''),
        ('relative-file', {}, (), ['-t', '-d', 'already', '-f', 'relative.yaml'], b''),
        ('file-parent-missing', {}, (), ['-t', '-d', 'new/home', '-f', 'selected/relay.yaml'], b''),
        ('existing-file', {'yaml/relay.yaml': valid}, (), ['-t', '-d', 'new/home', '-f', 'yaml/relay.yaml'], b''),
        ('empty-file', {'yaml/relay.yaml': b''}, (), ['-t', '-d', 'new/home', '-f', 'yaml/relay.yaml'], b''),
        ('stdin', {}, (), ['-t', '-d', 'new/home', '-f', '-'], valid),
        ('empty-stdin', {}, (), ['-t', '-d', 'new/home', '-f', '-'], b''),
        ('empty-stdin-cwd', {'config.yaml': valid}, (), ['-t', '-d', 'new/home', '-f', '-'], b''),
        ('empty-stdin-home', {'new/home/config.yaml': valid}, (), ['-t', '-d', 'new/home', '-f', '-'], b''),
        ('empty-decoded-cwd', {'config.yaml': valid}, (), ['-t', '-d', 'new/home', '-config', '\n'], b''),
        ('encoded', {}, (), ['-t', '-d', 'new/home', '-f', 'selected/relay.yaml', '-config', encoded], b''),
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for directory in directories:
                (root / directory).mkdir(parents=True)
            for name, contents in existing.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(contents)
                path.chmod(0o600)
            check = subprocess.run(
                [binary, *arguments], input=data, cwd=root, env=binary_env(root),
                capture_output=True, timeout=TIMEOUT, umask=0o022,
            )
            written = {}
            for file in sorted(root.rglob("*.yaml")):
                name = file.relative_to(root).as_posix()
                if name in ("mihomo/config.yaml", "oxidepath/config.yaml"):
                    name = "default/config.yaml"
                written[name] = [file.read_text(), stat.S_IMODE(file.stat().st_mode)]
            observed[f"config-creation-{label}"] = {
                "exit": check.returncode,
                "files": written,
                "home": (root / "new/home").is_dir(),
            }
    return observed


def exercise_config_string(binary):
    valid = "rules: ['MATCH,DIRECT']\n "
    invalid = "rules: ['NOT-A-RULE,DIRECT']\n"
    encoded = base64.b64encode(valid.encode()).decode()
    broken = base64.b64encode(invalid.encode()).decode()
    results = {}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        path = directory / "fixture.yaml"
        path.write_text(valid, encoding="utf-8")
        for label, arguments, extra, stdin in (
            ("flag", ["-config", encoded], {}, ""),
            ("equals", [f"-config={encoded}"], {}, ""),
            ("file-overridden", ["-f", str(path), "-config", broken], {}, ""),
            ("env-overrides-file", ["-f", str(path)], {"CLASH_CONFIG_STRING": broken}, ""),
            ("flag-overrides-env", ["-config", encoded], {"CLASH_CONFIG_STRING": broken}, ""),
            ("empty-flag-clears-env", ["-f", str(path), "-config", ""], {"CLASH_CONFIG_STRING": broken}, ""),
            ("invalid-base64", ["-config", "%%"], {}, ""),
            ("missing-padding", ["-config", encoded.rstrip("=")], {}, ""),
            ("embedded-newline", ["-config", encoded[:8] + "\r\n" + encoded[8:]], {}, ""),
            ("surplus-padding", ["-config", encoded + "="], {}, ""),
            ("stdin-overridden", ["-f", "-", "-config", encoded], {}, invalid),
        ):
            environment = binary_env(directory)
            environment.pop("CLASH_CONFIG_STRING", None)
            environment.update(extra)
            process = subprocess.run(
                [binary, "-d", directory, "-t", *arguments], input=stdin,
                env=environment, capture_output=True, text=True, timeout=TIMEOUT,
            )
            results[f"config-base64-{label}"] = {"exit": process.returncode}
        with socket.socket() as reservation:
            reservation.bind((LOOPBACK, 0))
            port = reservation.getsockname()[1]
            configuration = f"mixed-port: {port}\nrules: ['MATCH,DIRECT']\n"
            running = base64.b64encode(configuration.encode()).decode()
        with (
            echo_origin() as origin,
            running_process(binary, valid, port, directory=directory, config_string=running),
        ):
            wait_for_forwarding(port, "1.1", LOOPBACK, origin.server_address[1])
            results["config-base64-runtime"] = {"forwarded": True}
    return results


def exercise_controller_overrides(binary):
    with (
        socket.socket() as yaml_reservation,
        socket.socket() as env_reservation,
        socket.socket() as flag_reservation,
    ):
        for reservation in (yaml_reservation, env_reservation, flag_reservation):
            reservation.bind((LOOPBACK, 0))
        yaml_port = yaml_reservation.getsockname()[1]
        env_port = env_reservation.getsockname()[1]
        flag_port = flag_reservation.getsockname()[1]
    yaml_address, env_address, flag_address = (
        f"{LOOPBACK}:{port}" for port in (yaml_port, env_port, flag_port)
    )
    contents = f"external-controller: '{yaml_address}'\nsecret: yaml-fixture\n"
    environment = {
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER": env_address,
        "CLASH_OVERRIDE_SECRET": "env-fixture",
    }
    results = {}
    for label, arguments, variables, port in (
        ("flags", ["-ext-ctl", flag_address, "-secret", "flag-fixture"], {}, flag_port),
        ("environment", [], environment, env_port),
        ("flags-over-environment",
         [f"--ext-ctl={flag_address}", "--secret=flag-fixture"], environment, flag_port),
        ("empty-flags", ["-ext-ctl=", "-secret", ""], environment, yaml_port),
    ):
        with running_process(binary, contents, port, environment=variables, extra_args=arguments):
            results[f"config-controller-{label}"] = {
                name: controller_request(port, "/version", headers={
                    "Authorization": f"Bearer {name}-fixture",
                })["status"]
                for name in ("yaml", "env", "flag")
            }
            if label == "flags":
                headers = {"Authorization": "Bearer flag-fixture"}
                results["config-controller-reload"] = {
                    "reload": controller_request(port, "/configs", method="PUT",
                                                 headers=headers, value={"payload": contents})["status"],
                    "authorization": controller_request(port, "/version", headers=headers)["status"],
                }
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        result = subprocess.run(
            [binary, "-d", directory, "-t", "-f", "-", "-ext-ctl", "invalid-address"],
            input=contents, env=binary_env(directory), capture_output=True, text=True, timeout=TIMEOUT,
        )
        results["config-controller-check"] = {"exit": result.returncode}
    return results


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.contacted.set()
        self.request.settimeout(TIMEOUT)
        with self.request.makefile("rb") as stream:
            data = stream.read()
        if data == PAYLOAD:
            self.request.sendall(REPLY)


class IPv6EchoServer(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


@contextmanager
def echo_origin(address=LOOPBACK):
    server_type = IPv6EchoServer if ":" in address else socketserver.ThreadingTCPServer
    with server_type((address, 0), EchoHandler) as server:
        server.daemon_threads = True
        server.contacted = threading.Event()
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def open_local(port):
    return socket.create_connection((LOOPBACK, port), timeout=TIMEOUT)


@contextmanager
def running_service(binary, contents, ready_port, files=None, environment=None, *, directory=None, command_prefix=()):
    with running_process(
        binary, contents, ready_port, files, environment, directory=directory, command_prefix=command_prefix
    ) as (service_directory, _):
        yield service_directory


def settle(process):
    """等固定版的线程都停下来。它先监听端口，稍后才进入运行状态，其间到达的请求会被丢弃。"""
    tasks, quiet = Path(f"/proc/{process.pid}/task"), 0
    deadline = time.monotonic() + 1
    while quiet < 3 and tasks.exists() and time.monotonic() < deadline:
        time.sleep(0.005)
        try:
            states = [(task / "stat").read_text().rpartition(")")[2].split()[0] for task in tasks.iterdir()]
        except (FileNotFoundError, ProcessLookupError):
            continue
        quiet = 0 if "R" in states else quiet + 1


@contextmanager
def running_process(
    binary, contents, ready_port, files=None, environment=None, *, directory=None, config_string=None,
    extra_args=(), stdin_config=False, command_prefix=(), ready_timeout=TIMEOUT, pass_fds=(),
):
    with (tempfile.TemporaryDirectory() if directory is None else nullcontext(directory)) as temporary:
        directory = Path(temporary)
        path = directory / "config.yaml"
        path.write_text(contents, encoding="utf-8")
        for name, value in (files or {}).items():
            seed_file = directory / name
            seed_file.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(value, bytes):
                seed_file.write_bytes(value)
            else:
                seed_file.write_text(value, encoding="utf-8")
        arguments = [*command_prefix, binary, "-d", directory, "-f", "-" if stdin_config else path, *extra_args]
        if config_string is not None:
            arguments.extend(["-config", config_string])
        with (directory / "proxy.log").open("w+", encoding="utf-8") as logs:
            process = subprocess.Popen(
                arguments,
                stdin=subprocess.PIPE if stdin_config else subprocess.DEVNULL,
                stdout=logs,
                stderr=logs,
                env=binary_env(directory) | (environment or {}),
                pass_fds=pass_fds,
            )
            try:
                if stdin_config:
                    with process.stdin as stream:
                        stream.write(contents.encode())
                deadline = time.monotonic() + ready_timeout
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        with open_local(ready_port):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    logs.seek(0)
                    raise RuntimeError(f"{binary} did not start:\n{logs.read()}")
                if Path(binary).name.startswith("mihomo"):
                    settle(process)
                try:
                    yield directory, process
                except Exception as error:
                    logs.seek(0)
                    error.add_note(f"{binary} output:\n{logs.read()}")
                    raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=TIMEOUT)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


@contextmanager
def running_proxy(binary, rules, listener, extra="", *, port=None):
    if port is None:
        port, = available_ports(1, udp=listener != "port")
    contents = f"{CONFIG}{listener}: {port}\n{extra}rules:\n" + "".join(
        f"  - {rule}\n" for rule in rules
    )
    with running_service(binary, contents, port):
        yield port


def http_connect(client, stream, host, target, http_version, *, payload=PAYLOAD):
    address = f"[{host}]" if ":" in host else host
    authority = f"{address}:{target}"
    request = (
        f"CONNECT {authority} HTTP/{http_version}\r\nHost: {authority}\r\n\r\n"
        .encode("ascii")
    )
    client.sendall(request + payload)
    headers = []
    while (line := stream.readline()) not in (b"", b"\r\n"):
        headers.append(line.decode("ascii").rstrip("\r\n"))
    return headers


def socks_connect(client, stream, host, target):
    return socks_request(client, stream, 1, host, target, PAYLOAD)


def socks_request(client, stream, command, host, target, payload=b"", *,
                  include_bound_port=False, connect_timing=None):
    if connect_timing is not None:
        greeting_start = time.monotonic()
    client.sendall(b"\x05\x01\x00")
    method = stream.read(2)
    if connect_timing is not None:
        method_ready = time.monotonic()
        connect_timing["socks_method_ms"] = (method_ready - greeting_start) * 1e3
    if method != b"\x05\x00":
        return {"method": method.hex()}
    client.sendall(bytes([5, command, 0]) + socks_address(host, target) + payload)
    header = stream.read(4)
    address_sizes = {1: 4, 4: 16}
    size = address_sizes.get(header[3], 0) if len(header) == 4 else 0
    bound_address = stream.read(size + 2) if size else b""
    if connect_timing is not None:
        connect_timing["socks_request_ms"] = (time.monotonic() - method_ready) * 1e3
    reply = {
        "method": method.hex(),
        "header": header.hex(),
        "bound-ip": bound_address[:-2].hex(),
        "bound-port-matches-listener": bound_address[-2:] == struct.pack("!H", client.getpeername()[1]),
    }
    if include_bound_port and len(bound_address) == size + 2:
        reply["bound-port"] = int.from_bytes(bound_address[-2:], "big")
    return reply


def socks_address(host, port):
    for kind, family in ((1, socket.AF_INET), (4, socket.AF_INET6)):
        try:
            return bytes([kind]) + socket.inet_pton(family, host) + struct.pack("!H", port)
        except OSError:
            pass
    encoded = host.encode("utf-8")
    return bytes([3, len(encoded)]) + encoded + struct.pack("!H", port)


def probe(proxy, host, target, protocol, policy):
    with open_local(proxy) as client, client.makefile("rb") as stream:
        if protocol == "socks5":
            handshake = socks_connect(client, stream, host, target)
        else:
            handshake = http_connect(client, stream, host, target, protocol)
        try:
            client.shutdown(socket.SHUT_WR)
            response = stream.read()
        except (ConnectionResetError, BrokenPipeError):
            if policy != "REJECT":
                raise
            response = b""
        return {"handshake": handshake, "payload": response.hex()}


def wait_for_forwarding(proxy, protocol, origin_ip, target):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            result = probe(proxy, origin_ip, target, protocol, "DIRECT")
        except (BrokenPipeError, ConnectionResetError):
            result = {}
        if result.get("payload") == REPLY.hex():
            return
        time.sleep(0.02)
    raise RuntimeError("Proxy listened but did not finish starting")


def routing_probe(binary, listener, protocol, policy, rules, host=LOOPBACK, extra="", origin_ip=LOOPBACK):
    with echo_origin(origin_ip) as origin, echo_origin(origin_ip) as ready:
        target = origin.server_address[1]
        ready_port = ready.server_address[1]
        effective_rules = [f"DST-PORT,{ready_port},DIRECT"]
        effective_rules.extend(rule.format(target=target) for rule in rules)
        with running_proxy(binary, effective_rules, listener, extra) as proxy:
            wait_for_forwarding(proxy, protocol, origin_ip, ready_port)
            result = probe(proxy, host, target, protocol, policy)
            result["origin-contacted"] = origin.contacted.is_set()
            expected = REPLY.hex() if policy == "DIRECT" else ""
            if result["payload"] != expected or result["origin-contacted"] != bool(expected):
                raise AssertionError(
                    f"{binary}: {listener}/{protocol}/{host}/{rules}/{policy}: {result}"
                )
            return result


def exercise_routing(binary):
    hosts = """hosts:
  'routing.test': 127.0.0.1
  '+.edge.test': 127.0.0.2
  '*.edge.test': 127.0.0.1
  'inner.edge.test': 127.0.0.2
  'alias.test': routing.test
  'chain.test': alias.test
  'addresses.test': [127.0.0.1, 127.0.0.1]
"""
    cases = (
        ("domain-fqdn", "socks5", "routing.test.", "REJECT", ["domain,Routing.TEST,REJECT"]),
        ("domain-fqdn-http", "1.1", "routing.test.", "REJECT", ["DOMAIN,routing.test,REJECT"]),
        # Since v1.19.35 domain rules match the lowercased host.
        ("domain-uppercase-inbound", "socks5", "Routing.TEST", "REJECT", ["DOMAIN,routing.test,REJECT"]),
        ("domain-suffix-uppercase-inbound", "1.1", "Routing.TEST", "REJECT", ["DOMAIN-SUFFIX,test,REJECT"]),
        ("domain-keyword-uppercase-inbound", "socks5", "Routing.TEST", "REJECT", ["DOMAIN-KEYWORD,uting,REJECT"]),
        ("domain-wildcard-uppercase-inbound", "1.1", "Deep.Outer.EDGE.test", "REJECT", ["DOMAIN-WILDCARD,?eep.*.edge.test,REJECT"]),
        ("domain-suffix-apex", "1.1", "routing.test", "REJECT", ["DOMAIN-SUFFIX,routing.test,REJECT"]),
        ("domain-suffix-boundary", "socks5", "routing.test", "DIRECT", ["DOMAIN-SUFFIX,ting.test,REJECT"]),
        ("domain-suffix-child", "socks5", "alias.test", "REJECT", ["DOMAIN-SUFFIX,test,REJECT"]),
        ("domain-keyword", "1.1", "routing.test", "REJECT", ["DOMAIN-KEYWORD,UTING,REJECT"]),
        ("domain-regex", "socks5", "Routing.TEST", "REJECT", ["DOMAIN-REGEX,^routing[.][a-z]{{4,5}}$,REJECT"]),
        ("domain-wildcard", "socks5", "deep.outer.edge.test", "REJECT", ["DOMAIN-WILDCARD,?eep.*.edge.test,REJECT"]),
        ("domain-ip-literal", "socks5", LOOPBACK, "DIRECT", ["DOMAIN,127.0.0.1,REJECT"]),
        ("cidr-literal", "1.1", LOOPBACK, "REJECT", ["IP-CIDR,127.0.0.9/24,REJECT,no-resolve"]),
        ("cidr-v4-mapped", "socks5", "::ffff:127.0.0.1", "REJECT", ["IP-CIDR,127.0.0.0/8,REJECT"]),
        ("cidr-source", "1.1", LOOPBACK, "REJECT", ["SRC-IP-CIDR,127.0.0.1/32,REJECT"]),
        ("cidr-source-param", "socks5", LOOPBACK, "REJECT", ["IP-CIDR,127.0.0.1/32,REJECT,src"]),
        ("cidr-static-host", "socks5", "routing.test", "REJECT", ["IP-CIDR,127.0.0.0/8,REJECT,no-resolve"]),
        ("cidr-unresolved-domain", "socks5", "unresolved.test", "REJECT", [
            "IP-CIDR,0.0.0.0/0,DIRECT,no-resolve", "DOMAIN,unresolved.test,REJECT"
        ]),
        ("rule-first-match", "1.1", LOOPBACK, "DIRECT", ["MATCH,DIRECT", "IP-CIDR,127.0.0.0/8,REJECT"]),
        ("hosts-wildcard", "socks5", "outer.edge.test", "DIRECT", []),
        ("hosts-alias-routing", "1.1", "alias.test", "REJECT", ["DOMAIN,routing.test,REJECT"]),
        ("hosts-alias-dial", "socks5", "alias.test", "DIRECT", []),
        ("hosts-alias-chain-routing", "1.1", "chain.test", "DIRECT", [
            "DOMAIN,routing.test,REJECT", "DOMAIN,alias.test,DIRECT", "MATCH,REJECT"
        ]),
        ("hosts-address-list", "socks5", "addresses.test", "DIRECT", []),
    )
    results = {}
    for name, protocol, host, policy, rules in cases:
        results[name] = routing_probe(
            binary, "mixed-port", protocol, policy, [*rules, "MATCH,DIRECT"], host, hosts
        )
    for name, host in (
        ("hosts-exact-priority", "inner.edge.test"),
        ("hosts-dot-wildcard", "deep.outer.edge.test"),
        ("hosts-plus-apex", "edge.test"),
    ):
        results[name] = routing_probe(
            binary, "mixed-port", "socks5", "DIRECT",
            ["IP-CIDR,127.0.0.2/32,DIRECT,no-resolve", "MATCH,REJECT"],
            host, hosts, origin_ip="127.0.0.2"
        )
    results["ipv6-connect"] = routing_probe(
        binary, "mixed-port", "1.1", "DIRECT", ["MATCH,DIRECT"], "::1", origin_ip="::1"
    )
    results["cidr6-literal"] = routing_probe(
        binary, "mixed-port", "socks5", "REJECT",
        ["IP-CIDR6,::1/128,REJECT,no-resolve", "MATCH,DIRECT"], "::1", origin_ip="::1"
    )
    return results


def exercise_ip_suffix(binary):
    results = {}
    provider = (
        "rule-providers:\n  suffixes: {type: inline, behavior: classical, "
        "payload: ['IP-SUFFIX,198.51.100.33/5']}\n"
    )
    for name, address, origin, condition, policy, extra in (
        ("ipv4-byte", LOOPBACK, LOOPBACK, "IP-SUFFIX,198.51.100.1/8,DIRECT", "DIRECT", ""),
        ("ipv4-partial", LOOPBACK, LOOPBACK, "IP-SUFFIX,198.51.100.33/5,DIRECT", "DIRECT", ""),
        ("ipv4-partial-miss", LOOPBACK, LOOPBACK, "IP-SUFFIX,198.51.100.33/6,DIRECT", "REJECT", ""),
        ("ipv6-partial", "::1", "::1", "IP-SUFFIX,2001:DB8::201/9,DIRECT", "DIRECT", ""),
        ("ipv6-partial-miss", "::1", "::1", "IP-SUFFIX,2001:DB8::201/10,DIRECT", "REJECT", ""),
        ("full-width", "::1", "::1", "IP-SUFFIX,::1/128,DIRECT", "DIRECT", ""),
        ("zero-width", "::1", "::1", "IP-SUFFIX,2001:db8::/0,DIRECT", "DIRECT", ""),
        ("other-family", LOOPBACK, LOOPBACK, "IP-SUFFIX,2001:db8::/0,DIRECT", "REJECT", ""),
        ("ipv4-mapped", "::ffff:127.0.0.1", LOOPBACK, "IP-SUFFIX,198.51.100.1/8,DIRECT", "DIRECT", ""),
        ("source", "::1", "::1", "SRC-IP-SUFFIX,198.51.100.1/8,DIRECT", "DIRECT", ""),
        ("source-param", "::1", "::1", "IP-SUFFIX,198.51.100.1/8,DIRECT,src", "DIRECT", ""),
        ("classical", LOOPBACK, LOOPBACK, "RULE-SET,suffixes,DIRECT", "DIRECT", provider),
    ):
        result = routing_probe(
            binary, "mixed-port", "socks5", policy, [condition, "MATCH,REJECT"],
            address, extra, origin_ip=origin,
        )
        results[f"ip-suffix-{name}"] = result["origin-contacted"]
    for name, suffix in (("missing-width", "127.0.0.1"), ("invalid-width", "2001:db8::/129")):
        results[f"ip-suffix-{name}"] = check_config(binary, f"rules: ['IP-SUFFIX,{suffix},DIRECT']\n")
    with dns_upstream() as upstream:
        dns = "dns:\n  enable: true\n  use-system-hosts: false\n" + upstream_config(upstream)
        for name, condition, host, policy in (
            ("resolve", "IP-SUFFIX,198.51.100.1/8,DIRECT", "resolve-rule.test", "DIRECT"),
            ("no-resolve", "IP-SUFFIX,198.51.100.1/8,DIRECT,no-resolve", "no-resolve.test", "REJECT"),
        ):
            result = routing_probe(
                binary, "mixed-port", "socks5", policy, [condition, "MATCH,REJECT"], host, dns,
            )
            results[f"ip-suffix-{name}"] = {
                "forwarded": result["origin-contacted"],
                "queried": upstream.queries["udp", f"{host}.", 1] > 0,
            }
    rules = ["IP-SUFFIX,2001:0DB8::0001/9,DIRECT", "SRC-IP-SUFFIX,198.51.100.1/8,DIRECT"]
    with controller_proxy(binary, rules, running_proxy) as (_, controller):
        entries = controller_request(controller, "/rules")["body"]["rules"]
        results["ip-suffix-display"] = [[entry["type"], entry["payload"]] for entry in entries]
    return results


def exercise_dns_routing(binary):
    with dns_upstream() as upstream:
        dns = "dns:\n  enable: true\n  use-system-hosts: false\n" + upstream_config(upstream)
        return {
            "dns-dial": routing_probe(
                binary, "mixed-port", "1.1", "DIRECT", ["MATCH,DIRECT"], "dial.test", dns
            ),
            "dns-cidr": routing_probe(
                binary, "mixed-port", "socks5", "REJECT",
                ["IP-CIDR,127.0.0.0/8,REJECT", "MATCH,DIRECT"], "resolve-rule.test", dns,
            ),
            "dns-cidr-no-resolve": routing_probe(
                binary, "mixed-port", "socks5", "REJECT",
                ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,REJECT"], "no-resolve.test", dns,
            ),
            "dns-routing-queries": {
                f"{protocol}/{name}/{qtype}": count
                for (protocol, name, qtype), count in sorted(upstream.queries.items())
            },
        }


def exercise_dns_policy_dial(binary):
    with dns_upstream() as primary, dns_upstream() as policy:
        dns = "dns:\n  enable: true\n  use-system-hosts: false\n" + upstream_config(primary)
        dns += f"  nameserver-policy: {{'dial.test': 'udp://{LOOPBACK}:{policy.server_address[1]}'}}\n"
        observed = routing_probe(
            binary, "mixed-port", "1.1", "DIRECT", ["MATCH,DIRECT"], "dial.test", dns
        )
        query = ("udp", "dial.test.", 1)
        return {
            "connection": observed,
            "policy-queried": policy.queries[query] > 0,
            "primary-queried": primary.queries[query] > 0,
        }


def exercise_fake_ip_routing(binary):
    settings = "  enhanced-mode: fake-ip\n  fake-ip-filter: []\n"
    with dns_upstream() as upstream, dns_config(upstream, False, settings=settings) as (dns, port):
        with echo_origin() as origin, echo_origin() as ready:
            ready_port = ready.server_address[1]
            target = origin.server_address[1]
            rules = [f"DST-PORT,{ready_port},DIRECT", "DOMAIN,dial.test,DIRECT", "MATCH,REJECT"]
            with running_proxy(binary, rules, "mixed-port", dns) as proxy:
                wait_for_forwarding(proxy, "socks5", LOOPBACK, ready_port)
                address = dns_query(port, "Dial.test.", "A")["answers"][0][-1]
                observed = probe(proxy, address, target, "socks5", "DIRECT")
                observed["origin-contacted"] = origin.contacted.is_set()
    return {"dns-fake-ip-routing": observed}


def exercise_redir_host(binary):
    results = {}
    hosts = f"hosts: {{'mapped.test': {LOOPBACK}}}\n"
    with dns_upstream() as upstream:
        for mode, expected in (("redir-host", "DIRECT"), ("normal", "REJECT")):
            settings = f"  enhanced-mode: {mode}\n"
            with dns_config(upstream, False, hosts, settings) as (dns, port):
                with echo_origin() as origin, echo_origin() as ready:
                    target = origin.server_address[1]
                    ready_port = ready.server_address[1]
                    rules = [
                        f"DST-PORT,{ready_port},DIRECT", "DOMAIN,mapped.test,DIRECT", "MATCH,REJECT"
                    ]
                    with running_proxy(binary, rules, "mixed-port", dns) as proxy:
                        wait_for_forwarding(proxy, "1.1", LOOPBACK, ready_port)
                        answer = dns_query(port, "mapped.test.", "A")
                        address = answer["answers"][0][-1]
                        observed = probe(proxy, address, target, "1.1", expected)
                        observed["origin-contacted"] = origin.contacted.is_set()
                    results[f"dns-{mode}-routing"] = observed
    return results


# 并发运行时由 `behavior.py` 设置，决定当前进程是否执行某个用例组并记录结果。
dispatch = None


def steady(function, *arguments, **options):
    if dispatch is not None:
        name = arguments[0] if function in (keyed, prefixed) else function.__name__
        return dispatch(name, lambda: attempt(function, *arguments, **options))
    return attempt(function, *arguments, **options)


def attempt(function, *arguments, **options):
    """用例因连接被重置、等待超时等中断时重跑一次，避免一次偶发中断作废整轮。行为差异不会抛出异常，仍按失败处理。"""
    try:
        return function(*arguments, **options)
    except (AssertionError, EOFError, OSError, RuntimeError) as error:
        traceback.print_exc()
        print(f"::warning::{function.__name__} was interrupted and runs again: {error!r}", flush=True)
        return function(*arguments, **options)


def keyed(name, function, *arguments):
    return {name: function(*arguments)}


def prefixed(prefix, function, *arguments):
    return {prefix + name: value for name, value in function(*arguments).items()}


def wireguard_suite(binary, reference, wireguard_fixture):
    results = {}
    results.update(steady(exercise_wireguard, binary, reference, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_amnezia_wireguard, binary, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_amnezia_wireguard_cookie, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_amnezia_wireguard_handshake, binary, running_service, check_config))
    results.update(steady(exercise_amnezia_wireguard_v3, binary, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_amnezia_wireguard_timing, binary, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_amnezia_keepalive, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_confirmation, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_activation, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_resilience, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_bind, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_workers, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_staging, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_options, binary, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_wireguard_peer_reserved, binary, reference, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_wireguard_dns, binary, wireguard_fixture, running_service, check_config, socks_address))
    results.update(steady(exercise_wireguard_dns_cache, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_peer_endpoint, binary, wireguard_fixture, running_service, check_config))
    results.update(steady(exercise_wireguard_encrypted_dns, binary, wireguard_fixture, running_service, socks_address))
    results.update(steady(exercise_wireguard_refresh, binary, wireguard_fixture, running_service, socks_address))
    return results


def exercise_basics(binary):
    results = {
        "config-file": check_config(binary, CONFIG + "rules: [ 'MATCH,DIRECT' ]\n"),
        "config-stdin": check_config(binary, "mixed-port: 0\n", stdin=True),
        "config-invalid-yaml": check_config(binary, "mixed-port: [\n"),
        "config-invalid-mode": check_config(binary, "mode: invalid-mode\n"),
        "config-missing-policy": check_config(binary, "rules: [ 'MATCH,missing' ]\n"),
        "config-invalid-cidr": check_config(binary, "rules: [ 'IP-CIDR,127.0.0.1/33,REJECT' ]\n"),
        "config-hosts-alias-cycle": check_config(
            binary, "hosts: { 'a.test': 'b.test', 'b.test': 'a.test' }\n"
        ),
    }
    for listener, protocol, policy in (
        ("mixed-port", "1.1", "DIRECT"),
        ("mixed-port", "1.0", "DIRECT"),
        ("mixed-port", "socks5", "DIRECT"),
        ("mixed-port", "1.1", "REJECT"),
        ("mixed-port", "socks5", "REJECT"),
        ("port", "1.1", "DIRECT"),
        ("socks-port", "socks5", "DIRECT"),
    ):
        rules = ["MATCH,DIRECT"]
        if policy == "REJECT":
            rules.insert(0, "DST-PORT,{target},REJECT")
        results[f"{listener}/{protocol}/{policy}"] = routing_probe(
            binary, listener, protocol, policy, rules
        )
    return results


def exercise(binary, mrs, reference, xhttp_h3_fixture, doq_fixture, doh_h2_fixture, hysteria_v1, wireguard_fixture):
    results = {}
    results.update(steady(exercise_basics, binary))
    results.update(steady(exercise_config_paths, binary))
    results.update(steady(exercise_config_creation, binary))
    results.update(steady(exercise_config_string, binary))
    results.update(steady(exercise_cli_tools, binary))
    results.update(steady(exercise_age, binary, running_service))
    results.update(steady(exercise_yq, binary))
    results.update(steady(exercise_easytier_config, binary))
    results.update(steady(exercise_easytier, binary))
    results.update(steady(exercise_zerotier_config, binary))
    results.update(steady(exercise_zerotier, binary))
    results.update(steady(exercise_zerotier_transport, binary))
    results.update(steady(exercise_tailscale_config, binary))
    results.update(steady(exercise_tailscale, binary))
    results.update(steady(exercise_tailscale_direct, binary))
    results.update(steady(exercise_tailscale_doh, binary, doh_h2_fixture))
    results.update(steady(exercise_controller_overrides, binary))
    results.update(steady(exercise_controller_unix, binary, running_process, check_config))
    results.update(steady(exercise_controller_tls, binary, running_process, check_config))
    results.update(steady(exercise_controller_doh, binary, running_process))
    results.update(steady(exercise_controller_ui, binary, running_process, check_config))
    results.update(steady(exercise_controller_ui_update, binary, running_process, check_config))
    results.update(steady(exercise_controller_storage, binary, running_process))
    results.update(steady(exercise_controller_mark, binary))
    results.update(steady(exercise_controller_address, binary, running_process, check_config))
    results.update(steady(exercise_controller_restart, binary, running_process))
    results.update(steady(exercise_controller_geo_upgrade, binary, running_process))
    results.update(steady(exercise_inbound_tcp_options, binary))
    results.update(steady(exercise_dns_listen, binary))
    results.update(steady(exercise_direct_node, binary))
    results.update(steady(exercise_dial_families, binary))
    results.update(steady(exercise_tcp_proxy_options, binary))
    results.update(steady(exercise_tls_proxy_socket_options, binary, reference))
    results.update(steady(exercise_xhttp_h3_socket_options, binary, reference, xhttp_h3_fixture))
    results.update(steady(exercise_quic_socket_options, binary, reference))
    results.update(steady(exercise_datagram_socket_options, binary, hysteria_v1, wireguard_fixture))
    results.update(steady(exercise_local_nodes, binary, running_process, check_config, open_local, socks_request, socks_address))
    results.update(steady(exercise_signal_reload, binary, running_process))
    results.update(steady(exercise_inbound_patch, binary, running_process, socks_address))
    results.update(steady(exercise_named_switch, binary, running_process))
    results.update(steady(exercise_reload_window, binary, running_process, socks_address))
    results.update(steady(exercise_routing, binary))
    results.update(steady(exercise_ip_suffix, binary))
    results.update(steady(exercise_logical_rules, binary, running_service, check_config, socks_address))
    results.update(steady(exercise_classical_logical_rules, binary, running_service))
    results.update(steady(exercise_pass_policies, binary, running_service, socks_address))
    results.update(steady(exercise_rematch, binary, running_service, check_config, socks_address))
    results.update(steady(exercise_rule_resolve, binary, running_service))
    results.update(steady(exercise_health_log, binary, running_service))
    results.update(steady(exercise_reject_drop, binary, running_service, check_config, socks_address, echo_origin, wait_for_forwarding
    ))
    results.update(steady(exercise_process_rules, binary, running_service, check_config, socks_address, echo_origin, wait_for_forwarding
    ))
    results.update(steady(exercise_process_log, binary, running_service, socks_address))
    with dns_upstream() as upstream:
        results.update(steady(exercise_dns, binary, upstream, running_service, check_config))
        results.update(steady(exercise_dns_rcode, binary, upstream, running_service, check_config))
    results.update(steady(exercise_dns_stale, binary, running_service))
    results.update(steady(exercise_named_plain_upstream, binary, running_service, check_config))
    results.update(steady(exercise_dns_debug_log, binary, running_service))
    results.update(steady(exercise_system_hosts, binary, doq_fixture, running_service, echo_origin, probe, wait_for_forwarding, REPLY
    ))
    results.update(steady(exercise_dot, binary, running_service, check_config))
    results.update(steady(exercise_dot_sessions, binary, running_service))
    results.update(steady(exercise_doh, binary, running_service, check_config))
    results.update(steady(exercise_doh_tls, binary, doh_h2_fixture, running_service, echo_origin, wait_for_forwarding
    ))
    results.update(steady(exercise_doh_h3, binary, xhttp_h3_fixture, running_service, echo_origin, wait_for_forwarding
    ))
    results.update(steady(exercise_doq, binary, doq_fixture, running_service, check_config, echo_origin, wait_for_forwarding
    ))
    results.update(steady(exercise_dns_policy, binary, running_service, check_config))
    results.update(steady(exercise_dns_rule_sets, binary, mrs, running_service, check_config))
    results.update(steady(exercise_dns_fallback, binary, running_service, check_config, routing_probe))
    results.update(steady(keyed, "dns-policy-dial", exercise_dns_policy_dial, binary))
    results.update(steady(exercise_dns_routing, binary))
    results.update(steady(exercise_dns_direct, binary, running_service, check_config, echo_origin, probe, wait_for_forwarding,
        socks_address, REPLY,
    ))
    results.update(steady(exercise_dns_upstream_routes, binary, reference, doh_h2_fixture, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_dns_quic_routes, binary, reference, doq_fixture, xhttp_h3_fixture, running_service
    ))
    results.update(steady(exercise_dns_reuse_h3, binary, doh_h2_fixture, xhttp_h3_fixture, running_service, check_config
    ))
    results.update(steady(exercise_dns_ipv6_timeout, binary, running_service, check_config))
    results.update(steady(exercise_doh_redirect_and_overrides, binary, xhttp_h3_fixture, running_service))
    results.update(steady(exercise_dns_bootstrap_proxy, binary, doq_fixture, xhttp_h3_fixture, running_service, check_config
    ))
    results.update(steady(exercise_dns_upstream_params, binary, running_service, check_config))
    results.update(steady(exercise_dns_wire, binary, running_service, check_config))
    results.update(steady(exercise_proxy_leniency, binary, running_service, check_config))
    results.update(steady(exercise_group_resilience, binary, running_service, check_config, echo_origin))
    results.update(steady(exercise_tls_ca_and_experimental, binary, running_service, check_config, echo_origin))
    results.update(steady(exercise_legacy_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_ntp, binary, reference, running_service, check_config))
    results.update(steady(exercise_clock_skew, binary, reference, running_service))
    results.update(steady(exercise_ntp_log, binary, running_service))
    results.update(steady(exercise_provider_log, binary, running_service))
    results.update(steady(exercise_provider_file_modes, binary, running_service))
    with dns_upstream() as upstream:
        results.update(steady(exercise_fake_dns, binary, upstream, running_service, check_config))
    results.update(steady(exercise_fake_ip_rules, binary, running_service, check_config))
    results.update(steady(exercise_fake_ip_lists, binary, mrs, running_service, check_config))
    results.update(steady(exercise_geosite, binary, running_service, check_config, echo_origin, probe, wait_for_forwarding
    ))
    results.update(steady(exercise_geoip, binary, running_service, check_config, echo_origin, probe, wait_for_forwarding
    ))
    results.update(steady(exercise_geodata_reload, binary, running_service, echo_origin, probe, wait_for_forwarding))
    results.update(steady(exercise_asn, binary, running_service, check_config, echo_origin, probe, wait_for_forwarding,
        socks_request, socks_address,
    ))
    results.update(steady(exercise_geodata_updates, binary, running_service, check_config, echo_origin, probe, wait_for_forwarding
    ))
    results.update(steady(exercise_geodata_load_log, binary, running_service))
    results.update(steady(exercise_geodata_option_log, binary, running_service))
    results.update(steady(exercise_fake_ip_routing, binary))
    results.update(steady(exercise_fakeip_and_cache, binary, running_service, echo_origin, wait_for_forwarding, probe, check_config
    ))
    results.update(steady(exercise_redir_host, binary))
    results.update(steady(exercise_udp, binary, running_proxy, open_local, socks_request, socks_address
    ))
    results.update(steady(exercise_inbound, binary, running_service, socks_address))
    results.update(steady(exercise_socks4, binary, running_service))
    results.update(steady(exercise_inbound_rules, binary, running_service, check_config, socks_address))
    results.update(steady(exercise_named_listeners, binary, running_service, check_config, socks_address))
    results.update(steady(exercise_tunnels, binary, running_service, check_config))
    results.update(steady(exercise_named_listener_tls, binary, running_service, socks_address))
    results.update(steady(exercise_http_inbound, binary, running_service))
    results.update(steady(exercise_http_auth_log, binary, running_service))
    results.update(steady(exercise_http_inbound_outbound, binary, running_service))
    results.update(steady(exercise_http_inbound_tls, binary, running_service))
    results.update(steady(exercise_controller, binary, running_proxy, echo_origin, wait_for_forwarding, probe
    ))
    results.update(steady(exercise_lan_configs, binary, running_proxy))
    results.update(steady(exercise_controller_runtime_settings, binary, running_proxy))
    results.update(steady(exercise_controller_lists, binary, running_service))
    results.update(steady(exercise_controller_names, binary, running_service))
    results.update(steady(exercise_controller_routes, binary, running_service))
    results.update(steady(exercise_controller_body, binary, running_service))
    results.update(steady(exercise_connections, binary, running_proxy, open_local, socks_request, socks_address
    ))
    results.update(steady(exercise_memory, binary, running_proxy))
    results.update(steady(exercise_logs, binary, running_proxy, echo_origin, wait_for_forwarding, probe, socks_address
    ))
    results.update(steady(exercise_reload, binary, running_service, echo_origin, wait_for_forwarding, probe, open_local, socks_request
    ))
    results.update(steady(exercise_rule_providers, binary, running_service, echo_origin, wait_for_forwarding, probe, check_config
    ))
    results.update(steady(exercise_safe_paths, binary, running_service))
    results.update(steady(exercise_provider_etag_and_redirects, binary, running_service))
    results.update(steady(exercise_remote_providers, binary, running_service, echo_origin, wait_for_forwarding, probe, check_config
    ))
    results.update(steady(
        keyed, "provider-http-cancelled-reload", exercise_cancelled_reload,
        binary, running_service, echo_origin, wait_for_forwarding, probe,
    ))
    results.update(steady(
        keyed, "provider-https-certificates", exercise_https_certificate_validation,
        binary, running_service, echo_origin, wait_for_forwarding, probe,
    ))
    results.update(steady(exercise_mrs, binary, mrs, running_service, echo_origin, wait_for_forwarding, probe))
    results.update(steady(exercise_convert_ruleset, binary))
    results.update(steady(exercise_outbound, binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
        socks_request, socks_address, check_config,
    ))
    results.update(steady(exercise_outbound_udp, binary, running_service, echo_origin, wait_for_forwarding, socks_address, check_config,
    ))
    results.update(steady(exercise_outbound_tls, binary, running_service, echo_origin, wait_for_forwarding, probe, socks_address, check_config,
    ))
    results.update(steady(exercise_dial_retry, binary, running_service, socks_address))
    results.update(steady(exercise_dialer_proxy, binary, running_service, check_config))
    results.update(steady(exercise_dialer_proxy_metadata, binary, running_service))
    results.update(steady(exercise_dialer_proxy_udp, binary, reference, running_service, socks_address))
    results.update(steady(exercise_socks5_dialer, binary, reference, running_service, socks_address))
    results.update(steady(exercise_datagram_chain, binary, reference, running_service, socks_address))
    results.update(steady(exercise_dialer_provider, binary, running_service))
    results.update(steady(exercise_dialer_proxy_shadowsocks, binary, reference, running_service, socks_address))
    results.update(steady(exercise_dialer_proxy_ss_plugins, binary, reference, running_service, socks_address))
    results.update(steady(exercise_dialer_proxy_ss_udp, binary, reference, running_service, socks_address))
    results.update(steady(exercise_dialer_proxy_trojan, binary, reference, running_service, socks_address))
    results.update(steady(exercise_dialer_proxy_anytls, binary, reference, running_service, socks_address))
    results.update(steady(exercise_dialer_proxy_snell, binary, reference, running_service, socks_address))
    results.update(steady(exercise_v2ray_dialer, binary, reference, running_service, socks_address))
    results.update(steady(exercise_v2ray_transport_dialer, binary, reference, running_service, socks_address))
    results.update(steady(exercise_xudp_global_id, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vision_dialer, binary, reference, running_service, socks_address))
    results.update(steady(exercise_xhttp_dialer, binary, reference, xhttp_h3_fixture, running_service, socks_address))
    results.update(steady(exercise_quic_dialer, binary, reference, running_service, socks_address))
    results.update(steady(exercise_quic_chain, binary, reference, running_service, socks_address))
    results.update(steady(exercise_quic_hop_ports, binary, reference, running_service, socks_address))
    results.update(steady(exercise_quic_hop_sessions, binary, reference, running_service, socks_address))
    results.update(steady(exercise_sniffer, binary, running_service, check_config))
    results.update(steady(exercise_sniffer_named, binary, reference, running_service))
    results.update(steady(exercise_sniffer_quic, binary, reference, running_service, socks_address))
    results.update(steady(exercise_smux, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_groups, binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
        socks_request, socks_address, check_config,
    ))
    results.update(steady(exercise_group_udp, binary, running_service, echo_origin, wait_for_forwarding, socks_address,
    ))
    results.update(steady(exercise_port_rules, binary, running_service, check_config, echo_origin, wait_for_forwarding, probe, socks_address,
    ))
    results.update(steady(exercise_general_options, binary, running_service, check_config))
    results.update(steady(exercise_health_controller, binary, running_service))
    results.update(steady(exercise_unified_delay, binary, running_service, check_config))
    results.update(steady(exercise_automatic_health, binary, running_service))
    results.update(steady(exercise_health_failover, binary, running_service, echo_origin, wait_for_forwarding, probe,
    ))
    results.update(steady(exercise_lazy_provider, binary, running_service, echo_origin, probe))
    results.update(steady(exercise_provider_group_url, binary, running_service))
    results.update(steady(exercise_provider_health_batch, binary, running_service))
    results.update(steady(exercise_provider_health_refresh, binary, running_service))
    results.update(steady(exercise_provider_group_changes, binary, running_service, echo_origin, wait_for_forwarding, probe, REPLY))
    results.update(steady(exercise_load_balance, binary, running_service, check_config, echo_origin, wait_for_forwarding, probe,
        open_local, socks_address, PAYLOAD, REPLY,
    ))
    results.update(steady(exercise_http_outbound, binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
        socks_request, socks_address, check_config,
    ))
    results.update(steady(exercise_http_outbound_tls, binary, running_service, echo_origin, wait_for_forwarding, probe, check_config,
    ))
    results.update(steady(exercise_trojan, binary, running_service, echo_origin, wait_for_forwarding, probe, check_config, socks_address,
    ))
    results.update(steady(exercise_trojan_ech, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_outbound_tls_fingerprints, binary, reference, running_service, socks_address,
    ))
    results.update(steady(exercise_tls_fingerprint_extra, binary, reference, running_service,
    ))
    results.update(steady(exercise_transport_shadowtls, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_trojan_inbound, binary, reference, running_service, socks_address))
    results.update(steady(exercise_trojan_transport_inbound, binary, reference, running_service, socks_address))
    results.update(steady(exercise_trojan_ss, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_anytls, binary, reference, running_service, socks_address))
    results.update(steady(exercise_anytls_idle, binary, running_service))
    results.update(steady(exercise_anytls_options, binary, running_service, check_config))
    results.update(steady(exercise_anytls_inbound, binary, reference, running_service, socks_address))
    results.update(steady(exercise_linux_daily, binary, reference, running_service, socks_address, socks_request))
    results.update(steady(exercise_anytls_ech, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_anytls_fingerprints, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_shadowtls_logs, binary, running_service))
    results.update(steady(exercise_tls_logs, binary, running_service, socks_address))
    results.update(steady(exercise_node_failures, binary, running_service))
    results.update(steady(exercise_dial_attempts, binary, running_service))
    results.update(steady(exercise_quic_failures, binary, running_service))
    results.update(steady(exercise_jls_wire, binary, running_service))
    results.update(steady(exercise_session_logs, binary, running_service, socks_address))
    results.update(steady(exercise_sudoku_logs, binary, running_service))
    results.update(steady(exercise_anytls_shadowtls, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_hysteria_v1, binary, hysteria_v1, running_service, check_config, socks_address))
    results.update(steady(exercise_hysteria_v1_dialer, binary, reference, hysteria_v1, running_service, socks_address))
    results.update(steady(exercise_hysteria_v1_hop, binary, hysteria_v1, running_service, check_config, socks_address))
    results.update(steady(exercise_hysteria_v1_faketcp, binary, hysteria_v1))
    results.update(steady(exercise_hysteria_v1_links, binary, hysteria_v1, running_service, socks_address))
    results.update(wireguard_suite(binary, reference, wireguard_fixture))
    results.update(steady(exercise_hysteria2, binary, reference, running_service, socks_address))
    results.update(steady(exercise_hysteria2_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_hysteria2_congestion, binary, reference, running_service, check_config))
    results.update(steady(exercise_hysteria2_handshake, binary, reference, xhttp_h3_fixture, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_hysteria2_masquerade, binary, xhttp_h3_fixture, running_service))
    results.update(steady(exercise_hysteria2_realm, binary, running_service, check_config))
    results.update(steady(exercise_hysteria2_realm_interop, binary, reference, running_service, socks_address))
    results.update(steady(exercise_hysteria2_realm_client, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_hysteria2_realm_inbound, binary, reference, running_process, check_config, socks_address))
    results.update(steady(exercise_hysteria2_realm_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_hysteria2_upload, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_hysteria2_windows, binary, reference, xhttp_h3_fixture, running_service, check_config,
    ))
    results.update(steady(exercise_hysteria2_obfs, binary, reference, running_service, socks_address, check_config,
    ))
    results.update(steady(exercise_hysteria2_hop, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_naive_config, binary, check_config))
    results.update(steady(exercise_naive_wire, binary, running_service))
    results.update(steady(exercise_naive_client, binary, running_service))
    results.update(steady(exercise_naive, binary, reference, running_service, socks_address))
    results.update(steady(exercise_trusttunnel, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_trusttunnel_inbound, binary, reference, running_service, check_config, socks_address))
    # The TrustTunnel request recorder is built next to the DoH fixture.
    results.update(steady(exercise_trusttunnel_wire, binary, Path(doh_h2_fixture).with_name("trusttunnel_fixture"), running_service, socks_address,
    ))
    results.update(steady(exercise_udp_dual_stack, binary, running_service, socks_address))
    results.update(steady(exercise_ssh, binary, running_service, check_config, socks_address))
    results.update(steady(exercise_ssh_composite, binary, Path(doh_h2_fixture).with_name("ssh_fixture"), running_service, check_config))
    results.update(steady(exercise_ssh_dialer, binary, reference, running_service))
    results.update(steady(exercise_sudoku, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_sudoku_mux, binary, reference, running_service, socks_address))
    results.update(steady(exercise_sudoku_websocket, binary, reference, running_service, socks_address))
    results.update(steady(exercise_sudoku_http, binary, reference, running_service, socks_address))
    results.update(steady(exercise_sudoku_sing, binary, reference, running_service, socks_address))
    results.update(steady(exercise_sudoku_v2_chain, binary, reference, running_service, socks_address))
    results.update(steady(exercise_sudoku_v2_config, binary, check_config))
    results.update(steady(exercise_sudoku_v2_edges, binary, reference, running_service))
    results.update(steady(exercise_sudoku_v2_fallback, binary, running_service))
    results.update(steady(exercise_sudoku_v2_front, binary, reference, xhttp_h3_fixture, running_service))
    results.update(steady(exercise_sudoku_v2, binary, reference, running_service, socks_address))
    results.update(steady(exercise_mieru, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_mieru_dialer, binary, reference, running_service, socks_address))
    results.update(steady(exercise_mieru_idle, binary, reference, running_service))
    results.update(steady(exercise_ssr, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_restls, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_kcptun, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_jls, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowtls_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_tlsmirror, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_tlsmirror_extra, binary, reference, running_service, check_config))
    results.update(steady(exercise_mkcp, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_mekya, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowquic, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowquic_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowquic_resumption, binary, reference, running_service))
    results.update(steady(exercise_shadowquic_windows, binary, reference, running_service))
    results.update(steady(exercise_shadowquic_extension, binary, Path(doh_h2_fixture).with_name("shadowquic_fixture"), running_service,
    ))
    results.update(steady(exercise_gost_plugin, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_gost_relay, binary, running_service, check_config, socks_address))
    results.update(steady(exercise_openvpn, binary, reference, Path(doh_h2_fixture).with_name("masque_ip_fixture"), running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_masque_ip, binary, Path(doh_h2_fixture).with_name("masque_ip_fixture"), running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_masque_quic, binary, Path(doh_h2_fixture).with_name("masque_ip_fixture"), running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_masque_dns, binary, Path(doh_h2_fixture).with_name("masque_ip_fixture"), running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_masque_dns_cache, binary, Path(doh_h2_fixture).with_name("masque_ip_fixture"), running_service, socks_address,
    ))
    results.update(steady(exercise_masque_dns_families, binary, Path(doh_h2_fixture).with_name("masque_ip_fixture"), running_service, socks_address,
    ))
    results.update(steady(exercise_masque_dialer, binary, reference, Path(doh_h2_fixture).with_name("masque_ip_fixture"),
        Path(doh_h2_fixture).with_name("trusttunnel_fixture"), running_service, socks_address,
    ))
    results.update(steady(exercise_masque_l4, binary, Path(doh_h2_fixture).with_name("trusttunnel_fixture"), running_service, check_config,
    ))
    results.update(steady(exercise_masque_l4_dns, binary, Path(doh_h2_fixture).with_name("trusttunnel_fixture"), running_service, check_config,
    ))
    results.update(steady(exercise_tuic_windows, binary, reference, running_service))
    results.update(steady(exercise_trusttunnel_windows, binary, reference, running_service))
    results.update(steady(exercise_tuic, binary, reference, xhttp_h3_fixture, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_tuic_inbound, binary, reference, xhttp_h3_fixture, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_tuic_uot, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_tuic_v4, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_tuic_pool_0rtt, binary, reference, running_service, socks_address,
    ))
    results.update(steady(exercise_quic_ech, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_vmess, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vmess_options, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_v2ray_ech, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_v2ray_http, binary, reference, running_service, socks_address))
    results.update(steady(exercise_v2ray_h2, binary, reference, running_service, socks_address))
    results.update(steady(exercise_trojan_transports, binary, reference, running_service, socks_address))
    results.update(steady(exercise_shadowsocks_early, binary, reference, running_service))
    results.update(steady(exercise_shadowsocks, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_ss_socket_options, binary, reference))
    results.update(steady(exercise_snell_socket_options, binary, reference))
    results.update(steady(exercise_ss2022_datagrams, binary, reference, running_service, socks_address))
    results.update(steady(exercise_shadowsocks2022, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowsocks_uot, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowsocks_plugins, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowsocks_v2ray_plugin, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_shadowsocks_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_ss_legacy_multi_user, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vmess_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vmess_mux_inbound, binary, running_service, wireguard_fixture))
    results.update(steady(exercise_snell, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_snell_inbound, binary, reference, running_service, socks_address))
    results.update(steady(exercise_snell_obfs, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_snell_profiles, binary, reference, running_service, socks_address))
    results.update(steady(exercise_snell_shadowtls, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vless, binary, reference, running_service, check_config, socks_address, echo_origin, probe, REPLY,
    ))
    results.update(steady(exercise_vless_vision, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_vless_reality, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_vmess_trojan_reality, binary, reference, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_vless_websocket, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vless_xhttp, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vless_xhttp_h3, binary, reference, xhttp_h3_fixture, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_xhttp_h3_download, binary, reference, xhttp_h3_fixture, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_xhttp_reuse, binary, reference, xhttp_h3_fixture, running_service, check_config,
    ))
    results.update(steady(exercise_xhttp_ech, binary, reference, running_service, socks_address))
    results.update(steady(exercise_grpc_config, binary, check_config))
    results.update(steady(exercise_grpc_pool, binary, reference, running_service, socks_address))
    for direction, client, server in (
        ("outbound", binary, reference),
        ("inbound", reference, binary),
    ):
        results.update(steady(prefixed, f"vless-grpc-{direction}-", exercise_vless_grpc, client, server, running_service, socks_address))
    results.update(steady(exercise_vless_inbound, binary, reference, running_service, echo_origin, PAYLOAD))
    results.update(steady(exercise_vless_mux_inbound, binary, running_service))
    results.update(steady(exercise_vless_vision_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vless_encryption, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vless_reality_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vless_xhttp_inbound, binary, reference, running_service, check_config, socks_address))
    results.update(steady(exercise_vless_xhttp_upload, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vless_xhttp_shared, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vless_addons_inbound, binary, running_service))
    results.update(steady(exercise_vless_websocket_inbound, binary, reference, running_service))
    results.update(steady(exercise_vless_udp_inbound, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vless_mtls_inbound, binary, running_service))
    results.update(steady(exercise_proxy_providers, binary, running_service, echo_origin, wait_for_forwarding, probe, open_local,
        socks_request, check_config,
    ))
    results.update(steady(exercise_proxy_provider_links, binary, running_service, echo_origin, wait_for_forwarding))
    results.update(steady(exercise_provider_link_fields, binary, running_service))
    results.update(steady(exercise_trojan_provider_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_hysteria2_provider_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vless_provider_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_mierus_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_vmess_provider_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_xhttp_provider_download, binary, reference, running_service, socks_address))
    results.update(steady(exercise_tuic_provider_links, binary, reference, running_service, socks_address))
    results.update(steady(exercise_proxy_provider_cache, binary, running_service, echo_origin, wait_for_forwarding, probe,
    ))
    results.update(steady(exercise_proxy_provider_https, binary, running_service, echo_origin, wait_for_forwarding, probe,
    ))
    results.update(steady(exercise_provider_text, binary, running_process, check_config))
    results.update(steady(exercise_proxy_provider_overrides, binary, running_service, check_config))
    results.update(steady(exercise_proxy_provider_override_expr, binary, running_service, check_config, socks_address,
    ))
    results.update(steady(exercise_proxy_provider_outbound_tls, binary, running_service))
    results.update(steady(exercise_proxy_provider_bandwidth, binary, xhttp_h3_fixture, running_service, check_config,
    ))
    results.update(steady(exercise_proxy_provider_subscription_info, binary, running_service))
    results.update(steady(exercise_provider_routes, binary, running_service, check_config))
    results.update(steady(exercise_provider_user_agent, binary, running_service))
    results.update(steady(exercise_websocket_headers, binary, running_service))
    return results


def compare(expected, actual, label):
    failed = False
    for name in sorted(expected.keys() | actual.keys()):
        if name not in expected or name not in actual or not same_value(expected[name], actual[name]):
            print(f"{label} {name}\n  expected {expected.get(name, '<missing>')}\n  observed {actual.get(name, '<missing>')}")
            failed = True
    if failed:
        raise SystemExit(1)


def verify_http_interop(client_binary, relay_binary):
    with echo_origin() as origin:
        target = origin.server_address[1]
        with running_proxy(relay_binary, ["MATCH,DIRECT"], "port") as relay:
            wait_for_forwarding(relay, "1.1", LOOPBACK, target)
            proxy = {"name": "Relay", "type": "http", "server": LOOPBACK, "port": relay}
            with running_proxy(
                client_binary, ["MATCH,Relay"], "mixed-port", f"proxies: {json.dumps([proxy])}\n",
            ) as inbound:
                wait_for_forwarding(inbound, "socks5", LOOPBACK, target)
                observed = probe(inbound, LOOPBACK, target, "1.1", "DIRECT")
                if observed["payload"] != REPLY.hex():
                    raise AssertionError(f"{client_binary} via {relay_binary}: {observed}")


def main():
    parser = argparse.ArgumentParser(description="Compare Oxidepath with a pinned mihomo release.")
    parser.add_argument("--reference-archive", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--xhttp-h3-fixture", type=Path)
    parser.add_argument("--doq-fixture", type=Path)
    parser.add_argument("--doh-h2-fixture", type=Path)
    parser.add_argument("--hysteria-v1-server", type=Path)
    parser.add_argument("--wireguard-fixture", type=Path)
    parser.add_argument("--observe", action="store_true", help="Print the reference observations.")
    protocol = parser.add_mutually_exclusive_group()
    protocol.add_argument("--controller-dns-only", dest="subset", action="store_const", const="controller-dns",
                          help="Run DNS controller queries against a loopback upstream.")
    protocol.add_argument("--dial-retry-only", dest="subset", action="store_const", const="dial-retry",
                          help="Run TCP and UDP proxy handshake retry and recovery cases.")
    protocol.add_argument("--smux-only", dest="subset", action="store_const", const="smux",
                          help="Run the sing-mux carrier and interoperability cases.")
    protocol.add_argument("--hysteria2-inbound-only", dest="subset", action="store_const", const="hysteria2-inbound",
                          help="Run Hysteria2 inbound, obfuscation and UoT cases.")
    protocol.add_argument("--naive-only", dest="subset", action="store_const", const="naive",
                          help="Run Naive CONNECT, authentication, padding and UoT cases.")
    protocol.add_argument("--sudoku-only", dest="subset", action="store_const", const="sudoku",
                          help="Run only Sudoku inbound, outbound and multiplexing cases.")
    protocol.add_argument("--ssh-only", dest="subset", action="store_const", const="ssh",
                          help="Run only SSH outbound and dialer cases.")
    protocol.add_argument("--mieru-only", dest="subset", action="store_const", const="mieru",
                          help="Run only Mieru inbound, outbound and dialer cases.")
    protocol.add_argument("--ss-early-only", dest="subset", action="store_const", const="ss-early",
                          help="Run only Shadowsocks first-write and server greeting cases.")
    protocol.add_argument("--ssr-only", dest="subset", action="store_const", const="ssr",
                          help="Run only the ShadowsocksR cases.")
    protocol.add_argument("--gost-plugin-only", dest="subset", action="store_const", const="ss-gost",
                          help="Run only Shadowsocks gost-plugin cases.")
    protocol.add_argument("--gost-relay-only", dest="subset", action="store_const", const="gost-relay",
                          help="Run only the GOST Relay cases.")
    protocol.add_argument("--masque-l4-only", dest="subset", action="store_const", const="masque-l4",
                          help="Run only the MASQUE HTTP/3 L4 cases.")
    protocol.add_argument("--reload-window-only", dest="subset", action="store_const", const="reload-window",
                          help="Run only concurrent reload and provider initialization cases.")
    protocol.add_argument("--named-switch-only", dest="subset", action="store_const", const="named-switch",
                          help="Run only named listener replacement and port conflict cases.")
    protocol.add_argument("--inbound-patch-only", dest="subset", action="store_const", const="inbound-patch",
                          help="Run only default listener PATCH, forced reload and SIGHUP cases.")
    protocol.add_argument("--wireguard-options-only", dest="subset", action="store_const", const="wireguard-options",
                          help="Check WireGuard option decoding and reserved bytes on the wire.")
    protocol.add_argument("--wireguard-only", dest="subset", action="store_const", const="wireguard",
                          help="Run only WireGuard and AmneziaWG cases.")
    protocol.add_argument("--openvpn-only", dest="subset", action="store_const", const="openvpn",
                          help="Run only OpenVPN outbound and tunnel cases.")
    protocol.add_argument("--masque-ip-only", dest="subset", action="store_const", const="masque-ip",
                          help="Run only the MASQUE HTTP/2 CONNECT-IP cases.")
    protocol.add_argument("--masque-quic-only", dest="subset", action="store_const", const="masque-quic",
                          help="Run only the MASQUE HTTP/3 CONNECT-IP cases.")
    protocol.add_argument("--masque-dns-only", dest="subset", action="store_const", const="masque-dns",
                          help="Run only the MASQUE CONNECT-IP remote DNS cases.")
    protocol.add_argument("--masque-dialer-only", dest="subset", action="store_const", const="masque-dialer",
                          help="Run only the MASQUE dialer-proxy cases.")
    protocol.add_argument("--mekya-only", dest="subset", action="store_const", const="mekya",
                          help="Run only the VMess Mekya configuration and interoperability cases.")
    protocol.add_argument("--mkcp-only", dest="subset", action="store_const", const="mkcp",
                          help="Run only the VMess mKCP configuration and interoperability cases.")
    protocol.add_argument("--tlsmirror-only", dest="subset", action="store_const", const="tlsmirror",
                          help="Run only the VMess TLSMirror configuration and interoperability cases.")
    protocol.add_argument("--shadowtls-inbound-only", dest="subset", action="store_const", const="shadowtls-inbound",
                          help="Run only the named listener ShadowTLS cases.")
    protocol.add_argument("--anytls-options-only", dest="subset", action="store_const", const="anytls-options",
                          help="Run only AnyTLS outbound option parsing and handshake checks.")
    protocol.add_argument("--anytls-idle-only", dest="subset", action="store_const", const="anytls-idle",
                          help="Run only AnyTLS idle session expiry, retention and reload checks.")
    protocol.add_argument("--anytls-wire-only", dest="subset", action="store_const", const="anytls-wire",
                          help="Run only AnyTLS client session control and reuse checks.")
    protocol.add_argument("--restls-only", dest="subset", action="store_const", const="restls",
                          help="Run only ResTLS interoperability, validation and fallback cases.")
    protocol.add_argument("--kcptun-only", dest="subset", action="store_const", const="kcptun",
                          help="Run only the Shadowsocks KcpTun transport cases.")
    protocol.add_argument("--jls-only", dest="subset", action="store_const", const="jls",
                          help="Run only the TCP JLS interoperability and fallback cases.")
    protocol.add_argument("--shadowquic-only", dest="subset", action="store_const", const="shadowquic",
                          help="Run only the ShadowQUIC outbound and inbound cases.")
    protocol.add_argument("--shadowquic-extension-only", dest="subset", action="store_const", const="shadowquic-extension",
                          help="Run only the ShadowQUIC extension cases.")
    protocol.add_argument("--shadowquic-resumption-only", dest="subset", action="store_const", const="shadowquic-resumption",
                          help="Run only the ShadowQUIC 0-RTT and idle timeout cases.")
    parser.add_argument("--restls-default-script", action="store_true",
                        help="With --restls-only, also use default response commands in transport and dialer tests.")
    parser.add_argument("--restls-direct-ws", action="store_true",
                        help="With --restls-only, exercise WebSocket transports without the loopback relay.")
    args = parser.parse_args()
    if args.restls_default_script and args.subset != "restls":
        parser.error("--restls-default-script requires --restls-only")
    if args.restls_direct_ws and args.subset != "restls":
        parser.error("--restls-direct-ws requires --restls-only")
    wireguard_fixture = args.wireguard_fixture or ROOT.parent / "target/debug/wireguard_fixture"
    if args.subset in (None, "wireguard", "wireguard-options") and not wireguard_fixture.is_file():
        parser.error("build compat/wireguard_fixture or pass --wireguard-fixture")
    wireguard_fixture = wireguard_fixture.resolve()
    fixture = args.xhttp_h3_fixture or ROOT.parent / "target/debug/examples/xhttp_h3_fixture"
    if args.subset in (None, "sudoku") and not fixture.is_file():
        parser.error("build the xhttp_h3_fixture example or pass --xhttp-h3-fixture")
    fixture = fixture.resolve()
    if args.subset:
        doh_h2_fixture = args.doh_h2_fixture or ROOT.parent / "target/debug/examples/doh_h2_fixture"
        trusttunnel_fixture = doh_h2_fixture.with_name("trusttunnel_fixture").resolve()
        masque_ip_fixture = doh_h2_fixture.with_name("masque_ip_fixture").resolve()
        ssh_fixture = doh_h2_fixture.with_name("ssh_fixture").resolve()
        if args.subset == "ssh" and not ssh_fixture.is_file():
            parser.error("build the ssh_fixture example next to doh_h2_fixture")
        shadowquic_fixture = doh_h2_fixture.with_name("shadowquic_fixture").resolve()
        if args.subset in {"shadowquic", "shadowquic-extension"} and not shadowquic_fixture.is_file():
            parser.error("build the shadowquic_fixture example next to doh_h2_fixture")
        if args.subset in {"openvpn", "masque-ip", "masque-quic", "masque-dns", "masque-dialer"} and not masque_ip_fixture.is_file():
            parser.error("build the masque_ip_fixture example next to doh_h2_fixture")
        if args.subset in {"masque-l4", "masque-dialer"} and not trusttunnel_fixture.is_file():
            parser.error("build the trusttunnel_fixture example next to doh_h2_fixture")
        with tempfile.TemporaryDirectory() as directory:
            reference = install_reference(args.reference_archive, Path(directory), loopback_fixture=True)

            def observe(binary):
                if args.subset == "mekya":
                    return exercise_mekya(binary, reference, running_service, check_config, socks_address)
                if args.subset == "mkcp":
                    return exercise_mkcp(binary, reference, running_service, check_config, socks_address)
                if args.subset == "tlsmirror":
                    return (
                        exercise_tlsmirror(binary, reference, running_service, check_config, socks_address)
                        | exercise_tlsmirror_extra(binary, reference, running_service, check_config)
                    )
                if args.subset == "shadowtls-inbound":
                    return exercise_shadowtls_inbound(binary, reference, running_service, check_config, socks_address)
                if args.subset == "anytls-options":
                    return exercise_anytls_options(binary, running_service, check_config)
                if args.subset == "anytls-idle":
                    return exercise_anytls_idle(binary, running_service)
                if args.subset == "anytls-wire":
                    return exercise_anytls_wire(binary, running_service)
                if args.subset == "restls":
                    return exercise_restls(
                        binary, reference, running_service, check_config, socks_address,
                        default_script=args.restls_default_script, direct_ws=args.restls_direct_ws,
                    )
                if args.subset == "kcptun":
                    return exercise_kcptun(binary, reference, running_service, check_config, socks_address)
                if args.subset == "jls":
                    return exercise_jls(binary, reference, running_service, check_config, socks_address) | steady(
                        exercise_jls_wire, binary, running_service,
                    )
                if args.subset == "controller-dns":
                    return exercise_controller_dns(binary, running_proxy)
                if args.subset == "dial-retry":
                    return exercise_dial_retry(binary, running_service, socks_address)
                if args.subset == "smux":
                    return exercise_smux(binary, reference, running_service, check_config, socks_address)
                if args.subset == "hysteria2-inbound":
                    return exercise_hysteria2_inbound(binary, reference, running_service, check_config, socks_address)
                if args.subset == "naive":
                    return (
                        exercise_naive_config(binary, check_config)
                        | exercise_naive_wire(binary, running_service)
                        | exercise_naive_client(binary, running_service)
                        | exercise_naive(binary, reference, running_service, socks_address)
                    )
                if args.subset == "sudoku":
                    return (
                        exercise_sudoku(binary, reference, running_service, check_config, socks_address)
                        | exercise_sudoku_mux(binary, reference, running_service, socks_address)
                        | exercise_sudoku_websocket(binary, reference, running_service, socks_address)
                        | exercise_sudoku_http(binary, reference, running_service, socks_address)
                        | exercise_sudoku_sing(binary, reference, running_service, socks_address)
                        | exercise_sudoku_v2_chain(binary, reference, running_service, socks_address)
                        | exercise_sudoku_v2_config(binary, check_config)
                        | exercise_sudoku_v2_edges(binary, reference, running_service)
                        | exercise_sudoku_v2_fallback(binary, running_service)
                        | exercise_sudoku_v2_front(binary, reference, fixture, running_service)
                        | exercise_sudoku_v2(binary, reference, running_service, socks_address)
                    )
                if args.subset == "ssh":
                    return (
                        exercise_ssh(binary, running_service, check_config, socks_address)
                        | exercise_ssh_composite(binary, ssh_fixture, running_service, check_config)
                        | exercise_ssh_dialer(binary, reference, running_service)
                    )
                if args.subset == "mieru":
                    return (
                        exercise_mieru(binary, reference, running_service, check_config, socks_address)
                        | exercise_mieru_dialer(binary, reference, running_service, socks_address)
                        | exercise_mieru_idle(binary, reference, running_service)
                    )
                if args.subset == "ss-early":
                    return exercise_shadowsocks_early(binary, reference, running_service)
                if args.subset == "ssr":
                    return exercise_ssr(binary, reference, running_service, check_config, socks_address)
                if args.subset == "shadowquic-extension":
                    return exercise_shadowquic_extension(binary, shadowquic_fixture, running_service)
                if args.subset == "shadowquic-resumption":
                    return exercise_shadowquic_resumption(binary, reference, running_service)
                if args.subset == "shadowquic":
                    return (
                        exercise_shadowquic(binary, reference, running_service, check_config, socks_address)
                        | exercise_shadowquic_inbound(binary, reference, running_service, check_config, socks_address)
                        | exercise_shadowquic_resumption(binary, reference, running_service)
                        | exercise_shadowquic_windows(binary, reference, running_service)
                        | exercise_shadowquic_extension(binary, shadowquic_fixture, running_service)
                    )
                if args.subset == "ss-gost":
                    return exercise_gost_plugin(binary, reference, running_service, check_config, socks_address)
                if args.subset == "gost-relay":
                    return exercise_gost_relay(binary, running_service, check_config, socks_address)
                if args.subset == "reload-window":
                    return exercise_reload_window(binary, running_process, socks_address)
                if args.subset == "named-switch":
                    return exercise_named_switch(binary, running_process)
                if args.subset == "inbound-patch":
                    return exercise_inbound_patch(binary, running_process, socks_address)
                if args.subset == "wireguard-options":
                    return exercise_wireguard_options(binary, wireguard_fixture, running_service, check_config, socks_address)
                if args.subset == "wireguard":
                    return wireguard_suite(binary, reference, wireguard_fixture)
                if args.subset == "openvpn":
                    return exercise_openvpn(binary, reference, masque_ip_fixture, running_service, check_config, socks_address)
                if args.subset == "masque-ip":
                    return exercise_masque_ip(binary, masque_ip_fixture, running_service, check_config, socks_address)
                if args.subset == "masque-quic":
                    return exercise_masque_quic(binary, masque_ip_fixture, running_service, check_config, socks_address)
                if args.subset == "masque-dns":
                    return exercise_masque_dns(
                        binary, masque_ip_fixture, running_service, check_config, socks_address,
                    ) | exercise_masque_dns_cache(
                        binary, masque_ip_fixture, running_service, socks_address,
                    ) | exercise_masque_dns_families(binary, masque_ip_fixture, running_service, socks_address)
                if args.subset == "masque-dialer":
                    return exercise_masque_dialer(
                        binary, reference, masque_ip_fixture, trusttunnel_fixture, running_service, socks_address,
                    )
                return exercise_masque_l4(
                    binary, trusttunnel_fixture, running_service, check_config,
                ) | exercise_masque_l4_dns(binary, trusttunnel_fixture, running_service, check_config)

            observed = observe(reference)
            compare(observed, observe(reference), "reference repeat")
            if args.observe:
                print(json.dumps(observed, ensure_ascii=False, indent=2))
            else:
                golden = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))
                compare({key: value for key, value in golden.items() if key.startswith(args.subset + "-")}, observed, "reference")
                print(f"Reference repeated consistently on {len(observed)} {args.subset} scenarios.")
            if args.candidate:
                compare(candidate_baseline(observed), observe(args.candidate.resolve()), "candidate")
                print(f"Candidate passed {len(observed)} {args.subset} scenarios.")
                if args.subset == "named-switch":
                    verify_partial_removal(args.candidate.resolve(), reference, running_process)
                    print("Confirmed both partial listeners close on removal in the candidate only.")
        return
    doq_fixture = args.doq_fixture or ROOT.parent / "target/debug/examples/doq_fixture"
    if not doq_fixture.is_file():
        parser.error("build the doq_fixture example or pass --doq-fixture")
    doq_fixture = doq_fixture.resolve()
    doh_h2_fixture = args.doh_h2_fixture or ROOT.parent / "target/debug/examples/doh_h2_fixture"
    if not doh_h2_fixture.is_file():
        parser.error("build the doh_h2_fixture example or pass --doh-h2-fixture")
    doh_h2_fixture = doh_h2_fixture.resolve()
    if not doh_h2_fixture.with_name("trusttunnel_fixture").is_file():
        parser.error("build the trusttunnel_fixture example next to doh_h2_fixture")
    if not doh_h2_fixture.with_name("masque_ip_fixture").is_file():
        parser.error("build the masque_ip_fixture example next to doh_h2_fixture")
    if not doh_h2_fixture.with_name("ssh_fixture").is_file():
        parser.error("build the ssh_fixture example next to doh_h2_fixture")
    if not doh_h2_fixture.with_name("shadowquic_fixture").is_file():
        parser.error("build the shadowquic_fixture example next to doh_h2_fixture")
    with tempfile.TemporaryDirectory() as directory:
        reference = install_reference(args.reference_archive, Path(directory), loopback_fixture=True)
        mrs = mrs_fixtures(reference, Path(directory))
        hysteria_v1 = install_hysteria_v1(args.hysteria_v1_server, Path(directory))
        observed = exercise(reference, mrs, reference, fixture, doq_fixture, doh_h2_fixture, hysteria_v1, wireguard_fixture)
        compare(
            observed, exercise(reference, mrs, reference, fixture, doq_fixture, doh_h2_fixture, hysteria_v1, wireguard_fixture),
            "reference repeat",
        )
        if args.observe:
            print(json.dumps(observed, ensure_ascii=False, indent=2))
        else:
            golden = json.loads((ROOT / "expected.json").read_text(encoding="utf-8"))
            compare(golden, observed, "reference")
        if args.candidate:
            candidate = args.candidate.resolve()
            compare(
                candidate_baseline(observed), exercise(candidate, mrs, reference, fixture, doq_fixture, doh_h2_fixture, hysteria_v1, wireguard_fixture),
                "candidate",
            )
            print(f"Candidate passed {len(observed)} scenarios.")
            verify_http_interop(candidate, reference)
            verify_http_interop(reference, candidate)
            print("HTTP CONNECT interoperation matches in both directions.")
        else:
            print(f"Reference repeated consistently on {len(observed)} scenarios.")


if __name__ == "__main__":
    main()
