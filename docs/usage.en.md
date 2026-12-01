# Usage guide

[简体中文](usage.md) · English · [Documentation](README.en.md)

## Install

Build the development version from this repository with Rust 1.89 or later.

```sh
cargo install --path . --locked
```

The published `0.1.0-alpha.1` preview covers loopback HTTP CONNECT and SOCKS5 TCP forwarding with basic routing rules.

```sh
cargo install oxidepath --version '=0.1.0-alpha.1' --locked
```

## Run locally

Save a `config.yaml` in the current directory.

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - DST-PORT,25,REJECT
  - DOMAIN-SUFFIX,internal.example,DIRECT
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,DIRECT
```

```sh
oxidepath -t -f config.yaml
oxidepath -f config.yaml
```

Clients can use `http://127.0.0.1:7890` for HTTPS tunneling or `socks5h://127.0.0.1:7890` for TCP connections. Set `port` or `socks-port` to run a dedicated listener. A port of `0` disables that listener. Set `-d .` to keep rule files and caches under the current directory. The default configuration directory is `$XDG_CONFIG_HOME/oxidepath` or `$HOME/.config/oxidepath`.

## Load rule sets

```yaml
rule-providers:
  local:
    type: file
    behavior: domain
    path: ./domains.yaml
rules:
  - RULE-SET,local,REJECT
  - MATCH,DIRECT
```

Put a YAML `payload` list in `domains.yaml` under the configuration directory. Use `format: text` for one rule per line or `type: inline` with `payload` to define the list in the main configuration. Providers support `domain`, `ipcidr`, and the implemented classical rule types. Local files refresh automatically. `GET /providers/rules` lists the loaded providers and `PUT /providers/rules/local` refreshes the example provider immediately.

Use `format: mrs` to load a binary `domain` or `ipcidr` rule set from a local file or HTTP(S) URL. Oxidepath accepts version 1 MRS files produced by mihomo and limits each decompressed file to 128 MiB. A failed refresh keeps the active rules and the last valid download.

For a remote source, use `type: http`, a `url` beginning with `http://` or `https://`, and an optional `interval` in seconds. Downloads use a local cache, standard TLS certificate verification, and conditional ETag requests. Specify `path` to choose the cache file under the configuration directory, `header` for request headers, and `size-limit` to limit the downloaded bytes. Remote downloads currently use a direct connection, independent of the configured proxy routing and DNS settings.

## Enable DNS

```yaml
dns:
  enable: true
  listen: 127.0.0.1:1053
  use-system-hosts: false
  nameserver: ['udp://192.0.2.53:53']
```

Replace `192.0.2.53` with your DNS server's IP address. The listener accepts UDP and TCP. Upstreams use numeric IP addresses with `udp://` or `tcp://`. Omitting `dns.listen` enables upstream lookups for proxy routing and dialing. Set `enhanced-mode: fake-ip` to enable in-memory IPv4 and optional IPv6 fake addresses, reverse lookup for TCP routing, and domain-pattern filters in `blacklist` or `whitelist` mode.

## Enable the controller

```yaml
external-controller: 127.0.0.1:9090
secret: replace-with-a-secret
```

The controller listens on loopback and accepts `Authorization: Bearer <secret>`. It exposes the version, a subset of running settings, rules and their hit statistics, built-in `DIRECT` and `REJECT` proxies, and the default proxy provider. `PATCH /configs` supports `mode`, `log-level` and `ipv6`. `PATCH /rules/disable` enables or disables rules by index. Changes take effect in the running proxy.

`GET /connections` returns active TCP and UDP flows and their byte counts. `DELETE /connections/{id}` closes one flow, and `DELETE /connections` closes all active flows. Clients can stream snapshots via WebSocket and read `/traffic` through WebSocket or newline-delimited JSON over HTTP. Browser WebSocket clients can pass the configured secret as `?token=...`.

`PUT /configs` reloads YAML from a JSON `payload` string or an absolute `path` within the configuration directory. An empty JSON object reloads the startup configuration file. Set `?force=true` to apply supported inbound port changes. Existing TCP streams and the controller stay available during reload. The DNS resolver uses the new upstream settings and retains fake-IP assignments when their address ranges stay the same.
