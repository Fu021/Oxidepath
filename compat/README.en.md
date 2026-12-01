# Compatibility

[简体中文](README.md) · English · [Documentation](../docs/README.en.md)

The behavior reference is mihomo v1.19.34, commit `0455d0d28c4526937380505153e65a843d8612e8`. `reference.json` pins the official Linux x86-64 v1 and AArch64 archives. The suite creates its own rule files and requires no external rule or geodata files. Add versioned inputs with checksums when a case first needs such data.

Run `python3 compat/run.py` with Python 3.11 or later and OpenSSL to check the official binary against `expected.json`. Pass `--candidate target/debug/oxidepath` to compare the Rust build with the same live reference. Pass `--observe` to print the reference results for review. The runner executes the reference twice before comparing it against the recorded results.

| Area | Alpha coverage | Remaining |
| --- | --- | --- |
| CLI and YAML | `-t -f` with a file or standard input, invalid YAML, an invalid mode, an unknown rule target | Defaults, flags, YAML edge cases, config groups and providers, OS-specific paths, and exact diagnostic text |
| TCP inbounds | Explicit and mixed ports, HTTP/1.0 and HTTP/1.1 CONNECT, no-auth SOCKS5 IPv4, IPv6 and domain CONNECT, pipelined payload, client half-close | Full HTTP forwarding, SOCKS4, authentication, LAN binding |
| Routing | Ordered `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `DST-PORT`, `RULE-SET`, and `MATCH` with `DIRECT` and `REJECT` on loopback | Additional rule families and parameters, port ranges, geodata, process rules, proxy groups, additional policies |
| Rule providers | Inline, local file and HTTP(S) sources, domain and CIDR sets, implemented classical rule types, YAML, text and MRS v1, fallback payloads, cache restart and reload, gzip, ETag and byte limits, manual and automatic refresh, controller inventory | HTTP requests through proxy routing or configured DNS, persisted ETags, HTTP retry and redirect edge cases, MRS conversion, bundle sources, safe-path options, additional classical rule types, YAML parsing and file-watcher edge cases |
| DNS | Loopback UDP and TCP listener, numeric UDP and TCP upstreams, upstream truncation retry, A/AAAA/CNAME and NXDOMAIN, static hosts and aliases, TTL cache, upstream resolution for dialing and CIDR rules, in-memory IPv4/IPv6 fake-IP allocation and domain filters, TCP routing from fake IPs and `redir-host` static answers | Default upstreams, encrypted transports, system hosts integration, nameserver policies and fallbacks, rule-based fake-IP filters, persisted fake-IP records, further EDNS, cache and reverse mapping parity |
| UDP proxying | SOCKS5 UDP association and direct/reject routing, IPv4, IPv6 and domain targets, fake-IP source restoration, empty payloads, malformed datagram rejection, multiple targets, per-client isolation, and continuation after closing the TCP control connection | Additional policies, proxy protocols, transparent UDP inbounds, precise expiration parity, extended lifecycle and high-load testing |
| Control and storage | Loopback REST, bearer and WebSocket token authentication, live settings and rule counters, built-in `DIRECT`/`REJECT` and default provider listing, active TCP and UDP flow statistics and close operations, `/connections` and `/traffic` streams, inline and file-based config reload, forced port changes, existing TCP stream continuity, DNS upstream replacement with fake-IP retention | Full configs and proxy inventory, CORS, logs and memory streams, additional metadata and traffic rate timing parity, listener role changes at the same port and port swaps during reload, additional provider types, state and migration |
| Protocols and platforms | Linux x86-64 and AArch64 references pinned | Upstream protocol and transport interoperability, TUN, transparent proxy, platform-specific builds and lifecycle |

Cases assert exit codes, handshake replies, end-to-end payload and whether the destination was contacted. SOCKS5 tests compare the reported bound port with the configured listener port. Readiness uses a successful forwarding probe because the upstream listener can bind while its tunnel still suspends traffic. The DNS fixture records the protocol, name and type of each upstream query. It checks response flags, IDs, records, TTL behavior, and whether the configured rules or cache prevented an upstream query.

The MRS fixtures are generated with `convert-ruleset` from the pinned mihomo binary. Cases cover exact and wildcard domains, Unicode, IPv4 range boundaries, IPv6, controller inventory, byte-for-byte cache contents, and retention of the active rules and cache after an invalid update.

The current UDP relay caps simultaneous client mappings at 1024 per listener and uses a bounded queue of 128 datagrams per client. These resource limits, mixed-family source port behavior, and the 60-second expiration have not yet been compared under load or at the timeout boundary.

The controller reports the Oxidepath version and identity. Its proxy list currently contains only the implemented `DIRECT` and `REJECT` policies. It rejects unsupported config patch fields instead of applying them.

## Rust Anything trial

Rust Anything 5.1.0 analyzed the pinned Go source and generated a bridge for `component/trie.ValidAndSplitDomain`. The trial used Go 1.26.11 on Linux AArch64. The `bridge`, `record`, `build`, `diff`, and `gate` sequence passed after replaying 227 cases, including 58 error cases. The inputs combined generated cases with hand-picked wildcard, whitespace, and Unicode examples.

The first replay caught Go's simple lowercase mapping for Turkish dotted `İ` and Greek final `Σ`, differences in quoted error text, and the loss of the `ErrInvalidDomain` sentinel at the generated Go boundary. The trial adjusted the Rust lowercase mapping and the Go error wrapper before rerunning the gate. The gate used the recorded corpus. Its held-out fuzz check was skipped for this Go bridge, and the supplied quoting changes cover the trial inputs.

The generated bridge covered a pure function. The package scanner skipped the generic trie constructor, and the trial did not exercise trie insertion or matching. Use this workflow for additional small Go behavior references when the bridge fits. Use the black-box suite above for the released CLI, listener and routing behavior.
