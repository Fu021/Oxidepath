# 四方内存与性能对照（2026-12-23）

同一台 4 核 ARM64 Linux 主机依次运行固定版 mihomo `v1.19.35`、meow-rs `v0.33.1`、Oxidepath `v0.1.0-alpha.3` 和提交 `9ff8f3c` 的正式构建（SHA-256 `a2bab3467386dbd84d987185643722b50a6e496d4408d0e96a8c70220c007e36`）。

- `memory.json`、`tun.json`：`bench_memory.py` 与 `bench_memory_tun.py` 的输出。`alpha3` 为已发布版本，`candidate` 为新构建。
- `direct.json`、`anytls.json`、`udp.json`：`bench.py` 的输出，每项 8 轮。`baseline` 为 alpha.3，`oxidepath` 为新构建。AnyTLS 使用 32 条并发流，UDP 使用独立回显进程。

全部测量无失败项。
