# alpha.4 四方内存与性能对照（2026-12-23）

同一台 4 核 ARM64 Linux 主机依次运行固定版 mihomo `v1.19.35`、meow-rs `v0.33.1`、Oxidepath `v0.1.0-alpha.3` 和 alpha.4 的打包产物（提交 `e93f211`，SHA-256 `29b6277e19829f8ded6a819ded4726ce4834912763ab7b47bbb1e07b46e5956b`，由 Linux Packages 工作流以 fat LTO 构建）。

- `memory.json`、`tun.json`：`bench_memory.py` 与 `bench_memory_tun.py` 的输出。`alpha3` 为已发布版本，`candidate` 为 alpha.4。
- `direct.json`、`anytls.json`、`udp.json`：`bench.py` 的输出，每项 8 轮。`baseline` 为 alpha.3，`oxidepath` 为 alpha.4。AnyTLS 使用 32 条并发流，UDP 使用独立回显进程。

全部测量无失败项。
