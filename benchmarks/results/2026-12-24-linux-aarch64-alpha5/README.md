# alpha.5 四方协议吞吐与内存对照（2026-12-24）

同一台 4 核 ARM64 Linux 主机依次运行固定版 mihomo `v1.19.35`、meow-rs `v0.33.1`、Oxidepath `v0.1.0-alpha.4` 正式包和 alpha.5 的打包产物（提交 `df4937b`，SHA-256 `e1ee0eb6458442c5e1df178770ce6b09c1fbdc277938c7e71b34905122836ef4`，由 Linux Packages 工作流构建）。

- `transports.jsonl`：`bench_transports.py` 的输出，12 种协议、两种角色、两个方向，各三轮。`error` 行为 meow-rs 不支持的组合。
- `memory.json`：`bench_memory.py` 的输出。

测试期间同机有两组低流量的长期探测在运行，四方条件相同。
