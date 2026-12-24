# alpha.7 吞吐与内存对照（2026-12-24）

同一台 4 核 ARM64 Linux 主机依次运行固定版 mihomo `v1.19.35`、meow-rs `v0.33.1`、Oxidepath `v0.1.0-alpha.6` 正式包和 alpha.7 发布前的打包产物（提交 `05eea48`，SHA-256 `151b3d35d7d3d7007ecd928b60415842bdbf72d85374220d8c69daa05bb86ffb`，由 Linux Packages 工作流构建）。该产物与正式版的区别只有版本号和 UDP DNS 查询的发送时机。

- `memory.json`：`bench_memory.py` 的输出。
- `memory-inbound.json`：`bench_memory_inbound.py` 的输出。`failures` 为 meow-rs 不支持的入站组合。
- `transports.jsonl`：`bench_transports.py` 的输出，12 种协议、两种角色、两个方向，各三轮。`error` 行为 meow-rs 不支持的组合。第三轮在 XHTTP 途中因后台时限中断，未完成的 3 行已删除，该协议起的 10 种协议整轮重跑。

测试由构建队列独占运行，同机有两组低流量的长期探测，四方条件相同。
