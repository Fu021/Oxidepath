# Vision TLS 记录边界独立对照

候选 `a688d10`、优化前 `6ba2971`、mihomo `v1.19.34`、meow-rs `v0.30.0`。两个 Oxidepath 构建均使用 32 KiB 下载缓冲。Vision 路径的唯一变化是在收到结束填充并维持外层 TLS 的命令后，允许常规套接字读取。候选还包含未参与本场景的 AnyTLS 接收缓冲试验。

| 指标 | x86-64 优化前 → 当前 | ARM64 优化前 → 当前 |
| --- | ---: | ---: |
| 普通 TCP 吞吐，Gbit/s ↑ | 13.78 → **15.13** | 13.44 → **15.32** |
| 普通 TCP 客户端 CPU，秒/GiB ↓ | 1.43 → **1.09** | 1.29 → **0.98** |
| 内层 TLS 1.3 吞吐，Gbit/s ↑ | 9.69 → 9.74 | 7.34 → 7.34 |
| 内层 TLS 1.3 客户端 CPU，秒/GiB ↓ | 0.507 → 0.509 | 0.381 → 0.388 |

普通 TCP 吞吐提高 **9.8% / 14.0%**，每 GiB 客户端 CPU 下降 **23.6% / 24.1%**。当前普通 TCP 两架构均超过 mihomo，仍略慢于 meow-rs。内层 TLS 1.3 下载及短连接变化小，继续单独分析内层 TLS 直通的单位 CPU。

四台各场景八轮，384 条测量、**96/96** 四方配对有效；内层 TLS 下载和短连接的独立双向直通探针均通过。保留 Vision 改动。[普通 TCP](vision-tcp.png) · [内层 TLS](vision-tls13.png) · [短连接](vision-short.png) · [审计](audit.json) · [main 对照](../actions-46937300029/)

复跑：使用指向 `a688d10` 的分支或标签运行 `anytls-performance.yml`，选择 `vision-isolate`、`baseline_kind=previous`、`baseline_ref=6ba2971`；下载后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号>`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46944743821)
