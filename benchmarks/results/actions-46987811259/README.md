# VLESS Reality 32 KiB 预读固定 main 对照

候选 `ce66516`，main `b4cbf96`，mihomo `v1.19.34`，meow-rs `v0.30.0`。采用与[独立对照](../actions-46987577299/)相同的 `reality-plain` 负载。main 与候选还相差此前的 VLESS 下载缓冲等改动，预读的单项效果取独立对照。

每格依次为 x86-64、ARM64，取同架构两台 runner 中位数的中位数。

| 指标 | mihomo | meow-rs | main 基线 | 预读候选 |
| --- | ---: | ---: | ---: | ---: |
| 普通 TCP 下载，Gbit/s ↑ | 12.27 / 14.26 | 14.52 / 15.66 | 11.36 / 12.39 | 12.54 / 13.14 |
| 普通 TCP 客户端 CPU，秒/GiB ↓ | 1.365 / 1.015 | 0.930 / 0.898 | 1.665 / 1.333 | 1.322 / 1.244 |
| 普通 TCP 客户端峰值 RSS，MiB ↓ | 49.76 / 47.64 | 18.48 / 15.47 | 17.95 / 14.31 | 17.18 / 14.28 |
| 内层 TLS 1.3 下载，Gbit/s ↑ | 7.89 / 6.98 | 8.24 / 6.78 | 8.11 / 6.97 | 7.97 / 6.92 |
| 短流回显，次/秒 ↑ | 438 / 352 | 47 / 46 | 485 / 381 | 484 / 385 |
| 短流 P99，毫秒 ↓ | 13.30 / 16.21 | 91.56 / 92.64 | 12.14 / 15.71 | 12.01 / 15.23 |

普通 TCP 吞吐比 mihomo 快 **2.2%**／慢 **7.8%**，比 meow-rs 慢 **13.7% / 16.1%**。CPU/GiB 比 mihomo 低 **3.1%**／高 **22.6%**，比 meow-rs 高 **42.1% / 38.5%**。预读候选因独立对照在 ARM64 回退而撤回。

共 384 条测量、95/96 个四方配对有效。x86-64 2 号机的第 3 轮短连接中，mihomo 有 5 次建连或回显失败，该组剔除。ARM64 2 号机的第 5 轮普通 TCP 中，main 首次预热有一条流提前 EOF，重试后正式测量通过。双方锁定版本、四个不同的二进制哈希和基线／候选身份均通过。[配对审计](audit.json) · [双架构兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46987525298)

复跑使用指向 `ce66516` 的分支或标签，选择 `reality-plain`、`baseline_kind=main`、`baseline_ref=b4cbf96`。下载结果后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46987811259`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46987811259)

[普通 TCP](reality-plain-tcp.png) · [内层 TLS 1.3](reality-plain-tls13.png) · [短连接](reality-plain-short.png) · [本机追踪](../reality-read-batching-diagnostic/)
