# Vision 下载单向直通独立对照

候选 `973159e`、优化前 `1c8bdde`、mihomo `v1.19.34`、meow-rs `v0.30.0`。下载方向收到 `DIRECT` 并排空外层 TLS 与转发缓冲后即可进入已有的 Linux `splice` 转发。上行保留 Vision 写入与关闭处理，两个方向同时进入直通时复用原路径。

| 指标 | x86-64 优化前 → 当前 | ARM64 优化前 → 当前 |
| --- | ---: | ---: |
| 普通 TCP 吞吐，Gbit/s ↑ | 18.32 → 18.19 | 15.15 → 15.11 |
| 内层 TLS 1.3 吞吐，Gbit/s ↑ | 10.70 → 10.96 | 6.86 → 6.84 |
| 内层 TLS 1.3 客户端 CPU，秒/GiB ↓ | 0.216 → **0.102** | 0.272 → **0.131** |
| 内层 TLS 1.3 客户端系统态 CPU，秒/GiB ↓ | 0.201 → 0.094 | 0.252 → 0.122 |
| 内层 TLS 1.3 客户端峰值 RSS，MiB ↓ | 17.56 → 16.74 | 14.13 → 14.27 |
| 短连接客户端 CPU，微秒/次 ↓ | 622.6 → 627.7 | 896.0 → 910.9 |
| 短连接 P99，毫秒 ↓ | 7.89 → 7.89 | 11.24 → 11.30 |

内层 TLS 1.3 客户端 CPU/GiB 在每台下降 **52.9%、52.7%、57.9%、42.2%**，按架构汇总下降 **52.8% / 51.9%**。普通 TCP 吞吐的汇总差异在 1% 以内。短流 CPU 高 **0.8% / 1.7%**，ARM64 下载峰值 RSS 高 **0.9%**。长流单位 CPU 收益在四台复现，保留候选。

四台各场景八轮，共 384 条测量。普通 TCP 和内层 TLS 1.3 各 **32/32** 轮配对有效。短连接 **30/32**，一台 x86-64 同轮的优化前和 meow-rs 分别发生 13、1 次失败，一台 ARM64 同轮的候选和 meow-rs 分别发生 9、7 次失败。锁定版本、二进制哈希、双向直通探针均通过。[配对审计](audit.json)

本机 20 项 Vision 差分与固定版一致，包括新增的先下载 2 MiB 再上传 1 MiB 用例。候选 `973159e` 的双架构全量差分及 Rust Anything 均通过。[本机诊断](../vision-transition-diagnostic/) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46973095573)

用指向 `973159e` 的分支或标签运行 `anytls-performance.yml`，选择 `vision-isolate`、`baseline_kind=previous` 和 `baseline_ref=1c8bdde`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46973128103 --expect vision-tcp vision-tls13 vision-short`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46973128103)

[普通 TCP](vision-tcp.png) · [内层 TLS 1.3](vision-tls13.png) · [短连接](vision-short.png) · [固定 main 对照](../actions-46973447408/)
