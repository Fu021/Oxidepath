# Vision 双向直通 splice 四方对照

同机交错比较 mihomo `v1.19.34`、meow-rs `v0.30.0`、main `c90526d`、候选 `1b69653`。Linux x86-64、ARM64 各两台，每台各场景八轮，共 384 条测量、**96/96** 个有效四方配对。二进制哈希互异，锁定版本和双向直通探针均通过。表中每格依次为 x86-64 / ARM64 的两台中位数汇总。

| 指标 | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 普通 TCP 吞吐，Gbit/s ↑ | 15.66 / 13.27 | 17.79 / 14.24 | 13.55 / 9.91 | **17.57 / 13.46** |
| 普通 TCP 客户端 CPU，秒/GiB ↓ | 0.985 / 1.070 | 0.726 / 1.012 | 1.271 / 1.768 | **0.728 / 1.121** |
| 内层 TLS 1.3 吞吐，Gbit/s ↑ | 10.56 / 6.59 | 9.73 / 6.39 | 10.09 / 6.99 | **10.42 / 6.49** |
| 内层 TLS 1.3 客户端 CPU，秒/GiB ↓ | 0.137 / 0.188 | 0.459 / 0.590 | 0.561 / 0.616 | **0.203 / 0.169** |
| 内层 TLS 1.3 客户端 CPU 占用，核心 ↓ | 0.153 / 0.145 | 0.482 / 0.439 | 0.611 / 0.497 | **0.208 / 0.128** |
| 内层 TLS 1.3 客户端峰值 RSS，MiB ↓ | 40.97 / 39.06 | 18.69 / 15.65 | 17.44 / 13.85 | **16.67 / 14.19** |
| 短连接客户端 CPU，微秒/次 ↓ | 1246.4 / 1654.1 | 7128.4 / 9723.9 | 643.4 / 971.3 | **651.2 / 994.8** |
| 短连接 P99，毫秒 ↓ | 11.05 / 15.49 | 88.02 / 89.78 | 8.07 / 12.09 | **8.07 / 12.25** |

内层 TLS 1.3 吞吐距 mihomo 约 **1.3% / 1.5%**，比 meow-rs 高 **7.1% / 1.6%**。CPU/GiB 比 main 低 **63.8% / 72.6%**，比 meow-rs 低 **55.8% / 71.4%**。与 mihomo 的 ARM64 CPU/GiB 排名在两批 runner 间有变化，x86-64 两批仍高于 mihomo。相对 main 的普通 TCP 收益包含此前的 TLS 记录边界优化，splice 的独立收益见[优化前对照](../actions-46962133046/)。

用指向 `1b69653` 的分支或标签运行 `anytls-performance.yml`，选择 `vision-isolate`、`baseline_kind=main`、`baseline_ref=c90526d`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46962135564 --expect vision-tcp vision-tls13 vision-short`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46962135564)

[普通 TCP](vision-tcp.png) · [内层 TLS 1.3](vision-tls13.png) · [短连接](vision-short.png) · [审计](audit.json)
