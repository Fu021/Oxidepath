# Vision 双向直通 splice 独立对照

候选 `1b69653`，优化前 `8dcc23e`，mihomo `v1.19.34`，meow-rs `v0.30.0`。Linux 普通 TCP 入站在 Vision 双向进入直通、缓冲排空后切换到已有的 `splice` 转发。

| 指标 | x86-64 优化前 → 当前 | ARM64 优化前 → 当前 |
| --- | ---: | ---: |
| 普通 TCP 吞吐，Gbit/s ↑ | 18.95 → 18.90 | 14.97 → 14.98 |
| 普通 TCP 客户端 CPU，秒/GiB ↓ | 0.647 → 0.647 | 1.009 → 1.018 |
| 内层 TLS 1.3 吞吐，Gbit/s ↑ | 13.78 → 14.28 | 7.40 → 7.07 |
| 内层 TLS 1.3 客户端 CPU，秒/GiB ↓ | 0.374 → **0.197** | 0.391 → **0.228** |
| 内层 TLS 1.3 峰值 RSS，MiB ↓ | 17.47 → 16.75 | 13.56 → 14.21 |
| 短连接客户端 CPU，微秒/次 ↓ | 535.9 → 535.0 | 852.4 → 880.3 |
| 短连接 P99，毫秒 ↓ | 6.98 → 6.80 | 10.85 → 11.16 |

内层 TLS 1.3 客户端 CPU/GiB 在四台各降 **39.6%、57.1%、38.7%、44.6%**，按架构汇总降 **47.4% / 41.8%**。x86-64 吞吐增 3.7%，ARM64 降 4.5%。ARM64 短流单位 CPU 升 3.3%，P99 升 2.8%。保留直通优化，后续仍需定位 ARM64 吞吐和短流开销。

四台各场景八轮，共 384 条测量。普通 TCP 和内层 TLS 1.3 各 **32/32** 轮配对有效；短连接 **29/32**，一台 x86-64 的 mihomo 以及一台 ARM64 的 mihomo、meow-rs 和优化前发生连接失败。候选无连接失败。两种内层 TLS 场景的四方双向直通探针均通过。兼容首跑的 x86-64 遇到四项 Snell v6 差分失败、ARM64 取消，增加 Vision 短写回归后的 CI 两架构通过。[配对审计](audit.json) · [兼容审计](compatibility.json) · [本机传输验证](../vision-splice-checks/)

用指向 `1b69653` 的分支或标签运行 `anytls-performance.yml`，选择 `vision-isolate`、`baseline_kind=previous`、`baseline_ref=8dcc23e`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46962133046 --expect vision-tcp vision-tls13 vision-short`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46962133046)

[普通 TCP](vision-tcp.png) · [内层 TLS 1.3](vision-tls13.png) · [短连接](vision-short.png) · [固定 main 四方对照](../actions-46962135564/)
