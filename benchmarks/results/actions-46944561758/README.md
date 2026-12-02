# AnyTLS 接收缓冲游标独立对照

候选 `31097c1`、优化前 `87cfc00`、mihomo `v1.19.34`、meow-rs `v0.30.0`。两个 Oxidepath 构建只差 AnyTLS 运行时的接收缓冲游标改动。四台每档交错八轮。另有独立的 [main 对照](../actions-46944284838/)。

| 指标 | x86-64 优化前 → 当前 | ARM64 优化前 → 当前 |
| --- | ---: | ---: |
| 64 流后短回显 P99，毫秒 ↓ | 1.70 → **1.10** | 3.27 → **1.87** |
| 64 流吞吐，Gbit/s ↑ | 12.91 → 12.73 | 10.90 → 10.99 |
| 64 流客户端 CPU，秒/GiB ↓ | 1.076 → 1.079 | 1.480 → 1.485 |
| 四流下载峰值 RSS，MiB ↓ | 19.06 → 18.52 | 15.75 → 15.50 |
| 四流后建连加前三次回显，毫秒 ↓ | 1.70 → 1.74 | 2.67 → 4.24 |

64 流回显 P99 在四台分别降低 **33.5%、35.9%、47.9%、39.5%**，但另一批对 main 时各台方向不一致。64 流 CPU/GiB 基本持平，当前 P99 仍高于 mihomo 和 meow-rs。保留候选继续做独立复测，重点核实 ARM64 四流的约 1.57 毫秒短流回归和 64 流收益能否同时复现。双架构完整兼容检查仍待运行。

384 条测量、**96/96** 四方同轮配对有效，无异常样本。[四流下载](anytls-tcp-4.png) · [64 流下载](anytls-tcp-64.png) · [四流上传](anytls-upload-4.png) · [审计](audit.json)

复跑：使用指向 `31097c1` 的分支或标签运行 `anytls-performance.yml`，选择 `anytls-buffer`、`baseline_kind=previous`、`baseline_ref=87cfc00`；下载后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号>`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46944561758)
