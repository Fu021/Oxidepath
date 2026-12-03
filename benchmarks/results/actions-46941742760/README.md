# 直连 UDP 独立回显进程复测

候选 `ff9c221`、固定 main `1f49a87`、mihomo `v1.19.34`、meow-rs `v0.30.0`。Linux x86-64 和 ARM64 各两台 runner，每台每档交错四轮。UDP 回显服务改用独立进程，发包端只按预期回包长度分配接收空间。候选和 main 的直连运行时代码相同。

| 40k UDP 指标 | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 实际发包，千包/秒 ↑ | 39.896 / 39.765 | 39.993 / 39.986 | 39.984 / 39.966 | 39.989 / 39.958 |
| 丢包率 ↓ | 0% / 0% | 0% / 0% | 0% / 0% | 0% / 0% |
| 客户端 CPU，核 ↓ | 1.39 / 1.34 | 0.84 / 0.99 | 0.88 / 1.00 | 0.88 / 1.02 |
| P99，毫秒 ↓ | 0.619 / 1.063 | 0.164 / 0.552 | 0.476 / 0.591 | 0.589 / 0.572 |

依次为 x86-64、ARM64。35k、40k 在 ARM64 各有 **8/8** 个同轮满足实际发包率限制，补上了上轮缺失的两档。40k 丢包中位数四方均为 0%。当前 CPU 比 mihomo 低约 **37% / 24%**，P99 比 mihomo 低约 **5% / 46%**。x86-64 的 35k P99 为 **0.806 ms**，高于 mihomo 的 **0.582 ms** 与 meow-rs 的 **0.116 ms**，同代码的 main 为 **0.348 ms**，需要复测区分波动。

4 KiB SOCKS5 吞吐为 **581 / 435 Mbit/s**，mihomo 为 **546 / 479 Mbit/s**；HTTP CONNECT 为 **591 / 440 Mbit/s**，mihomo 为 **555 / 481 Mbit/s**。ARM64 仍落后约 9%。全部 400 条测量、**80/80** 个四方同轮配对均有效。[30k](direct-udp-30000.png) · [35k](direct-udp-35000.png) · [40k](direct-udp-40000.png) · [SOCKS5](direct-tcp-4k-socks5.png) · [HTTP CONNECT](direct-tcp-4k-http-connect.png) · [审计](audit.json)

复跑：手动运行 `anytls-performance.yml` 的 `direct` 档，候选固定 `ff9c221`，`baseline_ref=1f49a872c223fe45cdbb76cb2438582aef36c5d8`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号>`。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46941742760)
