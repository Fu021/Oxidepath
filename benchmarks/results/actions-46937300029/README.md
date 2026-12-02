# Vision 放宽 TLS 记录边界与热门协议复测

候选 `80ec5d3`、固定 main `1f49a87`、mihomo `v1.19.34`、meow-rs `v0.30.0`。Linux x86-64 和 ARM64 各两台 runner，每台每档交错四轮。候选只在 Vision 收到结束填充、继续外层 TLS 的命令后放宽接收记录边界；可能切换直通时仍保留边界。这轮相对 main 的差异也包含性能分支已有的 32 KiB 下载缓冲。

| 场景 | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| [Vision 普通 TCP 吞吐](vision-tcp.png)，Gbit/s ↑ | 15.46 / 14.37 | 17.84 / 15.58 | 12.92 / 10.06 | **17.67 / 14.98** |
| Vision 普通 TCP CPU，秒/GiB ↓ | 1.04 / 0.98 | 0.76 / 0.94 | 1.54 / 1.87 | **0.76 / 1.03** |
| [Vision 内层 TLS 1.3 吞吐](vision-tls13.png)，Gbit/s ↑ | 12.83 / 7.12 | 11.79 / 6.94 | 11.97 / 7.52 | **12.05 / 7.25** |
| Vision 内层 TLS 1.3 CPU，秒/GiB ↓ | 0.13 / 0.17 | 0.42 / 0.52 | 0.60 / 0.57 | **0.38 / 0.41** |
| [Hysteria2 四流吞吐](hysteria2-tcp-4.png)，Gbit/s ↑ | 3.71 / 2.63 | 5.19 / 3.87 | 4.65 / 3.30 | **5.00 / 3.52** |
| Hysteria2 四流 CPU，秒/GiB ↓ | 4.07 / 5.30 | 2.65 / 3.26 | 2.46 / 3.29 | **2.02 / 2.86** |

依次为 x86-64、ARM64。Vision 普通 TCP 在当前分支上比 mihomo 快 **14.3% / 4.3%**，比 meow-rs 慢 **1.0% / 3.8%**。CPU/GiB 比 main 低 **50.5% / 44.7%**；和 mihomo 相比，x86-64 低 **26.7%**，ARM64 高 **5.2%**。保留候选，后续同机隔离记录边界改动与既有缓冲的各自收益。内层 TLS 1.3 客户端 CPU/GiB 仍约为 mihomo 的 **2.9 / 2.5 倍**，比 meow-rs 低。

Hysteria2 四流比 mihomo 快 **34.6% / 33.8%**，比 meow-rs 慢 **3.6% / 9.2%**；CPU/GiB 比两者低。[UDP 10k](hysteria2-udp-10000.png)的实际发包率接近，当前 CPU 为 **0.66 / 0.80 核**，低于 mihomo 的 **1.14 / 1.20 核**；ARM64 丢包中位数 **0.045%**，mihomo 为 **0%**。同批还测了 [AnyTLS 64 流](anytls-tcp-64.png)和[四流上传](anytls-upload-4.png)。

896 条测量保留，**219/224** 个四方同轮配对有效。Vision 内层 TLS 下载四台均通过直通探针；[短连接](vision-short.png)剔除两次无效测量涉及的同轮，以及一台 x86-64 上不完整直通探针涉及的报告，剩 **11/16** 组。两架构兼容 CI 均通过，Rust Anything 均为 229/229。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46937300029) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46937252918)

复跑：手动运行 `anytls-performance.yml` 的 `protocols` 档，候选固定 `80ec5d3`，`baseline_ref=1f49a872c223fe45cdbb76cb2438582aef36c5d8`。下载产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-<运行号>`。
