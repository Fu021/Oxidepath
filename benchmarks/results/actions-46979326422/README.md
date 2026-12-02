# VLESS Reality 四方基准

候选 `fc91f52`，main 基线 `b4cbf96`，mihomo `v1.19.34`，meow-rs `v0.30.0`。固定版 mihomo 同时提供回环 Reality 服务端。Chrome 指纹，分别跑无 Vision 和带 Vision 的普通 TCP、内层 TLS 1.3 下载、内层 TLS 1.3 短连接。Linux x86-64 和 ARM64 各两台，每台每场景交错八轮。0.75 秒预热后测三秒，长流四并发下载，短流四并发建连加回显。

每格依次为 x86-64、ARM64，各架构取两台 runner 中位数的中位数。

| 指标 | mihomo | meow-rs | main 基线 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 无 Vision 普通 TCP 吞吐，Gbit/s ↑ | 16.61 / 14.27 | 19.61 / 15.77 | 16.20 / 12.05 | 17.99 / 13.49 |
| 无 Vision 普通 TCP 客户端 CPU，秒/GiB ↓ | 0.891 / 1.019 | 0.591 / 0.895 | 0.924 / 1.373 | 0.727 / 1.189 |
| 无 Vision 内层 TLS 吞吐，Gbit/s ↑ | 11.65 / 6.78 | 12.19 / 6.65 | 11.91 / 6.85 | 12.26 / 6.84 |
| 带 Vision 内层 TLS 吞吐，Gbit/s ↑ | 15.43 / 7.31 | 14.18 / 7.05 | 13.92 / 7.54 | 15.06 / 7.22 |
| 带 Vision 内层 TLS 客户端 CPU，秒/GiB ↓ | 0.120 / 0.157 | 0.370 / 0.511 | 0.531 / 0.530 | 0.100 / 0.122 |
| 带 Vision 内层 TLS 客户端与服务端合计 CPU，秒/GiB ↓ | 0.215 / 0.284 | 0.482 / 0.647 | 0.655 / 0.672 | 0.228 / 0.292 |
| 带 Vision 内层 TLS 客户端峰值 RSS，MiB ↓ | 41.75 / 39.49 | 18.42 / 15.40 | 17.99 / 14.07 | 17.13 / 14.24 |
| 带 Vision 短流建连与回显，次/秒 ↑ | 556 / 359 | 48 / 46 | 615 / 390 | 616 / 387 |
| 带 Vision 短流 P99，毫秒 ↓ | 10.31 / 16.13 | 87.95 / 92.73 | 9.27 / 14.83 | 9.20 / 14.72 |

- **带 Vision 的内层 TLS 长流**。当前客户端 CPU/GiB 比 mihomo 低 **16.5% / 22.5%**，比 meow-rs 低 **72.9% / 76.2%**，比 main 低 **81.1% / 77.1%**。客户端和固定服务端合计 CPU/GiB 比 mihomo 高 **6.3% / 3.1%**，按每轮两端 CPU 秒之和除以接收 GiB 后汇总。吞吐比 mihomo 慢 **2.4% / 1.2%**，比 meow-rs 快 **6.2% / 2.5%**。ARM64 吞吐比 main 慢 **4.2%**。
- **ARM64 普通 TCP**。当前无 Vision / 带 Vision 吞吐比 mihomo 慢 **5.5% / 6.5%**、比 meow-rs 慢 **14.5% / 14.4%**。单位流量 CPU 比 mihomo 高 **16.7% / 19.2%**。x86-64 在两个普通 TCP 场景均超过 mihomo。
- **短流**。Vision 模式的建连回显速率比 mihomo 高 **10.8% / 7.6%**，P99 低 **10.7% / 8.7%**。相对 main，客户端 CPU/次高 **1.7% / 3.4%**。无 Vision 模式的短流吞吐比 mihomo 高 **11.6% / 8.0%**。

四台共 **768** 条测量，**189/192** 个四方配对有效。四组长流各 32/32，无 Vision 短流 31/32，带 Vision 短流 30/32。三组剔除均发生在 x86-64 短流。无 Vision 同轮 main 和候选分别失败 3、10 次，带 Vision 的两个不同 runner 各有一组失败，来自 mihomo 的 5 次和候选的 14 次。预热无重试。构建提交、参考锁、二进制哈希和带 Vision 的双向直通探针均通过。[配对审计](audit.json)

本机 1,810 项固定版差分、双向 HTTP CONNECT、两种 Reality 冒烟均通过。Reality Vision 另验证了内层 TLS 先下载 2 MiB 再上传 1 MiB，固定 mihomo、meow-rs 和候选均通过内容校验和下载直通日志检查。兼容 CI 首轮 ARM64 通过，x86-64 的 `ss-2022-blake3-aes-128-gcm-tcp-ipv6` 返回 `false`，预期为 `true`。单独重跑 x86-64 后通过 1,810 项差分、双向 HTTP CONNECT 和 Rust Anything 229/229，兼容工作流最终通过。[兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46979250535)

用指向 `fc91f52` 的分支或标签运行 `anytls-performance.yml`，选择 `reality`、`baseline_kind=main` 和 `baseline_ref=b4cbf96`。下载四台产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46979326422`。[性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46979326422)

- 无 Vision [普通 TCP](reality-plain-tcp.png) · [内层 TLS 1.3](reality-plain-tls13.png) · [短连接](reality-plain-short.png)
- 带 Vision [普通 TCP](reality-vision-tcp.png) · [内层 TLS 1.3](reality-vision-tls13.png) · [短连接](reality-vision-short.png)
