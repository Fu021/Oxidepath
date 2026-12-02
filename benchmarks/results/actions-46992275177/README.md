# VLESS Reality 明文直转独立对照

候选 `02a607c`，优化前 `f2d3caa`，mihomo `v1.19.34`，meow-rs `v0.30.0`。Linux 上无 Vision 的 Reality TCP 在解析 VLESS 响应头后，将 Rustls 解密后的片段直接写入客户端套接字。部分写入只消费成功写入的字节。上传仍用 8 KiB 缓冲，双向转发沿用 Vision 的轮询步数上限。下载按成功写入客户端的字节计量。实验省去 32 KiB 通用下载缓冲中的明文复制。

Linux x86-64 和 ARM64 各两台。固定 mihomo 提供回环 Reality 服务端，每台每个场景交错八轮，预热 0.75 秒后测三秒。每格依次为 x86-64 / ARM64，先取各台配对轮中位数，再取同架构两台的中位数。

| 指标 | mihomo | meow-rs | 优化前 | 当前 |
| --- | ---: | ---: | ---: | ---: |
| 普通 TCP 吞吐，Gbit/s ↑ | 14.53 / 13.19 | 17.16 / 14.57 | 15.34 / 12.66 | 15.79 / 13.04 |
| 普通 TCP 客户端 CPU，秒/GiB ↓ | 1.108 / 1.088 | 0.737 / 0.939 | 0.931 / 1.205 | 0.868 / 1.153 |
| 普通 TCP 两端合计 CPU，秒/GiB ↓ | 1.987 / 1.981 | 1.691 / 1.813 | 1.864 / 2.060 | 1.798 / 1.999 |
| 普通 TCP 客户端峰值 RSS，MiB ↓ | 49.62 / 47.76 | 18.48 / 15.47 | 18.17 / 13.90 | 17.19 / 14.10 |
| 普通 TCP 下载后短回显 P99，毫秒 ↓ | 0.131 / 0.238 | 0.133 / 0.235 | 0.129 / 0.232 | 0.128 / 0.217 |
| 内层 TLS 1.3 吞吐，Gbit/s ↑ | 9.90 / 6.43 | 10.06 / 6.44 | 10.07 / 6.53 | 10.00 / 6.57 |
| 短连接建连与回显 P99，毫秒 ↓ | 11.32 / 17.35 | 89.65 / 92.71 | 10.15 / 16.26 | 10.22 / 16.54 |

普通 TCP 吞吐提高 **2.9% / 3.0%**，客户端 CPU/GiB 下降 **6.8% / 4.4%**，两端合计下降 **3.5% / 3.0%**。四台的吞吐和客户端 CPU/GiB 方向一致。ARM64 峰值 RSS 增加 **1.4%**，约 0.2 MiB。内层 TLS 1.3 的吞吐变化在 1% 内，ARM64 下载后短回显 P99 增加 **8.2%**，比 mihomo 仍低 **11.8%**。短连接 P99 增加 **0.6% / 1.7%**。

384 条原始测量中，94/96 组四方配对有效。两种下载均 32/32。x86-64 2 号机第三轮候选有 13 次建连或回显失败，第七轮优化前有 16 次，按轮剔除。无预热重试或试验中断。二进制锁定版本、构建哈希和四方身份均通过。[配对审计](audit.json)

本机 Clippy 和 4 个 Rust 单测通过，Reality 39 项、Vision 20 项与锁定版匹配。最初双向探针在 mihomo 上出现断言失败。复测由目标端发送上传内容的 SHA-256 回执，并等客户端确认后关闭连接。候选和 mihomo 均通过 SOCKS5 与 HTTP CONNECT 的 2 MiB 下载、1 MiB 上传和回执字节校验。双架构 CI 各通过 1,810 项差分、双向 HTTP CONNECT 和 Rust Anything 229/229。[兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46992232938)

复跑用指向 `02a607c` 的分支或标签，在 `anytls-performance.yml` 选择 `reality-plain`、`baseline_kind=previous`、`baseline_ref=f2d3caa`。下载四台产物后运行 `python3 benchmarks/plot_protocols.py benchmarks/results/actions-46992275177`。[性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46992275177)

[普通 TCP](reality-plain-tcp.png) · [内层 TLS 1.3](reality-plain-tls13.png) · [短连接](reality-plain-short.png) · [固定 main 对照](../actions-46992277698/)
