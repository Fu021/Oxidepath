# 基础 VLESS 下载缓冲

候选 `111af2b` 把基础 VLESS TCP/TLS 的下载转发缓冲从 8 KiB 调到 32 KiB，上传保持 8 KiB。固定 main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。每台以四条并发流交错测八轮，工作窗口为三秒。

| 四流下载，Gbit/s | 原版 mihomo | meow-rs | main 基线 | 当前版本 |
| --- | ---: | ---: | ---: | ---: |
| [VLESS TCP](vless-tcp-classic-tcp.png) | 29.88 / 27.95 | 31.33 / 29.18 | 27.16 / 24.77 | **29.97 / 28.89** |
| [VLESS TLS](vless-tls-classic-tcp.png) | 18.80 / 13.98 | 21.10 / 15.23 | 18.76 / 11.98 | **20.79 / 14.80** |

依次为 x86-64、ARM64。VLESS TCP 吞吐比 main 快 **10.4% / 16.6%**，客户端 CPU/GiB 低 **28.7% / 33.5%**。VLESS TLS 吞吐比 main 快 **10.9% / 23.6%**，比原版快 **10.6% / 5.9%**，比 meow-rs 慢 **1.5% / 2.8%**。VLESS TLS 客户端 CPU/GiB 比 main 低 **17.5% / 27.1%**。两种下载场景的峰值 RSS 相对 main 为 −5.1% 至 +1.3%，两架构上传及短连接速率变化在 1% 以内。保留 32 KiB 方案。

保留 768 条测量。两个协议的短连接共剔除四个有失败连接的同轮配对，另剔除 ARM64 一轮 VLESS TLS 下载，原因是当前版本有一条流失败。x86-64 和 ARM64 兼容 CI 通过。[配对审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46927790856) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46929878254)
