# 基础 VLESS 下载缓冲复测

候选 `ad2d7b3`，固定 main `f93686a`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。沿用 [32 KiB 下载缓冲方案](../actions-46927790856/)。四台各用四条并发流交错测八轮，工作窗口三秒。

| 四流下载吞吐（Gbit/s）↑ | 原版 mihomo | meow-rs | main 基线 | 当前版本 |
| --- | ---: | ---: | ---: | ---: |
| [VLESS TCP](vless-tcp-classic-tcp.png) | 30.68 / 28.65 | 33.25 / 29.96 | 23.93 / 22.97 | **31.42 / 28.78** |
| [VLESS TLS](vless-tls-classic-tcp.png) | 17.46 / 14.82 | 20.12 / 16.07 | 16.76 / 12.31 | **20.17 / 15.52** |

依次为 x86-64、ARM64。VLESS TCP 吞吐比 main 快 **31.3% / 25.3%**，CPU/GiB 低 **49.6% / 41.6%**。VLESS TLS 吞吐比原版快 **15.5% / 4.8%**，x86-64 与 meow-rs 接近，ARM64 比 meow-rs 慢 3.4%。客户端 CPU/GiB 比 main 低 **33.2% / 29.0%**，峰值 RSS 低 **4.4% / 0.5%**。两架构上传与短连接速率较 main 最大变动约 1.5%。保留方案。

768 条原始测量，188/192 个同轮配对有效。剔除 x86-64 三组含失败连接的短测轮次，以及 ARM64 一组 meow-rs VLESS TCP 上传断流。两架构各通过 1,550 项固定版差分、双向 HTTP CONNECT 互通及 Rust Anything 门禁。[配对审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46932641955) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46932629145)
