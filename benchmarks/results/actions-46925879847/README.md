# Shadowsocks 传统 AEAD 套接字读缓冲

候选 `f975349` 给传统 AEAD TCP 套接字增加 32 KiB 读缓冲，尝试合并长度帧与载荷的底层读调用。固定 main `abe9dcf`，四台各交错测四轮。Trojan、AEAD-2022 与 UDP 路径未应用该缓冲。

| 四流下载，Gbit/s | 原版 mihomo | meow-rs | main 基线 | 当前版本 |
| --- | ---: | ---: | ---: | ---: |
| [AES-128-GCM](ss-aes-gcm-classic-tcp.png) | 7.51 / 13.94 | 10.60 / 15.15 | 7.74 / 13.36 | 8.31 / 13.51 |
| [ChaCha20-Poly1305](ss-chacha-classic-tcp.png) | 6.54 / 6.10 | 8.86 / 7.58 | 6.46 / 6.43 | 6.77 / 6.50 |

依次为 x86-64、ARM64。AES 下载 CPU/GiB 比 main 低 **14.9% / 2.4%**，ChaCha20 低 **7.5% / 2.9%**。ARM64 的 AES 吞吐在两台分别变化 **+4.1% / −1.7%**。ChaCha20 的 ARM64 短连接速率低约 2.9%，下载后短回显 P99 高约 9.8%。同批未改路径的 ARM64 Trojan 与 AEAD-2022 吞吐也出现约 7%–8% 的波动。撤回该候选，后续可用同二进制的缓冲档位和套接字调用计数验证。

保留 1,279 条测量、37 条无效测量以及 1 次原版 Trojan 下载预热失败。299/320 个同轮配对有效。AEAD-2022 的短连接在四台都无完整配对，main 每轮都记录了失败连接。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46925879847)
