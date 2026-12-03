# Trojan 与 Shadowsocks 基线

候选 `3f6fa20`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。四台 runner 交错测试四流下载、四流上传、短连接，以及 1,000 和 10,000 包/秒的 UDP。候选复用 Trojan UDP 发帧缓冲，Shadowsocks 路径维持原样。

下列吞吐为各架构两台 runner 中位数的中位数，单位为 Gbit/s，顺序为 x86-64 / ARM64。

| 四流下载 | 原版 mihomo | main 基线 | 当前版本 | meow-rs |
| --- | ---: | ---: | ---: | ---: |
| [Trojan](trojan-classic-tcp.png) | 17.84 / 14.07 | 17.18 / 11.71 | 17.55 / 12.23 | 19.44 / 15.53 |
| [Shadowsocks AES-GCM](ss-aes-gcm-classic-tcp.png) | 16.75 / 13.22 | 17.12 / 12.57 | 17.11 / 11.98 | 19.03 / 14.10 |
| [Shadowsocks ChaCha20-Poly1305](ss-chacha-classic-tcp.png) | 11.07 / 6.03 | 10.64 / 6.27 | 10.70 / 6.04 | 12.37 / 7.39 |
| [Shadowsocks AEAD-2022](ss-2022-classic-tcp.png) | 22.69 / 16.98 | 21.15 / 14.03 | 21.30 / 13.71 | 24.10 / 16.73 |

- Trojan 10k UDP 的当前客户端 CPU 为 **0.311 / 0.640 核**，main 为 0.314 / 0.642，原版为 0.768 / 0.967。两档 UDP 未见稳定的候选收益，发帧复用已撤回。[1k UDP](trojan-udp-1000.png) · [10k UDP](trojan-udp-10000.png) · [短连接](trojan-classic-short.png)
- ARM64 的 Trojan 下载 CPU/GiB 为 **1.365 秒**，原版和 meow-rs 分别为 1.008、0.928 秒。Shadowsocks 的 ARM64 AES-GCM 和 AEAD-2022 吞吐与两项参考值均有差距。
- 保留 1,280 条测量。AEAD-2022 短连接四台都缺少有效四方配对，ChaCha20 短连接在第二台 ARM64 留下 3/4 轮。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46917924401) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46917925910)
