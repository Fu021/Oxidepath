# VMess、VLESS、Snell 与 TUIC 基线

候选 `e3c502e`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。测试四流下载以及 1,000、5,000 包/秒 UDP。VLESS 分普通 TCP 和外层 TLS 两组，Snell 使用 v3，TUIC 使用 v5 的默认 UDP 模式。meow-rs 锁定版缺少 TUIC 客户端，TUIC 使用三方六轮。

| 四流下载，Gbit/s | 原版 mihomo | main 基线 | 当前版本 | meow-rs |
| --- | ---: | ---: | ---: | ---: |
| [VLESS TCP](vless-tcp-classic-tcp.png) | 32.34 / 28.65 | 28.59 / 25.00 | 29.07 / 23.93 | 33.71 / 29.67 |
| [VLESS TLS](vless-tls-classic-tcp.png) | 19.16 / 14.65 | 18.94 / 12.17 | 18.98 / 13.34 | 21.32 / 15.95 |
| [Snell v3](snell-v3-classic-tcp.png) | 16.84 / 13.36 | 16.37 / 11.57 | 15.93 / 11.67 | 19.01 / 14.78 |
| [TUIC v5](tuic-v5-classic-tcp.png) | 4.12 / 2.67 | 5.20 / 3.43 | 5.15 / 3.44 | — |

依次为 x86-64、ARM64。TUIC 比原版快约 **25% / 29%**，CPU/GiB 低约 **43% / 40%**。其余有效长流中，ARM64 吞吐均与原版有差距。

- **VMess AEAD**。两秒长流中，候选和 main 均发生提前 EOF，四台都无有效四方配对。x86-64 四条流结束时合计约 2.85 GB，符合当前 16 位帧 nonce 用尽的假设，真实原因需结合协议日志确认。后续使用更短窗口复测并保留长流失败。[VMess UDP 1k](vmess-aead-udp-1000.png) · [VMess UDP 5k](vmess-aead-udp-5000.png)
- **Snell**。两台共剔除三个 TCP 轮次；UDP 与其余协议的配对见审计。共保留 984 条测量。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46922727129)
