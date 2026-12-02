# VMess AEAD 0.5 秒下载窗口

候选 `930cb67`，固定 main `abe9dcf`。VMess 四流下载从 [此前的两秒试验](../actions-46922727129/) 缩短至 0.5 秒，预热仍为 0.5 秒。VLESS TCP/TLS、Snell、TUIC 和 UDP 继续使用两秒窗口。

| VMess 四流下载 | 原版 mihomo | meow-rs | main 基线 | 当前版本 |
| --- | ---: | ---: | ---: | ---: |
| 吞吐（Gbit/s）↑ | 15.99 / 12.73 | 15.70 / 10.99 | 16.25 / 10.75 | 16.15 / 11.13 |
| 客户端 CPU（秒/GiB）↓ | 0.95 / 1.17 | 1.13 / 1.72 | 0.88 / 1.57 | 0.88 / 1.45 |

依次为 x86-64、ARM64。VMess 四台 **16/16** 个同轮下载配对有效，0.5 秒窗口内未出现早期 EOF。ARM64 当前比原版慢 **12.5%**，比 meow-rs 快 **1.2%**，CPU/GiB 分别高约 **24.5%** 和低约 **15.6%**。短窗口建立独立基线，长窗口断流原因仍需确认。

全批保留 984 条测量。Snell 下载有三次预热重试和四组无效配对。[VMess 四方图](vmess-aead-classic-tcp.png) · [审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46926590127)
