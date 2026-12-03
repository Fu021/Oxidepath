# 直连 UDP 实际负载与 4 KiB 回显

候选 `1e1bb68`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。候选缓存 SOCKS5 最近使用的 UDP 会话发送者。四台 runner 分别运行 30k 和 40k UDP 回显，以及 SOCKS5 和 HTTP CONNECT 单连接 4 KiB 顺序回显。

| 4 KiB 吞吐，Mbit/s | 原版 mihomo | main 基线 | 当前版本 | meow-rs |
| --- | ---: | ---: | ---: | ---: |
| [SOCKS5](direct-tcp-4k-socks5.png) | 632.59 / 497.53 | 586.51 / 443.83 | 608.61 / 450.31 | 501.97 / 434.72 |
| [HTTP CONNECT](direct-tcp-4k-http-connect.png) | 701.74 / 494.48 | 622.26 / 448.74 | 664.85 / 455.12 | 723.79 / 440.42 |

表中依次为 x86-64、ARM64。候选的 TCP 路径未变，差异纳入基线波动观察。

- **30k UDP**。四方实际发包率达到目标 95%，且同轮最大差值不超过目标的 2%，共留下 **14/16** 个配对轮。当前 CPU 为 **0.588 / 0.773 核**，main 为 0.581 / 0.777，原版为 1.049 / 1.160。缓存的收益未稳定复现，已撤回。[30k 图](direct-udp-30000.png)
- **40k UDP**。仅第一台 x86-64 的 **4/16** 个轮次通过发包率检查，ARM64 约为 35k–38k 包/秒。图表只展示有效配对，后续加入 35k 负载档。[40k 图](direct-udp-40000.png)

保留 320 条测量，以及每轮发包率和剔除依据。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46920239468) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46920241156)
