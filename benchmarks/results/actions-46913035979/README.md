# Hysteria2 与 VLESS Vision 首轮四机对照

候选 `3afdbb7`，main 基线 `3465898`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。Linux x86-64 和 ARM64 各两台，每台每个负载四轮。所有客户端使用同一台固定版回环服务端。四方发布二进制哈希均不同，基线与候选使用独立 Cargo 构建目录。按同机同轮取配对样本，各架构报告两台中位数的中位数。[工作流](https://github.com/Fu021/Oxidepath/actions/runs/46913035979)

## 结果

以下双数按 x86-64、ARM64 排列。

- **Hysteria2 32 KiB 下载缓冲。** 四流为 **4.34 / 3.50 Gbit/s**，比 8 KiB 的 main 快 **8.1% / 6.6%**，比 mihomo 快 **33.6% / 31.3%**，比 meow-rs 慢 **4.6% / 11.4%**。客户端 CPU 为 **2.63 / 2.85 秒/GiB**，比 main 低 **16.4% / 10.8%**，比 mihomo 低 **48.3% / 45.2%**，比 meow-rs 低 **17.2% / 11.7%**。峰值 RSS 为 **20.2 / 18.1 MiB**。八流对 main 吞吐提升 **15.9% / 6.9%**。[四流](hysteria2-tcp-4.png) · [八流](hysteria2-tcp-8.png)
- **Hysteria2 UDP 基线。** 10k 档四方实际发流约 **95–96 Mbit/s**，候选丢包 **0.063% / 0.032%**，P99 **7.29 / 6.50 ms**。meow-rs 为 **0.006% / 0.034%**、**5.30 / 6.47 ms**。本轮 UDP 路径无改动，x86-64 尾延迟值得针对性优化。[1k](hysteria2-udp-1000.png) · [5k](hysteria2-udp-5000.png) · [10k](hysteria2-udp-10000.png)
- **Vision 去掉填充帧的一次复制。** 普通 TCP 下载比 main 低 **1.2% / 2.2%**，内层 TLS 1.3 长流和短连接的差异均小于 1%。普通 TCP 候选为 **11.04 / 10.18 Gbit/s**，原版为 **13.51 / 14.06 Gbit/s**。内层 TLS 1.3 长流 CPU 为 **0.74 / 0.55 秒/GiB**，原版为 **0.17 / 0.17**。本批通过 TLS 1.3 握手验证，独立直通探针由下一批补上。[普通 TCP](vision-tcp.png) · [内层 TLS 1.3](vision-tls13.png) · [短连接](vision-short.png)
- **AnyTLS 64 流。** x86-64 四方有效配对 **5/8**，ARM64 **6/8**。提前 EOF 出现在原版、main、候选及 meow-rs 的个别预热，详见审计。本轮 AnyTLS 运行时代码与 main 相同。ARM64 在有效配对下，Oxidepath 约 **10.94 Gbit/s**，原版 **13.47 Gbit/s**，meow-rs **6.51 Gbit/s**。[8 流](anytls-tcp-8.png) · [64 流](anytls-tcp-64.png)

各 runner 目录保留 `build.json` 与原始报告，总计 698 条已完成测量。六次未完成的试验、剔除依据及配对统计见 [audit.json](audit.json)。[兼容性 CI](https://github.com/Fu021/Oxidepath/actions/runs/46913035961) 的 x86-64 在 Shadowsocks UoT UDP 隔离用例超时。基于修复后 main 的 `edf0c4e` 随后通过两架构完整 CI。[兼容性复验](https://github.com/Fu021/Oxidepath/actions/runs/46915763794)
