# 直连 35k 负载档复测

候选 `7e63f30`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。候选的 SOCKS5 最近会话缓存已撤回，直连路径与 main 相同。四台各跑 30k、35k、40k UDP 和 4 KiB 顺序回显。

- **35k UDP**。x86-64 四方 8/8 个配对轮有效，四方丢包中位数均为 0；客户端 CPU 依次为原版 **1.077**、meow-rs **0.541**、main **0.564**、当前 **0.562 核**。两台 ARM64 的 8 个轮次都未满足实际发包率要求，不能比较丢包和尾延迟。[35k 图](direct-udp-35000.png)
- **30k UDP**。四机保留 15/16 个四方配对轮，丢包中位数均为 0。ARM64 当前 CPU **0.794 核**，原版 **1.181**，meow-rs **0.903**，main **0.776**。[30k 图](direct-udp-30000.png)
- **40k UDP**。x86-64 8/8 轮有效，ARM64 0/8 轮有效。x86-64 中位丢包原版、main、当前为 0，meow-rs 为 0.004%。[40k 图](direct-udp-40000.png)
- **4 KiB**。ARM64 SOCKS5 吞吐为原版 **491**、meow-rs **443**、main **456**、当前 **458 Mbit/s**。HTTP CONNECT 当前 **458 Mbit/s**，原版 **493**。因为直连路径相同，main 与当前的变化反映同机测量波动。[SOCKS5](direct-tcp-4k-socks5.png) · [HTTP CONNECT](direct-tcp-4k-http-connect.png)

UDP 配对要求每个实现达到目标的 95%，且同轮最大实际发包率差不超过目标的 2%。35k ARM64 一台原版实际约 30.6k–31.6k 包/秒，另一台四方差值超过阈值。所有 400 条测量和未配对发包率均保留。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46925241917)
