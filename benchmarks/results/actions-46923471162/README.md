# 补充协议两秒窗口复测

候选 `e3c502e`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。与[首轮](../actions-46922727129/)相同的协议和负载，独立四机复测。

VMess 两秒下载取得 **7/16** 个四方配对轮，来自一台 x86-64 和一台 ARM64。两台有效 runner 的当前吞吐分别为 **6.20 / 10.67 Gbit/s**，原版为 6.81 / 11.39，main 为 6.08 / 10.39，meow-rs 为 8.13 / 10.35。另一台 x86-64 的候选与 main 在四条流均提前 EOF，合计接收约 2.85 GB。该图只显示有效配对，两秒窗口会排除更容易达到帧上限的高吞吐试验。[VMess 四流](vmess-aead-classic-tcp.png)

Snell TCP 在三台共剔除四个轮次，其余协议场景完成配对。共保留 984 条测量。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46923471162)
