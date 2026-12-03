# AnyTLS 高并发复测

候选 `3f6fa20`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。候选使用此前的 AnyTLS 上传帧复用和 Hysteria2 32 KiB 下载缓冲，同批继续记录 Vision 与 Hysteria2。

- AnyTLS 64 流有 **13/16** 个完整四方配对轮。同机预热过程中候选在两台各出现一次提前 EOF，meow-rs 在一台出现同类 EOF。原版在两台各有一次正式测量未通过检查，其中一轮和候选预热失败重合。保留全部失败及剔除原因。
- 两台 ARM64 的 64 流下载中位数合计为 **10.87 Gbit/s**，main 为 10.81，原版为 13.36，meow-rs 为 6.47。客户端 CPU/GiB 分别为 **1.47、1.50、1.00、1.78 秒**。当前指标高于原版约 47%，低于 meow-rs 约 18%。[64 流下载](anytls-tcp-64.png) · [8 流下载](anytls-tcp-8.png) · [4 流上传](anytls-upload-4.png)

保留 893 条测量及失败审计。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46917925851)
