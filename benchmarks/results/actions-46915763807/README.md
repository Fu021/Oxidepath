# AnyTLS 上传缓冲复用四机对照

候选 `edf0c4e`，main `abe9dcf`。两边均包含共享 QUIC UDP 路径的栈修复。AnyTLS 上传把应用载荷直接读入带 7 字节帧头的可复用缓冲区，保留会话填充行为。测量客户端每上传 256 KiB 等待对端校验确认，避免把仍在内核缓冲区内的字节算成已送达。Hysteria2、Vision 同时作为复验负载。

- **AnyTLS 四流上传**。按 x86-64、ARM64 排列，当前为 **2.88 / 3.05 Gbit/s**，main 为 **2.84 / 3.04**，mihomo 为 **2.89 / 3.19**，meow-rs 为 **2.88 / 2.97**。客户端 CPU 为 **1.61 / 1.93 秒/GiB**，相对 main 低 **12.6% / 6.9%**，相对原版低 **7.1% / 高 15.0%**，相对 meow-rs 高 **14.4% / 低 8.9%**。峰值 RSS **17.5 / 14.8 MiB**，main 为 **18.3 / 14.8 MiB**。上传结束后测得的短回显 P99 为 **0.18 / 0.33 ms**，main 为 **0.18 / 0.28 ms**。[一流](anytls-upload-1.png) · [四流](anytls-upload-4.png) · [八流](anytls-upload-8.png)
- **AnyTLS 下载**。八流吞吐比 main 低约 **1.3% / 1.5%**。64 流有效配对为 x86-64 **7/8**、ARM64 **6/8**。共有 5 次试验未完成，另有 1 次已完成样本含失败流或不完整回显。三档上传没有试验失败。[八流下载](anytls-tcp-8.png) · [64 流下载](anytls-tcp-64.png)
- **Hysteria2 四流复验**。当前 **4.30 / 3.37 Gbit/s**，比新 main 快 **7.8% / 5.4%**，比原版快 **35.1% / 34.1%**，比 meow-rs 慢 **3.7% / 8.9%**。客户端 CPU/GiB 比 main 低 **17.5% / 10.3%**。结果与首轮方向一致。[四流下载](hysteria2-tcp-4.png)

共保留 891 条完成测量、运行参数、二进制元数据和 [审计](audit.json)。同一候选通过 Linux x86-64 和 ARM64 的完整差分及 Rust Anything 229/229。[性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46915763807) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46915763794)
