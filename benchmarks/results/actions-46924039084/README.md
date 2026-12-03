# 补充协议两秒窗口第三批

候选 `e3c502e`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。与[首轮](../actions-46922727129/)及[第二轮](../actions-46923471162/)使用相同负载，独立四机复测。

VMess 两秒 TCP 取得 **6/16** 个四方配对轮，来自一台 x86-64 和一台 ARM64。四机 Snell TCP 合计剔除 5 个轮次。其余场景完成配对。原始数据保留所有 984 次测量及未配对原因。[VMess TCP](vmess-aead-classic-tcp.png) · [Snell TCP](snell-v3-classic-tcp.png) · [TUIC TCP](tuic-v5-classic-tcp.png) · [审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46924039084)
