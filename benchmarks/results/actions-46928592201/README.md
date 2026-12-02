# AnyTLS 64 流客户端日志诊断

候选 `1bc88fc`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。四台各测四轮，开启客户端调试日志。保留 58 次已完成测量和 6 次预热失败。

六次失败均出现在第二台 x86-64。依次为原版 **1**、meow-rs **1**、main **3**、当前 **1** 次。日志记录了 EOF、连接重置和 Broken pipe，尚未定位最先关闭连接的一端。后续报告记录每条失败流相对公共截止时间的偏移。

调试日志可能改变负载，本批只用于故障诊断。[审计](audit.json) · [工作流](https://github.com/Fu021/Oxidepath/actions/runs/46928592201)
