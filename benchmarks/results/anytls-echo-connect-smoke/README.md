# AnyTLS 回显分段计时冒烟

本机 ARM64 使用现有 Oxidepath 调试二进制、mihomo `v1.19.34` 和 meow-rs `v0.30.0`。每条路径四流、预热 0.2 秒、下载 0.3 秒、执行一轮。三条路径分别为 [SOCKS5 到 AnyTLS](phases-relay.json)、[SOCKS5 到 DIRECT](phases-direct.json)和[基准程序直连](phases-native.json)。

九组均完成 200/200 次回显，且各阶段耗时总和在总建连时间内。两组经过 SOCKS5 的路径均有代理应答时间，基准程序直连只记录本机 TCP 建连。正式性能比较使用发布构建和四台 runner。
