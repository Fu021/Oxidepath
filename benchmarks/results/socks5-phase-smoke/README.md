# SOCKS5 方法协商与请求应答计时冒烟

本机 ARM64 使用现有 Oxidepath 调试构建、mihomo `v1.19.34` 和 meow-rs `v0.30.0`。每条路径先四流下载，再做 200 次短回显。共三档：SOCKS5 经 AnyTLS、SOCKS5 经 DIRECT、基准程序直接连接回显进程，每档一轮。

九组均完成 200/200 次回显。两档 SOCKS5 路径分别记录方法协商和 CONNECT 请求应答，二者耗时之和均不超过整个 SOCKS5 协商时间；直连档没有 SOCKS5 计时。正式性能结论使用发布构建及四台 runner。
