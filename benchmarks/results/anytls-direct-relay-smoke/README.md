# AnyTLS 直接转发：本机功能冒烟

在 Linux ARM64 用 Rust 1.89.0 调试构建 `f4913e3`，连接固定版 mihomo `v1.19.34` AnyTLS 服务端。SOCKS5 和 HTTP CONNECT 均把首条应用请求与 CONNECT 请求一起发送。两次独立运行都验证了 769 字节上传、768 字节下载、半关闭后的 EOF 与同一上游套接字复用。SOCKS5 另验证控制器 `DELETE /connections/{id}` 后客户端收到 EOF。

复跑用 `python3 benchmarks/bench_anytls_relay_smoke.py <候选二进制> --reference-archive <固定版归档>`。[原始检查](smoke.json)
