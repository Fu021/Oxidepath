# Vision 直通切换本机验证

候选 `1b69653`，优化前 `8dcc23e`，固定 main `c90526d`。只有 Linux 普通 TCP 入站可在 Vision 两方向均进入直通、待写数据全部刷新后，接入已有的 TCP `splice` 转发。Vision 外层 TLS 解析仍处理切换前的数据。

- 首个草案在 Vision 内层 TLS 1.2 专项遇到回显读取超时。调整转发为写完缓冲后主动刷新，并在刷新等待期间保留状态。修复后与固定 mihomo 的 **18 项** Vision 差分一致，TLS 1.3 测试加大到 512 KiB，并逐字节核对载荷。
- ARM64 调试构建通过 `strace` 核对回环 TLS 1.3 的 **4 MiB** 回显。两方向均观察到从套接字到管道、再到另一端套接字的实际 `splice`，两段计数逐方向相等。该追踪用于验证传输路径。
- 原始 TCP 半关闭的首个探针把 TCP EOF 交给 OpenSSL，mihomo 和候选均返回 TLS 告警。改用独立管理 EOF 的 MemoryBIO 后，两者都在收到 1 MiB 请求和 TCP FIN 后完整回传 512 KiB，且对端记录双向直通。
- Rust 测试覆盖常规 `splice` 半关闭和 Vision 短写缓冲刷新。专项刷新测试的提交为 `5be27d1`。

[追踪和半关闭结果](probe.json)
