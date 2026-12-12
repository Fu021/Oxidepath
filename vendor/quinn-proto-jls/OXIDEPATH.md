# Oxidepath 的 QUIC v2 补丁

本目录来自 `quinn-proto-jls` 0.4.1。原始 crates.io 包的 SHA-256 为 `17f7de872e60b6f7f9a2805d7ee93792dfa70e76de95257e2200a0f6ebb0858c`。许可证随源码保留。 [原始包](https://crates.io/crates/quinn-proto-jls/0.4.1)

Oxidepath 为 ShadowQUIC 补充了 QUIC v2 的长包头类型和 Retry 完整性参数。`rustls-jls` 提供密钥派生，ShadowQUIC 采用固定版 mihomo 的 QUIC v2 密钥更新标签。 [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)

另外导出并注明了公开错误类型中使用的 `JlsAuthInner`。

ShadowQUIC 可独立设置通告的 DATAGRAM 帧长和接收队列预算。计算对端帧长允许的负载时使用实际范围对应的长度字段，保留路径 MTU 的保守估算。
