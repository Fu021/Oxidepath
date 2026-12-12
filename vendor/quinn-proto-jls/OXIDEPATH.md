# Oxidepath 的 QUIC v2 补丁

本目录来自 `quinn-proto-jls` 0.4.1。原始 crates.io 包的 SHA-256 为 `17f7de872e60b6f7f9a2805d7ee93792dfa70e76de95257e2200a0f6ebb0858c`。许可证随源码保留。 [原始包](https://crates.io/crates/quinn-proto-jls/0.4.1)

Oxidepath 为 ShadowQUIC 补充了 QUIC v2 的长包头类型和 Retry 完整性参数。`rustls-jls` 提供密钥派生，ShadowQUIC 采用固定版 mihomo 的 QUIC v2 密钥更新标签。 [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)

另外导出并注明了公开错误类型中使用的 `JlsAuthInner`。

启用 JLS 时，对端通告的非零空闲超时按 `jls-quic-go` 的 5 秒下限参与协商。本地配置仍可使用更短的空闲超时。

客户端使用 0-RTT 时，应用可能在握手结束前取得流。`TlsSession` 在握手完成时检查 JLS 认证，拒绝仅完成普通 TLS 的连接。`HandshakeData` 通过 `early_data_accepted` 区分握手尚未结束、接受和拒绝早期数据，使出站能在被拒后重新拨号。

ShadowQUIC 可独立设置通告的 DATAGRAM 帧长和接收队列预算。计算对端帧长允许的负载时使用实际范围对应的长度字段，保留路径 MTU 的保守估算。

`congestion` 模块导出 `RttEstimator`，允许上层实现拥塞控制器。协商 Brutal 后，控制器通过 `pacing_deadline` 按整个 GSO 批次的字节数计算下次发送时间，并用 `on_packets_lost` 接收当前路径丢失的在途包数。两个方法均有默认实现，其他控制器继续使用原来的窗口调速和按字节报告的拥塞事件。

版本协商包不计入已认证包数。客户端在握手初期按本地偏好选择共同版本，通过 `ConnectionError::VersionNegotiated` 通知调用方在原端点重连。服务端新增可选的 `EndpointConfig::jls_forward` 回调，在解码前分流版本探测，在查找本地连接后交付未知路径的短包，并在 JLS 认证失败时交付缓存的原始数据报。Oxidepath 的监听器负责回退选路，未设置回调时保留原有的服务端行为。
