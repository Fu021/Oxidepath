# Oxidepath 的 QUIC v2 密钥更新补丁

本目录来自 `rustls-jls` 1.3.8。原始 crates.io 包的 SHA-256 为 `297de704c8ad4a98aa332b7c965e1140fa60b80960eae1ad78ec8450e2d80ae7`。随源码保留三份许可证。 [原始包](https://crates.io/crates/rustls-jls/1.3.8)

固定版 mihomo 的 JLS QUIC v2 使用 `quic ku` 更新流量密钥。Oxidepath 的 ShadowQUIC QUIC 栈选择这个标签，同时继续使用 QUIC v2 的初始盐、包保护标签和头部保护标签。
