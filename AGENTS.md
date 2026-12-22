# 开发约定

[文档导航](docs/README.md)

- 仓库内只在 `main` 分支开发、提交和推送，禁止新建或推送其他开发分支。
- 新增兼容行为时，先用 `compat/reference.json` 固定的 mihomo 官方二进制观测，再用可复跑的同一黑盒用例验证 Rust 实现。基线改动须可从官方实测复现。测试优先使用回环服务和临时目录，运行时保持独立于 Go 和 mihomo。
- 项目自身的名称一律用 oxidepath，包括函数、测试、服务、进程、iptables 链、日志和协议中的客户端标识。mihomo 只用于指代参照实现，或作为互通必需的固定值，例如订阅默认 User-Agent 和线路上的扩展标识。黑盒用例遇到双方各用自身名称的输出时，比较前统一换成中性记号，并在兼容性矩阵中注明。`src` 中的残留由 `naming::code_uses_own_name` 测试检查。
- 按[架构与目录](docs/architecture.md)中的职责归入改动。性能对比使用优化构建、同一主机和相同负载，并按[性能基准](docs/benchmark.md)保留原始结果。
- 文档用中文撰写。对外介绍、安装入口和支持范围更新到中英文 README。详细用法归入[使用指南](docs/usage.md)，行为差异归入[兼容性矩阵](compat/README.md)。
