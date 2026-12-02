# 开发约定

[文档导航](docs/README.md)

## 行为基准

- 以 mihomo `v1.19.34`、提交 `0455d0d28c4526937380505153e65a843d8612e8` 为基准。资产名称与 SHA-256 记录在 `compat/reference.json`。
- 新增兼容行为时，先用官方二进制观测，再让 Rust 实现通过相同的黑盒用例。CI 会重复运行基准并核对 `compat/expected.json`。基线变更必须能够从固定版 mihomo 的实测结果复现。
- Rust 内核运行时独立于 Go 和 mihomo。测试可以使用官方二进制。优先使用可重复的回环测试服务和临时目录。

## 验证

在仓库根目录运行。差分套件需要 Linux x86-64 或 AArch64、Python 3.11 以上及 OpenSSL。

```sh
cargo +1.89.0 fmt --all --check
cargo +1.89.0 clippy --locked --all-targets -- -D warnings
cargo +1.89.0 test --locked
cargo +1.89.0 build --locked
python3 compat/run.py --candidate target/debug/oxidepath
python3 -m compat.rust_anything.check
```

已有官方压缩包时可传入 `--reference-archive /path/to/archive.gz`，运行前仍校验 SHA-256。传入 `--observe` 可查看基准结果。Rust Anything 需要 C 编译器，脚本会自行下载固定版工具和基准源码。具体观测范围和运行方式见[兼容性矩阵](compat/README.md)。

性能对比使用优化构建、同一主机和相同负载。运行 `python3 benchmarks/bench.py`，参数、指标定义和历次结果见[性能基准](docs/benchmark.md)。

### 服务器上的重型 Rust 任务

在高性能服务器（包括当前服务器）运行重型 Rust 构建或测试时，保留项目原有参数和 Cargo 并发设置，并在 systemd 用户 scope `heavy-build.scope` 内执行。

启动前用 `systemctl --user show heavy-build.scope` 检查状态。已有同名任务时，等它结束再启动。若无法创建 scope，或任务触及资源限额，停止并报告，由用户决定是否调整限额或换机器。

```sh
systemd-run --user --scope --unit=heavy-build.scope -- cargo +1.89.0 test --locked
```

## 目录和文档

- `src/` 存放 Rust 内核。新协议、规则和运行时改动按[架构与目录](docs/architecture.md)中的职责归入对应模块。`compat/` 存放差分用例、固定版本和预期结果。`.github/workflows/compat.yml` 负责两种 Linux 架构的 CI。
- `benchmarks/` 存放性能基准脚本，`benchmarks/results/` 保留逐轮原始数据。基准从 `compat/` 复用固定版资产锁和回环测试工具。
- 文档以中文撰写。主 `README.md` 面向外部读者，介绍项目、安装入口和当前支持范围，同时维护互链的 `README.en.md`。开发约定写在本文件。详细用法通过 `docs/` 导航，兼容细节写在 `compat/README.md`。
- `Cargo.lock` 随应用提交。本地配置、下载缓存、凭据及构建产物保留在忽略路径。
