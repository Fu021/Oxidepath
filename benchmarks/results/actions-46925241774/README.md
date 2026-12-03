# DNS 查询名称复用实验

候选 `7e63f30`，main `abe9dcf`，原版 mihomo `v1.19.34`，meow-rs `v0.30.0`。候选避免未发生 hosts 别名改写时重复转换 DNS 域名；同一候选还含 AnyTLS 接收缓冲实验。四台分别跑 8 并发 DNS 和 1k/20k 规则集，每台各四轮。

| 查询速率，次/秒 | 原版 mihomo | meow-rs | main 基线 | 当前版本 |
| --- | ---: | ---: | ---: | ---: |
| [DNS 缓存命中](dns-cached.png) | 31,670 / 13,704 | 41,950 / 20,786 | 39,598 / 18,871 | 39,577 / 18,789 |
| [DNS fake-IP](dns-fake-ip.png) | 33,720 / 14,663 | 39,230 / 20,105 | 37,339 / 18,579 | 37,505 / 18,441 |

依次为 x86-64、ARM64。当前与 main 接近，优化未显示跨架构稳定收益，已撤回。所有 384 条测量均完成四方配对。候选在两架构完成兼容验证。[审计](audit.json) · [性能工作流](https://github.com/Fu021/Oxidepath/actions/runs/46925241774) · [兼容 CI](https://github.com/Fu021/Oxidepath/actions/runs/46925110881)
