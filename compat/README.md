# 兼容性矩阵

[文档导航](../docs/README.md)

行为基准为 mihomo `v1.19.34`，提交 `0455d0d28c4526937380505153e65a843d8612e8`。`reference.json` 固定了官方 Linux x86-64 v1 和 AArch64 压缩包及其校验和。测试自行生成规则文件，无需外部规则或地理数据。新增外部测试数据时应固定版本及校验和。

使用 Python 3.11 或更高版本及 OpenSSL，运行 `python3 compat/run.py` 检查官方二进制的行为是否符合 `expected.json`。传入 `--candidate target/debug/oxidepath`，可将 Rust 构建与同一版基准的实测结果比较。传入 `--observe` 可输出基准观测结果。测试程序会先运行两次基准以检查结果是否稳定，再与记录的结果比较。

| 范围 | 开发版已验证的行为 | 待补齐 |
| --- | --- | --- |
| CLI 和 YAML | `-t -f` 读取文件或标准输入，无效 YAML、无效模式及未知规则目标 | 默认值、更多命令行选项、YAML 边界、代理组与代理订阅配置、各系统路径、错误文案 |
| TCP 入站 | 独立和混合端口，HTTP/1.0 和 HTTP/1.1 CONNECT，无认证 SOCKS5 的 IPv4、IPv6 和域名连接，握手后紧随的载荷，客户端半关闭 | 普通 HTTP 转发、SOCKS4、认证、局域网监听 |
| 路由 | 按配置顺序执行 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR`、`DST-PORT`、`RULE-SET` 和 `MATCH`，支持本机场景中的 `DIRECT` 和 `REJECT` | 更多规则类型和参数、端口范围、地理数据、进程规则、代理组、更多策略 |
| 规则集 | 内联、本地文件和 HTTP(S)，域名和 CIDR、已实现的 `classical` 规则、YAML/文本/MRS v1、备用 `payload`、重启与重载时复用缓存、gzip、ETag、字节限制、手动与自动刷新、控制器列表 | 经代理或配置内 DNS 下载、ETag 持久化、HTTP 重试与重定向边界、MRS 转换、规则包、安全路径选项、更多 `classical` 规则、YAML 解析与文件监听边界 |
| DNS | 本机 UDP/TCP 监听、使用 IP 地址的 UDP/TCP 上游、上游响应截断后重试、A/AAAA/CNAME/NXDOMAIN、静态 hosts 和别名、TTL 缓存、路由和拨号解析、内存 IPv4/IPv6 fake-IP 分配与域名过滤、根据 fake IP 和 `redir-host` 静态响应做 TCP 路由 | 默认上游、加密传输、系统 hosts、域名上游策略与回退、基于规则的 fake-IP 过滤、fake-IP 持久化、更多 EDNS、缓存及反查行为 |
| UDP 代理 | SOCKS5 UDP ASSOCIATE、直连与拒绝、IPv4/IPv6/域名目标、fake-IP 源地址还原、空载荷、拒绝错误报文、多个目标、客户端相互隔离、TCP 控制连接关闭后继续转发 | 更多策略、出站代理协议、透明 UDP 入站、超时边界、生命周期与高负载测试 |
| 控制器与存储 | 本机 REST、Bearer 与 WebSocket 令牌认证、运行配置与规则统计、内置 `DIRECT`/`REJECT` 和默认代理列表、TCP/UDP 流量统计与连接关闭、`/connections` 和 `/traffic` 订阅、内联和文件配置重载、强制变更部分端口、保持已有 TCP 流、切换 DNS 上游并保留 fake IP | 完整配置和代理列表、CORS、日志和内存订阅、更多元数据和速率统计、重载时交换端口或切换同一端口的监听类型、更多代理 provider、状态持久化及迁移 |
| 协议与平台 | 已固定 Linux x86-64 和 AArch64 行为基准 | 出站协议及传输互通、TUN、透明代理、各平台构建及生命周期 |

测试检查退出码、握手响应、端到端载荷和目的端是否收到连接。SOCKS5 测试比较握手返回的绑定端口与配置的监听端口。由于 mihomo 可能在内部转发就绪前开始监听，测试用一次实际转发确认服务就绪。DNS 测试服务器记录每次上游查询的协议、名称和类型，并检查响应标志、ID、记录、TTL，以及规则或缓存是否避免了上游查询。

测试为子进程设置 `SKIP_SYSTEM_IPV6_CHECK=true`，使仅有 IPv6 回环地址的环境也能验证 fake-IPv6 分配。宿主机网卡地址对 mihomo 默认行为的影响属于待验证的平台差异。

MRS 样本由固定版 mihomo 的 `convert-ruleset` 生成。用例覆盖精确域名、通配符、Unicode、IPv4 范围边界、IPv6、控制器列表、缓存字节一致性，以及更新无效时保留当前规则和缓存。

UDP 中继目前每个监听端口最多维护 1024 个客户端映射，每客户端队列最多保存 128 个报文。负载下的资源限制、IPv4 与 IPv6 混用时的源端口行为，以及 60 秒过期阈值仍待差分测试。

控制器返回 Oxidepath 的版本和标识。代理列表包含当前实现的 `DIRECT` 和 `REJECT`。配置补丁接口会拒绝尚未支持的字段。

## Rust Anything 试验

Rust Anything `5.1.0` 分析了固定版 Go 源码，并为 `component/trie.ValidAndSplitDomain` 生成桥接。试验在 Linux AArch64 上使用 Go `1.26.11`。`bridge`、`record`、`build`、`diff` 和 `gate` 在回放 227 个用例后通过，其中 58 个为错误用例。样本包含自动生成的输入，以及手选的通配符、空白字符和 Unicode 示例。

首次回放发现了 Go 对带点的土耳其语大写 `İ`、希腊语 `Σ` 的简单小写映射差异，以及错误文案的引号和桥接中丢失 `ErrInvalidDomain` 的问题。修正 Rust 小写映射和 Go 错误包装后，使用记录样本重跑通过。该 Go 桥接跳过了预留样本的模糊测试，引号修正覆盖了本次试验输入。

桥接试验覆盖一个纯函数。扫描器跳过了泛型字典树构造器，字典树的插入和匹配未纳入试验。该方式可用于回放适合桥接的小型 Go 模块，已发布程序的 CLI、监听和路由行为使用上述黑盒差分套件验证。
