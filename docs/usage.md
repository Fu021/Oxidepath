# 使用指南

[文档首页](README.md)

## 安装

从 [GitHub Release](https://github.com/Fu021/Oxidepath/releases/tag/v0.1.0-alpha.14) 下载与系统和架构一致的预览包及对应的 `.sha256` 文件。Linux glibc 主机按[预览包说明](../packaging/linux/README.md)校验、安装并启动；Windows、macOS、FreeBSD、Android 及 Linux / OpenWrt 静态包的选包、构建和验证方式见[多平台安装包](../packaging/platforms/README.md)。

使用 Rust 1.95 或更高版本，从本仓库安装开发版。构建时需要支持 proto3 可选字段的 `protoc`，建议使用 3.15 或更高版本。Ubuntu 22.04 自带的 3.12 需[通过 `PROTOC` 包装脚本](../.github/workflows/linux-packages.yml)启用 `--experimental_allow_proto3_optional`。

```sh
cargo install --path . --locked
```

也可以不克隆仓库，直接编译某个已发布版本。

```sh
cargo install --git https://github.com/Fu021/Oxidepath --tag v0.1.0-alpha.14 --locked oxidepath
```

部分依赖无法发布到 crates.io。从 `0.1.0-alpha.4` 起，crates.io 上的同名包只指向对应的 GitHub Release，直接 `cargo install oxidepath` 会提示改用上面的命令或 `cargo binstall oxidepath@版本号`。crates.io 上的 `0.1.0-alpha.1` 是早期预览版，不建议使用。

## 发布版本

发布由推送标签触发，GitHub Release 和 crates.io 使用同一版本。

1. 更新 `Cargo.toml` 和 `Cargo.lock` 的版本号，以及中英文 README 和本页的安装版本。
2. 按[发布文案模板](releases/TEMPLATE.md)编写 `docs/releases/v版本号.md`（先中文、后逐条英文，下载区由发布工作流自动生成）。
3. 合入 `main` 并通过兼容性 CI 后，推送 `v版本号` 标签。

[发布工作流](../.github/workflows/release.yml)核对版本和发布说明，打包并完成一小时长测，再依次发布 GitHub Release 和 crates.io。crates.io 使用可信发布，需要包的所有者先在 crates.io 的 `oxidepath` 设置中登记仓库 `Fu021/Oxidepath` 和工作流 `release.yml`。

## 本机运行

在当前目录保存 `config.yaml`。

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - DST-PORT,25,REJECT
  - DOMAIN-SUFFIX,internal.example,DIRECT
  - IP-CIDR,192.0.2.0/24,REJECT,no-resolve
  - MATCH,DIRECT
```

```sh
oxidepath -t -f config.yaml
oxidepath -f config.yaml
```

客户端可使用 `http://127.0.0.1:7890` 转发 HTTP 请求或建立 HTTPS 隧道，或使用 `socks5h://127.0.0.1:7890` 转发 TCP。用 `port` 或 `socks-port` 分别启用独立监听端口，设为 `0` 则关闭对应监听。用 `-d .` 将规则文件和缓存放在当前目录。默认配置目录为 `$XDG_CONFIG_HOME/oxidepath`，未设置 `XDG_CONFIG_HOME` 时使用 `$HOME/.config/oxidepath`。

`-d` 和 `-f` 分别覆盖 `CLASH_HOME_DIR` 和 `CLASH_CONFIG_FILE`，可写成 `-d=目录` 或 `--f=文件`。相对的 `-f` 路径从当前工作目录解析，`-f=-` 从标准输入读取。显式传入空值会清除相应的环境变量覆盖，恢复默认目录或在所选目录读取 `config.yaml`。`--t=true` 也可用于检查配置。检查结果按 mihomo 的格式写到标准输出：通过时打印 `configuration file <绝对路径> test is successful`；失败时先输出一行 `level=error` 日志，再打印 `configuration file <绝对路径> test failed` 并以状态 `1` 退出。配置来自标准输入或 `-config` 时，路径显示为 `config.yaml`，失败提示为 `configuration test failed`。图形客户端可据此读取错误原因。

使用文件配置时，程序会先创建配置目录，并在配置文件缺失时写入 `mixed-port: 7890`。显式指定 `-f` 时，文件所在的父目录需已存在，或属于本次创建的配置目录。检查模式也会执行这一步。标准输入或 Base64 配置解码后为空时，从当前工作目录读取已有的 `config.yaml`。

Linux 还可通过 `external-controller-unix` 启用 Unix 套接字。相对路径以配置目录为基准，也可使用 `-ext-ctl-unix` 或 `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX` 覆写。若同时配置 TCP 和 Unix 控制器，两个地址共享配置和连接状态。TCP 使用配置的 `secret`，Unix 套接字由文件系统权限控制。程序重启时可重用已失效的套接字路径，保留普通文件及仍由其他进程监听的套接字。

设置 `external-controller-tls: '127.0.0.1:9443'` 可启用 HTTPS 控制器，支持 HTTP/1.1 和 HTTP/2，与其他控制器共享状态。可用 `-ext-ctl-tls` 或 `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS` 覆写地址。HTTPS 使用相同的 `secret`，证书和私钥在顶层 `tls.certificate` 和 `tls.private-key` 配置，均可使用内联 PEM 或配置目录内的文件。两项均省略时会生成自签名证书。文件更新后，配对有效的新证书会用于后续握手。

双向 TLS 可配置 `tls.client-auth-type` 和 `tls.client-auth-cert`。只填客户端 CA 时，服务端会要求并验证客户端证书。显式模式支持 `require-and-verify`、`verify-if-given`、`request` 和 `require-any`，含义与命名监听器相同。`tls.ech-key` 可让 HTTPS 控制器接受 ECH，格式与命名监听器的 `ech-key` 相同。

Linux 可用 `external-controller-routing-mark` 给 HTTP 和 HTTPS 控制器的 TCP 套接字设置 `SO_MARK`。`-ext-ctl-routing-mark` 或 `CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK` 可以覆写，显式传入 `0` 时使用 YAML 值。标记随 `SIGHUP` 重新绑定生效。

开启内置 DNS 后，可设置 `external-doh-server: /dns-query`，在控制器地址提供 DoH。客户端可发起带无填充 Base64URL `dns` 参数的 GET，或带 `Content-Type: application/dns-message` 的 POST。DoH 路径独立于 REST 的 `secret` 认证，使用同一内置 DNS 和缓存。用 `SIGHUP` 重新绑定控制器时可切换路径。

设置 `external-ui: panel` 后，控制器从配置目录的 `panel/` 提供静态面板。浏览器访问 `/ui/`，静态资源由该目录提供。可用 `-ext-ui` 或 `CLASH_OVERRIDE_EXTERNAL_UI_DIR` 覆写目录，用 `SIGHUP` 切换到更新后的路径。

配置 `external-ui-url` 后，程序会在面板目录为空或尚未创建时下载 ZIP 或 tar.gz。省略 URL 时使用 MetaCubeXD 的默认发布包。`external-ui-name` 将下载内容放在面板目录下的子目录中。也可通过受 `secret` 保护的 `POST /upgrade/ui` 手动更新。归档会先解压到同一文件系统，再替换现有面板目录。解压失败时保留原文件，更新目标应指向面板专用目录。启动时面板已存在会记 `UI already exists, skip downloading`，下载前记 `External UI downloading ...`，失败时记 `error` 级 `Error downloading UI: 原因`；手动更新失败记 `warning` 级日志。

与 mihomo 相同，配置中无法识别的键在任何层级都会被忽略，`-t` 不会因此报错。拼错的键名同样被忽略，请留意对应选项是否生效。命名监听器只读取所属类型的选项，写给其他类型的字段同样被忽略。

节点、命名监听器、代理组、代理订阅和规则订阅的键名不区分大小写，包括嵌套选项。节点和命名监听器还把 `_` 与 `-` 视为等价，例如 `private_key` 与 `private-key` 相同。取值按字段类型宽松转换：整数可以写给布尔字段，非零为 `true`；整数字段接受数字字符串，支持 `0x`、`0o`、`0b`、前导零八进制和数字间的下划线；字符串字段接受数字，浮点数会写成 `1.5E+00` 这样的形式。值为 null 的字段按未设置处理。必填字段缺失时 `-t` 报 `has unset fields`，例如 VMess 节点的 `alterId`。

YAML 按 mihomo 所用的 go-yaml v3 规则读取。只有第一个文档生效，`%YAML 1.2` 指令会被拒绝，同一映射内重复的键会报错。`allow-lan`、`ipv6` 这类布尔选项可以写成 `yes`/`no`/`on`/`off`/`y`/`n`，但节点、监听器和订阅里的选项先按无类型值读取，这些写法会被当作字符串，例如 `udp: yes` 会导致检查失败，请写成 `true`。整数可以使用 `0x`、`0o`、`0b` 前缀，以 `0` 开头的数字按八进制解析，例如 `017` 等于 15。字符串选项保留源文本，例如 `1.50` 不会变成 `1.5`。节点里写成 `2001-12-14` 这样的日期会被解析为时间，请加引号。`mode`、`log-level`、`find-process-mode`、`dns.enhanced-mode` 和 `fake-ip-filter-mode` 等枚举不区分大小写。

也可用 `-config` 传入标准 Base64 编码的 YAML，或设置 `CLASH_CONFIG_STRING`。非空编码配置优先于 `-f` 指定的文件和标准输入；命令行 `-config` 优先于环境变量，传入空字符串会恢复文件或标准输入。

启动时可用 `-ext-ctl` 和 `-secret` 分别覆盖 YAML 中的控制器地址和认证密钥。也可设置 `CLASH_OVERRIDE_EXTERNAL_CONTROLLER` 和 `CLASH_OVERRIDE_SECRET`。命令行参数优先，显式传入空值会使用 YAML 中的相应设置。控制器地址可以使用 IPv4、IPv6 或主机名，`:9090` 和通配地址可监听双栈。`-t` 检查配置内容，控制器热重载沿用启动时的地址和密钥。

在 Unix 系统上，向进程发送 `SIGHUP` 会重新应用配置。文件配置会重新读取，标准输入和 Base64 配置会重新应用启动时读取的内容。命令行和环境变量中的控制器覆写继续生效。成功后，进程按新配置切换入站、TCP、HTTPS 和 Unix 控制器及控制器密钥，已建立的代理连接继续转发。文件无法读取或解析失败时，当前配置继续生效。

`POST /restart` 会发送成功应答并关闭现有连接，再用原启动参数重新执行程序。文件配置会在启动时重新读取。在 Unix 上，重启后进程 PID 保持不变。

收到 `SIGTERM`、`SIGINT` 或执行 `POST /restart` 时，程序会通知已连接的 Hysteria2、TUIC、TrustTunnel HTTP/3 和 ShadowQUIC 客户端关闭旧会话。所有 QUIC 监听器共用 250 毫秒的退出等待时间。启用了 `-post-down` 的正常信号退出会先执行该脚本。客户端收到通知后可以重新连接，进行中的传输仍会中断。强制终止进程或网络丢包时，客户端可能仍需等旧会话超时。

`POST /upgrade/geo` 和 `POST /configs/geo` 均可手动更新当前配置使用的地理数据库。并发请求共享同一更新锁。

`POST /upgrade` 把正在运行的程序升级到 Oxidepath 的 GitHub 发布版。`channel=release` 只取正式版，`channel=alpha` 取最新发布（含预览版）。省略或填其他值时，预览版构建跟随 `alpha`，正式版构建跟随 `release`。最新版本与当前版本相同时返回 500 和 `update error: already using latest version 版本号`，加 `force=true` 可重新安装。

官方包按构建时记录的目标选择新包。源码构建会区分 Linux x86-64 和 ARM64 的 musl 与 glibc 包。无法确认 32 位 ARM 代际或龙芯 ABI 时，请手动选择对应的安装包。目前发布页只有 Linux x86-64 与 ARM64 的 glibc 包，开发版新增的目标尚不能从发布页升级。

版本查询和下载按规则转发，TLS 只信任程序内嵌的 Mozilla 根证书，不使用系统证书、`SSL_CERT_FILE` 或配置中的自定义根证书。程序所在目录须可写。先核对发布页的 `.sha256`、在同目录 `meta-update/` 下的独立临时目录解包、检查新程序报告的版本，再将旧程序备份到 `meta-backup/` 并替换，随后用原启动参数重启。Windows 需要先移走正在运行的程序。若替换失败，会尝试移回旧文件。如果恢复也失败，错误信息会给出旧文件的备份路径。

`REJECT` 拒绝连接：TCP 握手仍会成功，随后立即断开，UDP 数据报被丢弃。`REJECT-DROP` 同样不连接目标，但让 TCP 连接保持约 60 秒无响应后再断开，可减少客户端的快速重试。期间客户端发过数据时，到期后连接完全关闭；一直空闲时只关闭下行方向，客户端再发数据才断开。两者都可作为代理组成员，被拒绝的 TCP 连接会出现在控制器的连接列表中。

与 mihomo v1.19.36 相同，`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-WILDCARD` 及域名规则集按小写的目标域名匹配，客户端请求 `Routing.TEST` 也会命中 `DOMAIN,routing.test`。

`DST-PORT`、`SRC-PORT` 和 `IN-PORT` 分别匹配目的端口、客户端源端口和入站监听端口。可用 `DST-PORT,53/8000-8100,DIRECT` 匹配多个端口和范围。`NETWORK,TCP,DIRECT` 或 `NETWORK,UDP,DIRECT` 按传输类型匹配。这些规则也可用于逻辑条件和 `classical` 规则集。

`IN-TYPE` 匹配实际入站协议，忽略大小写。`SOCKS` 同时匹配 SOCKS4 和 SOCKS5，HTTP CONNECT 使用 `HTTPS`，HTTP 正向代理使用 `HTTP`。`IN-USER` 匹配区分大小写的认证用户名。可用斜杠指定多个值，例如 `IN-USER,alice/bob,DIRECT`。

`IP-SUFFIX` 和 `SRC-IP-SUFFIX` 分别匹配目的地址和源地址的低位。`IP-SUFFIX,198.51.100.1/8,DIRECT` 匹配最后八位为 `1` 的 IPv4 地址。IPv6 使用相同的位数语义。目的地址可通过 DNS 解析，传入 `no-resolve` 时只使用已经取得的 IP 地址。

规则选中 `type: rematch` 出站时，会从规则表开头重新匹配。`target-rematch-name` 设置供 `REMATCH-NAME` 匹配的名称，`target-sub-rule` 可改用指定的子规则表，至少填写其中一项。`REMATCH-NAME` 区分大小写，支持用斜杠分隔多个名称。代理组选择了 `rematch` 出站时，先重选，再检查最终出站的 UDP 支持。再次选中同一个重选出站时结束本次转发。

### 命令行解析、启动脚本和密钥生成

命令行参数按 Go `flag` 的规则解析：单短横线和双短横线等价，取值可写在等号后或下一个参数中，布尔参数接受 `true`、`false`、`1`、`0` 等写法。`-ext-ctl-routing-mark` 可用 `0x`、`0o` 或 `0` 前缀写其他进制。遇到第一个非参数或 `--` 后停止解析，余下内容会被忽略。`-h` 打印用法并以状态 `0` 退出；未知参数、缺少取值或取值无效时打印错误和用法，以状态 `2` 退出。`-v` 打印版本。`-m` 和 `-ext-ctl-pipe` 只为兼容而接受，不改变运行行为。`-age-secret-key` 的用法见[加密配置和订阅](#加密配置和订阅)。

`-post-up` 和 `-post-down` 用 `sh -c` 执行命令，也可设置 `CLASH_POST_UP` 和 `CLASH_POST_DOWN`。命令行参数优先，空值视为未设置。`-post-up` 在监听器和控制器启动后执行，失败时打印命令输出并以状态 `1` 退出，此时不执行 `-post-down`。`-post-down` 在收到 `SIGINT` 或 `SIGTERM` 正常退出时执行，执行时代理监听端口仍保持打开。`-t` 检查配置时不执行这两个命令。

```sh
oxidepath -f config.yaml -post-up 'ip rule add fwmark 1 table 100' -post-down 'ip rule del fwmark 1 table 100'
```

`generate` 子命令生成与 mihomo 相同格式的随机标识和密钥：

| 命令 | 输出 |
| --- | --- |
| `generate uuid` | UUID v4 |
| `generate ss-password <128\|256\|512>` | 指定位数的标准 Base64 随机密码，用于 Shadowsocks 2022 |
| `generate reality-keypair` | REALITY 的 X25519 私钥和公钥，无填充 Base64URL |
| `generate wg-keypair` | WireGuard 私钥和公钥，标准 Base64 |
| `generate ech-keypair <服务器名>` | ECH 配置列表和 PEM 格式的 `ECH KEYS`，可分别用于客户端 `ech-opts.config` 和服务端 `ech-key` |
| `generate vless-mlkem768 [种子]` | VLESS 加密的 ML-KEM-768 种子与客户端公钥，以及对应的服务端和客户端配置片段 |
| `generate vless-x25519 [私钥]` | VLESS 加密的 X25519 私钥与公钥，以及对应配置片段 |
| `generate sudoku-keypair` | Sudoku v1 的私钥与公钥 |
| `generate sudoku-v2-keypair` | Sudoku v2 的服务端密钥对和配置片段 |
| `generate sudoku-v2-user` | Sudoku v2 的用户私钥、服务端凭据和配置片段 |

`convert-ruleset` 的用法见[加载规则集](#加载规则集)，`age` 子命令见[加密配置和订阅](#加密配置和订阅)。`vless-mlkem768` 和 `vless-x25519` 传入已有的种子或私钥时会重新推导公钥。参数无法解码或长度错误时，程序打印 `panic:` 开头的错误并以状态 `2` 退出。

### 查询与修改配置

从当前源码构建的 `oxidepath yq` 可直接读取 YAML 和 JSON。默认读取标准输入，也可指定路径。`eval`（`e`）逐份处理文档，`eval-all`（`ea`）把多份输入放在一起计算。执行这些命令无需启动代理。

```sh
oxidepath yq '.proxies[].name' config.yaml
oxidepath yq -o=json -I=0 '.proxies[].name | [line, column, .]' config.yaml
oxidepath yq 'delpaths([["proxies", 1], ["proxies", 0]])' config.yaml
oxidepath yq '.proxies[] | select(.type == "ss") | .name' config.yaml
oxidepath yq -o=json -I=0 '.dns' config.yaml
oxidepath yq -e '.dns.enable' config.yaml
KEY=mode oxidepath yq '.[strenv(KEY)]' config.yaml
oxidepath yq '.proxies[-2:] | .[].name' config.yaml
oxidepath yq '(.proxies[].port) += 100' config.yaml
oxidepath yq -n --expression '-2 * 4'
oxidepath yq '.proxies | group_by(.type)' config.yaml
oxidepath yq '.proxies | sort_by(.type, .name) | map(.name)' config.yaml
oxidepath yq '.proxies | unique_by(.name)' config.yaml
oxidepath yq '.proxies[] | if .udp then .name else select(false) end' config.yaml
FIELD='.dns.enable' oxidepath yq 'eval(strenv(FIELD)) = true' config.yaml
oxidepath yq '.proxies[] | split_doc' config.yaml
oxidepath yq '.proxies[0] ref $node | $node.port = 8443' config.yaml
oxidepath yq '.proxies[] | root | .mode' config.yaml
oxidepath yq '.expires | from_unix | tz("Asia/Shanghai") | format_datetime("2006-01-02 15:04:05")' profile.yaml
oxidepath yq '.proxies | pivot | .name' config.yaml
oxidepath yq 'with(.proxies[] | select(.type == "ss"); .udp = true | .port = 443)' config.yaml
oxidepath yq 'setpath(["dns", "nameserver", 0]; "1.1.1.1")' config.yaml
oxidepath yq '(.proxies[].old_port | key) = "port"' example.yaml
oxidepath yq -f process '.name = "edge"' profile.md
oxidepath yq --yaml-fix-merge-anchor-to-spec 'explode(.) | .proxies' config.yaml
oxidepath yq '.mode line_comment="current mode"' config.yaml
oxidepath yq ea '. as $item ireduce ({}; . * $item)' base.yaml local.yaml
oxidepath yq '.dns = (.dns *?+ .patch)' profile.yaml
oxidepath yq '.name tag = "!node"' profile.yaml
oxidepath yq -i '.mixed-port = 7890 | .dns.enable = true' config.yaml
```

- `-n` 从空值开始，`-N` 隐藏文档分隔符，`-P` 展开行内集合，`-e` 在结果为空或所有值均为 `false` 或 `null` 时返回 1。
- 算术运算符 `+`、`-`、`*`、`/` 和 `%` 同级，从右向左结合。`8 / 2 + 2` 得到 `2`，`(8 / 2) + 2` 得到 `6`。建议显式写括号，并在运算符两侧留空格，避免把 `.port/2` 读成名为 `port/2` 的键。以负号开头时可以用 `--expression` 指定表达式。
- 对 YAML 整数字段加 `2` 时，`0644` 按十进制得到 `646`，`0x2f` 和 `0o640` 分别得到 `0x31` 和 `0o642`。这些规则只用于 `yq` 运算。配置加载器对旧式八进制的处理不变。
- `sort_by(.type, .name)` 先按类型排序，类型相同时再按名称排序。所有排序键都相同的节点保持输入顺序。`unique_by(.name)` 保留同名节点中的第一条，`group_by(.type)` 按类型第一次出现的顺序分组。标量去重和分组看原始文本，数字 `80` 与字符串 `"80"` 归为一组，`80.0` 另成一组。
- `line`、`column` 返回 YAML 节点的行、列，从 1 开始。读取 JSON 格式输入或新建的字段时返回 0。`parent` 取上一级，`parents` 从近到远列出所有父节点。`document_index`（`di`）和 `file_index`（`fi`）从 0 开始。
- `root` 返回当前文档的根节点。`.dns as $d` 保存取值时的副本，`.dns ref $d` 让 `$d` 指向原文档里的位置。要在多个节点上修改同一个属性并输出一份配置，优先用 `with`。对多个匹配项使用 `ref` 可能输出多份结果。
- `to_unix` 把日期或时间戳换成 Unix 秒，`from_unix` 将秒数转成时间戳。`tz("Asia/Shanghai")` 按命名时区换算。格式字符串使用 Go 的参考时间，例为 `2006-01-02 15:04:05`。不同输入格式可用 `with_dtf("02/01/2006"; to_unix)`，仅影响括号内的表达式。
- `array_to_map` 用原数组下标作键，跳过空值但保留 `false` 和零。`load_base64("data.txt")` 读取文件并解码，受 `--security-disable-file-ops` 限制。可以用 `error("缺少端口")` 在条件不满足时中止修改。
- `delpaths` 按给定顺序删除。若要删除同一列表中的多个原始下标，请先删较大的下标。对不存在的较大下标执行删除可能会在末尾补 `null`。
- 查询支持动态键、多个下标、切片、父节点、筛选、分组、数组映射、正则捕获、排序和去重。使用 `del(.proxies[1,0])` 可一次删除前两项。`*` 递归合并映射，`*+` 追加数组，`*d` 按下标递归合并数组，`*n` 只补缺失或为空的项，`*?` 只更新已有项。`--from-file` 从文件读取表达式。
- `if 条件 then 表达式 elif 条件 then 表达式 else 表达式 end` 只计算选中的分支。`elif` 和 `else` 可省略。没有分支匹配且没有 `else` 时保留当前输入。
- `eval(.field)` 将字段内容当作表达式，可以用作赋值目标。只读取可信的表达式。需要禁用环境变量或文件读取时可用 `--security-disable-env-ops` 和 `--security-disable-file-ops`，嵌套的 `eval` 同样遵守这两个开关。若要对数组逐项计算，可使用 `map(eval(.field))`，以免对多行输入重复计算整组结果。
- `split_doc`（也写作 `splitDoc`）将各条结果拆成独立 YAML 文档。`di` 在每个输入文档内从零开始编号，`ea` 模式下连续编号。`pivot` 可以把二维数组转置，或将对象列表转换为按字段排列的数组，缺少的位置填空值。
- `@yaml`、`@json`、`@base64url` 和 `@base64` 将内容转换为字符串。对应的解码操作为 `@yamld`、`@jsond`、`@base64urld` 和 `@base64d`。前两种解码都读取第一份 YAML 或 JSON 文档。`@sh` 只输出转义后的文本，不执行命令。
- 合并标记可以组合。例如 `*?+` 只更新已有键，遇到数组就追加元素。`*d?` 只更新已有键，数组按下标合并。默认沿用左侧的显式标签，用 `*c` 改用右侧标签。
- `tag` 读取或设置 YAML 标签，例如 `.name | tag` 和 `.name tag = "!node"`。含显式标签的输入可以原地编辑为 YAML，转换为 JSON 时请另存输出。
- `with(选区; 修改)` 对选中的每个节点执行一组修改，返回完整输入。需要将父节点的长度写入字段时用 `.count = (parent | length)`，括号限定赋值范围。`setpath` 接受由键名和整数下标组成的数组，路径不存在时自动补全，中间跳过的数组项填为 `null`。
- `..` 遍历值，`...` 同时遍历映射的键和值。`is_key` 识别键，`key` 可读取或修改字段名。要找最大端口号，可以用 `.proxies | map(.port) | max`，最小值用 `min`。
- 默认保留 YAML 文件开头的注释、空行和文档分隔符。`--header-preprocess=false` 关闭头部预处理。对带 YAML 前置配置的 Markdown，`-f process` 修改头部并原样保留分隔符及其后的正文，`-f extract` 仅输出头部。**`-i -f extract` 会移除正文。** 预览结果后再用 `-i` 写回。
- `env` 按 YAML 值解析环境变量，`strenv` 保留字符串。`envsubst` 替换字符串中的环境变量，可用 `nu`、`ne`、`ff` 分别检查未设置、空值和在首次错误时停止。请使用单层默认值，如 `${MODE:-rule}`。`load` 和 `load_str` 读取本地文件。处理来自他人的表达式时可同时传入 `--security-disable-env-ops` 和 `--security-disable-file-ops` 禁用这些操作。
- `anchor` 和 `alias` 读取或设置锚点和别名。查询可以沿别名和 `<<` 读取继承的字段。`explode(.)` 展开当前节点，输出 JSON 时会自动展开。默认沿用 mihomo v1.19.36 的合并顺序，写在显式字段后面的 `<<` 可能覆盖它。需要显式字段优先、合并列表中靠前的模板优先时，传入 `--yaml-fix-merge-anchor-to-spec`。要完整展开多层模板，先在根节点执行 `explode(.)`，再选择子树。
- `style` 读取或设置引号和集合样式。`head_comment`、`line_comment` 和 `foot_comment` 分别编辑前置、行内和尾部注释。`.mode comments = ""` 一次删除该字段的三种注释。块状集合的注释位置及环境替换的差异见[兼容性矩阵](../compat/README.md)。
- `-i` 替换第一个输入文件。程序重新解析输出，写回 YAML 时还会核对显式标签、注释、锚点名称和别名指向。写回 JSON 时按展开模板后的结构核对。遇到空结果、标签无法按预期回读、别名丢失或意外改指向同名模板、原文件在编辑期间已变化等情况，程序会报错并保留原文件。可先去掉 `-i` 查看输出。
- 例如 `base: &tpl {port: 80}` 和 `copy: *tpl` 共用同一份模板。`oxidepath yq -i '.copy.port = 8080' config.yaml` 会修改模板中的端口并保留引用。要让各份副本独立，可先用 `explode(.)` 展开模板。
- 目前覆盖日常配置编辑所需的表达式和格式。完整的上游运算符、其他格式、特殊标签与复杂排版仍有差异。可用 `oxidepath yq --help` 查看支持的选项。

### 加密配置和订阅

主配置和代理订阅可用 [age](https://age-encryption.org) 加密为 ASCII 封装格式，以 `-----BEGIN AGE ENCRYPTED FILE-----` 开头。先生成密钥，再用公钥加密：

```sh
oxidepath age keygen > key.txt          # X25519 身份，输出创建时间、公钥和私钥
oxidepath age keygen-pq > key-pq.txt    # ML-KEM-768 与 X25519 混合身份
oxidepath age convert "$(cat key.txt)"  # 由私钥推导公钥
oxidepath age encrypt age1... config.yaml config.age
oxidepath age decrypt "$(cat key.txt)" config.age -
```

`encrypt` 与 `decrypt` 的源文件和目标文件都可用 `-` 表示标准输入或输出，写出的文件权限为 `0644`。公钥或私钥参数可包含多行，空行和 `#` 开头的行会被忽略。混合身份与 X25519 公钥不能用于同一个文件。参数缺失或密钥、文件无效时，程序打印 `panic:` 开头的错误并以状态 `2` 退出；未知动作不输出任何内容。

启动时用 `-age-secret-key` 或环境变量 `CLASH_AGE_SECRET_KEY` 提供私钥，命令行参数优先。加密的配置文件、标准输入、`-config` 与 `CLASH_CONFIG_STRING`，以及 `PUT /configs` 的 `payload` 和 `path` 都会先解密再解析。未以封装头开头的内容按明文处理。私钥无法解析时只打印错误并继续启动，但遇到加密内容会解密失败。

```sh
oxidepath -f config.age -age-secret-key "$(cat key.txt)"
```

文件和 HTTP(S) 订阅可用 `age-secret-key` 指定订阅自己的私钥，解密时先尝试该私钥，再尝试启动时提供的私钥。订阅私钥无效时配置检查失败。解密失败的订阅不会替换已加载的节点。HTTP(S) 缓存保存下载时的加密内容。

```yaml
proxy-providers:
  nodes:
    type: file
    path: nodes.age
    age-secret-key: AGE-SECRET-KEY-1...
```

## 入站认证与局域网监听

开发版默认监听 `127.0.0.1`。开启 `allow-lan` 后，`bind-address: '*'` 监听 IPv4 和 IPv6，指定地址则限制到单个接口地址。IPv6 地址可写成 `'[::1]'`，`localhost` 按 `127.0.0.1` 处理。其他主机名不会解析，配置检查仍通过，但默认端口不会监听，每个非零端口记一条 `Start … server error: invalid network address: 主机:端口` 错误，之后 `GET /configs` 回显的端口为 `0`。

```yaml
mixed-port: 7890
allow-lan: true
bind-address: 192.168.1.10
lan-allowed-ips: [192.168.1.0/24]
lan-disallowed-ips: [192.168.1.50/32]
authentication:
  - 'operator:replace-this-password'
skip-auth-prefixes: [192.168.1.20/32]
```

用本机地址替换示例中的 `bind-address`。HTTP 正向代理与 CONNECT 使用 Basic 认证。普通 HTTP 连接认证成功后，可在同一条保活连接上继续请求。与 mihomo 相同，只有请求带 `Proxy-Connection: keep-alive` 时才保持连接，`Connection` 头不影响这一判断。与 mihomo 相同，每个请求头都按 Go 的请求读取器检查：某一行无法解析，或出现重复的 `Host`、无法解析或互相矛盾的 `Content-Length`、`chunked` 以外的 `Transfer-Encoding`、无法解析的目标地址时，HTTP 和混合端口直接断开连接，不返回错误响应，保活连接上的后续请求也是如此。`authentication` 的每项按第一个冒号拆分用户名和密码，没有冒号的条目被忽略，同名用户以最后一项为准。`Proxy-Authorization` 只读取第一个头，`Basic` 前缀不区分大小写但必须后跟一个空格，凭据按标准 Base64 解码，要求填充。HTTP 认证失败返回 403 并记 `info` 级 `Auth failed from 来源地址`，成功时记 `debug` 级 `Auth success from 来源地址 -> 用户名`。SOCKS5 TCP 握手使用用户名和密码，用户名或密码为空时认证失败，所以密码为空的条目只能用于 HTTP 和 SOCKS4。开启认证后，无论客户端提供哪些方法，都要求用户名密码认证。只支持 CONNECT 和 UDP ASSOCIATE，BIND 或未知命令会直接断开连接，不返回错误应答。SOCKS4/4a CONNECT 只传递用户 ID，开启认证时可匹配密码为空的条目，用户 ID 以明文传输。来源拒绝列表优先于允许列表，`skip-auth-prefixes` 适用于已通过来源限制的 TCP 连接。来源限制只作用于默认端口和未设 `users` 的命名 HTTP、SOCKS 与 mixed 监听器，透明代理（redir、tproxy）和端口转发不检查来源。

使用 HTTP 或混合端口时，首次请求未携带代理凭据会收到 `407`。如果客户端请求保活，代理会先丢弃这次请求的正文，最多读取 64 KiB，最多等待 250 毫秒。正文读完后，客户端可以在原连接上带认证重试。正文超限、超时、读取失败或带正文的请求使用 `Expect: 100-continue` 时，代理回复 `Connection: close`，客户端应新建连接重试。

普通 HTTP 转发会将 `Expect: 100-continue` 传给源站。代理不主动向客户端发送 `100 Continue`，也不转发源站的 `100` 或 `103`。客户端等待后可继续发送请求体。代理可同时转发请求体和应答体。若应答已经传完而请求体仍未传完，代理会关闭这条上游连接。客户端若要继续使用保活连接，仍需先按声明的长度或分块边界发完正文，未转发的部分会被丢弃。HTTP/1.0 客户端收到的应答会沿用源站的版本，HTTP/1.1 源站可能返回分块编码的正文。

按照固定版的行为，SOCKS5 UDP 数据报直接由监听套接字处理，独立于 TCP 认证、来源列表和 UDP ASSOCIATE 的生命周期。需要限制 UDP 来源时，使用绑定地址或主机防火墙。通过 `PUT /configs` 更新后，新连接使用新凭据。修改监听地址、端口或来源列表时使用 `PUT /configs?force=true`。

控制器的 `GET /configs` 返回当前认证用户名列表，不包含密码。没有有效用户名时返回 `null`。该接口的 `etag-support` 和 `global-ua` 反映当前配置，重载后随之更新。

面板可通过 `GET`、`PUT` 和 `DELETE /storage/{key}` 持久化 JSON。键按 URL 路径段编码，`PUT` 保留请求中的 JSON 原文，缺失键返回 `null`。存储总容量为 1 MiB，键最长 64 字节。空间不足时按最近写入时间从旧到新淘汰键。数据保存在配置目录中的 `oxidepath-storage.json`，重载和重启后继续可用。

## 全局拨号与测速

- `tcp-concurrent: true` 允许并发尝试代理节点的多个 TCP 地址，使用首个已建立的连接。
- `keep-alive-idle` 和 `keep-alive-interval` 的单位均为秒。在 Linux 上，零使用 15 秒默认值，负值保留系统的对应设置。`disable-keep-alive: true` 关闭 TCP 保活。
- Linux 上的 `inbound-tfo` 和 `inbound-mptcp` 分别为新建的代理、DNS 和端口转发 TCP 监听启用 TCP Fast Open 和 Multipath TCP，两项默认关闭。内核无法创建 MPTCP 套接字时使用普通 TCP。`PUT /configs?force=true` 应用配置后已有监听保留原套接字选项。
- `interface-name` 和 `routing-mark` 分别设置 Linux 出站的默认网卡和套接字标记。回环连接跳过这些选项。
- `unified-delay: true` 在支持连接复用的测速源站上测量第二次 HEAD 请求的耗时。第二次请求失败或超时未应答时沿用首次响应。
- `experimental.dialer-ip4p-convert: true` 在 TCP 拨号及解析 Shadowsocks、ShadowsocksR、SOCKS5、Hysteria 与 WireGuard 的 UDP 服务器地址时把 IP4P 地址（`2001::/32` 中按 `2001:0:0:0:0:端口:IPv4` 编码）转换为对应的 IPv4 地址和端口，作用于直连目标、DNS AAAA 结果和代理节点地址。`experimental.quic-go-disable-ecn` 默认为 `true`，此时所有 QUIC 出站、入站和 DNS 上游的报文都不带 ECN 标记，设为 `false` 后标记 ECT(0)。`quic-go-disable-gso: true` 关闭 QUIC 的 UDP 分段卸载。与 mihomo 设置 quic-go 环境变量的做法相同，这两项一旦在任一次加载的配置中为真，进程内后续配置无法再打开；启动前将 `QUIC_GO_DISABLE_ECN` 或 `QUIC_GO_DISABLE_GSO` 环境变量设为真也会关闭对应功能。`fingerprints` 可通过配置检查，mihomo 同样不使用其值。
- `tls.custom-certifactes`（沿用 mihomo 的拼写）列出额外信任的 PEM 或 DER 证书，与系统根证书及程序内嵌的 Mozilla 根证书共同用于校验代理节点、DoT/DoH 上游和规则集等 HTTPS 下载。无法解析的条目会被忽略。重新加载配置后信任库随之更新，删除的证书立即失效。系统根证书遵循 `SSL_CERT_FILE` 和 `SSL_CERT_DIR`；环境变量 `DISABLE_SYSTEM_CA=true` 或 `DISABLE_EMBED_CA=true` 分别去掉系统根证书或内嵌根证书，取值按 Go `strconv.ParseBool` 解析（`1`、`t`、`true` 等），无法解析时视为未设置。

请注意 `tls.custom-certifactes` 的拼写。写成 `tls.custom-certificates` 时，配置检查、启动和重载会提示该键被忽略，告警不包含证书内容。两个键同时出现时，只使用 `custom-certifactes` 中的证书。即使它为空，也不会加入另一项列出的证书。

`GET /configs` 返回上述选项。`tcp-concurrent` 和 `interface-name` 可通过 `PATCH /configs` 即时修改。其余选项通过重新加载配置生效。

TCP 拨号同时有 IPv4 和 IPv6 地址时，会同时尝试两个地址族。指定 `ip-version: ipv4-prefer` 或 `ipv6-prefer` 后，另一地址族即使先连通也会为偏好地址族保留约 300 毫秒的机会。偏好地址族已返回失败时，可立即采用已连通的地址。

旧配置中的 `global-client-fingerprint` 会提示该功能已经移除。客户端指纹应在具体代理节点上通过 `client-fingerprint` 指定。

### 命名直连

`type: direct` 创建可用于规则和代理组的直连节点，支持 TCP 和 UDP。Linux 上可为节点设置 `interface-name`、`routing-mark`、`tfo` 和 `mptcp`。网卡与路由标记对回环套接字跳过。`ip-version: ipv4` 或 `ipv6` 限制 TCP 拨号的地址族，`ipv4-prefer` 和 `ipv6-prefer` 调整尝试顺序。DNS 上游也可通过 `#节点名` 使用命名直连。

HTTP CONNECT 和 SOCKS5 节点支持相同的拨号选项。`ip-version` 作用于代理服务器地址。SOCKS5 UDP 中继使用节点配置的网卡和路由标记，通过 `dialer-proxy` 串联时，实际创建套接字的出站应用自己的选项。经 SOCKS5 入站转发的 UDP 会话在最后一次成功发送或收到回包后空闲 60 秒结束，随后的数据报重新建立出站会话；发往 SOCKS5 中继失败的数据报不刷新期限。

Shadowsocks 的 TCP、原生 UDP 和 UDP over TCP 同样采用节点级拨号选项。TCP Fast Open 和 MPTCP 作用于 TCP 套接字，包括 UDP over TCP 使用的连接。

Trojan 和 AnyTLS 在建立上游 TCP 连接时使用相同的节点级拨号选项，适用于 Trojan 的原生 TLS、WebSocket 和 gRPC，以及两种协议各自的 UDP 承载。

VMess 和 VLESS 的 TCP、WebSocket、gRPC，以及 VLESS 的 XHTTP HTTP/1.1 和 HTTP/2，同样会将节点选项用于上游 TCP 套接字。
XHTTP HTTP/3 将网卡和路由标记应用到 QUIC 的 UDP 套接字。

Snell 的 TCP 和 UDP 承载同样将节点选项用于上游 TCP 套接字。
Hysteria、Hysteria2、TUIC 和 WireGuard 将节点的 `interface-name` 和 `routing-mark` 应用到外层 UDP 套接字，不使用 `tfo` 和 `mptcp`。

`DIRECT`、`COMPATIBLE` 和每个命名直连节点各自检测回环。直连可以连到本进程的监听端口，但该连接再次进入同一个直连出站时会被拒绝：TCP 按入站来源的地址和端口匹配本出站正在使用的本地地址，UDP 按来源端口匹配本出站的本地端口，且来源须为本机或回环地址。被拒绝的连接不会重试。设置环境变量 `DISABLE_LOOPBACK_DETECTOR=true` 可关闭检测。代理节点的服务器可以是本进程的监听地址，TCP 与 UDP（含 Hysteria、Hysteria2、TUIC 等 QUIC 节点和端口跳跃范围）均照常连接，例如经另一个入站按不同规则转发；回环检测不覆盖代理出站，规则把这类连接再交回同一节点会形成环路，需要在规则中避免。

`type: dns` 可用于规则或代理组，将收到的 TCP 和 UDP DNS 请求交给内置解析器。选中此节点后，请求的目标端口可以自定义。当前源码与固定版对该出站和 TUN 劫持的单条 TCP DNS 查询设置 16 KiB 上限，超出时关闭该连接。应答和独立的 `dns.listen` TCP 查询允许使用完整的两字节长度范围。重载配置更换上游后，已建立的 TCP 连接和 UDP 会话从下一条查询起使用新的解析器。关闭 DNS 后，这些连接和新建连接都会收到 `SERVFAIL`。在 alpha.8 及以前的版本上，重载后请重新建立 DNS 出站连接，以免继续使用原上游和缓存。

`type: reject` 可为拒绝策略指定节点名称，接收 TCP 后立即关闭，并丢弃 UDP。

### 代理握手重试

`DIRECT`、`COMPATIBLE`、命名直连节点，以及 Shadowsocks、ShadowsocksR、Trojan、VMess、VLESS、Snell、AnyTLS、Mieru、Sudoku、TrustTunnel 和 SSH 节点的 TCP 拨号失败（例如端口拒绝连接，或带握手的协议在握手中被对端关闭）时，同样按 10 毫秒起、逐次翻倍、上限 1 秒的随机间隔重试，含首次最多 10 次，总时长不超过 5 秒。域名解析不到、地址族不可用或被回环检测拒绝时不重试。以 TCP 承载 UDP 的节点建立 UDP 会话时同样重试。HTTP CONNECT 与 SOCKS5 入站先回成功应答，重试用尽后才断开；HTTP 正向代理在此之后返回 `502`。

TCP 连接经规则选中 HTTP CONNECT 或 SOCKS5 出站时，如果上游在握手完成前断开或回复无法解析，Oxidepath 会在拨号超时范围内重试，含首次拨号最多尝试 10 次。HTTP 上游返回 `200` 以外的状态也会触发重试。与 mihomo v1.19.36 相同，GOST Relay 写完中继请求即视为拨号完成，回复在首次读取时处理，拒绝或断开只结束该连接，不会重拨。与 mihomo 相同，SOCKS5 上游的方法协商版本不是 5、选择了未配置的认证方法时会重试；CONNECT 回复的版本号和状态码不做检查，拒绝回复也视为握手完成，连接在随后转发时失败。上游选择无需认证时，即使节点配置了用户名和密码也直接继续。

HTTP CONNECT、SOCKS5 CONNECT 和 SOCKS5 UDP ASSOCIATE 的首次拨号和后续重试共用 5 秒，含重试间隔。GOST Relay 的中继回复没有单独的超时，可以随目标的首批数据一起到达。如果上游保持连接却一直不回复，该连接可能长期占用资源。UDP 关联仍受会话空闲时限约束。

SOCKS5 出站建立 UDP 关联时，如果方法协商中断、服务端拒绝请求、回复被截断或地址类型无效，客户端也会重试。关联建立后，首个数据报才会发给上游，后续发往其他目标的数据报可复用该关联。

握手成功后，即使对端收到应用数据后立刻断开，也不会自动重发这些数据。

### 出站拨号链

在 HTTP CONNECT 或 SOCKS5 节点上设置 `dialer-proxy`，让该节点通过指定出站或代理组建立连接。规则继续引用提供最终转发的节点。下面的配置通过 `Pick` 选择的 HTTP CONNECT 节点连接 SOCKS5 节点。

```yaml
proxies:
  - {name: First, type: http, server: 192.0.2.10, port: 8080}
  - {name: Last, type: socks5, server: 192.0.2.20, port: 1080, dialer-proxy: Pick}
proxy-groups:
  - {name: Pick, type: select, proxies: [First, DIRECT]}
rules:
  - MATCH,Last
```

规则直接选中的 SOCKS5 出站需要设置 `udp: true` 才能转发 UDP。使用 `dialer-proxy` 时，前一跳既要能连接 SOCKS5 服务器的 TCP 端口，也要能向该服务器返回的 UDP 中继地址收发数据。上例的 HTTP CONNECT 只能提供 TCP 通道。若要使用 UDP，可以把前一跳换成支持 UDP 的节点，例如 Shadowsocks。切换 `Pick` 后，新连接使用更新的选择。

```yaml
proxies:
  - name: First
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: "replace-with-your-password"
    udp: true
  - name: Last
    type: socks5
    server: 192.0.2.20
    port: 1080
    udp: true
    dialer-proxy: First
rules:
  - MATCH,Last
```

固定版会直接使用显式拨号代理的 UDP 能力。前一跳为 Shadowsocks 或 SOCKS5 时，即使该节点设置 `udp: false`，或包裹它的选择组设置 `disable-udp: true`，也可能转发这条链的 UDP。需要禁止此类转发时，可在前一跳服务器按 `NETWORK,UDP,REJECT` 拒绝 UDP。

Shadowsocks 节点也可配置 `dialer-proxy`。TCP 和 UDP over TCP 可与 `obfs`、`shadow-tls` 或 `v2ray-plugin` 一起使用。Shadowsocks 与 ShadowsocksR 的原生 UDP 可经支持报文转发的出站拨号，例如 SOCKS5、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria2 或 TUIC。上例的 `Last` 也可换成启用 UDP 的 Shadowsocks 节点，保留 `dialer-proxy: First`。此时前一跳需要能访问该节点的 UDP 服务端口，前述显式拨号与普通路由的 UDP 开关区别仍然适用。

Trojan 的 TLS、WebSocket 与 gRPC 流以及 AnyTLS 和 Snell 会话也可经拨号代理转发。Snell 的 UDP 需要 v3 或以上。VMess 与常规 VLESS 的 TCP、WebSocket 和 gRPC 也支持同样的拨号配置。VLESS Vision 可经 HTTP CONNECT 建立外层 TLS，并按 Vision 协议处理内层 TLS 和 UDP。VLESS XHTTP 的上传和分离下载沿用节点的拨号代理。使用 HTTP/3 的一侧要求前一跳支持 UDP，已对照 SOCKS5、启用 UDP over TCP v2 的 Shadowsocks、VLESS Vision、Trojan、AnyTLS、Hysteria2 和 TUIC。若另一侧使用 HTTP/1.1 或 HTTP/2，前一跳还需支持 TCP。

Hysteria2、TUIC、ShadowQUIC 和 TrustTunnel HTTP/3 可经 SOCKS5、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Hysteria2 或 TUIC 等支持 UDP 的节点建立 QUIC 会话。即使只用来转发 TCP，前一跳也必须能向目标端口发送 UDP。可将上例中的 `Last` 换成 Hysteria2、TUIC、ShadowQUIC 或启用 `quic: true` 的 TrustTunnel 节点，保留 `dialer-proxy: First`。端口跳跃的要求见 Hysteria v1 和 Hysteria2 的出站配置。Realm 与这些前置节点的组合未逐一对照。

订阅中节点值、订阅顶层值、`override.dialer-proxy` 按此顺序覆盖，最后一项可用空字符串清除拨号代理。

### 时间同步

`ntp` 向指定服务器查询时间，并把本机时钟的偏差应用到依赖时间的协议上，系统时钟不变。

```yaml
ntp:
  enable: true
  server: time.apple.com   # 默认值
  port: 123                # 默认值，须为整数
  interval: 30             # 同步间隔，单位为分钟，默认 30
  dialer-proxy: ""         # 留空时直连
```

启动后立即同步一次，之后按间隔重复。每次查询的回复等待 5 秒，失败后最多再试两次；三次均失败时保留原偏差，等下一个间隔再试。`enable` 为 `false` 或 `interval` 不大于 0 时不查询。每次重载配置都会重新开始同步；关闭或移除 `ntp` 后偏差立即清零。服务器名称通过 `hosts` 和 DNS 解析。服务启动和停止分别记录 `NTP service start, sync system time is false` 与 `NTP service stop`。每次同步成功后，按 mihomo 的措辞记录偏差：服务器时间较快时记为 `System clock is ahead of NTP time by 10m0.0012s`，较慢时记为 `behind`。三次均失败时记录 warning `Sync time failed: …`。

偏差作用于 VMess 与 Shadowsocks 2022 出站的时间戳、SSR 和 simple-obfs 的时间字段、REALITY 会话标识，以及 TLS、REALITY、JLS、ShadowQUIC 和 ResTLS 的证书有效期检查。Shadowsocks 2022 入站和 VMess `alterId` 认证按校正后的时间校验客户端；与 mihomo 相同，VMess AEAD 入站仍按系统时间校验。VMess AEAD 允许客户端时间相差 120 秒，Shadowsocks 2022 允许 30 秒。`alterId` 认证在入站启动后的前 10 秒接受前后 120 秒；之后每 10 秒更新一次窗口，过去方向只保留到上次更新，约 10 至 20 秒。

`dialer-proxy` 指定节点或代理组时，查询经该出站的 UDP 发送；名称不存在或指向 `REJECT` 时不发出查询，偏差保持为 0。`write-to-system: true` 在每次同步成功后把系统时间设为服务器报文的发送时间，偏差仍照常保存。写入需要修改系统时钟的权限（Linux 上为 `CAP_SYS_TIME`），失败时记录错误，此后直到重载都不再尝试写入。

## 流量复用

节点可通过 `smux.enabled: true` 使用默认的 `h2mux`，把多个 TCP 连接和 UDP 会话放在同一条出站连接上。对端需要支持 sing-mux 入站。`protocol` 可另外选择 `smux` v1 或 `yamux`。

```yaml
proxies:
  - name: Relay
    type: ss
    server: 192.0.2.20
    port: 1080
    cipher: aes-128-gcm
    password: example-password
    smux:
      enabled: true
      max-connections: 1
```

`padding: true` 启用复用连接的前段填充，`only-tcp: true` 让 UDP 沿用原节点设置。Shadowsocks、VMess、VLESS、Trojan、Sudoku、Hysteria2、TUIC v5 和 ShadowQUIC 命名入站支持 `mux-option.padding: true`，可要求客户端启用填充。这个选项接受布尔值和整数，非零整数表示开启。请勿给布尔值加引号。AnyTLS 和 TrustTunnel 也能接收带填充的复用流，但会忽略监听器的 `mux-option`，仍接受未填充的连接。

使用 `h2mux` 时，如果发起新流后整条复用连接连续 5 秒没有收到任何数据，之后的请求将改用新连接。TUN 监测到默认网卡切换时也会停止复用旧连接。旧连接上的流可继续收发，已发出的数据不会在新连接上重放。

`smux` 的开关接受布尔值或整数，`null` 使用默认值。`max-connections`、`min-streams` 和 `max-streams` 接受整数，也可写成整数文本，例如 `"0x10"` 表示 16。建议直接写十进制整数，带前导零的字符串会按八进制解析。选项名优先匹配原拼写，找不到时再忽略大小写。即使关闭复用，也会校验选项的类型。

Linux 上可通过出站的 `smux.brutal-opts` 和命名监听器的 `mux-option.brutal` 协商 TCP Brutal 带宽。两端都设为 `enabled: true`，并用 `up` 和 `down` 指定发送和接收速率。速率数字默认按 Mbps 解释，也可写成 `"120 KBps"`。每端的发送速率取本端 `up` 与对端 `down` 的较小值。

服务端需要能在底层 TCP 连接上启用 Linux 的 `tcp-brutal` 模块。未开启协商或模块不可用时，服务端会向客户端返回错误。若对端已同意协商，本地客户端即使无法启用该模块也会继续转发。实际带宽和拥塞窗口尚未在装有模块的主机上验证。

## 流量域名探测

设置 `sniffer.enable: true` 后，可从 TCP 流量提取 HTTP/1 请求的主机名、HTTP/2 的 `:authority` 或 TLS ClientHello 的 SNI。探测结果可供域名规则匹配。若启用 `override-destination`，连接也会拨向探测出的域名，目标端口沿用原值。配置 QUIC 后，也可从 UDP Initial 数据报提取 SNI，回包保留原目标地址。

```yaml
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, 8080]
      override-destination: false
    TLS:
      ports: [443]
    QUIC:
      ports: [443]
  skip-domain: ['+.example.invalid']
```

`force-domain` 可让指定域名即使已有目标域名也参加探测。`skip-src-address` 和 `skip-dst-address` 可排除匹配的地址。与 mihomo 相同，同一目标 IP 和端口的 TCP 探测连续失败超过 5 次后暂停探测，计数在最近一次失败后保留 10 分钟（最多记录 128 个目标），成功探测会清零；命中 `force-domain` 的连接不受影响。客户端 1 秒内未发数据也算一次失败。客户端未发数据就关闭或重置连接时不计入失败，也不清零计数。`PATCH /configs` 的 `sniffing` 可切换运行中的探测，连接 API 通过 `sniffHost` 回显探测结果。

采用 TUN 或其他以 IP 为目标的入站时，`parse-pure-ip` 和 `force-dns-mapping` 默认均开启。TCP 先还原 DNS 映射，redir-host 可由 `force-dns-mapping` 决定是否探测。已分配的 fake-IP 还原为域名后，需要命中 `force-domain` 才会继续探测，`skip-dst-address` 不匹配已还原的虚拟地址。fake-IP 记录缺失时，仍可从 TCP 请求中恢复域名。

QUIC 按 UDP 原始目标 IP 应用 `parse-pure-ip` 和地址过滤，随后才恢复 DNS 映射。关闭 `parse-pure-ip` 后，从映射还原的域名不会触发探测。缺失映射的 fake-IP 数据报直接丢弃。

## 配置命名监听器

```yaml
listeners:
  - name: local-mixed
    type: mixed
    listen: 127.0.0.1
    port: '7891,7892'
    udp: false
rules:
  - IN-NAME,local-mixed,DIRECT
  - MATCH,REJECT
```

支持 `http`、`socks` 和 `mixed`。`listen` 默认是 `0.0.0.0`，本机使用时可指定回环地址。可用 `proxy` 为监听器选定出站，或用 `IN-NAME` 在规则中匹配名称。`socks` 和 `mixed` 默认启用 UDP。

对比多个 SOCKS5 或混合端口的 UDP 出站时，请为每条线路保留独立的客户端源端口。只切换入站端口、复用原来的 UDP 套接字，可能继续走第一条线路，即使回包从第二个端口发出。可用 `GET /connections` 核对实际出站和入站端口。

在规则模式下，监听器的 `rule` 可指向顶层 `sub-rules` 中的规则表。名称缺失或未定义时使用顶层 `rules`。选中的规则表为空或没有匹配规则时走 `DIRECT`。

省略 `users` 时，命名监听器继承全局 TCP 凭据、来源限制和免认证网段。设置 `users` 后使用该监听器自己的 TCP 接入设置，条目包含 `username` 和 `password`，空列表允许匿名访问。通过 `PUT /configs` 即可重载命名监听器。

重载时，同名监听器变更端口会先关闭原监听。新名称尝试绑定后，才会释放已删除名称的端口。强制重载和 `SIGHUP` 在这之后更新默认端口。因此，在同一次重载中改名并复用原端口，或让命名监听器接管原来的默认端口，可能需要再提交一次配置。多个监听器使用同一端口时按配置顺序绑定，只有先占到端口的生效，其余记录错误；mihomo 的处理顺序不固定。已建立的 HTTP 隧道可继续使用。

端口被占用时，其他监听器仍可启动，控制器也可能返回 HTTP 204。请检查日志和实际转发。多端口 HTTP 监听器遇到冲突会停止尝试后续端口，已绑定的端口仍能转发。命名混合监听器的 UDP 绑定失败时，TCP 仍可用。遇到这两种情况，请先删除该监听器并重载，解除冲突后再加回。

`http`、`socks` 和 `mixed` 监听器可同时配置 `certificate` 和 `private-key`，使 TCP 客户端通过 TLS 接入。`client-auth-type` 和 `client-auth-cert` 的用法与下文的 VLESS 监听器相同。SOCKS5 的 UDP ASSOCIATE 通过 TLS 控制连接协商，UDP 数据报仍按标准 SOCKS5 格式直接发送到监听端口。

### 顶层 Shadowsocks、VMess 和 TUIC 入站

兼容 mihomo 的旧式写法，`ss-config` 和 `vmess-config` 分别以 URL 启动 Shadowsocks 和 VMess 入站，`tuic-server` 启动 TUIC 入站：

```yaml
ss-config: ss://aes-128-gcm:password@127.0.0.1:8388
vmess-config: vmess://alice:b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:10086
tuic-server:
  enable: true
  listen: 127.0.0.1:8443
  users:
    00000000-0000-0000-0000-000000000001: password
  certificate: ./server.crt
  private-key: ./server.key
```

`ss-config` 的用户名部分是加密方式，密码部分是密钥，监听同时提供 TCP 和 UDP。`vmess-config` 的用户名作为入站用户名，密码部分是 UUID，用户的 `alterId` 为 1。URL 的协议名不作区分，主机留空时监听所有地址；以逗号分隔的多个 `IP:端口` 分别监听，各项的 IP 可以不同，例如 `127.0.0.1:8388,[::1]:8389`，`tuic-server.listen` 同理。主机须写成 IP 或 `localhost`（按 `127.0.0.1` 监听），其他主机名会使该入站启动失败。与 mihomo 相同，列表中某个地址监听失败时，该入站视为未启动，控制器回显为空，但已成功监听的前序地址会沿用原设置继续转发，之后的重载和 `PATCH /configs` 都不会关闭它们，直到进程退出；换回这些地址时会因端口被占用而启动失败。`tuic-server` 支持 `token`、`users`、`congestion-controller`、`max-idle-time`（默认 15000 毫秒）、`authentication-timeout`（默认 1000 毫秒）、`alpn`（默认 `h3`）、`max-udp-relay-packet-size`（默认 1500）和 `cwnd`。

三者的入站名称分别是 `DEFAULT-SHADOWSOCKS`、`DEFAULT-VMESS` 和 `DEFAULT-TUIC`，可用于 `IN-NAME` 规则。它们与默认端口一样，普通 `PUT /configs` 不会改动，需要强制重载、`SIGHUP` 或 `PATCH /configs` 才会更新；设置未变化的入站保持运行。`PATCH /configs` 的 `tuic-server` 中未给出的字段沿用上次的值，`enable` 省略时视为 `false`。`GET /configs` 以 mihomo 的格式返回运行中的入站，未运行时 `ss-config` 和 `vmess-config` 为空字符串。URL 或证书无效、端口被占用时，配置检查仍会通过，入站不启动并在日志中报告原因。

`clash-for-android` 只做配置检查。`external-controller-pipe` 仅在 Windows 生效，详见[其他平台的系统接入](#其他平台的系统接入)。

## Linux 透明代理

开发版可接收防火墙重定向的流量。`redir-port` 接收 REDIRECT 转发的 TCP，也会尝试在同一端口接收 TPROXY 转发的 UDP。后者在连接列表中显示为 `DEFAULT-TPROXY`。`tproxy-port` 接收 TPROXY 转发的 TCP 和 UDP。

```yaml
redir-port: 7892
tproxy-port: 7893
rules:
  - MATCH,DIRECT
```

命名监听器可使用 `type: redir` 或 `type: tproxy`，并可设置 `proxy`、`rule` 和 `IN-NAME`。透明流量的目标地址由内核提供，也支持 fake-IP 域名还原。创建 TPROXY 监听套接字需要相应的网络权限，例如 `CAP_NET_ADMIN`。只配置监听端口不会创建防火墙或策略路由；可以按网络拓扑自行配置 REDIRECT 或 TPROXY、标记和路由，并排除代理自身的出站流量以免形成环路，也可以使用下文的 `iptables`。

Linux TPROXY 的 IPv4 和 IPv6 UDP 会话使用首个数据报的 DSCP 选路。`DSCP,46,DIRECT` 匹配值 `46`，`DSCP,12/40-50,DIRECT` 支持斜杠和范围，`*` 匹配任意值。控制器在连接元数据中显示 `dscp`。TPROXY UDP 之外的流量当前使用默认值 `0`。

REDIRECT TCP 与 TPROXY TCP/UDP 均支持 IPv4 和 IPv6。接收 IPv6 时，默认端口可配置 `allow-lan: true` 和 `bind-address: "*"`，命名监听器可将 `listen` 设为对应的 IPv6 地址。防火墙也需要匹配 IPv6 流量，TPROXY 另外需要 IPv6 策略路由。

当前差分覆盖 Linux IPv4 和 IPv6，长期运行边界尚待验证。同一 UDP 客户端在一个会话中先后访问真实地址及映射到该地址的 fake IP 时，回包源地址可能无法还原；固定版 mihomo 在相同用例中也有此行为。

### 自动 iptables 规则

`iptables.enable: true` 时，Oxidepath 与 mihomo 一样调用 `iptables`、`ip` 和 `sysctl`，为 `tproxy-port` 安装 IPv4 TPROXY 规则和策略路由。进程需要 `CAP_NET_ADMIN`，并能在 `PATH` 中找到这些命令。

```yaml
tproxy-port: 7893
dns:
  enable: true
  listen: 127.0.0.1:1053
iptables:
  enable: true
  inbound-interface: lo     # 默认值
  bypass: [10.9.0.0/16]     # 额外不代理的 IPv4 网段
  dns-redirect: true        # 默认值，需要 dns.listen 为 IP:端口
```

规则包括 mangle 表的 `oxidepath_prerouting`、`oxidepath_output` 和 `oxidepath_divert` 链，以及标记 `0x2d0` 对应的路由表 `0x2d0`。本地、保留和私有地址及 `bypass` 中的网段不会被代理。无效网段会被跳过；`ip`/`iptables` 不接受的写法（例如 IPv6 网段）只记录警告。`inbound-interface` 不是 `lo` 时还会开启 `net.ipv4.ip_forward`，并添加 FORWARD 和 MASQUERADE 规则。`dns-redirect` 会把 53 端口的查询重定向到 `dns.listen` 的端口。未设置 `routing-mark` 时，代理自身的出站连接使用标记 `2158`，控制器的 `routing-mark` 也显示该值。

每次加载配置都会先删除本进程上次安装的规则，再按新配置重新安装；移除 `iptables` 后规则随即清理，正常退出时同样清理。进程被强制终止后规则会遗留，下次启动不会删除旧规则，而是在原链上追加。启动或重载时遇到以下情况，进程会记录原因并以状态 2 退出：同时启用 TUN、`tproxy-port` 为 0、`dns-redirect` 开启但 DNS 未启用或 `dns.listen` 不是 `IP:端口`、找不到 `iptables` 命令。配置检查 `-t` 不会改动规则。`log-level: debug` 时，每条执行的命令都会以 `[IPTABLES]` 开头写入日志；命令失败时记录 warning，内容为退出状态和命令输出，安装完成后记录 `[IPTABLES] Setting iptables completed`。

## Linux TUN

Linux TUN 转发经接口收到的 IPv4 和 IPv6 TCP、UDP。进程需要可访问 `/dev/net/tun`，并在对应网络命名空间中拥有 `CAP_NET_ADMIN`。自动路由和出口接口探测通过 Netlink 读取和修改路由，启用 TUN 时两项都默认开启。

```yaml
tun:
  enable: true
  device: oxidepath0
  stack: gvisor
  auto-route: true
  auto-detect-interface: true
rules:
  - MATCH,DIRECT
```

未写 `device` 时，Linux、Android 和 Windows 默认使用 `Meta`，macOS 选择空闲的 `utunN`。自行创建设备且未填写名称时，`GET /configs` 回显实际设备名。Linux 和 Android 自行创建设备时可能接管同名的空闲 TUN。Windows 遇到其他程序占用同名网卡会停止本次创建，请设置独立的设备名。启动成功后记录 `[TUN] Tun adapter listening at: <设备>(<IPv4>,<IPv6>), mtu: …` 一行，开启 `auto-route` 或 `auto-detect-interface` 时还会记录探测到的默认出口；命名 TUN 监听器记为 `Tun[<名称>] proxy listening at: …`。

`dns-mode` 的值无法识别时，`-t` 检查仍会通过。启动 TUN 时会记录警告并忽略该值，命名 TUN 监听器也会继续创建设备。

自动路由默认使用路由表 `2022` 和从 `9000` 开始的规则优先级，可用 `iproute2-table-index` 和 `iproute2-rule-index` 改用其他编号。`route-address` 指定送入 TUN 的网段，`route-exclude-address` 从中扣除网段。某个地址族未指定包含网段时，使用该地址族的默认路由。`strict-route: true` 会在没有 TUN IPv6 地址时阻止 IPv6 经普通路由外发。

`include-interface` 和 `exclude-interface` 按入站接口筛选自动路由，本机发起的流量对应 `lo`。两项同时配置时采用 `include-interface`。`include-uid`、`exclude-uid` 接受 UID 列表，`include-uid-range`、`exclude-uid-range` 接受形如 `"1000:1999"` 的闭区间。UID 排除先于接口匹配，排除的流量交回系统选路。Linux 需要在代理所在用户命名空间中识别这些 UID。

Linux 的顶层 TUN 和命名 TUN 都可以按端口排除自动路由。下面的配置让源端口为 25001、29000 至 29999，或目标端口为 443、8080 至 8082 的流量跳过 TUN 策略路由。范围包含两端，建议使用不带前导零的十进制端口号。内核要求端口在 1 至 65534 之间。

```yaml
tun:
  enable: true
  auto-route: true
  exclude-src-port: [25001]
  exclude-src-port-range: ["29000:29999"]
  exclude-dst-port: [443]
  exclude-dst-port-range: ["8080:8082"]
```

源端口、目标端口和 UID 排除在同一优先级生效，任意一项匹配就跳过后续的接口筛选。端口排除只影响策略路由。`auto-redirect` 的防火墙规则仍可能接管连接，启用规则集标记路由时也不会安装端口排除规则。旧内核需要支持端口范围选择器。

经 TUN 的 IPv4 和 IPv6 ping 默认从本机真实出口发往目标，收到匹配应答后才返回给请求方。TUN 自身网段与 fake-IP 地址池使用本地应答，无需先查询 DNS。设置 `disable-icmp-forwarding: true` 后，所有匹配的 Echo 请求都在本地应答，不能据此判断远端可达性。转发依赖系统的 ping 套接字或原始 ICMP 套接字权限。`icmp-timeout` 以秒为单位，默认 10 秒。这里处理的是未分片的 Echo 请求，不转发任意 ICMP 控制报文。

在顶层或命名 TUN 中指定 `loopback-address: ["192.0.2.2", "2001:db8::2"]`，可以用这些地址访问发起连接的主机上的 TCP 服务。监听端应绑定实际接口地址或通配地址。局域网设备经路由器访问时，服务应开在该设备上，服务看到的对端地址为匹配的回环地址。UDP 保持正常转发。nftables 自动重定向会把这些 TCP 连接留给 TUN，iptables 自动重定向仍会把连接转给本机代理。

**仅增删顶层端口或回环地址列表时，重载后仍沿用原列表。** 这与固定版 mihomo 一致。请先停用 TUN，再加载包含新列表的完整配置并启用，或在重建设备时应用。可通过 `GET /configs`、`ip -4 rule` 和 `ip -6 rule` 核对生效结果。

控制器可以在 TUN 关闭时保存 UID 范围。启用前请确认范围有效，空字符串或倒序区间会阻止启动。分步修改后可用 `GET /configs` 核对当前内容。

在 Linux 上可配合 `auto-route: true` 启用 `auto-redirect: true`，优先使用 `nft`，需要加载 nftables 的 NAT 和连接跟踪支持。`nft` 不可用或设置了环境变量 `DISABLE_NFTABLES=1` 时改用 `iptables` 和 `ip6tables`，旧版 OpenWrt 与 Android 走这一路径。它将选中的本机及转发 TCP 连接送入透明监听器，并将来自本地网段的转发 DNS 查询交给 TUN。本机发出的 TCP DNS 查询经监听器到达时，同样按 `dns-hijack` 处理。其他 UDP 数据报沿用自动路由。`route-address-set` 和 `route-exclude-address-set` 可引用 IP CIDR 规则集，启用基于标记的路由，这两项只在使用 nftables 时有效，改用 iptables 时会记录警告并忽略，全部流量仍进入 TUN；规则集更新后 nftables 集合随之更新。可通过 `auto-redirect-input-mark`、`auto-redirect-output-mark` 和 `auto-redirect-iproute2-fallback-rule-index` 覆盖标记及回退规则优先级。重载关闭功能或正常退出时会清理 Oxidepath 创建的规则、nftables 表和 iptables 链。

同时配置 `route-address` 和 `route-address-set` 时，固定版和 Oxidepath 都只接管二者共同匹配的地址。静态排除和规则集排除任意一项命中，流量就会绕过 TUN。需要合并多个来源时，可把固定网段写成内联 `ipcidr` 规则集，与其他规则集一同列在 `route-address-set` 下，并省略 `route-address`。

在使用 fw4 防火墙的 OpenWrt（22.03 及以后）上，程序会写入 `/etc/nftables.d/0-oxidepath-<设备>-auto-redirect.nft` 并执行 `fw4 reload`，放行经 TUN 网卡转发的流量，退出时删除该文件并再次重载。若上次被强制结束，重新启用自动重定向时，即使设备已改名，也会清理旧设备的规则文件。仍被使用或经过手工修改的文件会保留。

使用 fw3 的 OpenWrt 21.02.7 还需要装有 `iptables-mod-extra`，其中的 `addrtype` 匹配模块用于排除发往路由器自身的连接。如果 `iptables -m addrtype --help` 提示无法加载该模块，请先执行 `opkg update && opkg install iptables-mod-extra`，再启用 `auto-redirect`。

启用自动路由时，Linux 的 `dns-mode` 默认为 `hijack`，把转发来的 DNS 查询改投 TUN。设为 `native` 或 `disabled` 时不安装这些改投规则。除 `disabled` 外，当内置解析器启用且存在 `resolvectl` 时，还会把 systemd-resolved 的默认解析指向 TUN，退出时还原。`disabled` 不会关闭已进入 TUN 的报文所匹配的 `dns-hijack`。

顶层 `tun` 与 mihomo 一致，不读取 `inet4-address`：TUN 的 IPv4 地址取 `dns.fake-ip-range` 首个地址的 `/30`，IPv6 地址使用 `inet6-address`（默认 `fdfe:dcba:9876::1/126`）。关闭顶层 `ipv6` 或系统没有配置全局单播 IPv6 地址时，不分配 TUN IPv6 地址，也不启用 IPv6 fake-IP。检测时计入唯一本地地址（ULA）和已停用网卡保留的地址，排除 IPv4 映射地址、回环和链路本地地址。读取接口列表失败时仍允许 IPv6。环境变量 `SKIP_SYSTEM_IPV6_CHECK=1` 可跳过系统探测。需要自定义 IPv4 地址时使用命名 TUN 监听器。`gso`、`include-package`、`congestion-controller`、`recvmsgx` 等选项按 mihomo 的类型校验并在 `GET /configs` 中回显，在 Linux 上不改变转发。四种栈的 `udp-timeout` 均不直接设置出站 UDP 会话的空闲超时。

出口探测从主路由表选取接口，并在路由变化后更新新建连接的出口。重载、关闭 TUN 和正常退出会清理本进程安装的路由和策略规则。进程被强制终止时规则会遗留，下次以 `auto-route` 启动会先清除规则优先级区间（默认 `9000` 至 `9010`）内 IPv4 和 IPv6 的全部规则，`auto-redirect` 遗留的 nftables 表也会一并删除，再重新安装。与 mihomo 相同，这一区间内由其他程序添加的规则也会被删除，请避免占用。

运行中若有其他程序删掉部分或全部策略规则、清空 nftables 规则集，或者 TUN 网卡被关闭后重新启用，程序会在变动停止后约一秒内补回接管所需的路由、规则和重定向表，并记录 `[TUN] routing was removed by another program, restoring it` 之类的警告。使用 iptables 时每 10 秒检查一次。例如 `systemd-networkd` 重启时默认会删除外来的策略规则，`nftables` 服务重启时通常会清空整个规则集。补回之前的这段时间内，新连接可能直接外发。同一优先级下可以有多条规则。程序逐条核对选择条件和动作，发现其他程序的规则或无法识别的条件时，暂停补回策略规则和路由。冲突消失后再检查。这个保护只适用于运行期间，启动时仍会清理整个保留区间。

Linux 手动模式下，若 TUN 配有 IPv6 地址，内核仍会为显式绑定该接口的 IPv6 流量查专用路由表。默认表号为 `2022`，可用 `iproute2-table-index` 修改。表内默认覆盖 `::/0`，可用 `route-address` 与 `route-exclude-address` 限定网段。未显式绑定接口的流量仍按原有规则选路。此规则不占用 `iproute2-rule-index` 指定的自动路由区间。使用宿主提供的文件描述符时，由宿主负责选路。

手动部署时可关闭 `auto-route` 和 `auto-detect-interface`，再用 `ip link show dev oxidepath0` 确认接口已创建，并把所需的目的网段路由到该接口。使用默认 IPv4 fake-IP 地址池时，可添加 `ip route add 198.18.0.0/16 dev oxidepath0`。使用 IPv6 fake-IP 时，把 `dns.fake-ip-range6` 对应网段也路由到该接口。若捕获范围包含真实目标地址，请用策略路由排除 Oxidepath 的出站连接。

`dns-hijack` 将经 TUN 到达匹配目的地址和端口的 TCP、UDP DNS 查询交给同一个解析器。可填写明确的 `IP:端口` 或 `[IPv6]:端口`，也可用 `any:53` 匹配任意地址的 53 端口。省略该列表时默认匹配任意地址的 53 端口。列表为空时仍会处理送往各 TUN 接口地址的下一个 IP 的 53 端口查询，例如默认 IPv4 下的 `198.18.0.2:53`。仅通过 TUN 提供 DNS 时，启用 `dns.enable` 即可省略 `dns.listen`。解析器关闭时，不会将系统 DNS 指向 TUN，但被截获的请求仍会收到 `SERVFAIL`。在 Windows 上启用 `strict-route` 且 `dns-mode` 为 `hijack` 时，仍会阻止其他程序从 TUN 以外发送 53 端口查询。此时请启用内置解析器并确保 TUN 网段留有 DNS 地址。

`gvisor`、`system`、`mixed` 和 `mips` 都使用同一套 Rust 用户态网络栈。`system` 模式按固定版行为丢弃空 UDP 数据报。当前源码支持重组送入 TUN 的 IPv4 和 IPv6 UDP 分片，适用于超过网卡 MTU 的 DNS 等报文。alpha.14 未包含此功能。差分覆盖 IPv4 和 IPv6 TCP、UDP、fake-IP 还原、DNS 劫持、自动路由、接口、端口和 UID 筛选、出口切换和配置重载。网卡意外消失后，程序每秒尝试重建一次，关闭 TUN 或停止程序会取消重试。恢复期间系统流量可能绕过代理。

`PATCH /configs` 的 `tun` 字段可在运行中启用、关闭或改写顶层 TUN。未给出的字段沿用当前值，`enable` 省略时视为 `false`，因此 `{"tun": {}}` 会关闭 TUN。更换 `device`、`stack` 或 `mtu` 时先移除旧接口再创建新接口；`stack` 无效时返回 400，运行中的 TUN 保持不变。只修改 `mode` 等其他字段不会重建 TUN。配置文件未写 `tun` 时也可以这样启用，`GET /configs` 随即回显新的设置。

也可在 `listeners` 中声明 `type: tun` 的命名 TUN 监听器，独立配置 `device`、`inet4-address`、`inet6-address`、`dns-hijack`、`proxy`、`rule` 和 `IN-NAME`。命名 TUN 监听器默认关闭 `auto-route` 与 `auto-detect-interface`，不写入顶层 `GET /configs` 的 `tun` 字段，支持普通 `PUT /configs` 热重载增删和更新。

## 其他平台的系统接入

下列功能在 `main` 上开发，已发布的 alpha.13 只提供 Linux 版本。先用 `oxidepath -t -f config.yaml` 检查配置。检查通过后仍需确认进程有权操作网卡和路由，并在日志中核实 TUN 已启动。

| 平台 | 使用方式与限制 |
| --- | --- |
| Windows | 以管理员权限运行。程序内置与架构对应的 Wintun 库。开启 `auto-route` 后按网段安装路由，`strict-route` 还通过 Windows 筛选平台限制其他程序绕过 TUN，会影响绑定其他网卡的应用。物理出口启用转发或 `WeakHostSend` 时，代理自身的流量可能绕回 TUN。程序会记录警告，保留其他网卡原有的设置。 |
| macOS | 创建网卡和调整路由需要相应权限。省略 `device` 时自动选择空闲的 `utunN`，指定时请使用如 `utun8` 的名称。默认 `dns-mode: disabled`，需要设置系统 DNS 时显式启用 `native` 或 `hijack`。 |
| Android | 提供命令行程序。自行创建设备和安装路由需要系统权限。`include-android-user`、`include-package` 和 `exclude-package` 按用户和应用 UID 筛选，按包名筛选需要读取 `/data/system/packages.xml`。自动重定向使用 iptables。 |
| FreeBSD | 可使用常规代理端口，不提供 TUN。进程查找只在 64 位系统上启用。指定出口网卡时使用该网卡上与目标地址族相同的本地地址。 |
| OpenWrt | 选择与 CPU 架构匹配的 Linux musl 包。确认内核支持 TUN，自动重定向所需的防火墙组件见 [Linux TUN](#linux-tun)。 |

Android 上的 `PROCESS-NAME` 优先使用共享 UID 名或应用包名，`PROCESS-PATH` 取进程启动名，可能带有 `:worker` 等后缀。多个应用共用一个 UID 时，仅靠 UID 无法区分它们。系统禁止读取进程命令行时，程序仍可用已查到的 UID 和包名匹配，路径留空。

Linux、Android 和 macOS 的宿主程序可通过 `tun.file-descriptor` 传入当前进程已有的 TUN 描述符。填 `0` 表示自行创建设备。宿主负责路由，并在运行和重载期间保持原描述符有效。oxidepath 校验并使用描述符副本，关闭设备时只关闭副本。两个描述符共享文件状态，启用 TUN 后原描述符也会进入非阻塞模式。宿主不要同时读取这个设备或把它改回阻塞模式。

Linux 要求描述符指向以 `IFF_TUN | IFF_NO_PI` 打开的三层设备，不能启用 `IFF_VNET_HDR`。进程启动时必须继承描述符，不能直接使用另一进程的编号。即使开启 `auto-route`，宿主也要配置网卡地址、MTU 和路由。程序保留宿主的设置，启动日志记录实际网卡名和描述符，`GET /configs` 保留配置的 `device`。如果只需要宿主的转发策略，请关闭 `auto-redirect`。

Android 宿主使用 VpnService 接管流量时，建议关闭 `auto-route`、`auto-detect-interface` 和 `auto-redirect`，由宿主排除代理自身的出站连接，避免流量绕回 TUN。

Windows 可用以下配置提供本机控制器，管道名用 YAML 单引号保留反斜杠。

```yaml
external-controller-pipe: '\\.\pipe\oxidepath'
```

该管道允许本机 Users 组和 SYSTEM 访问，不校验控制器的 `secret`。多人共用的电脑如需限制控制权限，请关闭管道，使用设置了 `secret` 的回环 TCP 控制器。

## 配置端口转发

端口转发把本机端口收到的 TCP 连接或 UDP 数据报转发到固定目标，适合让不支持代理的程序经规则或指定节点访问某个服务。顶层 `tunnels` 支持两种写法：

```yaml
tunnels:
  # 网络,监听地址,目标[,出站]
  - tcp/udp,127.0.0.1:6553,8.8.8.8:53,Proxy
  - network: [tcp]
    address: 127.0.0.1:7022
    target: example.com:22
rules:
  - IN-PORT,7022,DIRECT
  - MATCH,REJECT
```

字符串写法的网络只能是 `tcp`、`udp` 或 `tcp/udp`，监听地址和目标都需带端口，第四项可选。写了出站时直接使用该出站或代理组，不经过规则；未写时按当前模式和规则选路，可用 `IN-PORT` 匹配监听端口。出站名称必须存在，否则配置无效。目标可以是 IP 或域名，域名使用配置的 hosts 和 DNS。

命名监听器也可使用 `type: tunnel`，此时必须写 `network` 和 `target`，并可配合 `proxy`、`rule` 和 `IN-NAME`：

```yaml
listeners:
  - name: ssh-forward
    type: tunnel
    listen: 127.0.0.1
    port: 7022
    network: [tcp]
    target: example.com:22
```

转发不检查局域网来源限制和入站认证，监听地址请按需写成回环地址。监听主机留空时监听所有地址，`localhost` 按 `127.0.0.1` 处理，其他主机名会使该转发无法监听。UDP 按客户端地址建立会话，回包从监听端口发回，空数据报也会转发。每个转发单独建立会话，同一客户端地址先后发往多个转发时，各自的出站互不影响。与 mihomo 相同，SOCKS5 与混合端口的 UDP 之间共用会话：同一客户端地址先后发往多个入站时，后到的数据报沿用首个会话的出站与连接记录，回包从最近一次收包的入站发出。UDP 会话只按首个数据报匹配规则，之后同一会话发往其他目标的数据报不再匹配，即使目标本应命中 `REJECT` 也会送出（mihomo #3395）。通过 `PUT /configs` 重载时，未变化的转发保持运行，删除或修改的转发关闭监听端口，已建立的 TCP 连接不受影响。某个转发无法监听或目标无效时只记录错误，不影响其他入站。

## 配置 VLESS 入站

```yaml
listeners:
  - name: vless-server
    type: vless
    listen: 127.0.0.1
    port: 10817
    users:
      - username: example
        uuid: 20c69ac0-c42a-405d-b78e-4733c4341950
    certificate: server.pem
    private-key: server-key.pem
rules:
  - IN-NAME,vless-server,DIRECT
  - MATCH,REJECT
```

`certificate` 和 `private-key` 支持配置目录内的路径或内联 PEM。两项都是文件时，文件更新后，新的证书和私钥能配对加载时用于后续握手；内容无效或二者不匹配时继续使用上一对，所有带证书的命名监听器均如此。与 mihomo 相同，证书和私钥在监听器启动时才读取：文件不存在或内容无法解析时 `-t` 仍通过，但该监听器不启动。HTTP、SOCKS、混合和 VMess 监听器只填其中一项时按明文监听，AnyTLS、Trojan 和 VLESS 监听器则不启动。Hysteria2、TUIC 和 TrustTunnel 监听器必须写出这两个字段；Hysteria2 和 TUIC 两项都留空时使用随机生成的 RSA 自签证书，TrustTunnel 不启动。需要在回环测试中使用明文 TCP 时，去掉两项证书配置并设置 `allow-insecure: true`。部署时为每个用户配置自己的 UUID。

要启用双向 TLS，可设置 `client-auth-type: require-and-verify`，并用 `client-auth-cert` 指定签发客户端证书的 CA。该字段支持配置目录内的路径或内联 PEM。只设置 `client-auth-cert` 时，监听器也会要求并验证客户端证书。`verify-if-given` 允许客户端省略证书，提交证书时会验证信任链。`request` 则请求客户端证书，`require-any` 要求客户端提交证书，这两种模式均跳过信任链校验。VLESS 连接仍使用配置中的 UUID 认证用户。

配置证书后，可用 `ech-key` 接受加密 ClientHello（ECH）。该字段填 `oxidepath generate ech-keypair <公开名称>` 输出的 `ECH KEYS` PEM，或配置目录内保存该 PEM 的文件，客户端在 `ech-opts.config` 填对应的配置列表。服务端依次尝试每个密钥解密，成功后按内层 ClientHello 的 SNI 和 ALPN 握手，并在 ServerHello 中确认接受，包括 HelloRetryRequest 之后的第二次握手。解密失败时按外层 ClientHello 继续握手，不下发重试配置，因此客户端会拒绝按公开名称完成的握手。未配置 ECH 的客户端照常连接。Trojan、VLESS、VMess、AnyTLS、TrustTunnel、Hysteria2、TUIC 以及 HTTP、SOCKS 和混合监听器均可配置此字段。与 mihomo 相同，`ech-key` 内容或文件无效时能通过 `-t` 检查，但监听器不会启动；未配置证书时忽略该字段。`ech-key` 为文件时，文件更新后的新密钥用于后续握手，内容无效时保留上一组密钥。

在监听器中设置 `ws-path: /vless` 后，客户端可通过对应路径使用 WebSocket 或 HTTP Upgrade。配置证书后使用 WSS。监听器可以接收 `Sec-WebSocket-Protocol` 请求头中的 early data。与 mihomo v1.19.36 相同，VLESS、VMess 和 Trojan 监听器对缺少 `Upgrade: websocket` 的请求返回 `400 Bad Request`，`Upgrade` 头不区分大小写；路径不匹配时返回 `404 page not found`。

设置 `grpc-service-name: GunService` 可监听 VLESS gRPC。服务名对应 `/GunService/Tun`，也可填写以 `/` 开头的完整路径。gRPC 和 WebSocket 可共用一个监听端口。监听器配置证书时，gRPC 通过 TLS 协商 HTTP/2。明文测试需设置 `allow-insecure: true`。

VLESS 监听器可以接收固定目标 UDP、单会话 XUDP 和 packetaddr 数据报。客户端需在 VLESS 节点上启用 `udp: true`。原生 Mux 可在同一条 VLESS 或 VMess 连接中转发多条 TCP 和 UDP 子流，并支持 XUDP。

VLESS 监听器可配置 `xhttp-config`，用 `mode: stream-one`、`path: /vless/` 和 `host` 接收 XHTTP 单流。客户端在 `xhttp-opts` 中填写对应的模式、路径和 Host。监听器支持明文和 TLS 下的 HTTP/1.1 与 HTTP/2，明文配置需启用 `allow-insecure`。

`stream-up` 与 `packet-up` 使用独立的上传和下载请求，`auto` 同时接受三种模式。可在 `xhttp-config` 配置会话 ID、序号、填充与分包数据的承载位置。分包上传用 `sc-max-each-post-bytes` 限制单请求数据量，用 `sc-max-buffered-posts` 设置重排队列上限。分离模式默认发送 `text/event-stream` 响应头，`no-sse-header: true` 可省略它。XHTTP 可以与 WebSocket、HTTP Upgrade 和 gRPC 共用监听端口。请求路径匹配 XHTTP 前缀时先由 XHTTP 处理，其余路径交给对应的 WebSocket 或 gRPC 处理器。

TCP/TLS 监听器可为用户设置 `flow: xtls-rprx-vision`。该用户也可发起普通 VLESS 请求。Vision 可处理普通 TCP 和内层 TLS，支持内层 TLS 1.3 双向记录直传。Vision 的 UDP 使用 XUDP。

VLESS 监听器可用 `reality-config` 接收 Reality。填入 `private-key`、`short-id` 列表、`server-names` 与 TLS 1.3 覆盖站点的 `dest`（主机和端口），客户端配置对应的公钥和 Short ID。认证通过的连接支持 TCP、Vision、gRPC 与 XHTTP。普通 TLS 和认证失败的连接转发到 `dest`，可用 `proxy` 指定覆盖站点的出站。可用 `max-time-difference` 限制客户端时间差，单位为微秒，默认零表示省略此限制。Reality 与静态 TLS 证书分别配置。

转发到 `dest` 的连接可以限速，避免端口被扫描到后当作覆盖站点的加速入口。`limit-fallback-upload` 限制客户端发往站点的方向，`limit-fallback-download` 限制站点发回的方向，两项都填在 `reality-config` 中：

```yaml
reality-config:
  limit-fallback-download:
    after-bytes: 1048576          # 前 1 MiB 不限速
    bytes-per-sec: 102400         # 之后每秒 100 KiB，为 0 时不限速
    burst-bytes-per-sec: 204800   # 空闲后可一次放行的字节数，小于 bytes-per-sec 时按后者
```

Trojan、VMess、HTTP、SOCKS 和混合监听器也可用同样的 `reality-config`。Trojan 和 VMess 认证通过后支持 TCP 与 gRPC 上的 TCP 和 UDP。HTTP、SOCKS 和混合监听器在 Reality 内层按原协议处理请求。普通 TLS 和认证失败的连接同样转发到 `dest`。Reality 不能与 `certificate`、`client-auth-type`、`client-auth-cert`、ShadowTLS、ResTLS 或 JLS 同时配置。与 mihomo 相同，冲突配置和无效私钥能通过 `-t` 检查，但监听器不会启动。

未配置服务端证书时，Trojan、VMess 和 VLESS 监听器若设置了客户端证书认证，同样能通过 `-t` 但不会启动。HTTP、SOCKS 和混合监听器则忽略这些设置，按明文监听。

## 配置 Trojan 入站

```yaml
listeners:
  - name: trojan-server
    type: trojan
    listen: 127.0.0.1
    port: 10818
    users:
      - username: example
        password: replace-with-a-strong-password
    certificate: server.pem
    private-key: server-key.pem
rules:
  - IN-NAME,trojan-server,DIRECT
  - MATCH,REJECT
```

Trojan 监听器通过同一 TLS 端口接收 TCP 和流式 UDP，客户端需在 Trojan 节点上设置 `udp: true` 才能转发数据报。配置 `ws-path` 后可接收 WebSocket（含 `Sec-WebSocket-Protocol` early data）和 HTTP Upgrade；配置 `grpc-service-name` 后可接收 gRPC，两者也可在同一监听端口共用。启用 `ss-option: { enabled: true, method, password }` 后会在 Trojan 协议外再叠加一层 Shadowsocks AEAD 流加密（`method` 缺省为 `AES-128-GCM`，支持 `AES-128/192/256-GCM`、`CHACHA20-IETF-POLY1305` 及对应 `AEAD_*` 别名），此时也可省略服务端 TLS 证书。证书、私钥和客户端证书验证的配置与 VLESS 监听器相同。本地协议测试可以省略服务端证书并设定 `allow-insecure: true`，此时明文客户端需直接发送 Trojan 握手或明文传输。

## 配置 Shadowsocks 入站

```yaml
listeners:
  - name: ss-server
    type: shadowsocks
    listen: 127.0.0.1
    port: 10819
    cipher: 2022-blake3-aes-128-gcm
    password: <16字节Base64主密钥>
    udp: true
    users:
      alice: <16字节Base64用户密钥>
rules:
  - IN-USER,alice,DIRECT
  - MATCH,REJECT
```

Shadowsocks 命名监听器的 `cipher` 与出站相同，包括下文的 AEAD、流加密、`none` 和全部 AEAD-2022 方法。与 mihomo 相同，AEAD 和 `none` 需写准确的小写名称；流加密方法、`dummy`、`AEAD_AES_128_GCM` 之类的别名，以及 AES-GCM、AES-CCM 和 ChaCha 系列 AEAD 的大小写变体也可使用。无法识别的方法、无效或过短的 AEAD-2022 密钥和不支持的多用户组合能通过 `-t`，但监听器不会启动，并记录与 mihomo 相同的错误，例如 `Listener <名称> listen err: bad key`。超长的 AEAD-2022 密钥会改用其 SHA-256 的前缀。`udp` 与 mihomo 一样缺省为 `true`，在同端口启用原生 Shadowsocks UDP，设为 `false` 时只监听 TCP；TCP 连接始终支持 UDP over TCP v1 和 v2。上述 AEAD 方法和 AEAD-2022 的 AES-GCM、AES-CCM 均可配置 `users` 映射识别用户（传统 AEAD 启用 `users` 时需省略或置空顶层 `password`，且须写准确的方法名；AEAD-2022 客户端密码填 `主密钥:用户密钥`），命中后供 `IN-USER` 规则与控制器连接元数据使用。可配置 `simple-obfs: { enable: true, mode: http | tls }` 接收简单混淆连接。

## 使用 Shadowsocks 的 gost-plugin

`gost-plugin` 使用 WebSocket。上游需要接收对应的 WebSocket 连接，并将其中的 Shadowsocks 数据流转给服务端。以下示例启用 TLS 和 smux v1，需将地址、主机名、路径和密码换成上游配置。

```yaml
proxies:
  - name: ss-wss
    type: ss
    server: proxy.example.com
    port: 443
    cipher: aes-128-gcm
    password: <Shadowsocks密码>
    udp: true
    udp-over-tcp: true
    plugin: gost-plugin
    plugin-opts:
      mode: websocket
      host: proxy.example.com
      path: /ss
      tls: true
      mux: true
```

`mode` 必须是 `websocket`。每次拨号默认在独立的 WebSocket 连接上打开一条 smux v1 子流。上游直接接收 Shadowsocks 字节流时，将 `plugin-opts.mux` 设为 `false`。如通过 `headers` 设置 `Host`，该值也用于 TLS 的 SNI。原生 UDP 绕过插件，打开 `udp-over-tcp` 才会让数据报通过 WebSocket。

请在 YAML 节点中填写插件选项。固定版解析 `ss://` 分享链接时会忽略其中的 `gost-plugin`，连接会按普通 Shadowsocks 处理。

## 通过 KcpTun 传输 Shadowsocks

KcpTun 在 UDP 上复用多条 Shadowsocks 连接。下面的出站和监听器在同一台机器上配对。分别替换 Shadowsocks 密码和 KcpTun 密钥，确保两端对应字段一致。监听器只占用 UDP 端口，部署到不同机器时还需调整监听地址和节点地址。

```yaml
listeners:
  - name: ss-kcp-in
    type: shadowsocks
    listen: 127.0.0.1
    port: 10821
    cipher: aes-128-gcm
    password: <Shadowsocks密码>
    kcp-tun:
      enable: true
      key: <KcpTun密钥>
      crypt: aes-128-gcm
      smuxver: 2
proxies:
  - name: ss-kcp-out
    type: ss
    server: 127.0.0.1
    port: 10821
    cipher: aes-128-gcm
    password: <Shadowsocks密码>
    udp: true
    plugin: kcptun
    plugin-opts:
      key: <KcpTun密钥>
      crypt: aes-128-gcm
      smuxver: 2
```

节点的 `udp: true` 允许转发应用的 UDP 数据报。KcpTun 会强制使用 UDP over TCP，显式设置 `udp-over-tcp: false` 也不会改用原生 Shadowsocks UDP。需要 UoT v2 时，在节点上设置 `udp-over-tcp-version: 2`。通过 SOCKS5 节点拨号时，前置节点也要启用 UDP。

`plugin-opts` 与 `kcp-tun` 默认使用 `mode: fast`、`mtu: 1350`、10 个数据分片和 3 个校验分片、Snappy 压缩及 smux v1。两端可用 `datashard` 和 `parityshard` 调整分片数量，用 `nocomp: true` 关闭压缩。节点的 `conn` 指定轮换使用的 KCP 会话数，默认为 1。`autoexpire` 按秒指定会话替换周期，默认不按时间替换。

## 配置 VMess 入站

```yaml
listeners:
  - name: vmess-server
    type: vmess
    listen: 127.0.0.1
    port: 10820
    users:
      - username: example
        uuid: 20c69ac0-c42a-405d-b78e-4733c4341950
      - username: legacy-client
        uuid: 6b0f3c38-8a3c-4d5c-9f0e-3a8c0f1e2d4b
        alterId: 4
    certificate: server.pem
    private-key: server-key.pem
rules:
  - IN-USER,legacy-client,REJECT
  - IN-NAME,vmess-server,DIRECT
  - MATCH,REJECT
```

`users` 为必填列表，每项包含 `uuid`，`username` 用于 `IN-USER` 和连接元数据。用户按 `username` 区分，同名条目以最后一项为准。非 UUID 字符串按 UUID v5 映射。所有用户都接受 AEAD 认证，请求时间须在服务器时间前后 120 秒内，重放的 AEAD 请求会被拒绝。`alterId` 大于 0 时还接受老式认证，老式请求不做重放检查。

客户端可使用 `auto`、`aes-128-gcm`、`chacha20-poly1305`、`aes-128-cfb`、`none` 和 `zero`，以及 `global-padding` 和 `authenticated-length`。VMess 监听器无需证书即可接受明文连接。证书、客户端证书验证、`ws-path`（WebSocket、HTTP Upgrade 和 early data）及 `grpc-service-name` 的配置与 VLESS 监听器相同。UDP 通过 VMess 连接传输，支持固定目标、packetaddr 和 XUDP，客户端需在节点上启用 `udp: true`。固定目标和 XUDP 会丢弃空数据报。ShadowTLS、Reality 等入站包装见各自章节。

## 配置 SOCKS5 出站

```yaml
proxies:
  - name: socks-relay
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,socks-relay
  - MATCH,DIRECT
```

将 `server` 和 `port` 换成上游代理地址。上游要求认证时，填写 `username` 和 `password`。`udp: true` 为该出站启用 SOCKS5 UDP ASSOCIATE。默认关闭 UDP，UDP 流量会跳过命中该出站的规则并继续匹配。

如果 TCP 正常但 UDP 一直超时，请核对上游在 UDP ASSOCIATE 应答中返回的中继地址和端口。上游在 NAT 后时，即使公网入口的 TCP 和 UDP 端口都已正确映射，也可能向客户端返回无法直达的私网地址。oxidepath 和 mihomo 都会使用这个明确指定的地址。此时应让上游返回客户端可达的中继地址和端口，或让客户端通过可达的内网连接上游。

如果已有一台前置代理能访问这个私网中继，也可以按[出站拨号链](#出站拨号链)的示例设置 `dialer-proxy`。前置代理需要能同时访问 SOCKS5 控制端口和中继端口。可以先用同一条链分别测试 TCP 和 UDP，再通过控制器的 `GET /connections` 核对两跳的连接记录。

设置 `tls: true` 后，TCP 转发和 UDP ASSOCIATE 的控制连接使用 TLS。UDP 数据报使用 SOCKS5 封装发送到上游中继。上游回复的中继地址为 `0.0.0.0` 或 `::` 时改用代理服务器地址，服务器名同时有 IPv4 和 IPv6 地址时取 IPv4；回复域名地址时关联失败并重试。来自任何地址的回包都会被接受；回包的保留字段、分片号或地址类型不合法时，该 UDP 会话结束，下一个数据报重新建立关联。默认使用系统信任库并按 `server` 校验证书。`name-cert-verify` 可指定证书校验名称，`fingerprint` 可固定上游发送的证书的 SHA-256 指纹，支持带冒号和不带冒号的十六进制。`skip-cert-verify: true` 跳过默认的信任链与名称校验，显式配置的名称校验或证书指纹仍然生效。

上游要求双向 TLS 时，同时填写 `certificate` 和 `private-key`。可以使用 PEM 文本或配置目录内的文件。两项都是文件时，与 mihomo 一样在文件更新后用新的证书对完成后续握手；内容无效或证书与私钥不匹配时继续使用上一对。Trojan、VLESS、VMess、TrustTunnel、GOST Relay 和 Shadowsocks 的 v2ray-plugin 与 mihomo 一样在每次连接时重新读取文件，读取失败时该次拨号在 TCP 连通后、TLS 握手前失败，文件恢复后自动可用。

## 配置 HTTP CONNECT 出站

```yaml
proxies:
  - name: web-relay
    type: http
    server: proxy.example
    port: 443
    tls: true
    sni: proxy.example
    username: your-user
    password: your-password
    headers:
      User-Agent: Oxidepath
rules:
  - DOMAIN-SUFFIX,via.example,web-relay
  - MATCH,DIRECT
```

将上游地址和凭据替换为实际值。`type: http` 通过 HTTP/1.1 CONNECT 中继 TCP。默认使用明文传输，`tls: true` 会先与上游建立 TLS。`sni` 默认取 `server`，也可显式填写。证书校验和双向 TLS 使用上一节列出的字段。

`headers` 可覆盖同名请求头。同时填写 `username` 和 `password` 时，内核生成 `Proxy-Authorization: Basic ...`。规则模式中的 UDP 跳过 HTTP 出站并继续匹配。全局模式选中 HTTP 出站时，内核丢弃新的 UDP 会话。

## 配置 Trojan 出站

```yaml
proxies:
  - name: trojan-relay
    type: trojan
    server: proxy.example
    port: 443
    password: your-password
    sni: proxy.example
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,trojan-relay
  - MATCH,DIRECT
```

Trojan 通过 TLS 传输 TCP 和 UDP。`sni` 默认取 `server`，证书校验使用系统信任库。可配置 `name-cert-verify`、`fingerprint`、客户端证书和私钥，以及 `alpn`，默认提供 `h2` 和 `http/1.1`。`udp` 默认关闭，设置为 `true` 后每个 UDP 会话会在一个 TLS 连接内收发数据报。

设置 `network: ws` 可使用 TLS WebSocket，`ws-opts.path` 和 `ws-opts.headers` 需与上游配置一致。路径可追加 `?ed=1024` 启用 WebSocket early data。`ws-opts.v2ray-http-upgrade: true` 切换到 HTTP Upgrade，可搭配 `ws-opts.v2ray-http-upgrade-fast-open: true`。

设置 `network: grpc` 可使用基于 TLS 的 gRPC，通过 `grpc-opts.grpc-service-name` 指定上游服务名，缺省为 `GunService`。连接复用和保活设置与下文 VLESS 出站相同。若上游启用了 Trojan-Go Shadowsocks 扩展，可配置 `ss-opts: { enabled: true, method, password }`（`method` 缺省为 `AES-128-GCM`，支持与 Trojan 入站相同的 AEAD 套件及别名），适用于 TCP/TLS、WebSocket/HTTP Upgrade 和 gRPC。

上游支持 ECH 时可设置 `ech-opts.enable: true`，适用于 TCP/TLS、WebSocket 和 gRPC。`ech-opts.config` 接受 Base64 编码的 ECH 配置列表。省略时客户端查询 `sni` 对应的 DNS HTTPS 记录，也可通过 `ech-opts.query-server-name` 覆盖查询名。

Trojan 的 TCP 和 gRPC 节点可使用 Reality。SNI 通过 `sni` 设置，其余 Reality 选项与下文 VLESS 出站相同。

## 配置 Shadowsocks 出站

```yaml
proxies:
  - name: ss-relay
    type: ss
    server: proxy.example
    port: 8388
    cipher: aes-256-gcm
    password: your-password
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,ss-relay
  - MATCH,DIRECT
```

`cipher` 支持以下 AEAD：`aes-128-gcm`、`aes-192-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`、`xchacha20-ietf-poly1305`、`chacha8-ietf-poly1305`、`xchacha8-ietf-poly1305`、`rabbit128-poly1305`、`aes-128-ccm`、`aes-192-ccm`、`aes-256-ccm`、`aes-128-gcm-siv`、`aes-256-gcm-siv`、`aegis-128l`、`aegis-256`、`aez-384`、`deoxys-ii-256-128`、`lea-128-gcm`、`lea-192-gcm`、`lea-256-gcm`、`ascon128`、`ascon128a`。流加密支持 `aes-128-ctr`、`aes-192-ctr`、`aes-256-ctr`、`aes-128-cfb`、`aes-192-cfb`、`aes-256-cfb`、`rc4-md5`、`chacha20-ietf`、`xchacha20`、`chacha20`，`none` 表示不加密。AEAD-2022 支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`、`2022-blake3-chacha20-poly1305`、`2022-blake3-chacha8-poly1305`、`2022-blake3-aes-128-ccm`、`2022-blake3-aes-256-ccm`。出站只接受这些准确名称。

AEAD-2022 的 `password` 使用标准 Base64 编码。AES-128-GCM 和 AES-128-CCM 的原始密钥为 16 字节，其余为 32 字节，出站要求长度完全一致。连接启用了多用户身份头的 AES-GCM 或 AES-CCM 上游时，按 `身份密钥:用户密钥` 填写，两段分别编码。

`udp: true` 启用 UDP，默认发送原生数据报。上游支持 UDP over TCP 时，可同时设置 `udp-over-tcp: true`。`udp-over-tcp-version` 支持 `1` 和 `2`，省略或填 `0` 时使用版本 `1`。插件支持 `plugin: obfs`（`plugin-opts.mode` 可选 `http` 或 `tls`，`host` 默认 `bing.com`，同样适用于 `ss://` 链接中的 `obfs-local`/`simple-obfs` 参数）、`plugin: v2ray-plugin`（`plugin-opts.mode: websocket`，默认 `host: bing.com` 和 `mux: true`，支持 `path`、`headers`、`tls`、`ech-opts`、`skip-cert-verify`、`name-cert-verify`、`fingerprint`、`certificate`/`private-key`、`v2ray-http-upgrade`、`v2ray-http-upgrade-fast-open`，同样适用于 `ss://` 链接中的 `v2ray-plugin` 参数）和 `plugin: shadow-tls`（支持 `version` 1–3，默认 2，可配合节点级 `client-fingerprint` 使用）。`gost-plugin`、`kcptun`、`restls` 和 `jls` 见各自章节。

Linux 上，一次路径 MTU 更新或封装后超长的原生 UDP 包可能触发 `EMSGSIZE`。Oxidepath 会保留 Shadowsocks 的 UDP 关联并继续接收其他回包，不重发丢失的数据报。若持续出现小包可达而大包丢失，请在应用端减小数据报，给链路上的协议头留出空间。

## 配置 ShadowsocksR 出站

```yaml
proxies:
  - name: ssr-relay
    type: ssr
    server: proxy.example
    port: 8388
    password: your-password
    cipher: aes-256-cfb
    protocol: auth_aes128_sha1
    protocol-param: "1234:user-key"
    obfs: tls1.2_ticket_auth
    obfs-param: www.example.com
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,ssr-relay
  - MATCH,DIRECT
```

`cipher` 使用 AES-128/192/256 的 CTR 或 CFB、`chacha20`、`chacha20-ietf`、`xchacha20`、`rc4-md5`，也可用 `none` 或 `dummy` 省略加密。SSR 仅接受这些流加密配置。协议可选 `origin`、`auth_sha1_v4`、`auth_aes128_md5`、`auth_aes128_sha1`、`auth_chain_a` 和 `auth_chain_b`。AES128 认证和 auth chain 可用 `protocol-param` 指定 `用户 ID:用户密钥`。

TCP 混淆可选 `plain`、`http_simple`、`http_post`、`random_head`、`tls1.2_ticket_auth` 或 `tls1.2_ticket_fastauth`。HTTP 混淆的 `obfs-param` 接受逗号分隔的主机名，也可在主机名后用 `#` 附加以 `\n` 分隔的自定义请求头。TLS 混淆的参数指定主机名。开启 `udp` 时使用原生数据报，混淆只应用于 TCP。

## 配置 GOST Relay 出站

```yaml
proxies:
  - name: gost
    type: gost-relay
    server: relay.example
    port: 443
    username: relay-user
    password: relay-password
    tls: true
    sni: relay.example
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,gost
  - MATCH,DIRECT
```

GOST Relay 在 TCP 连接上发起中继请求。设置 `udp: true` 后，UDP 关联也使用 TCP 连接，每条关联绑定首个目标地址和端口。用同一来源端口向其他地址或端口发送的数据报会被丢弃，原目标仍可收发。需要同时访问多个目标时，为各个目标使用不同的本地 UDP 套接字。上游配置了固定转发目标时，设置 `forward: true` 省略请求中的目标地址。用户名和密码按上游要求填写，任一字段非空时发送认证信息。

可用 `dialer-proxy` 指定 HTTP CONNECT 或 SOCKS5 前置代理。两种前置代理都只需支持 TCP，连接前置代理失败时按其自身规则重试。UDP 关联在写完请求后立即发送数据报，中继拒绝或提前断开时该关联结束，同一来源的下一个数据报会重新建立关联。

通过 `select` 组切换 GOST Relay 节点或前置代理时，已建立的 UDP 关联仍沿原路径转发，新关联使用当前选择。若要让现有来源立即改走新路径，可用控制器的 `DELETE /connections/{id}` 关闭该关联。下一份数据报会重新建立关联。

上游启用了 TLS 时设置 `tls: true`，可用 `sni` 指定服务器名称。`mux: true` 在与服务端的连接上使用 smux v1，与 GOST 默认值相同，每 10 秒发送一次保活帧。TLS 与 smux 可组合使用。

上游使用 GOST 的 `ws`、`wss`、`mws` 或 `mwss` 监听器时设置 `ws: true`。`ws-opts.path` 默认 `/ws`，`ws-opts.headers` 可添加请求头，其中 `Host` 也作为未设置 `sni` 时的 TLS 服务器名称。启用 WebSocket 后 TLS 只协商 `http/1.1`，`mux: true` 在 WebSocket 内使用 smux。

## 配置 OpenVPN 出站

```yaml
proxies:
  - name: vpn
    type: openvpn
    server: vpn.example
    port: 1194
    proto: udp
    dev: tun
    username: example
    password: replace-me
    ca: |
      -----BEGIN CERTIFICATE-----
      在这里填入签发服务端证书的 CA 证书正文
      -----END CERTIFICATE-----
    data-ciphers: [AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305]
    handshake-timeout: 10
rules:
  - DOMAIN-SUFFIX,via.example,vpn
  - MATCH,DIRECT
```

使用前替换服务器、凭据和完整的内联 PEM 证书。也可同时设置内联 `cert` 和 `key` 使用客户端证书认证。客户端验证服务端证书链和服务端认证用途，按固定版行为不校验服务器域名。请使用该 VPN 专用的可信 CA。

`proto` 指定隧道外层承载，默认为 UDP，也接受 `udp4`、`tcp`、`tcp4`、`tcp-client`、`tcp4-client`。隧道内 TCP 和 UDP 共享服务端分配的地址，外层使用 TCP 或显式设置 `udp: false` 时仍能转发 UDP。仅支持 `dev: tun`，使用用户态 IP 协议栈，无需创建主机 TUN 设备。需要在隧道内解析域名时设置 `remote-dns-resolve: true` 和 `dns` 服务器列表。通过 `dialer-proxy` 指定前置代理时，TCP 可经 HTTP CONNECT 或 SOCKS5，UDP 需要支持 UDP 的 SOCKS5。

`cipher` 默认为 `AES-128-GCM`，支持 AES-128/192/256 的 GCM 和 CBC 模式及 `CHACHA20-POLY1305`。`data-ciphers` 使用 YAML 列表，按服务端顺序选择共同算法，可用 `data-ciphers-fallback` 指定回退算法。`auth` 默认 SHA256。控制通道可选 `tls-auth`、`tls-crypt`、`tls-crypt-v2` 中的一种，使用内联密钥。`tls-auth` 的 `key-direction` 可为 0、1 或留空。`ping`、`ping-restart` 和 `handshake-timeout` 以秒计。

设置 `comp-lzo: 'yes'` 或 `comp-lzo: adaptive` 时，客户端发送带未压缩标记的数据帧，可接收 LZO1X 压缩帧。

服务端发起软重置换钥时，客户端保留原有隧道地址，通过新 TLS 会话重新交换密钥。服务端下发的 `auth-token` 和 `auth-token-user` 用于后续认证。`tran-window` 设置旧密钥的有效秒数，从收到软重置时开始计算，默认 3600。过渡期间客户端继续用旧密钥发送，收到经新密钥认证的数据、旧密钥过期或达到 60 秒发送切换期限时改用新密钥。设置为 0 时，换钥期间等待新密钥就绪后再发送。长时间连接、真实 VPN 服务和网络波动下的限制见[兼容性矩阵](../compat/README.md)。

## 配置 MASQUE 出站

```yaml
proxies:
  - name: masque-l4
    type: masque
    network: h3-l4proxy
    server: masque.example
    port: 443
    private-key: replace-with-base64-sec1-ec-private-key
    public-key: replace-with-base64-spki-ec-public-key
rules:
  - DOMAIN-SUFFIX,via.example,masque-l4
  - MATCH,DIRECT
```

`private-key` 使用 Base64 编码的 SEC1 DER 椭圆曲线私钥，用于生成客户端证书。`public-key` 使用服务器椭圆曲线公钥的 Base64 SPKI DER。默认以公钥校验服务器，可用 `skip-cert-verify: true` 关闭公钥校验。SNI 默认为 `consumer-masque-proxy.cloudflareclient.com`，也可用 `sni` 指定。

`h3-l4proxy` 在共用的 QUIC 连接上对解析后的 IPv4 或 IPv6 目标发起 HTTP/3 CONNECT。该模式只承载 TCP，UDP 继续匹配后续规则。设置 `remote-dns-resolve: true` 后，`dns` 中的 `tcp://`、`tls://` 和 `https://` 解析器也经该节点的 CONNECT 访问，`udp://`、`quic://` 和 HTTP/3 解析器无法使用。

双栈 IP 隧道使用 CONNECT-IP。默认使用 HTTP/3，通过 QUIC 数据报传输 IP 包。设为 `network: h2` 可通过 HTTP/2 在 TCP 连接上发送数据报胶囊。两种模式都用 `ip` 和 `ipv6` 指定本地地址，可附带 CIDR 前缀。至少提供一个地址。省略前缀时分别按 `/32` 和 `/128` 处理。设置 `udp: true` 启用 UDP。`uri` 默认使用 `https://cloudflareaccess.com`。HTTP/2 请求使用其中的主机名与端口，HTTP/3 请求还使用路径与查询字符串。CONNECT-IP 的默认 SNI 为 `consumer-masque.cloudflareclient.com`，`mtu` 默认 1280。仅 IPv4 时最小为 68，配置 IPv6 时最小为 1280。

CONNECT-IP 支持隧道内域名解析。设置 `remote-dns-resolve: true`，并在 `dns` 中填写可通过隧道访问的解析器，例如 `udp://192.0.2.53:53` 或 `tcp://192.0.2.53:53`。若 UDP 应答标记为截断，会对同一解析器重试 TCP。静态 `hosts` 条目优先。每个节点单独缓存隧道内解析结果，最多 4096 条，按应答中最小的 TTL 保留。过期后先使用旧结果，同时在后台重新查询。`POST /cache/dns/flush` 不清空这部分缓存，重载配置后重新建立。域名目标按 `ip-version` 和全局 `ipv6` 选择地址族。启用隧道 DNS 后，TCP 的 IP 目标也须属于允许的地址族，UDP 的 IP 目标不受限制。

MASQUE 的 `dialer-proxy` 指定用于访问节点服务器的代理或代理组。HTTP/2 可经 HTTP CONNECT 或 SOCKS5 拨号。HTTP/3 CONNECT-IP 和 L4 均可经支持 UDP 的 SOCKS5 节点建立 QUIC 连接，也已对照 Shadowsocks UDP over TCP v2、Trojan、AnyTLS、TUIC 和 Hysteria2。前置节点需要支持完整的 QUIC 数据报。

## 配置 Snell 入站

```yaml
listeners:
  - name: snell-server
    type: snell
    listen: 127.0.0.1
    port: 10830
    psk: replace-with-a-shared-key
    version: 4
    udp: true
rules:
  - IN-NAME,snell-server,DIRECT
  - MATCH,REJECT
```

命名监听器缺省使用 v4。v1 至 v5 可通过 `obfs-opts.mode` 选择 `http` 或 `tls`。v6 需要至少 12 字节且最多 255 字节的 PSK，支持 `default`、`unshaped` 和 `unsafe-raw`。其中 `unsafe-raw` 会发送明文，且不校验 PSK，适用于独立的测试环境。

与 mihomo 相同，`-t` 只检查 `version` 是否在 1 至 6 之间。PSK 为空、v1 至 v5 设置了 `mode`、混淆方式无效，或 v6 的 PSK 不合规、同时设置了混淆时，配置检查仍会通过，但该监听器不会启动，原因写在日志中。

`udp` 默认为 `false`，设为 `true` 时在 Snell TCP 会话中转发 UDP。客户端发送的标识会作为 `IN-USER` 和连接元数据中的入站用户名。

## 配置 Snell 出站

```yaml
proxies:
  - name: snell-relay
    type: snell
    server: proxy.example
    port: 443
    psk: replace-with-server-psk
    version: 6
    udp: true
rules:
  - MATCH,snell-relay
```

`version` 默认取 `1`，v3 起可用 `udp: true` 转发 UDP。v5 服务端使用 v4 客户端协议。v2 默认复用连接，v4、v5 和 v6 可设置 `reuse: true`。复用时，客户端关闭写端后仍可接收回复。未复用时，上传结束会关闭整个连接。v6 的 PSK 长度为 12 至 255 字节，`mode` 可设为 `default`、`unshaped` 或不提供加密及认证的 `unsafe-raw`。按服务端配置选择模式。服务端按用户区分时，v6 可用 `userkey` 在请求头的客户端 ID 中发送用户标识，最长 255 字节。其他版本设置 `userkey` 时配置检查失败。

v1–v5 可将 `obfs-opts.mode` 设为 `http` 或 `tls`。省略 `obfs-opts.host` 时使用 `bing.com`。HTTP 模式用 `Host` 请求头，TLS 模式用模拟 ClientHello 中的 SNI。各版本（含 v6）均可将 `obfs-opts.mode` 设为 `shadow-tls`，通过 `obfs-opts.version`（1–3，默认 2）、`obfs-opts.host`、`obfs-opts.password` 以及节点级 `client-fingerprint` 配置 ShadowTLS。

## 为命名监听器配置 ShadowTLS

Shadowsocks、Snell、AnyTLS、Trojan、VMess 和 VLESS 监听器可配置 `shadow-tls`。以下片段放在相应监听器内。将握手目标换成监听器能访问的 TLS 服务，把外层密码换成客户端使用的值。内层用户和密码仍按各自协议配置。

```yaml
shadow-tls:
  enable: true
  version: 3
  users:
    - name: example
      password: your-shadowtls-password
  handshake:
    dest: 127.0.0.1:8443
    proxy: DIRECT
  strict-mode: true
```

请明确指定版本。v1 使用 TLS 1.2 握手。v2 将外层密码写到 `shadow-tls.password`。v3 使用 `users`，开启 `strict-mode` 时握手目标需支持 TLS 1.3。v3 没有用户或版本无效时，配置检查可能通过，但相应端口不会开始监听。

关闭 ShadowTLS 后，如果没有证书或其他安全层，且未设置 `allow-insecure: true`，AnyTLS、Trojan 和 VLESS 仍能通过配置检查，但不会保留监听端口。VMess 在相同条件下会监听明文端口。

`handshake.dest` 为默认握手目标，省略 `proxy` 时按规则选路。v2 和 v3 可在 `handshake-for-server-name` 下按服务名设置独立的 `dest` 和 `proxy`。v3 外层认证未通过时，连接转给握手目标。Shadowsocks 与 Snell 可在控制器中显示外层用户，另四种监听器显示内层认证用户。

## 配置 ResTLS

Shadowsocks、Snell、AnyTLS、Trojan、VMess 和 VLESS 都可使用 ResTLS。客户端通过监听器与 `dest` 完成 TLS 握手，监听器校验连接后将数据交给内层协议。ResTLS 给后续记录添加认证和填充，**不加密内层数据**。需要保密时应使用带加密的内层协议，例如下面的 Shadowsocks AEAD。

```yaml
listeners:
  - name: restls-in
    type: shadowsocks
    listen: 127.0.0.1
    port: 9443
    cipher: aes-128-gcm
    password: replace-inner-password
    res-tls:
      enable: true
      dest: cover.example:443
      password: replace-outer-password
      proxy: DIRECT

proxies:
  - name: restls-out
    type: ss
    server: 127.0.0.1
    port: 9443
    cipher: aes-128-gcm
    password: replace-inner-password
    udp: true
    udp-over-tcp: true
    plugin: restls
    plugin-opts:
      host: cover.example
      password: replace-outer-password
      version-hint: tls13
```

请将 `cover.example` 换成可访问且证书可信的 TLS 主机，并分别替换内外两层密码。监听器使用 `res-tls`，普通连接会转发到 `dest`。可用 `proxy` 指定拨号策略，`rate-limit` 按位每秒限制回退流量，`min-record-len` 调整服务端脚本结束后的最小记录长度。出站 `version-hint` 应与握手目标实际使用的 TLS 版本匹配，可填 `tls13` 或 `tls12`。

Snell 节点把示例中的 `plugin-opts` 换成 `obfs-opts`，在其中增加 `mode: restls` 并去掉 `plugin`。AnyTLS、Trojan 使用 `sni`，VMess、VLESS 使用 `servername` 并开启 `tls: true`。这四种出站把外层密码和版本写入 `restls-opts`，不要同时启用 JLS 或 ShadowTLS。

```yaml
restls-opts:
  password: replace-outer-password
  version-hint: tls13
  restls-script: "250?100<1,350~100<1,600~100,300~200,300~100"
```

`restls-script` 可在各自的出站选项和入站 `res-tls` 下分别设置。上面是默认脚本，每项指定一个记录的数据与填充目标字节数。`250?100` 在解析时从 250–349 中选一次，`350~100` 在使用时从 350–449 中选取。`<1` 请求对端回应一个记录。客户端的 `<0` 虽然不请求回应，仍会暂停当前写入，等收到对端记录再发送剩余数据。若希望连续发送，请省略 `<0`。脚本格式错误时，出站会在配置检查时报错，入站可能通过配置检查但无法建立连接。

## 配置 TCP JLS 认证与回退

以下回环示例将 Shadowsocks 的 TCP 连接包在 JLS 中。请分别替换内层 Shadowsocks 密码与外层 JLS 凭据，并在回退地址提供独立服务。

```yaml
listeners:
  - name: ss-in
    type: shadowsocks
    listen: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: replace-ss-password
    jls-config:
      enable: true
      users:
        - {username: alice, password: replace-jls-password}
      sni: cover.example
      dest: 127.0.0.1:8443
      proxy: DIRECT
      rate-limit: 800000
proxies:
  - name: ss-out
    type: ss
    server: 127.0.0.1
    port: 8388
    cipher: aes-128-gcm
    password: replace-ss-password
    plugin: jls
    plugin-opts: {host: cover.example, username: alice, password: replace-jls-password}
```

Snell 监听器使用相同的 `jls-config`。Snell 节点在 `obfs-opts` 中设置 `mode: jls`，并填写与上例 `plugin-opts` 相同的字段。两端可用 `alpn` 列表约定协议，默认提供 `h2` 和 `http/1.1`。节点可设置 `client-fingerprint`，让外层 TLS 使用对应浏览器的 ClientHello；`android` 和 `360` 只支持 TLS 1.2，不能与 JLS 同用。Shadowsocks 原生 UDP 单独传输，UDP over TCP 和 Snell 的 UDP 会话随 TCP 使用 JLS。

监听器要求 `dest` 为主机和端口，且至少提供一组非空用户名与密码。省略 `sni` 时取 `dest` 的主机名。服务端发出握手响应前认证失败时，已读取的数据和后续流量一起转发到 `dest`。省略 `proxy` 时按内部连接选路。回退的 `rate-limit` 单位为 bit/s，收发分别计速，默认值 0 表示不限速。已开始应答的握手失败后直接关闭连接。

### 为 AnyTLS、Trojan、VMess 和 VLESS 配置 JLS

这四种命名监听器也使用上面的 `jls-config`。内层的 `users` 仍须按各协议单独配置。连接元数据和 `IN-USER` 使用内层用户名。出站节点用 `jls-opts` 填写外层凭据，AnyTLS 和 Trojan 用 `sni` 指定主机名，VMess 和 VLESS 用 `servername` 并开启 `tls`。例如可在 VLESS 节点中添加以下字段。

```yaml
tls: true
servername: cover.example
jls-opts:
  username: alice
  password: replace-jls-password
```

`jls-opts` 的两个字段都要提供。两者同时为空字符串时关闭 JLS。请从 JLS、ShadowTLS 和 Reality 中选择一种。使用 Trojan、VMess 或 VLESS 的 gRPC 时，固定版的默认 JLS 客户端无法向 gRPC 提供协商出的 ALPN，连接会失败。已验证在节点设置 `client-fingerprint: chrome` 后可以互通。此处验证了连接结果，未验证浏览器握手指纹逐字节一致。

## 为 VMess 配置 mKCP

mKCP 使用 UDP 承载 VMess 的可靠字节流。监听器启用 `mkcp-config.enable` 后只绑定 UDP 端口。节点使用 `network: mkcp` 或 `network: kcp`。将以下字段分别加入已有的 VMess 监听器和节点，保留对应的用户、UUID 和地址。将两端的示例密钥替换为相同的随机值。

```yaml
# listeners 中的 VMess 监听器
mkcp-config:
  enable: true
  seed: "替换为共享密钥"
  header: srtp
  mtu: 1350
  tti: 50
```

```yaml
# proxies 中的 VMess 节点
network: mkcp
udp: true
mkcp-opts:
  seed: "替换为共享密钥"
  header: srtp
  mtu: 1350
  tti: 50
```

`udp: true` 允许客户端转发应用的 UDP 流量。独立的 mKCP 监听器和节点使用 UDP 传输。节点可通过 `dialer-proxy` 指定支持 UDP 的 SOCKS5 代理。普通 TLS 和 TLSMirror 都可与 mKCP 组合。JLS 和 ShadowTLS 需要 TCP 传输。

`header` 支持 `none`、`srtp`、`utp`、`wechat-video`、`dtls` 和 `wireguard` 等包头格式。指定 `seed` 时数据报使用 AES-GCM，未指定时仅进行校验。默认 `mtu` 为 1350 字节，`tti` 为 50 毫秒。固定版计算分段长度时没有计入 12 字节的随机数，实测 `seed` 非空且 `mtu: 960` 时 UDP 载荷最大为 972 字节。路径有长度限制时应预留这部分空间。

## 为 VMess 配置 Mekya

Mekya 将 mKCP 报文装入 HTTP 请求和响应。外层走 TCP，监听器可以提供 HTTP/1.1 和 HTTP/2。以下字段分别加入已有的 VMess 监听器和节点。请为监听器配置证书和私钥，并替换节点的域名、端口及证书校验名称。

```yaml
# listeners 中的 VMess 监听器
mekya-config:
  enable: true
  max-write-duration-ms: 120
  max-write-size: 65536
  max-simultaneous-write-connection: 8
  packet-writing-buffer: 256
  kcp: {tti: 20}
```

```yaml
# proxies 中的 VMess 节点
network: mekya
tls: true
servername: relay.example.org
udp: true
mekya-opts:
  url: https://relay.example.org:8443/transport
  h2-pool-size: 2
  max-write-delay: 10
  max-request-size: 32000
  polling-interval-initial: 95
  kcp: {tti: 20}
```

节点仍向 `server` 和 `port` 拨号。`url` 控制请求的主机、路径和查询参数，省略时使用节点地址构造 HTTPS URL。客户端用 `max-write-delay` 控制首包后的合并时间，用 `polling-interval-initial` 控制没有新数据时的轮询间隔，省略或设为 0 时为 200，两者均以毫秒计。服务端的 `max-write-duration-ms` 限制单次响应持续时间。请求和响应的大小以字节计。

两端把 mKCP 参数写在各自的 `kcp` 下。监听器不要同时启用独立的 `mkcp-config`、`ws-path` 或 `grpc-service-name`。已测试普通 TLS、JLS 和 TLSMirror 组合。使用 JLS 或 TLSMirror 时请按对应章节设置外层认证，移除监听器本地证书和私钥。

## 为 VMess 配置 TLSMirror

在监听器的 `tlsmirror-config` 和节点的 `tlsmirror-opts` 中填写相同的 `primary-key`。用 `openssl rand -base64 32` 生成密钥，替换示例中的两个占位值。另请替换 UUID，并在监听器能访问的 `dest` 上提供独立的 TLS 服务。客户端会按 `servername` 校验证书。

```yaml
listeners:
  - name: vmess-entry
    type: vmess
    listen: 127.0.0.1
    port: 8443
    users:
      - username: example
        uuid: 7596c347-4af5-4a22-95e8-a49d3e04750a
    tlsmirror-config:
      primary-key: "替换为 Base64 密钥"
      dest: "127.0.0.1:443"
      proxy: DIRECT

proxies:
  - name: vmess-mirror
    type: vmess
    server: 127.0.0.1
    port: 8443
    uuid: 7596c347-4af5-4a22-95e8-a49d3e04750a
    alterId: 0
    cipher: auto
    udp: true
    tls: true
    servername: mirror.example.org
    tlsmirror-opts:
      primary-key: "替换为 Base64 密钥"
```

普通 TLS 连接会转给 `dest`。两端密钥不匹配时，目标 TLS 服务会收到无法通过认证的记录，VMess 连接失败。启用 TLSMirror 时，监听器不要同时配置本地证书、Reality、JLS 或 ShadowTLS。可配合 TCP、mKCP、WebSocket 或 gRPC 使用，WebSocket 路径和 gRPC 服务名需两端对应。

可在两端的 TLSMirror 配置中加入 `transport-layer-padding: {enabled: true}` 和 `sequence-watermarking-enabled: true`。首条业务记录的写入延迟由 `defer-instance-derived-write-time` 下的 `base-nanoseconds` 和 `uniform-random-multiplier-nanoseconds` 控制，单位为纳秒。

使用 TCP、mKCP 或 WebSocket 时，可在两端分别加入 `connection-enrolment: {}`。节点会另开一条 VMess 连接，用 HTTP/2 向监听器确认原连接的 TLS 握手。只有监听器开启登记时，普通节点仍可连接。只有节点开启登记时，确认会失败。实测 gRPC、Mekya 或设置了 `primary-egress-outbound: DIRECT` 的节点在开启登记后未能完成回显。

要在外层 TLS 服务上执行 HTTP 请求，把下面的片段放在节点的 `tlsmirror-opts` 中。将 `host` 替换为该服务的主机名，并确保相应路径允许访问。请求沿用当前 TLS 连接，按协商结果使用 HTTP/1.1 或 HTTP/2。

```yaml
embedded-traffic-generator:
  steps:
    - host: example.com
      path: /status
      connection-ready: true
    - host: example.com
      path: /status
      wait-time:
        base-nanoseconds: 30000000000
      connection-recall-exit: true
      next-step:
        - weight: 1
          goto-location: 1
```

默认方法为 GET。设有 `connection-ready` 的步骤完成后才开始传输业务数据。如果跳过所有就绪步骤并退出，连接会失败。`goto-location` 从 0 计数，示例中的第二步会重复执行，等待时间包含请求耗时。HTTP/2 下设置 `h2-do-not-wait-for-download-finish: true` 可以收到响应头后继续执行，响应体在后台读取。`path` 中的问号会编码成 `%3F`。

VLESS 会忽略 TLSMirror 字段。未配置证书或其他安全层时，VLESS 监听器可以通过 `-t` 检查，但不会提供明文服务。只有明确允许明文时才设置 `allow-insecure: true`。

## 配置 AnyTLS 入站

```yaml
listeners:
  - name: anytls-server
    type: anytls
    listen: 127.0.0.1
    port: 10443
    users:
      example: replace-with-a-password
    certificate: server.pem
    private-key: server-key.pem
rules:
  - IN-NAME,anytls-server,DIRECT
  - MATCH,REJECT
```

`users` 把用户名映射到客户端密码。用户名用于 `IN-USER` 与连接元数据，`IN-TYPE` 使用 `AnyTLS`。可按命名监听器的 TLS 配置使用 `client-auth-type` 与 `client-auth-cert` 验证客户端证书。在需要明文测试的环境中，可将 `allow-insecure` 设为 `true` 并省略证书。

同一 AnyTLS 会话可承载多条 TCP 或 UDP 子流。TCP 子流收到 FIN 后，监听器转发此前收到的数据，随后释放该子流。即使首条数据和 FIN 一起发出，也会转发完整数据。带错误信息的握手确认只关闭对应子流，其他子流可继续使用，已释放的流号可重新开流。UDP 支持 UoT v1 与 v2。可用 `padding-scheme` 指定多行填充方案，省略时使用内置方案。客户端校验和与服务端不同时，服务端会下发方案。

## 配置 AnyTLS 出站

```yaml
proxies:
  - name: anytls-relay
    type: anytls
    server: proxy.example
    port: 443
    password: your-password
    sni: proxy.example
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,anytls-relay
  - MATCH,DIRECT
```

AnyTLS 使用 TLS 校验证书并用 `password` 认证。`sni` 默认取 `server`。可指定 `alpn`、`name-cert-verify`、证书 `fingerprint` 及客户端 `certificate` 和 `private-key`。`udp: true` 启用 UoT v2。

`name`、`server`、`port`、`password` 四个字段必须存在。显式写入 `null` 时，文本字段按空字符串处理，端口按 0 处理。空地址能够通过配置检查，但无法转发。建议将密码写成带引号的字符串，保留前导零等字符。

端口建议填写 1 至 65535 的十进制整数。兼容解析允许十六进制等整数字符串。小数类型的端口会截去小数部分，拨号时只取低 16 位。`udp`、`skip-cert-verify` 和 `disable-reuse` 可以写布尔值或整数，非零整数表示开启，带引号的 `"true"` 和 `"false"` 会被拒绝。

`client-metadata` 会随设置帧发送。当前格式最多可容纳 65,479 字节的 UTF-8 文本。超出时配置检查仍能通过，建立会话时会失败。

默认复用会话。单条流的握手失败后，下一次请求仍可使用同一连接。设置 `disable-reuse: true` 可为每次请求建立新连接。服务端协商版本 2 时，从同一连接的第二条流开始，若三秒内没有收到开流确认，客户端会关闭该连接，即使这条流已结束。

启用复用时，`idle-session-check-interval` 指定从节点创建开始的检查周期，`idle-session-timeout` 指定会话允许空闲的时长。两项均以秒为单位，默认各为 30 秒。输入值先换算为有符号 64 位纳秒，超出范围时会回绕。换算结果不超过 5 秒的那一项使用默认值。会话空闲超过设定时长后，在下一次检查时才会被清理。

`min-idle-session` 控制清理时保留的空闲会话数，优先保留较新建立的连接，不会提前建连。配置重载失败后仍可复用原连接。重载成功后，新请求使用新连接池，已建立的流可以继续传输。

## 配置 Naive 入站

```yaml
listeners:
  - name: naive-server
    type: naive
    listen: 127.0.0.1
    port: 8443
    network: [tcp, udp]
    certificate: server.pem
    private-key: server-key.pem
    users:
      - username: edge
        password: replace-with-your-password
rules:
  - AND,((IN-TYPE,NAIVE),(IN-NAME,naive-server),(IN-USER,edge)),DIRECT
  - MATCH,REJECT
```

`network` 默认只开 TCP。提供证书和私钥后，TCP 可协商 HTTP/2 或 HTTP/1.1，加入 `udp` 后还可通过 QUIC 接受 HTTP/3。只用 `[udp]` 时不监听 TCP。不配证书和私钥的 TCP 监听器使用明文 HTTP/1.1，凭据也会以可读形式传输，只建议用于本机测试。

应用发完最后一段数据并结束写入后，仍可接收目标返回的响应。目标先结束写入时，隧道随之关闭。

每次 CONNECT 都单独验证 `Proxy-Authorization`。至少要有一个用户，用户名不能重复、为空或包含冒号。密码可以包含冒号。客户端与服务端可为两个方向各自协商前八帧填充。可用 `IN-USER` 匹配登录用户，TCP 目标与 UoT 数据报沿用同一组入站规则。

## 配置 Naive 出站

```yaml
proxies:
  - name: naive-node
    type: naive
    server: 127.0.0.1
    port: 8443
    protocol: https
    sni: proxy.example.org
    username: edge
    password: replace-with-your-password
    udp: true
    udp-over-tcp: true
    udp-over-tcp-version: 2
```

`protocol` 可以是 `http`、`https`（默认）或 `quic`。后两者校验服务器证书，默认用 `server` 作为证书名称。示例要求证书对 `proxy.example.org` 有效。自建 CA 可在 `ca` 字段直接放入 PEM 证书内容替换内置根证书，不能填文件名。可用 `extra-headers` 加入以 CRLF 分隔的自定义请求头。

只有 `udp` 与 `udp-over-tcp` 同时开启才对应用提供 UDP，UoT 可以走上述任一传输，省略版本或填 0、1 时使用 v1，填 2 时使用 v2。HTTP/2 和 HTTP/3 按节点复用连接。`insecure-concurrency` 默认为一个分区，同一分区可并发转发多条流。`idle-timeout` 和 `tunnel-timeout` 以秒为单位，后者到期后下一次拨号更换连接，已有流可继续使用原连接。

## 配置 TrustTunnel 入站

```yaml
listeners:
  - name: trusttunnel-server
    type: trusttunnel
    listen: 0.0.0.0
    port: 443
    users:
      - username: your-name
        password: your-password
    certificate: server.pem
    private-key: server-key.pem
    # network: [tcp, udp]
rules:
  - IN-NAME,trusttunnel-server,DIRECT
  - MATCH,REJECT
```

监听器在 TLS 上接受 HTTP/2 和 HTTP/1.1 的 `CONNECT`，不协商 ALPN，按客户端是否发送 HTTP/2 前言区分协议。`network` 默认只含 `tcp`；加入 `udp` 后同一端口还提供 HTTP/3，只写 `udp` 时不监听 TCP。认证使用 `Proxy-Authorization: Basic`，`users` 为空时拒绝所有请求。认证失败返回 407，认证通过但方法不是 `CONNECT` 返回 405。`_udp2` 承载 UDP，`_check` 返回 200，`_icmp` 返回 501。HTTP/1.1 的 `CONNECT` 与 mihomo 一样立即结束客户端方向，只适合连通性检查。缺少证书时配置检查仍通过，监听器启动失败并输出错误。`ech-key` 的用法见上文的命名监听器 ECH 说明。

## 配置 TrustTunnel 出站

```yaml
proxies:
  - name: trusttunnel-relay
    type: trusttunnel
    server: proxy.example
    port: 443
    username: your-name
    password: your-password
    sni: proxy.example
    udp: true
    # quic: true
rules:
  - DOMAIN-SUFFIX,via.example,trusttunnel-relay
  - MATCH,DIRECT
```

TrustTunnel 通过 TLS 上的 HTTP/2 发送 `CONNECT`，用 `Proxy-Authorization: Basic` 携带 `username` 和 `password`。`quic: true` 改用 HTTP/3。`alpn` 默认是 `h2`，启用 QUIC 时为 `h3`，自定义列表必须包含对应协议。`udp: true` 时，全部 UDP 数据报共用一条 `_udp2` 流。连接池默认最多 8 条连接，最空闲的连接已有 5 条流时才新建，可用 `max-connections`、`min-streams` 和 `max-streams` 调整。与 mihomo 一致，客户端半关闭 TCP 时会关闭整条隧道。`health-check: true` 时，连接空闲 7 秒会发送一次 `_check`，失败的连接会被丢弃。支持节点级拨号选项和 `dialer-proxy`；HTTP/3 需经支持 UDP 的代理串联。

普通 TLS 连接的 `client-fingerprint`（适用于 AnyTLS、Trojan、VMess 和 VLESS）支持 `chrome`、`chrome120`、`chrome_psk_shuffle`、`chrome_pq`、`firefox`、`firefox120`、`safari`、`safari16`、`ios`、`android`、`edge`、`360` 和 `qq`。`random` 在进程内首次使用时与 mihomo v1.19.36 一样按 6:3:1 的权重从 Chrome、Safari 和 Firefox 中选择一种，`randomized` 在进程内生成并复用一套随机化的 TLS 1.3 指纹。`chrome_psk`、`chrome_padding_psk_shuffle` 和 `chrome_pq_psk` 与 mihomo 一致通过 `-t` 配置检查，但在无客户端会话缓存时建连会失败。WebSocket 传输使用 `http/1.1` ALPN，其余传输发送自带的 `h2` 和 `http/1.1` ALPN（`android` 为纯 TLS 1.2 且省略 ALPN），实际协商使用 TLS 1.2 或 TLS 1.3；Chrome 和 Firefox 指纹可与 `ech-opts` 组合使用。两种指纹在 WebSocket 启用 ECH 时，外层 ClientHello 保留 `h2` 和 `http/1.1`，内层只提供 `http/1.1`。留空、填 `none` 或使用无法识别的名称时，客户端发送与 mihomo 相同的 Go 默认握手，这种握手没有浏览器特征，需要伪装时应设置指纹。`360` 是旧版浏览器的 TLS 1.2 指纹，只提供 CBC 和 RC4 套件，服务端须接受 ECDHE 加 AES-CBC（SHA-1，或 AES-128 加 SHA-256），新服务端可能拒绝。证书入站与 mihomo 一样默认接受 ECDHE 加 AES-CBC-SHA1。

普通 TLS 连接可启用 `ech-opts.enable: true`。在 `config` 填写 Base64 编码的 ECH 配置列表。省略 `config` 时，客户端通过 DNS HTTPS 记录查询 `sni`，也可用 `query-server-name` 指定查询名称。启用内置 DNS 时，可通过 `dns.proxy-server-nameserver` 和 `dns.proxy-server-nameserver-policy` 指定代理服务器的 DNS 上游和域名策略。未启用内置 DNS 时，Linux 使用系统 DNS 服务器。ECH 要求 TLS 1.3，可配合 `chrome`、`chrome120`、`firefox` 和 `firefox120` 指纹使用。Safari、iOS、Edge 和 QQ 指纹与 ECH 同时启用时连接会失败。`random` 能否连接取决于进程选中的指纹。

使用 ShadowTLS 服务端时，在 AnyTLS、Trojan、VMess 或 VLESS 出站节点设置 `shadow-tls-opts`（VMess 和 VLESS 需同时启用 `tls: true`，与 `reality-opts` 互斥）。v1 使用 TLS 1.2 握手并忽略 `client-fingerprint`。v2 和 v3 支持 TLS 1.2 和 1.3，也可配合浏览器指纹使用。v2 的差分覆盖 `chrome` 和 `firefox`，其握手保留 `X25519MLKEM768`。v3 的差分覆盖 `chrome`、`chrome120`、`firefox` 和 `firefox120`。v2 和 v3 的外层密码设置在 `shadow-tls-opts.password`，节点自带认证字段用于内层协议认证。填写外层密码并省略 `shadow-tls-opts.version` 时，默认使用 v2。`sni`（VMess/VLESS 为 `servername`）填握手源的证书名称。

ShadowTLS v3 搭配浏览器指纹时，如果握手源要求客户端重试 TLS 密钥交换，连接可能失败；这一行为与固定版一致。

```yaml
    shadow-tls-opts:
      version: 2
      password: your-shadowtls-password
```

客户端默认复用空闲会话。`idle-session-check-interval` 和 `idle-session-timeout` 以秒为单位，省略或小于等于 5 时均取 30 秒。`min-idle-session` 设置清理时保留的最少空闲会话数，`disable-reuse: true` 为每条代理流建立新会话。

验证实际节点时，可用[独立节点探测](../compat/README.md#linux-日用验证)检查 HTTP、SOCKS5 和 UDP。

## 配置 SSH 出站

```yaml
proxies:
  - name: ssh-relay
    type: ssh
    server: ssh.example
    port: 22
    username: your-name
    private-key: ssh/id_ed25519
    # private-key-passphrase: your-passphrase
    # password: your-password
    host-key:
      - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA...
rules:
  - DOMAIN-SUFFIX,via.example,ssh-relay
  - MATCH,DIRECT
```

SSH 出站在一条共享连接上为每个 TCP 目标打开 `direct-tcpip` 通道，连接关闭后再次使用时会重新建立。可用 `dialer-proxy` 指定 HTTP 或 SOCKS5 前置代理，也可指定包含这些节点的选择组。通过控制器关闭对应的 `Inner` 连接会断开共享的 SSH 传输。

客户端直接连接真实 IP 时，DNS 反查得到的域名仍可用于规则匹配，但 SSH 会保留原 IP 和端口，以兼容服务器按数字地址设置的 `PermitOpen`。主动请求域名或连接 fake-IP 时仍转发域名。显式 `hosts` 地址优先。

`private-key` 可直接填写含 `PRIVATE KEY` 的 PEM 文本，也可填写配置目录或 `SAFE_PATHS` 内的文件路径，支持 OpenSSH、PEM、PKCS#8 格式和带口令的私钥。私钥、私钥口令或 `host-key` 无效时配置加载失败。

当前源码会先向服务器查询认证方式。服务器允许免认证时，无需填写用户私钥或密码。其他情况下只提交服务器当前接受的凭据，公钥和密码都可用时优先使用公钥。如果服务器要求分两步验证，请同时配置 `private-key` 和 `password`，顺序由服务器决定。`private-key-passphrase` 用于在本机打开私钥。只提供键盘交互认证的服务器无法使用。

省略 `host-key` 时接受任何服务器密钥。填写后只接受列出的公钥。每个列表项按 `authorized_keys` 格式读取首个有效密钥，跳过空行、`#` 注释行和前置选项。要允许多个密钥，请分别列为独立项。默认依次优先 ECDSA、RSA 和 Ed25519 主机密钥。可用 `host-key-algorithms` 指定算法，例如 `ssh-ed25519`。

当前源码还可用 `ssh-mldsa44-ed25519` 复合密钥验证主机和认证用户。默认协商顺序排在 Ed25519 之后。要限制服务器只使用这种密钥，可设置 `host-key-algorithms: [ssh-mldsa44-ed25519]`，同时在 `host-key` 列出受信任的公钥。alpha.14 未提供这一算法。

SSH 出站不转发 UDP，匹配到它的 UDP 流量会继续匹配后续规则。客户端标识随机取 `SSH-2.0-OpenSSH_7.0`–`7.9` 或 `8.0`–`8.8`。

## 配置 Sudoku 入站

```yaml
listeners:
  - name: sudoku-server
    type: sudoku
    listen: 0.0.0.0
    port: 8443
    key: your-shared-key
    # fallback: 127.0.0.1:80
rules:
  - IN-NAME,sudoku-server,DIRECT
  - MATCH,REJECT
```

`key` 可以是任意共享字符串，也可以是 Ed25519 公钥（64 位十六进制）；客户端使用对应的分割私钥或主私钥。`aead-method`、`table-type`、`custom-table`、`custom-tables` 和 `enable-pure-downlink` 需与客户端一致。配置多张表时，服务端会自动识别客户端选用的那张。默认接受带或不带 legacy HTTP 伪装头的客户端，`disable-http-mask: true` 时只接受不带伪装头的连接。握手失败时，若设置了 `fallback`，已读字节会按规则转发到该地址，否则直接断开。监听器能自动接受普通 TCP、复用 TCP 和 UoT 会话，每条 TCP 流按各自的目标匹配规则。`handshake-timeout` 默认 5 秒。

入站 `http-mask-mode` 可选 `ws`、`stream` 或 `poll`。设为 `auto` 时，同一监听端口接受这三种隧道。若设置 `path-root: edge`，WebSocket 升级路径是 `/edge/ws`，HTTP 会话、上传和下行路径分别为 `/edge/session`、`/edge/api/v1/upload` 和 `/edge/stream`。反向代理需要把同一会话的所有请求送到同一个监听器，并允许分块响应。配置 `fallback` 后，被拒绝的握手或未知令牌请求会连同预读到的后续数据一起转发。使用 WSS 或 HTTPS 时，需要在监听器前终止 TLS。

## 配置 Sudoku 出站

下例和上面的入站使用 Sudoku v1。配置服务端公钥和多用户凭据时，参见 [Sudoku v2](#配置-sudoku-v2)。

```yaml
proxies:
  - name: sudoku-relay
    type: sudoku
    server: proxy.example
    port: 8443
    key: your-shared-key
    # multiplex: "on"
    # table-type: prefer_ascii
    # aead-method: aes-128-gcm
rules:
  - DOMAIN-SUFFIX,via.example,sudoku-relay
  - MATCH,DIRECT
```

Sudoku 把每个字节编码为 4×4 数独谜题的提示，再在其上运行带重放保护的 AEAD 记录层，并通过 X25519 协商会话密钥。`aead-method` 默认 `chacha20-poly1305`，也可用 `aes-128-gcm` 或 `none`。`table-type` 默认 `prefer_entropy`；`prefer_ascii` 使线缆字节全为可打印字符，`up_ascii_down_entropy` 和 `up_entropy_down_ascii` 分别设置上下行。`custom-table` 用 8 个 `x`、`p`、`v` 字符（各 2、2、4 个）自定义高熵布局，`custom-tables` 列出多个布局供每条连接随机选用。出入站各自用 `padding-rate`（0 到 1，默认 0）设置填充概率的上限。旧字段 `padding-min` 和 `padding-max` 被忽略。`enable-pure-downlink: false` 改用更省带宽的 packed 下行。默认先发送一个随机 HTTP/1.1 请求头作为伪装，`http-mask: false` 关闭，`path-root` 为伪装路径加一级前缀。

设置 `multiplex: "on"` 后，同一节点的多条 TCP 流共用一条 Sudoku 连接。首次成功打开数据流后，客户端会在共享连接断开时尝试重建。UDP 关联仍单独建立 UoT 连接。使用传统 HTTP 伪装或关闭伪装时，`multiplex: "auto"` 与默认的 `"off"` 都为每条 TCP 流单独拨号。可通过 `dialer-proxy` 指定 HTTP 或 SOCKS5 前置代理。

要通过 WebSocket 连接，在出站节点上设置 `http-mask-mode: ws`。默认路径为 `/ws`，可用 `path-root` 增加一层前缀。下面的选项使用 WSS，连接节点的 `server` 地址并以 `edge.example` 作为 Host 和 TLS 服务器名。证书须受系统信任。

```yaml
http-mask-mode: ws
http-mask-tls: true
http-mask-host: edge.example
path-root: edge
multiplex: "on"
```

WebSocket 升级请求与响应携带握手数据。TCP 多路复用和独立的 UoT 关联均可经 WebSocket 传输。

使用分离上下行的 HTTP 隧道时，`stream` 发送二进制数据，`poll` 按行发送 Base64 数据。出站 `auto` 先用 `stream` 建立会话，失败后尝试 `poll`。两端应配置相同的 `path-root`。下面的嵌套选项可替代上面的 WebSocket 配置。

```yaml
httpmask:
  mode: auto
  host: edge.example
  tls: true
  path-root: edge
```

当对端支持 [sing-mux](#流量复用) 时，可在 Sudoku 节点上使用 `smux.enabled: true`，也可与 `multiplex: "on"` 叠加。需要在 TCP 写半关闭后继续接收数据时，可使用默认的 `h2mux` 或 `yamux`。在 Sudoku 回环测试中，`smux` v1 未能收到半关闭后的回显。

`httpmask.mode` 决定传输方式。`multiplex` 决定 TCP 流如何共享连接。使用 `multiplex: "auto"` 时，HTTP 会话建立后再交换 Sudoku 握手消息。

## 配置 Sudoku v2

当前源码支持 v2，alpha.14 发布包尚未包含。运行一次 `oxidepath generate sudoku-v2-keypair` 生成服务端密钥对，再为每个用户分别运行 `oxidepath generate sudoku-v2-user`。服务端保存自己的私钥和用户凭据，每个客户端只需要服务端公钥和自己的用户私钥。下面的占位文本应换成相应命令输出的值。

```yaml
# 服务端
listeners:
  - name: sudoku-v2-server
    type: sudoku
    listen: 0.0.0.0
    port: 8443
    key: "<服务端私钥>"
    users:
      - key: "<用户凭据>"
        alias: alice
    udp-mode: "on"
rules:
  - AND,((IN-TYPE,SUDOKU),(IN-USER,alice)),DIRECT
  - MATCH,REJECT
```

```yaml
# 客户端
proxies:
  - name: sudoku-v2-node
    type: sudoku
    server: proxy.example
    port: 8443
    server-key: "<服务端公钥>"
    key: "<用户私钥>"
    udp: true
    udp-mode: "on"
    conns: 2
rules:
  - MATCH,sudoku-v2-node
```

入站以非空的 `users` 列表启用 v2，出站以 `server-key` 启用。别名为空时，`IN-USER` 匹配 16 位十六进制用户 ID。TCP 流可以共享连接，`conns` 控制按需轮换的会话数，默认 2。出站 `table-type` 可用 `prefer_ascii`（默认）或 `prefer_entropy`，服务端自动识别。两端可各自设置 0 到 1 的 `padding-rate`。

| 两端的 `udp-mode` | 传输 | 服务端放行端口 |
| --- | --- | --- |
| `"on"`（默认） | TCP 走复用连接，UDP 走原生 QUIC | TCP 和 UDP |
| `"off"` | TCP 和 UDP 都经 TCP 复用 | TCP |
| `"force"` | TCP 和 UDP 都经原生 QUIC | UDP |

需要指定前置节点时，出站可以设置 `dialer-proxy`。使用原生 QUIC 时，前置节点须能中转 UDP。

使用 HTTP 反向代理时，后端监听器设置 `httpmask: {}` 和 `udp-mode: "off"`。客户端设置 `httpmask: {host: edge.example, tls: true}`，向反向代理连接并校验证书。默认使用 HTTP/2 或 HTTP/1.1，客户端设为 `udp-mode: "force"` 时需要代理前端提供 HTTP/3 和 TLS。前端须将同一会话的上传和流式下载请求送到同一后端并关闭响应缓冲。明文 HTTP 可在隔离环境中使用 `tls: false`。v1 的 `httpmask.mode`、`path-root` 和 `multiplex` 不适用于 v2 的 HTTP 传输。

## 配置 Mieru 入站

```yaml
listeners:
  - name: mieru-server
    type: mieru
    listen: 0.0.0.0
    port: 9443
    transport: TCP
    users:
      alice: replace-with-a-password
rules:
  - IN-NAME,mieru-server,DIRECT
  - MATCH,REJECT
```

`users` 是用户名到密码的映射，至少一项。`transport` 为 `TCP` 或 `UDP`，一个监听器只提供其中一种，需要两种时建两个监听器。`traffic-pattern` 是 Base64 编码的 mieru 流量模式，客户端和服务端需填写相同的值。`user-hint-is-mandatory: true` 时只接受携带用户提示的客户端。`IN-USER` 匹配用户名。密钥按两分钟时间片派生，两端时钟相差应小于一分钟。解密失败或重放的数据不会得到响应，连接保持一段随机时间后关闭。`tcp-idle-timeout` 以秒为单位，省略或设为 0 时关闭空闲超时，启用时最小为 60。服务端每 5 秒检查一次底层 TCP 连接，实际读到或写出数据都会重新计时。仍在等待握手的连接和已建立的静默会话都可能被回收。底层 TCP 每段读取另有 60 至 120 秒的期限，由主机名和 Mieru 版本决定。到期时没读到数据会继续等，已收到部分数据却未能读完该段则关闭连接。此设置不影响 UDP 监听器。

## 配置 Mieru 出站

```yaml
proxies:
  - name: mieru-relay
    type: mieru
    server: proxy.example
    port: 9443
    # port-range: 9443-9450
    transport: TCP
    username: alice
    password: replace-with-a-password
    udp: true
    # multiplexing: MULTIPLEXING_HIGH
    # handshake-mode: HANDSHAKE_NO_WAIT
rules:
  - DOMAIN-SUFFIX,via.example,mieru-relay
  - MATCH,DIRECT
```

`port` 和 `port-range` 二选一，使用端口区间时每条底层连接随机选一个端口。`multiplexing` 可选 `MULTIPLEXING_OFF`、`MULTIPLEXING_LOW`、`MULTIPLEXING_MIDDLE` 和 `MULTIPLEXING_HIGH`，级别越高越倾向在已有底层连接上复用会话，`MULTIPLEXING_OFF` 时每个会话独占一条底层连接。`handshake-mode: HANDSHAKE_NO_WAIT` 把代理请求与首段数据一起发送，省去一次往返。`udp: true` 时 UDP 流量经 mieru 会话转发，否则继续匹配后续规则。`traffic-pattern` 需与服务端一致。

`dialer-proxy` 指定连接 Mieru 服务端的前置代理或代理组。`transport: TCP` 可经 HTTP 或 SOCKS5 转发。`transport: UDP` 可使用启用了 `udp: true` 的 SOCKS5 节点，也可串联多个这样的节点。Mieru 节点自身的 `udp` 开关只控制是否接收应用的 UDP 流量。

## 配置 Hysteria v1 出站

```yaml
proxies:
  - name: hy1-relay
    type: hysteria
    server: relay.example.com
    port: 443
    up: 20 Mbps
    down: 100 Mbps
    auth-str: replace-with-a-password
    sni: relay.example.com
```

`up` 和 `down` 为必填带宽，整数按 Mbps 解释。使用 `auth` 填写 Base64 凭据时，它覆盖 `auth-str`。普通 UDP 是缺省传输，可用 `protocol: wechat-video` 选择 WeChat 封装。`protocol: faketcp` 把数据报伪装成 TCP 报文，只支持 Linux，进程需要 `CAP_NET_RAW`，不经过 `dialer-proxy`，也不使用 `ports`。需要 XPlus 时，在客户端和服务端填写相同的 `obfs` 密码。可用 `fast-open` 提前发送 TCP 数据。

`dialer-proxy` 可以选择支持 UDP 的前置节点。已对照经 SOCKS5、Shadowsocks 或 VMess 转发普通 UDP、XPlus 和 WeChat 封装。

普通 UDP 和 XPlus 可通过 `ports` 指定逗号分隔的端口和区间，例如 `8443,9000-9010`。客户端以 `hop-interval` 指定的秒数更换本地 UDP 端口并从列表中选取服务端端口，默认每十秒跳跃一次。WeChat 封装使用 `port`。

当 Hysteria v1 的前一跳是普通 VMess（含 WebSocket）时，UDP 目标在建连时固定为 `port`。只填写 `ports` 会让前置节点收到目标端口 0。需要按列表选端口时，可使用支持逐包地址的 VMess `packet-encoding: xudp` 或 `packet-encoding: packet`，也可选 SOCKS5 或 Shadowsocks。

## 配置 WireGuard 出站

`name` 和 `private-key` 必须存在。请填写有效的 Base64 私钥。显式填写 `private-key: null` 能通过配置检查，但无法建立隧道。

顶层和 `peers` 中的每个对端都可以设置三字节的 `reserved`。`AQID` 与 `[1, 2, 3]` 等效。数组中建议使用 0 到 255 的整数。数值会截去小数部分并保留低 8 位，`null` 按 0 处理。字符串必须能解析为无符号字节，例如 `"0xff"` 有效，`"256"` 无效。

单对端、IPv6 服务器端点和 SOCKS5 串联的会话沿用对端配置。配置多个对端且直连 IPv4 服务器时，收到认证回包后的后续包按固定版行为使用顶层 `reserved`。

```yaml
proxies:
  - name: wg-relay
    type: wireguard
    server: relay.example.com
    port: 51820
    ip: 10.88.0.2/32
    ipv6: fd88::2/128
    private-key: <Base64 客户端私钥>
    public-key: <Base64 对端公钥>
    udp: true
    persistent-keepalive: 25
```

`ip` 和 `ipv6` 至少填写一项。单个顶层对端通告已配置地址族的默认路由。使用 `peers` 列出多个对端时，每项需要自己的 `server`、`port`、`public-key` 和 `allowed-ips`。目的地址匹配最长前缀。`pre-shared-key` 可为对应对端额外设置 Base64 预共享密钥。`mtu` 默认为 1408，`persistent-keepalive` 以秒为单位。可通过启用 UDP 的 SOCKS5 节点设置 `dialer-proxy`。启用 `remote-dns-resolve` 后，`dns` 中的 `udp://`、`tcp://`、`tls://`、`quic://` 或 `https://` 上游地址通过 WireGuard 隧道访问。HTTPS 地址可加 `#h3=true` 使用 HTTP/3。可以使用对端可达的 IPv4 或 IPv6 DNS 地址，静态 `hosts` 仍生效。解析结果的缓存规则与 MASQUE 相同。查询的地址族由 `ip-version` 和全局 `ipv6` 决定，与是否配置隧道 IPv6 地址无关。`ip-version` 也用于解析外层 `server`，设为 `ipv6` 时需要 IPv6 对端地址。启用隧道 DNS 后，TCP 的 IP 目标也须属于允许的地址族。

WireGuard 与 AmneziaWG 的 `workers` 指定每台设备每组工作任务的数量。省略或设为 `0` 时按可用 CPU 数量启动，Linux 优先读取 CPU 亲和性。设为 `2` 时，加密、解密和入站握手处理各启动 2 个任务，所有对端共用。调试日志可查看每组启动的任务编号。为限制资源占用，Oxidepath 在首次打开设备时拒绝负数和大于 1024 的显式值。

同一 WireGuard 或 AmneziaWG 设备配置多个对端时，直连共用一个外层 UDP 源端口。通过 `dialer-proxy` 指定 SOCKS5 时，所有对端共用一次 UDP 关联。外层拨号与内层会话启动异步进行，控制器可能在代理应答前就显示内层 UDP 连接和上传字节数。确认隧道可用时，请检查实际回包。

SOCKS5 控制连接关闭或收发失败后，设备会按退避间隔（从 100 毫秒起加倍至最多 1 秒）持续重新申请 UDP 关联，直到代理恢复或设备关闭。代理可以分配新端口，也可在 `select` 代理组切换后改走新上游，已有内层 TCP 连接和 UDP 客户端可继续使用。多对端模式下收到新源地址的已认证报文时会自动漫游更新发送目标。中断期间的报文可能丢失。

普通 WireGuard 和 AmneziaWG v3 首次使用时启动隧道。若转发任务读到报文时，最长前缀选中的对端还未就绪，该报文会被丢弃，启动后不会补发。排查 UDP 首包超时时，可分别测试直接发包和先通过同一节点完成一次 TCP 回显。

对端就绪后，若尚未完成握手，WireGuard 和 AmneziaWG 为每个对端保留最近 128 个待发 IP 包。队列满时，新包会挤掉最早的包。握手成功后，保留下来的报文按入队顺序发送。首批 UDP 数据较多时，可先完成一次小流量回显再发送其余数据。

同时设置 `ip` 和 `ipv6` 时，同一 UDP 关联访问 IPv4 和 IPv6 目标共用隧道内源端口，即使两个目标由不同对端转发也一样。不同客户端的活动关联使用独立端口。隧道内的 UDP DNS、DoQ 和 HTTP/3 DoH 也会避开占用中的端口。这里的端口是对端解封装后看到的源端口，由隧道自动分配。节点的 `port` 仍指定外层 WireGuard 服务器端口。

`ip-stack.mode` 为默认值 `auto` 或 `mips` 时，隧道内 UDP 从 49152 到 65535 选择源端口。设为 `gvisor` 时，范围为 16000 到 65535。这些模式都使用 Rust 用户态网络栈。`ip-stack`、其 `mode` 或 `congestion-controller` 显式设为 `null` 时使用默认值。

`ip-stack.congestion-controller` 选择隧道内 TCP 上传时的拥塞算法，可用 `cubic`（默认）、`reno`、`bbr` 和 `bbr3`，对 WireGuard、MASQUE、OpenVPN 和 ZeroTier 节点生效，Tailscale 不读取这一项，当前源码的 Tailscale 内层 TCP 使用 BBRv3，alpha.14 发布包使用 CUBIC。线路有随机丢包时，`cubic` 和 `reno` 的上传速度会明显受限，可改用 `bbr` 或 `bbr3`。下载速度由目标服务器的算法决定，接收窗口按程序的读取速度从 256 KiB 自动增长，上限约 16 MiB。隧道内的空闲 TCP 连接每 15 秒发送一次保活探测，连续 9 次无应答时断开。

`refresh-server-ip-interval` 以秒为单位，默认值为 `0`。设置正值后，达到间隔时由新的 TCP 拨号或 UDP 关联触发对端域名解析。解析到新地址时，已有 TCP 流和 UDP 关联继续使用同一个 WireGuard 会话。多对端设备更新对应的地址映射，保留共享的外层源端口。解析失败时保留旧对端。

使用旧版 AmneziaWG 对端时，在 WireGuard 节点下添加 `amnezia-wg-option`。以下配置字段应与对端一致。

- `h1` 至 `h4` 分别用于握手请求、握手响应、Cookie 和数据。可填十进制整数或区间字符串，例如 `"41000000-41000016"`。区间上限用于接收校验，随机发送时取上限以下的值。各区间不能重叠。起始值在 0 至 4 时使用该报文类型的默认值。
- `s1` 至 `s4` 分别设置四种报文的前置填充字节数。
- `jc` 设置握手请求前发送的杂包数。长度至少为 `jmin` 字节且小于 `jmax`，两值相同时采用该固定长度。
- `i1` 至 `i5` 按顺序设置首次握手前的特殊杂包。设置正数 `itime` 后，在指定秒数内的重试可使用 `j1` 至 `j3`。两组字段各自从 1 开始连续填写。模板支持字节、计数器、Unix 时间戳、随机内容和毫秒延迟，例如 `<b 0xd101><c><wt 60><r 7>`。

当前回环已验证旧版 AmneziaWG 双栈 TCP 与 UDP 转发、Cookie 挑战和重试。

AmneziaWG v3 在同一配置下使用 `version: 3`。可继续使用 `h1` 至 `h4` 和 `s1` 至 `s4`。v3 发送时可取范围的上下界。填入 Base64 编码的 32 字节 `header-protection-key` 后，四种报文的前置填充都至少需要 12 字节。

- `content-padding-addition` 为 IP 数据帧和定时保活包设置额外填充长度，可填写整数或区间。
- `random-trailers` 随机改变握手和数据帧的长度。握手随机尾部独立于内容填充。
- `i1` 至 `i5` 可独立配置。v3 模板支持字节、Unix 时间戳和随机字段，可用 `<dz 1>` 插入一个零字节长度字段。

未启用头保护时，v3 在开始读取内层 IP 报文时取一次 `s4`。启动期间若读取先于配置生效，首包可能缺少前缀。IPv4、IPv6 和多个对端共用同一读取任务，切换对端不会重新开始采样。排查首次 UDP 超时时，可分别检查请求和应答的前缀。启用头保护时始终保留生成随机 nonce 所需的前缀。

v3 的 `rekey-timeout`、`rekey-after-time`、`reject-after-time`、`keepalive-timeout` 分别设置握手重试、密钥刷新、密钥有效期和保活的秒数。用 `max-handshake-attempts` 调整握手尝试次数，每轮最多发出该值加 2 个握手。重试期间有新数据待发时，尝试计数重新开始。可以填写固定整数或闭区间，例如 `"1-2"`。`reject-after-time` 为区间时，密钥在区间上界到期，此后不再用旧密钥收发，待发数据等新握手完成后再发送。

隧道建立后，`keepalive-timeout` 和 `persistent-keepalive` 触发的空保活包也应用内容填充。例如 `content-padding-addition: 17` 在窗口足够时将 32 字节的保活包填到 49 字节。若还设了 `s4: 9`，加上前缀共 58 字节。配置了非零内容填充范围时，`random-trailers` 不会再给保活包叠加随机长度。

握手完成时，有待发送的数据可以直接作为确认。启用 `persistent-keepalive` 后，隧道启动时也会主动与尚无业务流量的对端握手。v3 在没有待发数据时发送的空确认沿用保活包的填充设置。

v3 的重试耗尽与密钥过期边界、冷启动时的 `s4` 前缀和 Cookie 边界仍待验证。

## 配置 EasyTier 出站

EasyTier 出站使用上游 `easytier-core` 加入覆盖网络，通过其用户态协议栈转发 IPv4 TCP 和 UDP，不创建 TUN 网卡。`network-name` 必填，`network-secret` 为网络密码。`listeners` 和 `no-listener` 都省略时不监听；`no-listener: false` 时监听 `tcp://0.0.0.0:11010`。`peers` 和监听地址不能同时为空，不会隐式连接公共节点。

```yaml
proxies:
  - name: et
    type: easytier
    network-name: office
    network-secret: <网络密码>
    ipv4: 10.144.0.2/24
    hostname: laptop
    peers:
      - tcp://203.0.113.10:11010
    udp: true

dns:
  nameserver:
    - easytier://et
```

省略 `ipv4` 或设置 `dhcp: true` 时由网络分配地址。`proxy-networks` 声明本节点代理的子网，`exit-nodes`、`mapped-listeners` 以及 `enable-encryption`、`encryption-algorithm`、`private-mode`、`latency-first`、`disable-p2p`、KCP 与 QUIC 代理等开关会写入 EasyTier 配置。对端 URI 中的 `peer-public-key` 查询参数会转为对端公钥。设置 `local-private-key`、`local-public-key` 或对端公钥时自动启用安全模式；显式 `secure-mode: false` 与密钥同时出现会导致配置检查失败。

实例在首次拨号或 DNS 查询时启动，失败后按 1 秒到 30 秒退避重试。首次拨号需等待对端路由，可能超时。实例编号保存在 `state-dir` 中的 `instance_id`，默认目录为主目录下的 `easytier/<节点名>`，路径须通过安全路径检查。

目标可以是 IPv4 地址、对端主机名或 `<主机名>.et.net`。`tld-dns-zone` 可更换后缀。后缀内找不到的名称直接失败，其他域名通过 `proxy-server-nameserver` 解析为 IPv4。IPv6 目标不受支持。`easytier://<节点名>`（或 `et://`）上游按覆盖网络主机名应答 A 和 PTR 记录，TTL 为 60 秒，未知名称返回 NXDOMAIN。

外层连接使用节点的 `interface-name` 和 `routing-mark`。设置 `dialer-proxy` 时，TCP 和 UDP 对端都经该代理连接，前置节点须支持 UDP 才能使用 `udp://` 对端和打洞，手动监听不可用。mihomo 在这种配置下只能使用 TCP 对端。不支持 FakeTCP。

## 配置 ZeroTier 出站

ZeroTier 出站以叶节点身份加入一个网络，经私有用户态协议栈转发 TCP 和 UDP，不创建 TUN 网卡。`network` 为 16 位十六进制网络 ID，私有网络需在控制器上授权本节点。

```yaml
proxies:
  - name: zt
    type: zerotier
    network: 8056c2e21c000001
    identity-secret: <地址:0:公钥:私钥>
    udp: true
    remote-dns-resolve: true
```

省略 `identity-secret` 时，首次拨号生成身份并以 `0600` 权限写入 `state-dir` 下的 `identity.secret` 和 `identity.public`；日志中的节点地址即需授权的成员 ID。`state-dir` 默认为主目录下的 `zerotier/<网络 ID>-<节点名哈希>`，同时缓存 `networks.d/<网络 ID>.conf`，路径须通过安全路径检查。`planet` 指向自定义根节点文件，默认使用官方 Earth；`orbit` 列出要加入的自建根服务器组（moon），`world` 是 16 位十六进制的世界 ID，`seed` 是其中任一根节点的 10 位十六进制地址。首次启动经 planet 联系 `seed` 取得定义，之后缓存在 `state-dir` 下的 `moons.d/<world>.moon`，由 moon 的根签发的新版本会自动更新。加入后，moon 的根与 planet 的根一起参与择优，时延低的用于查询身份和中继。

节点在首次拨号时启动并请求网络配置，拨号等待控制器分配地址。目标须落在控制器下发的托管路由内，否则拨号失败。`remote-dns-resolve: true` 时，域名经隧道用 `dns` 解析，未设置 `dns` 时使用控制器下发的 DNS 服务器。`mtu` 可调低网络 MTU（1280–10000），`physical-mtu` 设置外层 UDP 分片大小（510–10324），`ip-stack` 与 WireGuard 相同。`primary-port` 为外层 UDP 端口，默认由系统分配。`secondary-port` 是第二个外层端口，用来提高打洞成功率，省略或设为 0 时由系统分配并在长时间离线后更换，`-1` 关闭。

控制器设置的网络规则在收发两个方向执行，标签、能力和归属凭据与其他成员自动交换。控制台中禁止的流量会被丢弃，表现为连接超时。

外层 UDP 使用节点的 `interface-name` 和 `routing-mark`；设置 `dialer-proxy` 时，每个远端经该代理建立 UDP 关联。

`tcp-fallback-mode` 默认为 `auto`：连续一分钟收不到公网 UDP 回包时改走 TCP 中继，UDP 恢复后断开。`force` 始终使用中继，`disable` 关闭。`tcp-fallback-relay` 可更换中继地址，默认为官方的 `204.80.128.1:443`。中继只转发 IPv4。

`remote-trace-target` 填写接收诊断事件的节点地址，`remote-trace-level` 为 0 时只发送路径和凭据事件，10 增加丢包，15 增加规则执行记录，20 增加无效报文。规则记录包含帧的前 256 字节，只应发给自己管理的节点。

## 配置 Tailscale 出站

Tailscale 出站以 tsnet 节点身份登录尾网，经私有用户态协议栈转发 TCP 和 UDP，不创建 TUN 网卡。`control-url` 默认为官方控制面，也可指向 Headscale。

```yaml
proxies:
  - name: ts
    type: tailscale
    hostname: edge
    auth-key: tskey-auth-xxxx
    udp: true
    accept-routes: true
    exit-node: auto:any
dns:
  enable: true
  nameserver:
    - tailscale://ts
rules:
  - IP-CIDR,100.64.0.0/10,ts
```

节点在首次拨号或首次 `tailscale://` 查询时启动。登录状态以 tsnet 的文件布局保存在 `state-dir`（默认为主目录下的 `tailscale`，须通过安全路径检查），其中 `tailscaled.state` 与 `tailscaled.log.conf` 权限为 `0600`，重启后沿用同一节点，无需再次提供 `auth-key`。未提供 `auth-key` 且尚未登录时，日志输出认证链接，在网页上完成认证后自动登录，无需重启。`hostname` 默认为可执行文件名，`ephemeral: true` 注册临时节点。

要在交互登录时申请节点标签，可在节点下配置 `advertise-tags: [tag:office, tag:edge]`。每个标签以小写 `tag:` 开头，名称以英文字母开头，其余字符只允许英文字母、数字和连字符。实际授予哪些标签取决于控制面策略。本项目用于回归的 Headscale 0.29.8 在预授权密钥注册时只采用密钥上的标签，若同时传入非空 `advertise-tags` 会拒绝注册。

目标可以是尾网 IP、MagicDNS 全名或短名，域名经尾网 DNS 解析；无法解析的名称立即失败。`accept-routes: true` 才使用其他节点通告的子网路由，每次启动都按当前配置决定。`exit-node` 可写对端的尾网 IP、节点名或 `auto:any`，该对端须通告出口节点。`exit-node-allow-lan-access` 与固定版一样不改变用户态转发。名称服务器 `tailscale://<节点名>` 或 `ts://<节点名>` 经同名出站回答 MagicDNS，尾网外名称转给控制面下发的解析器，没有解析器时返回 SERVFAIL。

控制面下发已知公共 DNS 地址时，优先经 HTTPS POST 查询。普通 IP 地址可在 500 毫秒后经 UDP 和 TCP 查询，同一服务商同一地址族的备用地址再等 200 毫秒。编码了 NextDNS 配置的 IPv6 地址仅走 HTTPS。显式 HTTPS 只接受固定版已知的服务商和路径（包括带配置标识的 NextDNS 和 Control D），使用系统根证书和 TLS 1.3，可协商 HTTP/2。未知 HTTPS 地址不转给系统 DNS。控制面下发的 HTTP 对端也使用 POST。同一解析器的 HTTP/1.1 查询可以复用刚归还的连接。多条连接同时完成时，排队的查询可以分别接手这些连接，无须等待新连接握手。没有查询等待时，每个解析器只保留一条空闲连接。对端仅改名时，MagicDNS 使用新名称，已建立的解析连接继续复用。解析器或路由变化时重新建连，空闲连接在 10 秒后关闭。这些规则只适用于尾网解析器。

控制面连接只信任系统根证书，自签证书可用 `SSL_CERT_FILE` 指定，`tls.custom-certificates` 不生效。控制面与 DERP 连接使用节点的 `interface-name`、`routing-mark` 和 `dialer-proxy`。

与对端通信时优先经 UDP 直连。节点向各 DERP 区域做 STUN 探测，选出时延最低的归属区域，并通告本机和公网地址，再与对端互发探测打洞。直连建立前以及失效后，数据经 DERP 中继，不会中断。设置了 `dialer-proxy` 时，直连的 UDP 也经前置代理发出，前置节点须支持 UDP。UDP 完全不通时改按 TLS 握手时延选择归属区域。路由器支持 NAT-PMP、PCP 或 UPnP 时会自动申请端口映射，把映射地址一并通告，节点关闭时释放；设置了 `dialer-proxy` 时不申请。两端都是对称型 NAT 且都没有端口映射时无法直连，此时若尾网中有节点提供 UDP 中继（`tailscale set --relay-server-port`）且访问规则授权使用（`tailscale.com/cap/relay`），数据经该节点中继，否则经 DERP。本机不为其他节点提供中继。

`exit-node: auto:any` 在控制面标为推荐的在线出口中，选择归属区域时延最低的一个，时延变化后会重新选择。没有可用出口时，发往尾网外的连接失败，不会改走本机网络。

## 配置 Hysteria2 入站

```yaml
listeners:
  - name: hy2-server
    type: hysteria2
    listen: 127.0.0.1
    port: 10444
    users:
      example: replace-with-a-password
    certificate: server.pem
    private-key: server-key.pem
rules:
  - IN-NAME,hy2-server,DIRECT
  - MATCH,REJECT
```

Hysteria2 使用 UDP 端口接收 QUIC 会话，并通过 HTTP/3 验证密码，密码可以包含中文等 UTF-8 字符。会话可并发转发 TCP 和 UDP。入站还接受 [sing-mux](#流量复用) 和 UDP over TCP（UoT v1、v2），可在同一条流上传递发往不同地址的 UDP 数据报。用户名可用于 `IN-USER` 和连接元数据，`IN-TYPE` 使用 `Hysteria2`。可设置 `client-auth-type` 和 `client-auth-cert` 验证客户端证书。使用混淆时，客户端和监听器分别配置相同的 `obfs`（`salamander` 或 `gecko`）与 `obfs-password`。

可设置 `masquerade` 为 `file:///srv/hysteria2-site` 或 `https://origin.example.com/site`。普通 HTTP/3 请求和未通过认证的请求会交给文件站点或反向代理。认证后可以在同一条 QUIC 连接访问站点和打开代理流。文件站点支持 HTTP 条件请求及一个或多个字节范围。反向代理使用入站请求的 `Host`，合并配置 URL 的路径和查询参数，并按现有路由选择上游出站。

在 `type: hysteria2` 的监听器下设置 `realm-opts`，可用该监听器的 UDP 端口进行 STUN 发现和 Realm 注册。普通 QUIC 客户端仍可直接连接该端口。信令与 STUN 配置字段与 Hysteria2 出站相同，信令请求可另用 `realm-opts.proxy` 指定出站。热重载移除监听器时会向信令服务注销。直接退出或重启进程时，已有注册留到租约过期。使用外部信令服务时，这段时间内用同一名称重新注册可能收到 HTTP 409。需要立即复用名称时，可先热重载移除该监听器。

## 配置 Hysteria2 Realm 信令监听器

```yaml
listeners:
  - name: realm-signaling
    type: hysteria2-realm
    listen: 127.0.0.1
    port: 10445
    token: replace-with-a-token
    certificate: realm.pem
    private-key: realm-key.pem
```

Realm 客户端和服务端使用同一个信令 URL、令牌及 Realm 名称进行注册和连接协商。填写证书和私钥可启用 TLS，省略两者时使用 HTTP。`max-realms` 默认 65536，`max-realms-per-ip` 默认 4，填 `0` 可关闭对应限额。设置 `trusted-proxy-header` 后，监听器在该请求头的首项能解析为 IP 时，使用该地址计算每 IP 限额。`realm-name-pattern` 可自定义 Realm 名称匹配式。保持监听器配置相同的热重载会保留注册和会话。

## 配置 Hysteria2 出站

```yaml
proxies:
  - name: hy2-relay
    type: hysteria2
    server: proxy.example
    port: 443
    password: your-password
    sni: proxy.example
rules:
  - DOMAIN-SUFFIX,via.example,hy2-relay
  - MATCH,DIRECT
```

客户端通过 HTTP/3 认证，在同一 QUIC 连接上承载多个 TCP 流和 UDP 会话。`sni` 默认取 `server`，`alpn` 默认协商 `h3`。可指定 `name-cert-verify`、证书 `fingerprint` 以及客户端 `certificate` 和 `private-key`。服务端允许 UDP 时即可转发数据报，`udp-mtu` 可调整出站分片大小，默认为 1197 字节，并受当前 QUIC 数据报大小限制。

使用混淆的节点需设置 `obfs: salamander` 或 `obfs: gecko`，以及与服务端相同的 `obfs-password`。Gecko 可通过 `obfs-min-packet-size` 和 `obfs-max-packet-size` 设置填充后的包大小范围，默认分别为 512 和 1200 字节。

上游为同一服务提供多个 UDP 端口时，可用 `ports: "443,8443-8445"` 开启端口跳跃。客户端从列表中随机选择初始端口，之后在同一 QUIC 会话内定期重新选择。`hop-interval` 接受秒数或范围，例如 `"15-30"`。默认间隔为 30 秒，最小为 5 秒。

Hysteria2 使用 `dialer-proxy` 时，初始端口也从 `ports` 选取。经 SOCKS5、Shadowsocks、Trojan 或使用 XUDP、PacketAddr 的 VMess 连接时，切换目标端口会保留同一条 UDP 关联。普通 VMess 只能在握手时指定目标，后续继续使用首次选中的端口。

`handshake-timeout` 以秒为单位设置独立握手期限，多个请求可等待同一次连接。省略或小于等于零时沿用调用方的期限。`up` 和 `down` 设置发送和接收带宽，例如 `up: "20 Mbps"` 和 `down: "50 Mbps"`，纯整数按 Mbps 解释。认证时客户端向服务端发送 `down`。客户端在 `up` 为正且上游允许固定带宽时，按本地 `up` 和服务端公布的非零接收上限中较小者发送。上游要求 `auto` 或 `up` 为零时使用 BBR。

配置 `realm-opts` 时，客户端先通过 STUN 查找外部地址，再向信令服务交换地址并建立 QUIC 连接。YAML 出站仍需填写 `server` 和 `port`，实际数据地址由 Realm 信令返回。Realm 与 `ports` 端口跳跃互斥，STUN 和数据连接使用直连 UDP。以下字段写在 `proxies` 对应节点中。

```yaml
    realm-opts:
      enable: true
      server-url: https://realm.example
      token: replace-with-a-token
      realm-id: relay
      stun-servers: ['stun.example:3478']
```

`realm-opts.sni` 和证书验证设置用于 HTTPS 信令服务，节点自身的 `sni` 和证书验证设置用于 QUIC 数据端。

文件和远程订阅可导入 `hysteria2+realm://` 与 `hy2+realm://` 分享链接。链接的用户信息是信令令牌，主机与端口组成 HTTPS 信令地址，路径是 Realm 名称。用 `auth` 指定数据端密码，用多个 `stun` 参数指定不同的 STUN 服务器，解析失败的服务器会被跳过。

`cwnd` 设置认证后 BBR 的初始拥塞窗口，单位为包，每包按 1280 字节计算。省略或设为零时使用 32 包。Oxidepath 将非零且小于 4 的值按 4 包处理，并限制极大值以避免溢出。

`bbr-profile` 可选 `standard`、`conservative` 或 `aggressive`。省略、留空或传入未知值时使用 `standard`。BBR 模式下，档位调整启动和带宽探测的参数，包括发送节奏、窗口增益及启动阶段退出条件。带宽采样、窗口和发送节奏按 mihomo 使用的 BBR 实现。

`initial-stream-receive-window` 和 `initial-connection-receive-window` 以字节设置 QUIC 在握手中通告的初始流接收窗口和连接接收窗口。`max-stream-receive-window` 和 `max-connection-receive-window` 设置相应的自动增长上限。四项均可省略或设为零，以使用流窗口 8 MiB、连接窗口 20 MiB 的默认值。客户端按读取速度和 RTT 调整窗口。增长上限低于初始值时，相应窗口保持初始大小。

上游支持 ECH 时，可设置 `ech-opts.enable: true`。用 `ech-opts.config` 提供 Base64 配置列表，或省略该字段并通过 DNS HTTPS 记录获取配置。DNS 查询默认使用 `sni` 或服务器名称，也可通过 `ech-opts.query-server-name` 覆盖。

## 配置 TUIC 入站

```yaml
listeners:
  - name: tuic-server
    type: tuic
    listen: 127.0.0.1
    port: 10445
    token:
      - replace-with-a-v4-token
    users:
      20c69ac0-c42a-405d-b78e-4733c4341950: replace-with-a-v5-password
    certificate: server.pem
    private-key: server-key.pem
rules:
  - IN-NAME,tuic-server,DIRECT
  - MATCH,REJECT
```

同一 UDP 监听端口可用 `token` 列表认证 TUIC v4 客户端，并使用 `users` 中的 UUID 和密码认证 v5 客户端，支持接受 0-RTT 早期 QUIC 连接。可只配置需要的版本。v5 的 UUID 用作连接元数据和 `IN-USER` 的入站用户名。客户端可选择原生数据报、QUIC 单向流或 UoT v1/v2。

## 配置 TUIC 出站

```yaml
proxies:
  - name: tuic-relay
    type: tuic
    server: proxy.example
    port: 443
    uuid: 20c69ac0-c42a-405d-b78e-4733c4341950
    password: your-password
    udp-relay-mode: native
rules:
  - DOMAIN-SUFFIX,via.example,tuic-relay
  - MATCH,DIRECT
```

TUIC v5 使用 `uuid`、`password` 和 QUIC 的 TLS 会话认证。可用 `ip` 指定拨号地址，`sni` 仍默认取 `server`。`udp-relay-mode: native` 使用 QUIC 数据报，必要时分片。设置 `udp-relay-mode: quic` 可通过 QUIC 单向流传输数据报。

TUIC v4 和 v5 用 `congestion-controller` 选择发送端的拥塞算法。省略或填写 `null` 时，`listeners` 内的命名监听器使用 BBR，顶层 `tuic-server` 与出站节点使用 CUBIC。显式传空字符串或未知名称时使用 CUBIC。`bbr` 和 `bbr_meta_v2` 的初始窗口受 `cwnd` 控制，单位为包，省略或设为 0 时使用 32 包。`cubic` 和 `new_reno` 使用 Quinn 的控制器，初始窗口为 40 KiB，忽略 `cwnd`。旧的 `bbr_meta_v1` 也可使用，初始窗口同样由 `cwnd` 控制。

设置 `udp-over-stream: true` 可使用 QUIC 双向流传输 UDP，`udp-over-stream-version` 支持 `1` 和 `2`，默认版本为 `1`。

`recv-window-conn` 设置每条 QUIC 流的接收窗口，`recv-window` 设置整个连接的接收窗口，单位均为字节。省略或设为 `0` 时，相应窗口从默认上限的十分之一开始并自动增长，流上限为 15 MiB，连接上限为 64 MiB。指定正值时，初始窗口和上限均使用该值。配置校验会拒绝负数与超出 QUIC 范围的整数。

设置 `token` 时启用 TUIC v4（使用 BLAKE3 认证并读取连接响应，`request-timeout` 默认 `8000` 毫秒），否则使用 TUIC v5。客户端按 TCP 和 UDP 分别维护 QUIC 连接池，用 `max-open-streams` 控制单条连接的并发流上限（默认 `100`），流关闭后与 mihomo 一致延迟 5 秒归还计数，空闲超过 30 分钟的多余连接自动回收。设置 `reduce-rtt: true` 启用 0-RTT 握手，服务端拒绝 0-RTT 时自动回退 1-RTT 重发认证。另支持 `cwnd`、`bbr-profile` 和 `max-datagram-frame-size`。设置 `ech-opts.enable: true` 后，QUIC 握手使用 ECH，配置来源与其他 TLS 出站相同。未设置 `alpn` 时发送 `h3`。

## 配置 ShadowQUIC 出入站

```yaml
proxies:
  - name: shadowquic-exit
    type: shadowquic
    server: proxy.example.com
    port: 8443
    username: example-user
    password: replace-with-a-shared-password
    sni: origin.example.com
    quic-versions: [v1]

listeners:
  - name: shadowquic-in
    type: shadowquic
    listen: 127.0.0.1
    port: 8443
    users:
      - username: example-user
        password: replace-with-a-shared-password
    jls-upstream:
      addr: origin.example.com:443
      sni: origin.example.com
    quic-versions: [v1]
```

客户端用户名、密码和 SNI 需与监听器对应配置一致。监听器通过 JLS 认证连接，将未认证的 QUIC 流量转给 `jls-upstream.addr`。默认 ALPN 为 `h3`，可在两端设置相同的 `alpn`。默认使用 QUIC v1，也可在两端指定 `quic-versions: [v2]`。

出站按 `quic-versions` 的顺序选择版本。例如设置 `[v2, v1]` 时，先用 v2 发起握手。监听器将本地不支持的版本转给 `jls-upstream.addr`。上游回复的版本列表包含 v1 且不含 v2 时，客户端在原 UDP 套接字上用 v1 重连。上游保持静默时，客户端不会仅因超时切换版本。

设置 `congestion-controller` 可选择发送端的初始拥塞算法。监听器省略这个字段时使用 BBR，出站省略时使用 CUBIC。显式写空字符串时两端都用 CUBIC。选择 `bbr` 或 `bbr_meta_v2` 时，可用 `cwnd` 指定初始窗口的包数，默认 32。选择 `cubic` 或 `new_reno` 时以 32 个初始 MTU 启动，`cwnd` 不影响这个窗口。带宽协商成功后按下文的结果切换。

两端均设置 `zero-rtt: true` 后，首次连接仍需完整握手。客户端取得可用的会话票据后，QUIC v1 和 v2 重连时都可在收到服务端握手响应前发送 ShadowQUIC 请求和首批 TCP 数据。监听器验证 JLS 用户并接受早期数据后即可转发。早期数据可能被重放，不能接受重复执行的业务应保持此选项关闭。

如果监听器更换票据密钥或停用 0-RTT，使用旧票据发送的早期请求可能失败。客户端不会自动重发被拒的请求。下一次请求会重新建立连接，能否继续发送早期数据取决于新票据。

监听器的 `max-idle-time` 单位为毫秒，默认 30000。客户端对服务端通告的非零超时采用 5 秒下限。若监听器设置小于 5000 的值，服务端可能先清理连接，客户端在自己的超时到达前复用旧连接时请求可能失败。

回退上游的 UDP 请求默认以 `Inner` 类型匹配规则，控制器把这类请求的进程名显示为 `mihomo`。可在 `jls-upstream` 下用 `proxy` 指定支持 UDP 的出站，或用 `rate-limit` 按每秒比特数分别限制两个方向，默认值 0 表示不限速。初次转发时已缓存的请求包不扣减发送额度。

已认证客户端可通过连接统计扩展查询丢包数、发包数、往返时间（毫秒）和当前 MTU。初始 MTU 为 1280 字节。首次测得往返时间之前，客户端和监听器都以 100 毫秒估计往返时间，首次探测超时为 200 毫秒。客户端与监听器都可设置 `disable-mtu-discovery: true` 关闭路径 MTU 探测。默认在握手确认后，至少等待 5 个平滑往返时间才发送探测包，后续探测也遵守这一间隔。用户管理扩展返回不可用。

两端都可以设置 `up`（发送带宽）和 `down`（接收带宽）。整数按 Mbps 解析，`down: 16`、`down: 16 Mbps` 和 `down: 2 MBps` 等价。出站任意一项大于零时，每条新连接在认证后发起一次 Brutal 带宽协商。业务流无需等待协商完成。对端不支持该扩展或协商超时时，连接继续使用原拥塞控制器。

默认情况下，客户端的 `down` 决定服务端发送速率，服务端可用非零 `up` 进一步限制它。客户端的 `up` 决定其发送速率，服务端可用非零 `down` 进一步限制它。例如客户端设 `up: 8`、`down: 16`，服务端设 `up: 12`、`down: 10`，则客户端和服务端的目标发送速率分别为 8 Mbps 和 12 Mbps。

客户端未通告接收带宽时，服务端通常回复自动模式，双方使用 BBR。监听器设置 `ignore-client-bandwidth: true` 且未设接收带宽时，也会回复自动模式。若同时设置了非零 `down`，监听器只回应通告了非零接收带宽的协商请求，其他业务流仍可使用。

UDP 默认通过 QUIC 数据报传输。出站设置 `udp-over-stream: true` 后改用 QUIC 流，可转发超过单个 QUIC 数据报上限的 UDP 包。出站可通过 `dialer-proxy` 使用支持 UDP 的 SOCKS5 节点。

两端均可通过 `max-datagram-frame-size` 设置接收的 QUIC 数据报帧上限，默认 1400 字节。设为 `-1` 进入 QUIC 数据报仅发送模式。可用 UDP 载荷要扣除 QUIC 帧和 ShadowQUIC 上下文 ID 的开销，并受路径 MTU 限制。

## 配置 VMess 出站

```yaml
proxies:
  - name: vmess-relay
    type: vmess
    server: proxy.example
    port: 443
    uuid: 20c69ac0-c42a-405d-b78e-4733c4341950
    alterId: 0
    cipher: auto
    tls: true
    servername: proxy.example
    udp: true
    packet-encoding: xudp
rules:
  - DOMAIN-SUFFIX,via.example,vmess-relay
  - MATCH,DIRECT
```

`alterId` 为必填项。`alterId: 0` 使用 VMess AEAD 认证，正数使用老式认证。`cipher` 支持 `auto`、`aes-128-gcm`、`chacha20-poly1305`、`aes-128-cfb`、`none` 和 `zero`。AES-GCM 与 ChaCha20-Poly1305 可通过 `global-padding: true` 启用数据帧填充，通过 `authenticated-length: true` 启用长度认证。

VMess 默认使用 TCP，也可通过 `network: ws` 或 `network: grpc` 指定传输。WebSocket 路径与请求头通过 `ws-opts` 设置，gRPC 服务名通过 `grpc-opts.grpc-service-name` 设置。`udp: true` 默认将一个会话绑定到首个目标。设置 `packet-encoding: xudp` 或 `packet-encoding: packetaddr` 可在同一会话内转发多个目标。

VMess 和 VLESS 复用下节的 WebSocket early data、HTTP 和 HTTP Upgrade 设置。VMess 的 gRPC 可使用明文 HTTP/2，或通过 `tls: true` 启用 TLS。

VMess 的 TCP 和 gRPC 节点可使用 Reality。使用下文 VLESS 出站的 `tls`、`servername`、`client-fingerprint` 和 `reality-opts` 设置。

## 配置 VLESS 出站

```yaml
proxies:
  - name: vless-relay
    type: vless
    server: proxy.example
    port: 443
    uuid: 20c69ac0-c42a-405d-b78e-4733c4341950
    network: tcp
    tls: true
    servername: proxy.example
    udp: true
rules:
  - DOMAIN-SUFFIX,via.example,vless-relay
  - MATCH,DIRECT
```

`uuid` 填服务器分配的 UUID。TCP 传输可使用明文或 TLS。`tls: true` 时，`servername` 默认取 `server`，证书使用系统信任库校验，TCP 传输的 `alpn` 可按服务器配置指定。`udp: true` 默认使用 XUDP，设置 `packet-encoding: packetaddr` 可切换到 packetaddr。

连接 Vision 服务端时，在 TCP 节点上设置 `flow: xtls-rprx-vision` 和 `tls: true`，服务端需支持 TLS 1.3。若已配置 VLESS 加密（`encryption`），也可在不启用外层 TLS 时直接使用 Vision。启用 `udp: true` 时使用 XUDP 转发 UDP。

VLESS 加密支持 `mlkem768x25519plus` 套件，可用 `oxidepath generate vless-x25519` 或 `oxidepath generate vless-mlkem768` 生成密钥对与默认配置片段。出站节点设置 `encryption: "mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<填充>].<公钥...>"`，命名 VLESS 入站监听器设置 `decryption: "mlkem768x25519plus.<native|xorpub|random>.<秒数或范围>[.<填充>].<私钥或种子...>"`。多把公钥或私钥按 `.` 串联顺序匹配；`0s` 禁用服务端 0-RTT 票据发放。配置了有效 `decryption` 的 VLESS 监听器无需证书或 `allow-insecure: true` 即可直接监听，无效 `decryption` 与 mihomo 一致在 `-t` 检查通过、运行期跳过绑定。可与明文 TCP、TLS、WebSocket、gRPC、XHTTP 及 Vision 组合，也支持 `vless://` 订阅链接中的 `encryption` 参数。

WebSocket 节点使用 `network: ws`，并在 `ws-opts.path` 和 `ws-opts.headers` 中填写服务端要求的路径及请求头。WSS 使用 HTTP/1.1 升级，SNI 默认取 `ws-opts.headers.Host`，未设置该头时用 `server`。HTTP Upgrade 节点设置 `ws-opts.v2ray-http-upgrade: true`，并可通过 `ws-opts.v2ray-http-upgrade-fast-open: true` 提前发送 VLESS 请求头。

`ws-opts.max-early-data` 设置可随握手发送的字节数。默认将编码后的数据追加到路径，也可通过 `ws-opts.early-data-header-name` 指定请求头。路径中的 `?ed=2048` 会覆盖这两项，使用 `Sec-WebSocket-Protocol` 请求头发送最多 2048 字节。`ed` 从路径中删除后，其余查询参数按键名排序重新编码。路径按 URL 解析，相对路径会补上前导 `/`，`#` 之后的片段不会发送；路径含无效的百分号转义时连接失败。

HTTP 节点使用 `network: http`。`http-opts.method` 默认是 `GET`，`http-opts.path` 默认是 `/`。可提供路径列表，并在 `http-opts.headers` 中为每个请求头提供值列表。每次连接从各列表中随机选一项。

VMess 与 VLESS 出站使用 XUDP 时，首帧标识取决于原始 UDP 源地址与端口。同一进程中，保留源套接字、关闭隧道后再向其他目标发送，仍使用相同标识。更换源地址或端口会改变标识。作为前置代理且没有原始 UDP 来源时，首帧省略标识。后继帧也不携带它。

VMess 和 VLESS 的原生 HTTP/2 节点使用 `network: h2`。`h2-opts.host` 为候选主机名列表，默认使用 `www.example.com`，`h2-opts.path` 默认是 `/`。启用 TLS 时，客户端使用 `h2` ALPN。VLESS 选用这种传输并打开 `udp: true` 时，可用 `packet-encoding: xudp` 或 `packet-encoding: packetaddr`，同一 UDP 会话的多个目标共用一条 HTTP/2 流。

gRPC 节点使用 `network: grpc`。`grpc-opts.grpc-service-name` 默认是 `GunService`，可改为与监听器一致的名称或完整路径。可用 `grpc-opts.grpc-user-agent` 自定义请求头。

VLESS、VMess 和 Trojan 的 gRPC 出站默认共用一个 HTTP/2 传输池，TCP 流和 UDP 会话均可复用连接。`grpc-opts.max-connections` 限制传输池中的条目数，`min-streams` 指定开新条目前优先在现有条目上复用的并发流数。`max-connections` 未设为正数时，可用 `max-streams` 指定每个条目复用的并发流数。上游通过 HTTP/2 限制单条连接的流数时，一个池条目可使用多条物理连接。`ping-interval` 以秒计，连接在这段时间内未收到数据时发送 HTTP/2 PING，设为 `0` 时禁用。

这些整数参数也接受带引号的数值，例如 `max-streams: "2"`。参数值为 `null` 时使用缺省设置。

VMess 和 VLESS 使用 `tls: true` 时可设置 `ech-opts.enable: true`，适用于上述 TLS 传输及 VLESS Vision。`ech-opts.config` 接受 Base64 编码的 ECH 配置列表。省略该字段时，客户端查询 SNI 对应的 DNS HTTPS 记录，可用 `ech-opts.query-server-name` 指定查询名称。

VLESS Reality 节点设置 `tls: true`、服务端要求的 `servername` 和 `client-fingerprint`，例如 `chrome` 或 `firefox`。在 `reality-opts.public-key` 填服务端公钥，在 `reality-opts.short-id` 填服务端分配的十六进制 Short ID。服务端支持混合密钥交换时，可设置 `reality-opts.support-x25519mlkem768: true`。已验证 `network: tcp`、TCP 上的 Vision、`network: grpc` 和 `network: xhttp`。

XHTTP 节点使用 `network: xhttp`，在 `xhttp-opts.path` 和 `xhttp-opts.host` 中填写服务端要求的路径和 Host。默认使用 HTTP/2，设置 `alpn: [http/1.1]` 切换到 HTTP/1.1。可使用明文、TLS 或 Reality。`xhttp-opts.mode` 可选 `stream-one`、`stream-up`、`packet-up`。默认 `auto` 在 Reality 下选择 `stream-one`，其余情况选择 `packet-up`。

`xhttp-opts.x-padding-bytes`、`sc-max-each-post-bytes`、`sc-min-posts-interval-ms` 接受整数或范围字符串。默认填充位于 `Referer` 的 `x_padding` 参数。可启用 `x-padding-obfs-mode`，用 `x-padding-placement` 将填充放在 `header`、`queryInHeader`、`query` 或 `cookie`，并设置对应的 `x-padding-key`、`x-padding-header` 和 `x-padding-method`。会话 ID 和上行序号可通过 `session-placement`、`seq-placement` 设置在路径、请求头、查询参数或 Cookie；分包上行数据可使用 `uplink-data-placement` 放在请求体、请求头或 Cookie。`session-table` 和 `session-length` 控制会话 ID 字符表和长度。设置 `no-grpc-header: true` 可省略流式上传默认的 `Content-Type: application/grpc`。与 mihomo 相同，未在 `xhttp-opts.headers` 设置 `User-Agent` 时，请求带上 Chrome `fetch()` 的 `User-Agent`、`Sec-CH-UA`、`Sec-Fetch-*`、`Priority`、`Cache-Control`、`Pragma` 和 `Accept` 等请求头，版本号按当前日期推算并在进程内固定。`User-Agent` 填 `chrome`、`edge`、`firefox` 或 `safari` 时改用对应浏览器的请求头，填 `curl` 只发送 curl 的 `User-Agent`，填 `golang` 使用 Go 客户端的默认值，填其他值时原样发送且不添加其他请求头，填空字符串时省略该请求头。`headers` 中已设置的 `Accept`、`Cache-Control`、`Pragma` 和 `Priority` 保持不变。`max-receive-buffer-per-stream` 设置 HTTP/2 每个流的接收窗口，单位为字节，默认 4 MiB，取值范围 0 至 2147483647，填 `0` 使用默认值。`download-settings` 中的同名字段设置独立下载端点的取值，省略时沿用主配置。

当上行和下行通过不同端点时，可在 `xhttp-opts.download-settings` 覆盖 `server`、`port`、`tls`、`alpn`、`servername`、`host`、`path`、`headers` 及证书和握手选项。缺省值继承上行配置。显式 `stream-one` 不能配置独立下载端点。节点在 Reality 下使用 `auto` 时，设置独立下载端点会选择 `stream-up`。

设置 `alpn: [h3]` 和 `tls: true` 可使用 HTTP/3。上行和独立下载端点可以分别使用 HTTP/1.1、HTTP/2 或 HTTP/3。HTTP/3 使用 TLS，可配置 ECH。

在 `xhttp-opts.reuse-settings` 配置跨会话连接池（XMUX）。填写 `{}` 可启用默认复用。HTTP/1.1 的 `packet-up` 会复用已完成请求的上传连接，各下载请求使用独立连接。HTTP/2 和 HTTP/3 可在同一连接上承载多条流。启用主池后，独立下载端点默认继承主池参数，也可通过 `download-settings.reuse-settings` 单独设置。

```yaml
xhttp-opts:
  path: /tunnel
  mode: stream-up
  reuse-settings:
    max-concurrency: 8
    h-max-reusable-secs: "60-120"
    h-keep-alive-period: 15
```

`max-concurrency` 限制每个池条目同时承载的会话数，`max-connections` 控制池条目数。现有条目均达到并发上限时，会新建条目。`c-max-reuse-times` 和 `h-max-request-times` 分别控制条目的复用和使用次数，`h-max-reusable-secs` 控制条目的复用时限。到期时已有会话可继续传输，新会话不再复用该条目。这些字段接受整数或范围字符串。HTTP/1.1 的池条目可包含多条物理连接。HTTP/2 和 HTTP/3 的 `h-keep-alive-period` 以秒计，`0` 使用协议默认间隔，负数关闭保活。

## 选择出站代理

保留 SOCKS5 示例中定义 `socks-relay` 的 `proxies`，新增下方的 `proxy-groups`，并替换 `rules`。`select` 组可包含内置策略、已配置的出站和其他 `select` 组。

```yaml
proxy-groups:
  - name: Egress
    type: select
    proxies: [socks-relay, DIRECT]
    default-selected: DIRECT
rules:
  - MATCH,Egress
```

通过 `GET /group` 或 `GET /proxies/Egress` 查看可选成员 `all` 和当前成员 `now`。向 `PUT /proxies/Egress` 发送 `{"name":"socks-relay"}` 切换后续连接的出站。已建立的 TCP 流和 UDP 会话继续使用各自的原出站。规则模式遇到 `disable-udp: true` 的组或不支持 UDP 的选中出站时，继续匹配下一条规则。

默认将选择保存到配置目录的 `oxidepath-selected.json`，热重载及重启时恢复。已保存的成员从组内移除时，选择组的第一个可用成员。设置 `profile: {store-selected: false}` 会在重载和重启后回到配置指定的默认选择。使用 `mode: global` 时，流量交给 `GLOBAL` 组。未显式定义 `GLOBAL` 时，内核按配置顺序创建该组，默认选择 `DIRECT`。`fallback`、`url-test` 和 `load-balance` 在拨号遇到 `connection refused` 时会立即异步触发组健康检查（受 1 秒冷却节流），其他错误在 `timeout`（默认 5 秒）窗口内累计达到 `max-failed-times`（默认 5）次后触发检查并在单次拨号重试周期内切换节点。`fallback` 通过 `PUT /proxies/{组名}` 固定不存活成员时会同步探测，固定成员失效后自动清空固定状态；`url-test` 失效时保留固定记录直至 `DELETE /proxies/{组名}`。

从 mihomo 迁移时，可沿用原配置目录。启动时若目录中有 mihomo 的 `cache.db`，程序会只读打开，导入代理组选择、`/storage` 内容、IPv4 和 IPv6 fake-IP 映射及代理订阅的流量信息，分别写入 `oxidepath-selected.json`、`oxidepath-storage.json`、`oxidepath-fakeip.json`、`oxidepath-fakeip6.json` 和 `oxidepath-subscriptions/`。已存在的同名文件不会被覆盖，因此导入只在首次启动时生效。mihomo 被强制结束时未保存 fake-IP 分配位置，此时与 mihomo 一样从头分配并丢弃旧映射。`cache.db` 损坏时记 `warning` 级 `[CacheFile] import …` 日志后忽略。选择、DNS 缓存与 `/storage` 的读写失败同样记 `[CacheFile]` 前缀的 `warning` 日志。订阅的 ETag 不导入，首次刷新会完整下载一次。`-t` 检查配置时不导入。

## 加载代理订阅

```yaml
proxy-providers:
  nodes:
    type: file
    path: ./nodes.yaml
proxy-groups:
  - name: Egress
    type: select
    use: [nodes]
rules:
  - MATCH,Egress
```

`nodes.yaml` 放在配置目录中，包含 `proxies` 列表，节点格式与主配置的 `proxies` 相同。将 `type` 改为 `http` 并提供 `url`，可从 HTTP(S) 地址下载订阅。通过 `proxy` 指定节点或代理组，`DIRECT` 表示直连；不指定时按当前模式和规则选路。`path` 指定本地缓存，`interval` 指定刷新秒数。`type: inline` 则在 `payload` 中直接填写节点。

订阅的 `payload` 中，每个节点直接列出的字段都要有值。不需要的字段应省略，例如删去 `udp: null`。这个检查先于 `filter` 执行，也适用于文件和 HTTP 订阅的备用节点。

文件和 HTTP(S) 订阅也可使用逐行节点链接，支持明文和整份标准 Base64 编码。开发版支持 SOCKS、HTTP(S)、Shadowsocks、ShadowsocksR、AnyTLS、Trojan、Hysteria v1、Hysteria2、VLESS、VMess、TUIC v4/v5 和 Mieru（`mierus://`）链接。节点按链接片段命名，同名链接会加 `-01`、`-02` 等后缀，后缀已被占用时继续编号。`mierus://` 链接按成对的 `port` 与 `protocol` 查询参数展开为多个节点（支持端口范围），默认名称按 `#片段`、`profile`、服务器地址的优先级拼成 `<基名>:<端口>/<协议>`，支持 `multiplexing`、`handshake-mode` 与 `traffic-pattern`。其他协议仍可使用 YAML 配置已支持的出站。

链接按 Go `net/url` 的规则解析，解析失败的行被跳过。`ss://` 链接的用户信息建议使用无填充的 URL 安全 Base64（SIP002）。与固定版相同，长度不是 4 的倍数且含 `+` 或 `/` 的无填充标准 Base64 会截掉密码末尾的字节，带填充且含 `-` 或 `_` 的编码也会截断密码，节点因此无法连接或整份订阅加载失败。整段编码的旧式 `ss://` 链接接受标准和 URL 安全两种字母表，可带填充。

Trojan 链接支持 TCP、WebSocket、HTTP Upgrade 和 gRPC，可通过查询参数配置 SNI、TLS 选项、路径或服务名，`host` 设置 WebSocket 与 HTTP Upgrade 的 `Host` 请求头。Hysteria v1 的 `hysteria://` 链接需要明确端口，可配置 `peer`、`auth`、`protocol`、`obfs`、`alpn`、`insecure` 和 `up`、`down`。省略 `up` 或 `down` 时可分别使用 `upmbps`、`downmbps`。Hysteria2 链接支持 `hysteria2://` 和 `hy2://`，省略端口时使用 `443`。IPv4 地址、域名和带方括号的 IPv6 地址都可使用逗号分隔的端口列表或端口范围。认证信息按 URL 转义解码，例如 `%40` 表示 `@`。转义无效的链接会被跳过。查询参数支持 `obfs`、`obfs-password`、`sni`、`insecure`、`pinSHA256`、`alpn`、`up` 和 `down`。

VLESS 链接支持 TCP、WebSocket、HTTP Upgrade、gRPC、HTTP、HTTP/2 和 XHTTP 的传输选项。`type=tcp&headerType=http` 使用 HTTP 传输，`type=http` 使用 HTTP/2。WebSocket 的 `ed` 和 `eh` 配置早期数据，HTTP Upgrade 的 `ed` 启用 Fast Open。XHTTP 的 `extra` JSON 可配置请求布局、连接复用和独立下载端点。

VMess 链接支持 Base64 JSON 格式和 Xray AEAD URI 格式；JSON 链接使用 `ps` 命名，支持 TCP、WebSocket、HTTP Upgrade、gRPC、HTTP 和 HTTP/2 选项。Xray AEAD URI 使用与 VLESS 相同的基础传输参数。

TUIC 链接同时支持 v5（`UUID:密码`）与 v4（单个 `token`）；查询参数支持 `congestion_control`、`alpn`、`sni`、`disable_sni` 和 `udp_relay_mode`。

订阅和组支持 `filter`、`exclude-filter` 与 `exclude-type`；组也可用 `include-all-providers: true` 引入所有订阅。订阅尚未加载或筛选后没有节点的组默认直连，可能暴露真实 IP（mihomo #2828），不希望直连时给组设置 `empty-fallback: REJECT`。文件变化会触发刷新，也可通过 `PUT /providers/proxies/nodes` 手动刷新。无效内容不会替换已加载的节点。

若 `fallback` 组里嵌套了 `url-test` 组，内层切回可用节点后，外层可能仍在用备用节点。可以等外层下一轮健康检查，也可以向控制器发送 `GET /providers/proxies/<外层组名>/healthcheck`。只对内层测速不会更新外层的检查结果。

在订阅中添加 `override` 可批量改名和覆写节点选项。下面的配置可以加在 `nodes` 下。

```yaml
    override:
      udp: true
      additional-prefix: '[订阅] '
      proxy-name:
        - pattern: '^east-(\d+)$'
          target: '东区 ${1}'
```

`pattern` 与 `filter`、`exclude-filter` 一样按 .NET 风格正则匹配，区分大小写，可用 `(?i)` 等内联选项、后行断言、命名组和平衡组。`target` 中的 `$1`、`${1}`、`${名称}` 引用分组，`$&` 为整段匹配，`` $` `` 与 `$'` 为匹配前后的文本，`$+` 为最后一个分组，`$_` 为原名，`$$` 为字面 `$`；引用不存在的分组时原样保留，例如 `$n` 不加花括号不会引用命名组。分组编号超出范围时配置检查失败。

订阅按原名筛选和去重，再覆写字段、顺序应用改名规则、加前后缀，最后按顺序执行 `override-expr` 表达式列表。节点覆写适用于 `payload`、本地文件和 HTTP(S) 下载内容。缓存继续保存下载时的原始内容。可用字段包括 `udp`、Shadowsocks 的 `udp-over-tcp`、适用协议的 `skip-cert-verify` 和 `name-cert-verify`、Hysteria2 的 `up` 和 `down`，以及拨号选项 `tfo`、`mptcp`、`interface-name`、`routing-mark` 和 `ip-version`。`override-expr` 支持 yq 风格的赋值（`=`、`|=`、`+=`、`-=`、`*=`）、删除（`del(...)`）、条件路径（`(select(...) | .field) = ...`）、管道、字符串插值、常用集合与正则函数及顶层过滤；表达式语法错误在配置检查阶段报错，文件或远程订阅刷新时运行期报错则保留已加载节点。

用 `override-expr` 处理分享链接时，表达式看到的是链接转换后的字段。缺省字段和空字符串的含义可能不同。例如，`hy2://` 省略 `up` 时 `.up` 为 `""`，`tuic://` 只有 `disable_sni=1` 才写入 `disable-sni`。`anytls://` 只给一个令牌时，`username` 和 `password` 均为该令牌。不要把认证字段拼进公开显示的节点名称。

对名称使用 `split("")` 或 `/ ""` 时按 Unicode 码点拆分，首尾不会多出空串。`length` 对字符串仍按 UTF-8 字节计数。`upcase` 和 `downcase` 逐个码点转换，如 `Straße` 转大写后为 `STRAßE`。`tonumber` 优先读取整数，带数字分隔符的十进制数和带二进制指数的十六进制数按浮点数处理。例如 `"1_000_000" | tonumber | tostring` 得到 `"1e+06"`。

`override-expr` 中 `test` 与 `sub` 的正则和 GeoSite 的正则域名使用 Go 标准库的 RE2 语法，与 `DOMAIN-REGEX` 不同：`\d`、`\w`、`\s` 和 `\b` 只匹配 ASCII，不支持环视、反向引用和原子组，重复次数最多 1000。`sub` 的替换串中 `$name` 取尽可能长的字母、数字和下划线序列，因此 `$1x` 引用名为 `1x` 的组，需要时写成 `${1}x`；`$$` 表示字面 `$`。

HTTP(S) 订阅可通过 `Subscription-Userinfo` 响应头上报流量和到期时间。控制器在 `GET /providers/proxies` 和 `GET /providers/proxies/{name}` 的 `subscriptionInfo` 中显示 `Upload`、`Download`、`Total` 和 `Expire`。用量按订阅名称保存，离线重启时可随已缓存的节点恢复。

顶层 `global-ua` 设置 HTTP(S) 代理订阅和规则集下载的默认 `User-Agent`，省略时使用 `clash.meta/v1.19.36`，设为空字符串时省略请求头。单个订阅或规则集的 `header.User-Agent` 优先，重载后新请求使用更新后的配置。

订阅可使用 `health-check` 定期探测节点，代理组可使用 `url-test` 或 `fallback`。例如：

```yaml
proxy-providers:
  nodes:
    type: file
    path: ./nodes.yaml
    health-check:
      enable: true
      url: https://www.gstatic.com/generate_204
      interval: 300
      timeout: 5000
      lazy: true
      expected-status: 204
proxy-groups:
  - name: Egress
    type: fallback
    use: [nodes]
    url: https://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,Egress
```

健康检查使用 HTTP HEAD，`interval` 以秒计、`timeout` 以毫秒计。`lazy: true` 时，首次检查后仅在近期有流量使用该组或订阅时定期检查。`fallback` 优先选择第一个健康成员；`url-test` 依据测速结果选择，并支持 `tolerance`（毫秒，默认 0）：当前节点仍可用且延迟不超过最快节点加容差时保持不变。mihomo 对组内第一个成员不适用容差，Oxidepath 对所有成员都适用。选择结果缓存 10 秒，`GET /group/{name}/delay` 默认清除自动组的固定选择，附加 `keep-fixed=true` 可保留。测速参数无效时原选择不变。可通过 `GET /proxies/{name}/delay`、`GET /group/{name}/delay` 和订阅的 `healthcheck` 接口手动触发检查。当前已验证的范围和仍待实现的边界见[兼容性矩阵](../compat/README.md)。

同一订阅的主测速地址和各组附加的地址共用 10 个并发名额。多个组共用同一个附加地址时，匹配任意一组非空 `filter` 表达式的节点只测一次。测速时会去掉每项前后的空白并忽略空项，所有表达式都为空时检查全部节点。组内成员排序仍按原始表达式处理。新一轮检查与上一轮结束至少间隔 1 秒，期间更新订阅或手动触发整个订阅的检查都不会重复请求。需要立即查看新节点的测速结果时，可在冷却结束后调用 `GET /providers/proxies/{name}/healthcheck`。

`url-test` 组的固定节点从订阅中暂时消失时，新连接会使用当前可选的成员。若固定节点在原来 10 秒的选择缓存到期前恢复，新连接会重新使用它。同名节点更换服务器地址后，后续连接使用新地址。

将组类型改为 `load-balance` 后，可用 `strategy: round-robin` 在健康成员之间轮询。默认策略 `consistent-hashing` 按可注册域名或目标 IP 分配。`sticky-sessions` 将客户端源 IP 与目标一起用于分配，缓存绑定最多保留十分钟。两种哈希策略都可设置 `hash-key: in-user`，使具有相同入站认证用户名的连接在访问不同目标时共用节点。未认证的连接沿用所选策略的默认键。

## 加载规则集

```yaml
rule-providers:
  local:
    type: file
    behavior: domain
    path: ./domains.yaml
rules:
  - RULE-SET,local,REJECT
  - MATCH,DIRECT
```

在配置目录下的 `domains.yaml` 中写入 YAML `payload` 列表。与 mihomo 相同，YAML 规则文件按行读取：先找到以 `payload:` 或 `rules:` 开头的块列表，再逐行取条目，无法解析的行会被跳过。`payload: [a, b]` 这类单行写法读不到条目，只有一行且没有结尾换行时报 ``file must have a `payload` field``。每行一条规则的文件可使用 `format: text`，也可用 `type: inline` 在主配置中直接填写 `payload`。支持 `domain`、`ipcidr` 和兼容性矩阵所列的 `classical` 规则类型。`classical` 规则集可包含 `AND`、`OR`、`NOT` 逻辑规则，不能包含 `MATCH`、`RULE-SET` 和 `SUB-RULE`，空条目会被跳过。无法解析的条目记 `warning` 级 `parse classical rule [条目] error: 原因` 后跳过。在 `nameserver-policy`、`fake-ip-filter` 和嗅探的域名、地址列表中引用 `classical` 规则集时，只用到其中的域名或 IP 规则，启动时记一条 warning 提示。本地文件会自动刷新。`GET /providers/rules` 列出已加载的规则集，`PUT /providers/rules/local` 立即刷新示例中的规则集。

用 `format: mrs` 从本地文件或 HTTP(S) URL 加载二进制 `domain` 或 `ipcidr` 规则集。Oxidepath 读取 mihomo 生成的 MRS v1 文件，每个文件的解压上限是 128 MiB。刷新失败时保留活动规则和上一次有效下载。

用 `oxidepath convert-ruleset <behavior> <format> <源文件> <目标文件>` 转换规则集。`behavior` 为 `domain` 或 `ipcidr`，`format` 为 `yaml`（可留空）或 `text` 时输出 MRS v1；`format` 为 `mrs` 时把 MRS 导出为每行一条的文本。导出域名时，同一域名的 `a` 和 `.a` 会合并为 `+.a`。IP 网段会合并相邻和重叠的范围，导出时拆成最少的 CIDR。无效条目以警告日志跳过；没有有效条目、格式错误或 `classical` 规则集时，程序打印 `panic:` 开头的错误并以状态 `2` 退出。目标文件在转换前即被截断，失败时会留下空文件。

```sh
oxidepath convert-ruleset domain text domains.txt domains.mrs
oxidepath convert-ruleset domain mrs domains.mrs domains.txt
```

远程规则集使用 `type: http` 和 `http://` 或 `https://` 的 `url`，可用 `interval` 指定刷新间隔（秒）。下载使用本地缓存、TLS 证书验证、HTTP 重定向（最多 10 跳，跨主机自动剥离 `Authorization`、`Cookie` 和 `Proxy-Authorization`，同主机换端口保留）和跨重启持久化的 ETag 条件请求（默认 `etag-support: true`，在配置目录的 `oxidepath-etag.json` 中记录内容 SHA-256 与 ETag；本地缓存被外部修改、缺失或设为 `etag-support: false` 时跳过 `If-None-Match`，代理订阅共用同一机制）。下载失败后与 mihomo 一样提前重试：间隔从 `min(10 秒, interval)` 起每次翻倍，不超过 `interval`，成功后恢复；启动时没有缓存而首次下载失败，或缓存早于一个间隔，会立即再下载一次。代理订阅使用相同的计时。定时刷新与 `file` 订阅的文件变化会记日志：内容变化记 `info` 级 `[Provider] 名称's content update`，内容不变记 `debug` 级，失败记 `error` 级 `[Provider] 名称 pull error: 原因`，缓存过期时先记 `warning` 级强制刷新提示。`path` 指定配置目录下的缓存路径，缺失的目录按 `0755`、新缓存文件按 `0666` 减去 umask 创建，覆盖已有缓存时保留其权限（地理数据库按 `0644`，选择、存储与 fake-IP 记录同订阅缓存）。`header` 设置请求头，`size-limit` 限制下载字节数。`proxy` 可指定节点、代理组或 `DIRECT`，不指定时使用当前模式和规则；解析域名时使用配置的 DNS。

本地缓存早于 `interval` 时，启动后立即连续下载两次，与 mihomo 的强制刷新和随后到期的首个定时器一致。

`file` 和 `http` 规则集可用 `path-in-bundle` 指定规则包内的路径。规则包是配置目录中名为 `BundleMRS.7z` 的 7z 归档，文件名不区分大小写。本地缓存缺失或无法解析时，先从规则包读取并按规则集的 `format` 解析，成功后写入 `path`，更新时间取包内条目的修改时间；规则包缺失、损坏、没有该路径或内容无效时，`http` 规则集回退到远程下载。包内路径用 `/` 分隔，不能以 `/` 开头或包含 `.`、`..` 元素。支持 LZMA、LZMA2、BCJ、Delta、Deflate、BZip2、PPMd、Zstandard、Brotli、LZ4 及 Copy 编码，不支持 BCJ2 和加密归档。从规则包载入成功时记 `info` 级 `[Provider] 名称 extract successful from bundle file`，失败时记 `warning` 级 `read bundle file error` 及原因。

```yaml
rule-providers:
  cn:
    type: http
    behavior: domain
    format: mrs
    url: https://example.com/cn.mrs
    path: ./rules/cn.mrs
    path-in-bundle: geosite/cn.mrs
    interval: 86400
```

本地文件与 HTTP 缓存的 `path`（包括 `rule-providers`、`proxy-providers` 与 `external-ui`）默认限制在 `-d` 指定的配置目录内，拒绝绝对外部路径或 `..` 越界。可通过环境变量 `SAFE_PATHS` 以平台路径分隔符（Linux 为 `:`）指定额外的允许目录白名单，或设置 `SKIP_SAFE_PATH_CHECK=true` 关闭路径限制。

## GeoSite、GeoIP 和 ASN 规则

`GEOSITE` 可用于路由和 `classical` 规则集，数据来自 `-d` 指定配置目录下的 `GeoSite.dat`。文件缺失或损坏时会自动下载，详见[下载与更新](#地理数据库下载与更新)。

```yaml
rules:
  - 'GEOSITE,geolocation-!cn,Proxy'
  - 'GEOSITE,cn,DIRECT'
  - MATCH,DIRECT
```

示例中的 `Proxy` 需要替换为配置中的出站或代理组。分组名称和属性不区分大小写。`分组@属性一@属性二` 选择同时带有两个属性的记录，`!分组` 匹配不属于该组的域名。用 `geosite:分组` 可在 DNS 策略和 fake-IP 名单中引用同一数据。

`GEOIP` 匹配目标 IP，`SRC-GEOIP` 匹配来源 IP。两者也可写入 `classical` 规则集。`GEOIP` 可用 `no-resolve` 跳过规则匹配触发的域名解析，或用 `src` 改查来源 IP。`LAN` 匹配私有、未指定、回环、组播和链路本地地址，可直接使用。

GeoIP 默认从配置目录读取 `geoip.metadb`，也识别 `Country.mmdb` 和 `geoip.db`。设置 `geodata-mode: true` 后读取 `GeoIP.dat`，此时 `!CN` 等取反条件可匹配不属于对应分组的地址。数据库缺失时按当前模式下载对应文件。命令行 `-m` 让未写 `geodata-mode` 的配置也使用 `.dat` 模式，重载时沿用上一份配置的取值；配置显式写 `geodata-mode: false` 时以配置为准。

`IP-ASN` 和 `SRC-IP-ASN` 分别匹配目标与来源 IP 的自治系统编号，编号写纯数字，例如 `IP-ASN,64513,DIRECT`。它们也支持 `classical` 规则集、`src` 和 `no-resolve`。数据来自配置目录下的 `ASN.mmdb`，支持 GeoLite2-ASN、DBIP ASN 兼容库和 ipinfo ASN 库。

```yaml
geodata-mode: true
rules:
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,Proxy
```

### 地理数据库下载与更新

首次使用 GeoSite、GeoIP 或 ASN 规则时，若配置目录中缺少数据库或文件无法解析，启动和 `-t` 检查会直连下载并保存。`geox-url` 可替换下载地址，未写的项沿用 MetaCubeX `meta-rules-dat` 的默认地址：

```yaml
geox-url:
  geosite: https://example.com/geosite.dat
  geoip: https://example.com/geoip.dat
  mmdb: https://example.com/geoip.metadb
  asn: https://example.com/GeoLite2-ASN.mmdb
geo-auto-update: true
geo-update-interval: 24
```

控制器的 `POST /configs/geo` 只更新已被规则引用的数据库；GeoIP 按 `geodata-mode` 选择 `.dat` 或 MMDB。下载按当前模式和规则选路，内容与本地文件相同时不改写。新文件校验通过后替换，新连接立即使用新数据。下载失败、校验失败或已有更新进行时返回 500，并保留原文件。每次更新记录 `[GEO] Start updating GEO database`，失败时记录 `[GEO] update GEO database error: …`。

`geo-auto-update: true` 在进程启动时开始定时更新，间隔为 `geo-update-interval` 小时，默认 24。数据库修改时间早于一个间隔时会立即更新一次。间隔不大于 0 时不启用定时更新。配置重载会更新下载地址，但不重新开启或关闭定时任务。直接替换磁盘上的文件仍需重启进程。定时任务启动时记录 `[GEO] last update time …`；间隔无效时只记录 `[GEO] Invalid update interval: 0`。

## 组合路由条件

```yaml
rules:
  - 'SUB-RULE,(IN-NAME,local-mixed),local'
  - MATCH,REJECT
sub-rules:
  local:
    - 'AND,((DOMAIN-SUFFIX,example.test),(NOT,((DOMAIN,blocked.example.test)))),DIRECT'
```

此例将来自 `local-mixed` 的连接交给 `local` 子表。子表为空或没有匹配规则时，继续检查调用它的规则表。`AND` 要求所有条件成立，`OR` 要求至少一个条件成立，`NOT` 对单个条件取反。子表可以调用其他子表，循环引用会在配置校验时被拒绝。

`PASS` 继续外层规则匹配。`SUB-RULE` 调用的子表命中 `PASS-RULE` 时，在当前子表继续匹配。顶层规则或监听器用 `rule` 直接选中的表命中 `PASS-RULE` 时，结束转发。`select` 组按当前选中的最终策略执行这些行为。

`DOMAIN-REGEX` 按 .NET 风格正则匹配，默认忽略大小写。匹配前域名已转成小写，`(?-i)` 只改变正则的匹配方式。例如，`CS.test` 能命中 `^(?-i)cs\.test$`，无法命中 `^(?-i)CS\.test$`。

`\d`、`\w` 和 `\b` 按 Unicode 判断，支持变长后行断言、原子组、`(?<名称>…)` 与 `(?'名称'…)` 命名组、平衡组、条件分组、`[a-z-[aeiou]]` 字符类减法、`\p{Greek}` 等脚本名和 `(?i)`、`(?n)`、`(?x)` 等内联选项。占有量词 `a++`、Python 风格的 `(?P<名称>…)`、`\K` 和 `\p{IsGreekandCoptic}` 等区块名会使配置检查失败；`[[:alpha:]]` 不是 POSIX 字符类，`x{,2}` 按字面匹配。

## 按进程和用户选路

在 Linux 上，可按发起连接的本机进程或用户选择出站，适用于 HTTP、SOCKS 和 mixed 等入站收到的本机连接：

```yaml
find-process-mode: strict
rules:
  - PROCESS-NAME,curl,DIRECT
  - PROCESS-PATH-WILDCARD,/opt/browser/*,Proxy
  - PROCESS-NAME-REGEX,^steam,DIRECT
  - UID,1000-1999,Proxy
  - MATCH,DIRECT
```

`PROCESS-NAME` 匹配可执行文件名，`PROCESS-PATH` 匹配完整路径，两者都不区分大小写。加上 `-WILDCARD` 后缀时可用 `*` 和 `?` 通配，加上 `-REGEX` 后缀时按不区分大小写的正则匹配，语法与 `DOMAIN-REGEX` 相同。`UID` 接受单个用户 ID、`起-止` 范围，以及用 `/` 分隔的多个值，UID 为 0 的进程不会命中。这些条件也可用于逻辑规则和 `classical` 规则集。

`find-process-mode` 默认为 `strict`，规则模式下匹配到进程或 UID 条件时才查找进程。设为 `always` 时每个连接都查找，包括直连和全局模式，便于在控制器的连接列表中查看进程。设为 `off` 时不查找，进程条件按空名称匹配。查找结果显示在连接元数据的 `process`、`processPath` 和 `uid` 中。指定了 `proxy` 的监听器或端口转发不经过规则，也不查找进程。控制器可通过 `GET /configs` 查看当前模式，通过 `PATCH /configs` 修改模式；修改对新连接生效。

只能识别 Oxidepath 有权查询的本机进程。远程客户端的连接无法对应到本机进程。普通 TCP 监听器会同时核对客户端和代理端的地址及端口，允许同一个客户端端口同时连接多个代理端口。TUN、透明代理和 UDP 无法用相同方式确认客户端原本连接的监听地址。

- Linux 通过内核套接字诊断接口查询 UID 和 inode，再从 `/proc` 查进程。若内核不支持该接口，普通 TCP 连接可以从 `/proc/net/tcp` 和 `tcp6` 查询。不同网卡上的连接即使两端地址和端口全部相同，也可能属于不同进程，遇到归属冲突时进程信息留空。
- Android 还会查应用包名和进程启动名。系统禁止读取进程命令行时，已确认的 UID 仍可用于分流。
- Windows、macOS 和 64 位 FreeBSD 从系统连接表查询进程，`uid` 字段填 0，不能用来区分操作系统用户。32 位 FreeBSD 不支持进程查找。

## 启用 DNS

```yaml
dns:
  enable: true
  listen: 127.0.0.1:1053
  use-system-hosts: false
  nameserver: ['udp://192.0.2.53:53']
```

将示例地址换成实际 DNS 服务器的 IP。监听端口接受 UDP 和 TCP，普通上游使用带 `udp://` 或 `tcp://` 的 IP 地址。省略 `dns.listen` 时，上游仍可用于代理路由和拨号解析。设置 `enhanced-mode: fake-ip` 后，可使用 IPv4 和可选 IPv6 虚假地址、TCP/UDP 路由反查，以及 `blacklist`、`whitelist` 或 `rule` 模式的域名过滤。配合 `profile.store-fake-ip: true` 可将 IPv4/IPv6 映射及分配位置分别持久化到配置目录中的 `oxidepath-fakeip.json` 和 `oxidepath-fakeip6.json`，重启后可直接反查原有地址并在网段变更时按地址族自动清空。新映射在后台写入文件，不阻塞解析。短时间内的多次变化合并写入，间隔从 1 秒到 30 秒，随文件大小增加。正常退出时写完全部映射，被强制结束时可能丢失最近一次间隔内的映射。

Linux 的 `dns.listen-routing-mark` 给新建的 DNS TCP 和 UDP 监听设置 `SO_MARK`。重载时，监听地址相同则保留已有套接字的标记。

`dns.listen` 接受 IP 地址或 `localhost`。例如，`127.0.0.1:1053` 和 `localhost:1053` 监听 IPv4 回环，`:1053`、`0.0.0.0:1053` 和 `[::]:1053` 在支持 IPv6 的 Linux 上监听 IPv4 与 IPv6。端口填 `0` 时关闭 DNS 监听。TCP 和 UDP 分别绑定，单一传输的绑定失败时另一种仍可响应。重载使用新的监听地址时会重新绑定。

在 `dns` 中启用规则模式后，`fake-ip-filter` 按顺序执行，匹配域名规则前会将查询名转为小写，首条命中的 `real-ip` 查询上游，`fake-ip` 分配虚假地址。没有命中时默认分配虚假地址。

```yaml
  enhanced-mode: fake-ip
  fake-ip-filter-mode: rule
  fake-ip-filter:
    - DOMAIN,login.example.com,fake-ip
    - DOMAIN-SUFFIX,example.com,real-ip
    - MATCH,fake-ip
```

规则模式支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-REGEX`、`DOMAIN-WILDCARD`、`GEOSITE`、`RULE-SET` 和 `MATCH`。

省略 `fake-ip-filter` 时，`dns.msftncsi.com`、`www.msftncsi.com` 和 `www.msftconnecttest.com` 默认使用真实地址，便于 Windows 网络连通性检测。

fake-IP 模式下，查询上游得到的真实地址会记录到反查表中。之后直接连接这些地址时，规则按域名匹配，代理通常按域名发起请求。SSH 出站保留客户端指定的真实 IP。设置 `dns.fake-ip-disable-mapping: true` 可关闭这项记录，`hosts` 的地址仍会记录。`redir-host` 模式始终记录，普通模式不记录。与 mihomo 相同，未指定、回环、链路本地、组播和广播地址不会被记录，私有地址会被记录。

真实地址反查表最多保留 4,096 个地址。域名规则需要识别客户端已缓存的 IP，因此应答 TTL 到期、清空 DNS 应答缓存或清空 fake-IP 池都不删除这张表中的记录。新应答会替换同一地址原来的域名，表满后先移除最久未访问的地址。启用反查的配置之间重载时沿用原表。切换到 `fake-ip-disable-mapping: true` 后停止记录新的上游应答，原有映射仍可能命中。需要清除原有映射时可关闭 DNS 后再启用。

`RULE-SET` 可引用 `domain` 规则集或 `classical` 规则集中的域名条件，刷新后立即读取最新规则。

`blacklist` 和 `whitelist` 支持域名模式、`rule-set:名称一,名称二` 及 `geosite:分组一,分组二`。`blacklist` 中的匹配项使用真实地址，`whitelist` 中的匹配项使用 fake-IP。规则集名称区分大小写。

启用 DNS 且省略 `nameserver` 时，默认使用 `https://doh.pub/dns-query` 和 `tls://223.5.5.5:853`；显式设置空列表会被拒绝。

启用 DNS 时默认读取 `/etc/hosts`，配置中的 `hosts` 优先。设置 `dns.use-system-hosts: false` 可关闭系统 hosts；设置 `dns.use-hosts: false` 可让 DNS 查询跳过两类 hosts。系统文件在内存中缓存五秒后重新读取。

未启用 `dns` 时，域名由程序向 `/etc/resolv.conf` 中的服务器查询，应答按 TTL 缓存，重载配置后仍然有效，控制器清理 DNS 缓存时一并清理。查询不附加 `search` 后缀，也不读取 `/etc/hosts`，需要的条目可写在顶层 `hosts` 中。`ipv6: false` 时不查询 AAAA。文件缺失或没有可用的 `nameserver` 时改用 `114.114.114.114` 和 `8.8.8.8`。`nameserver fe80::1%eth0` 这样带网卡名的链路本地地址可以使用。

DNS 查询命中过期缓存时先返回 TTL 为一秒的旧记录，再在后台请求上游。同时到达的相同查询只向上游发送一次，等待期间加入的查询共用同一个结果。

DoT 上游使用 `tls://`，DoQ 上游使用 `quic://`，默认端口均为 `853`，两者均支持连接复用与断线重连。DoT 可附加 `#disable-reuse=true` 关闭复用。DoQ 使用 TLS 1.3、`doq` ALPN 和 RFC 9250 报文格式。

DoH 上游填写带路径的 `https://` URL，例如 `https://dns.example/dns-query`。客户端通过 TLS 协商 HTTP/2 或 HTTP/1.1，也接受使用相同 DNS 报文格式的明文 `http://` 上游，并默认跟随最多 10 次 HTTP 301/302/303/307/308 重定向（HTTP/3 目前跟随同源重定向）。设置 `dns.prefer-h3: true` 时，所有 HTTPS DoH 上游会并行探测 QUIC 与 TLS，优先使用更快的 HTTP/3 并在不可用时自动回退到 HTTP/2 或 HTTP/1.1；附加 `#h3=true` 则强制仅使用 HTTP/3（不回退）并在查询之间复用 QUIC 连接。DoT、DoQ 和 HTTPS 均默认使用系统信任根并校验证书中的 IP 或域名。可以附加 `#skip-cert-verify=true` 或 `#name-cert-verify=名称`，同时指定时仍按指定名称校验证书。所有 DNS 上游（含隧道内远端 DNS）还支持 `#ecs=<IP或CIDR>`（注入 EDNS0 Client Subnet，单 IP 自动补 `/32` 或 `/128`，非法值忽略）、`#ecs-override=true`（覆写客户端已携带的 ECS，否则保留原 ECS），以及 `#disable-ipv4=true`、`#disable-ipv6=true` 和 `#disable-qtype-<编号>=true`（匹配查询类型时直接返回空权威 NOERROR 应答，并在响应中剔除被屏蔽的记录类型）。多个 URL 片段选项用 `&` 拼接。`disable-qtype` 只接受十进制数字，例如 `#disable-qtype-65=true` 屏蔽 HTTPS 记录。`None`、`ATMA`、`UNSPEC`、`IXFR`、`AXFR`、`MAILB`、`MAILA` 和 `Reserved` 的编号不参与过滤。

`nameserver`、`fallback` 和 `nameserver-policy` 可使用 `rcode://` 本地返回 DNS 状态码，例如 `rcode://name_error` 返回 NXDOMAIN。可选值为 `success`、`format_error`、`server_failure`、`name_error`、`not_implemented` 和 `refused`。同一组上游中，第一个 `rcode://` 条目优先返回。

UDP、TCP 使用链路本地 IPv6 DNS 地址时，在 URL 中用 `%25` 分隔网卡名或编号。例如 `udp://[fe80::53%25wan0]:53` 指定 `wan0`，`tcp://[fe80::53%252]:53` 指定第 2 号网卡。`/etc/resolv.conf` 仍写成 `nameserver fe80::53%wan0`。网卡名称在查询时解析，网卡缺失时不会改用其他接口。

Linux 上的 `system`、`system://` 和 `dhcp://system` 读取系统 DNS。若系统使用 systemd-resolved 的本地存根（`127.0.0.53` 或 `127.0.0.54`），同时 TUN 接管了默认解析，oxidepath 会通过 `busctl` 读取路由域，防止查询又被送回自身。公司内网等按域分流的查询仍由系统解析。其他网卡明确接管 `~.` 时也交给系统。其余查询使用系统列出的普通上游，排除 TUN 自身的地址。

这种组合需要能读取 systemd-resolved 的 D-Bus 属性。如果读取失败，或普通查询只有强制 DNSSEC、强制 DNS over TLS 等无法直接使用的上游，对应查询会失败。可为 `dns.nameserver` 明确指定合适的上游，或设置 `tun.dns-mode: disabled` 保留系统 DNS 设置。

`dhcp://网卡名` 在 Linux 上从该网卡的 DHCPv4 服务器获取 DNS 地址，例如 `dhcp://eth0`。程序在该网卡上广播 DHCPDISCOVER，读取 OFFER 中的 DNS 选项，并经该网卡向这些服务器的 53 端口发送 UDP 查询，多个服务器同时查询并取第一个有效应答。若有与网卡同名的代理或代理组，则改经该节点转发。获取结果缓存 1 小时，网卡地址变化时重新获取；同一时刻只发出一次 DISCOVER，等待最多 60 秒。网卡不存在、没有 IPv4 地址或 OFFER 不含 DNS 选项时，该上游查询失败。该上游不能用作 `default-nameserver`，其他平台暂不支持。

域名上游通过 `dns.default-nameserver` 或 hosts 解析，`udp://主机名:端口`、`tcp://主机名` 这类普通 DNS 上游也可以填写主机名。`default-nameserver` 接受 `system`/`system://` 及以 IP 为地址的 UDP、TCP、DoT、DoQ 或 HTTP(S) 服务器，并可通过 `#代理名`、`#代理组名` 或 `#REJECT` 指定路由。省略该字段时使用固定版的四个默认引导地址 `114.114.114.114`、`223.5.5.5`、`8.8.8.8`、`1.0.0.1`。

在 DNS 上游地址后加 `#代理名` 或 `#代理组名`，例如 `'https://dns.example/dns-query#DNS出口'`，即可把上游连接交给对应出站。带空格的名称可写成 `#DNS%20Relay`。普通 UDP DNS、DoQ 和 HTTP/3 DoH 可经启用 UDP 的 AnyTLS、SOCKS5、Shadowsocks、Trojan、VLESS、VMess、Snell、Hysteria2 或 TUIC 出站转发；HTTP 出站不能转发 UDP。

`#RULES` 按当前模式和规则选择连接 DNS 上游的出站。此时匹配的是上游服务器的地址和端口，域名上游先用引导 DNS 解析。`dns.respect-rules: true` 会把 `nameserver`、`fallback` 和 `nameserver-policy` 中未指定路由的地址按 `#RULES` 处理。启用它时需配置非空 `proxy-server-nameserver` 供代理节点解析。显式 `#DIRECT` 可覆盖这项默认行为。

DoT、DoQ 以及 HTTP/1.1、HTTP/2、HTTP/3 DoH 通过代理、代理组或 `#RULES` 选路时均会复用既有连接，并在连接断开时自动重拨恢复（DoT 可通过 `#disable-reuse=true` 禁用复用）。Linux 上普通 UDP/TCP DNS、DoT、DoH 和 DoQ 的路由片段也可指定网卡名，回环目标会跳过绑定。`default-nameserver` 同样接受显式代理、代理组和直连片段。

`dns.direct-nameserver` 为 `DIRECT` 和 `COMPATIBLE` 出站配置独立的目标域名上游，适用于 TCP 和 UDP。省略或设为空列表时沿用普通 DNS。可填写 `system` 使用 Linux `/etc/resolv.conf` 中的服务器。设置 `direct-nameserver-follow-policy: true` 后，匹配 `nameserver-policy` 的域名优先使用该策略。直连解析使用独立缓存，控制器清理 DNS 缓存时也会清理它。

在 `dns.nameserver-policy` 中可为指定域名选择上游，值可以是单个地址或地址列表。`*.example.com` 匹配一层子域名，`+.example.com` 匹配 `example.com` 及其各层子域名。多个域名可用逗号连接，逗号两侧省略空格。

使用 `rule-set:名称` 引用已配置的域名规则集或 classical 规则集中的域名条件，也可用 `rule-set:名称一,名称二` 引用多个规则集。以域名开头的列表也可以混写，例如 `example.com,rule-set:Internal`。文件和远程规则集刷新后，未缓存的查询使用更新后的内容。

使用 `geosite:分组一,分组二` 可匹配配置目录中的 GeoSite 数据。策略按配置顺序分组查找。连续的域名映射构成一组，组内优先使用更具体的匹配，重复写入的匹配项采用后写的值。每个规则集和 GeoSite 分组单独成组。匹配到空地址列表时继续查找下一组，所有组都未提供上游时使用 `dns.nameserver`。

```yaml
rule-providers:
  Internal:
    type: inline
    behavior: domain
    payload: ['+.internal.example']

dns:
  enable: true
  nameserver: ['udp://192.0.2.53:53']
  nameserver-policy:
    '+.example.com': 'tcp://192.0.2.54:53'
    'www.example.com,api.example.com': ['tls://192.0.2.55:853']
    'rule-set:Internal': 'udp://192.0.2.56:53'
```

`dns.fallback` 可配置回退上游。当 `nameserver-policy` 提供了上游时，优先使用该策略。对 IN 类的 A、AAAA 和 CNAME 查询，命中 `fallback-filter.domain` 或 `fallback-filter.geosite` 的域名直接查询回退上游。后者接受 GeoSite 分组名列表。其他域名先判断主上游响应。如果主上游失败、响应没有 IP，或任一 IP 落入 `fallback-filter.ipcidr`，就采用回退结果。

配置回退时，`fallback-filter.geoip` 默认开启，`geoip-code` 默认为 `CN`。主上游任一返回地址不属于指定地区时采用回退响应。GeoIP 检查放行 `LAN` 范围的地址，`ipcidr` 仍可单独过滤这些地址。仅使用域名或 CIDR 过滤时，可显式设置 `geoip: false`。

回退默认与主上游并发查询，主上游响应可用时立即返回。设置 `fallback-lazy-query: true` 可等到主上游结果需要回退时再发起查询。

```yaml
dns:
  enable: true
  nameserver: ['udp://192.0.2.53:53']
  fallback: ['https://backup.example/dns-query']
  fallback-filter:
    geoip: false
    domain: ['+.internal.example']
    ipcidr: ['203.0.113.0/24', '2001:db8:1::/48']
  fallback-lazy-query: true
```

## 启用控制器

```yaml
external-controller: 127.0.0.1:9090
secret: replace-with-a-secret
```

控制器按配置监听，TCP 和 HTTPS 接受 `Authorization: Bearer <secret>`。可查询版本、部分运行配置、出站、代理组、规则与命中统计。`GET /configs` 提供 `lan-allowed-ips`、`lan-disallowed-ips` 和 `skip-auth-prefixes`。`PATCH /configs` 可修改 `mode`、`log-level`、`ipv6` 和 `find-process-mode`，`PATCH /rules/disable` 按索引启停规则。

控制器的 `/configs`、`/rules`、`/proxies`、`/group`、`/connections` 和两类订阅列表可带一个末尾斜杠。节点、组、订阅和订阅成员的详情也可带一个。不要给 `/version`、`/dns/query`、测速或缓存操作追加斜杠。需要检查控制器状态时用 `GET /version`，`HEAD` 不会代为执行查询。普通 `OPTIONS` 对已存在的资源返回 405，允许的方法见响应头 `Allow`。跨域预检按 CORS 配置单独处理。

配置与选择组的 JSON 请求中，字段名的英文字母不区分大小写，连字符仍需保留。例如 `Mode` 和 `mode` 等效，但 `logLevel` 不会修改 `log-level`。节点名称、路径和用户映射中的键保留原大小写。建议每个字段只写一次，更新后可通过 `GET /configs` 或 `GET /proxies/组名` 确认。只有在启动或重载时已启用 `sniffer`，才能用 `sniffing` 临时切换域名探测。

调用控制器按名称访问节点、组或订阅时，对每个路径段单独做 URL 编码。空格用 `%20`，斜杠用 `%2F`，加号表示加号。建议不要同时使用 `a b` 和字面量 `a%20b` 这类只差转义的名字。与固定版相同，访问 `/proxies/a%2520b` 时可能选中 `a b`。通过 JSON 选择组成员时，`name` 直接写配置中的原名。

获取代理列表时，节点有 `id`，代理组（含 `GLOBAL`）没有 `id`。按组名访问组、切换成员或关联列表里的同一个组。

通过 `PATCH /configs` 可以即时修改 `port`、`socks-port`、`redir-port`、`tproxy-port`、`mixed-port`、`allow-lan`、`bind-address`、`lan-allowed-ips`、`lan-disallowed-ips` 和 `skip-auth-prefixes`。端口设为 `0` 关闭相应监听器，省略或传入 `null` 保留原值。空的允许列表会拒绝所有来源，空的免认证列表会恢复认证要求。普通 `PUT /configs` 保持当前默认监听设置，`PUT /configs?force=true` 和 `SIGHUP` 按完整配置重新应用。

重载需要下载规则订阅时，`GET /configs`、`GET /rules` 和监听端口可能先于下载完成而更新。此时 HTTP CONNECT 和 SOCKS5 可以握手成功，但新连接还不能转发数据。已有 TCP 隧道仍可收发，UDP 数据报在加载期间会被丢弃。需要确认新连接可用时，请等 PUT 返回成功，再通过代理检查目标回显。

启动时同样先打开监听端口和控制器，再下载订阅。全部订阅加载完成之前，新连接可以握手但不转发数据，因此不会按不完整的规则放行流量。控制器在此期间正常响应，停止信号立即生效。`GET /configs` 的 `geo-update-interval` 在加载完成后才由 `0` 变为配置值，可用来判断启动是否完成。

下载期间仍可用 PATCH 调整端口和模式。并发提交的下一次 PUT 会等待本次重载完成，再应用自己的配置。

默认监听器按 HTTP、SOCKS、REDIR、TPROXY、混合端口的顺序逐个更新。绑定失败时其余改动仍会生效，控制器可能返回 HTTP 204。交换两个端口时，可先将两者设为 `0`，再设置目标端口，避免先更新的监听器占用尚未释放的端口。若混合端口的 UDP 绑定失败，TCP 也会关闭，但 `GET /configs` 仍会报告该端口。解除占用后可再次发送 PATCH 并检查实际转发。

浏览器控制面板可通过 `external-controller-cors` 配置跨域请求。`allow-origins` 接受来源列表，也可写 `https://*.example.com` 一类的通配来源。省略该字段或设为空列表时允许任意来源。`allow-private-network` 默认为 `true`，允许控制器响应浏览器的私有网络预检。控制器启动时读取这些选项，业务请求仍使用 Bearer 认证。

`GET /dns/query?name=example.com&type=AAAA` 查询配置中的 DNS 上游，`type` 省略或为空时默认 `A`。类型名区分大小写，可填写 `TXT`、`MX`、`HTTPS` 或 `ANY` 等。数字、`*` 和未知类型返回 HTTP 400。省略 `name` 时查询根域。DNS 未启用时返回 HTTP 500。

该接口可在 fake-IP 模式下查看上游答复。先看 `Status` 判断 DNS 查询结果，再看 `Answer`、`Authority` 和 `Additional`。例如查询 `TXT` 时，`data` 中每段文本各自带双引号，非打印字节用反斜杠和三位十进制数表示。上游返回 EDNS 扩展错误时，可在 `Additional` 的类型 41 记录中查找 `EDE`。

查询 `LOC` 时，`data` 按顺序列出纬度、经度、海拔、对象大小、水平精度和垂直精度。EDNS 的 `SUBNET` 依次显示地址、源前缀长度和作用域前缀长度，IPv6 地址用方括号包围。上游返回的空 `NXNAME` 记录保留在应答中，`data` 为空字符串。

`GET /connections` 返回活动 TCP 和 UDP 连接及字节数，`DELETE /connections/{id}` 关闭单个连接，`DELETE /connections` 关闭全部连接。`POST /cache/fakeip/flush` 清空 fake-IP 映射及持久化文件并重置地址分配指针，`POST /cache/dns/flush` 清空主 DNS、代理服务器解析与引导解析缓存。客户端也可通过 WebSocket 或逐行 JSON 的 HTTP 响应读取 `/traffic`。

通过 WebSocket 订阅 `/connections?interval=500`，连接建立时立即收到首份快照，之后每 500 毫秒更新。省略 `interval` 或将其留空时每秒更新。浏览器可通过 `?token=...` 传递控制器密钥。控制器跳过含无效百分号转义或未转义分号的参数，同名参数以首个成功解码的值为准，包括空值。

`GET /memory` 支持 WebSocket 和逐行 JSON 的 HTTP 响应，每秒发送一次 `inuse` 和 `oslimit`。首帧两个字段均为零。Linux 后续帧的 `inuse` 返回进程驻留内存字节数，连接快照的 `memory` 字段复用最近一次采样。

`GET /logs` 通过 WebSocket 或逐行 JSON 的 HTTP 响应发送进程记下的每条日志，包括 TCP 与 UDP 转发事件、拨号失败，以及重载配置、更新地理数据库等过程中的提示与错误。`level` 可为 `debug`、`info`、`warning`、`error` 或 `silent`，省略时使用 `info`。用 `format=structured` 返回本地时间、级别、消息和字段数组，默认使用 `type` 与 `payload`。订阅的级别与进程日志级别独立。

进程按 `log-level` 把配置加载、缺少配置文件时创建初始配置的提示、`hosts` 中无效域名被跳过、已弃用的 `sniffer.sniffing` 与 `dns.fallback-filter.geosite` 的告警、各监听器的监听地址与启动失败原因、订阅初始化、退出提示，以及 TCP 与 UDP 的连接、拨号失败和规则集转换警告写到标准输出，文案与 mihomo 相同。启动时配置解析失败记一行 `level=fatal` 日志并以状态 `1` 退出，`SIGHUP` 重载失败记 `level=error` 日志并沿用原配置。`PATCH /configs` 修改 `log-level` 后立即生效，`silent` 关闭输出。格式与 mihomo 一致：非终端输出 `time="…" level=info msg="…"`，终端输出带颜色的级别前缀。`CLICOLOR_FORCE` 设为非 `0` 时强制着色，`CLICOLOR_FORCE=0` 或 `CLICOLOR=0` 时不着色。

`PUT /configs` 可从 JSON `payload` 字符串或配置目录内的绝对 `path` 重载 YAML，空 JSON 对象或 `null` 会重载启动时的配置文件。添加 `?force=true` 可应用部分入站端口变更。`force` 只有小写的 `true` 生效。重载期间现有 TCP 流和控制器继续运行。DNS 会切换上游，地址范围未变时继续使用已分配的 fake IP。

当前源码对 `PUT /configs` 和 `PATCH /configs` 的请求体设置 32 MiB 上限，按 JSON 编码后的字节数计算。更大的配置可保存在配置目录中，再通过绝对路径重载。`PATCH` 接受 JSON 对象，根值为 `null` 时返回 400 并保持原设置。
