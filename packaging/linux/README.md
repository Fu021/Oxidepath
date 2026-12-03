# Linux 预览包

选择与 `uname -m` 一致的预览包。`x86_64` 对应 Intel 和 AMD 64 位，`aarch64` 对应 ARM64。包在 Ubuntu 22.04 构建和验证。

在下载目录校验并解压。以下命令以 x86-64 为例，将文件名替换为实际下载的名称。

```sh
archive=oxidepath-0.1.0-alpha.2-linux-x86_64.tar.gz
sha256sum -c "$archive.sha256"
tar -xzf "$archive"
cd "${archive%.tar.gz}"
```

用普通用户安装。已有配置会继续使用。

```sh
install -Dm 0755 oxidepath "$HOME/.local/bin/oxidepath"
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}/oxidepath"
if [ ! -e "$config_dir/config.yaml" ]; then
    install -Dm 0644 config.example.yaml "$config_dir/config.yaml"
fi
"$HOME/.local/bin/oxidepath" -t
"$HOME/.local/bin/oxidepath"
```

示例在 `127.0.0.1:7890` 提供 HTTP 和 SOCKS5 代理，流量按规则直连。接入节点时，可在配置文件添加出站和对应路由规则。`REVISION` 记录源码提交。
