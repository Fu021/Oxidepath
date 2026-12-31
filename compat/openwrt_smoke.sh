#!/bin/sh
# 在 OpenWrt 官方根文件系统容器中运行平台冒烟测试。容器没有启动系统服务，这里只准备防火墙和一个局域网设备。
# 用法：sh compat/openwrt_smoke.sh 程序所在目录
set -eu

directory=$1

# 镜像站偶尔不能下载索引或某个 ipk。只重试准备步骤，保留最终的
# opkg 退出码。后面的路由、转发与回收检查只运行一次。
run_opkg_with_retry() {
    for delay in 2 5 10; do
        if opkg "$@" > /dev/null; then
            return 0
        fi
        echo "opkg $* failed, retrying in $delay seconds" >&2
        sleep "$delay"
    done
    opkg "$@" > /dev/null
}

mkdir -p /var/lock /var/run/ubus /var/state /dev/net
[ -e /dev/net/tun ] || mknod /dev/net/tun c 10 200
run_opkg_with_retry update
run_opkg_with_retry install python3 ip-full
if ! command -v fw4 > /dev/null; then
    # fw3 的默认镜像没有 addrtype 的用户态扩展，仅在宿主加载 xt_addrtype 还不够。
    run_opkg_with_retry install iptables-mod-extra
fi

# 防火墙脚本要向 ubus 查询网络接口。
ubusd &
sleep 1

# 局域网设备在另一个网络命名空间里，经 lan0 把流量交给路由器。
ip netns add smokelan
ip link add lan0 type veth peer name eth0 netns smokelan
ip address add 192.0.2.1/24 dev lan0
ip link set lan0 up
ip netns exec smokelan ip link set lo up
ip netns exec smokelan ip address add 192.0.2.2/24 dev eth0
ip netns exec smokelan ip link set eth0 up
ip netns exec smokelan ip route add default via 192.0.2.1
echo 1 > /proc/sys/net/ipv4/ip_forward

uci set 'firewall.@zone[0].device=lan0'
uci commit firewall
if command -v fw4 > /dev/null; then
    fw4 start
    nft list chain inet fw4 forward | grep -q 'iifname "lan0" jump forward_lan'
else
    # 容器共享宿主机内核。即使宿主机支持 nftables，旧固件也要验证 iptables。
    export DISABLE_NFTABLES=1
    # fw3 按 /proc 中列出的表生成规则。先让内核准备好表，再检查局域网的转发链。
    # 表不可见时 fw3 start 也可能成功，但 FORWARD 仍是空链，所有流量都直接放行。
    iptables -w -t filter -S > /dev/null
    iptables -w -t nat -S > /dev/null
    cat /proc/net/ip_tables_names > /dev/null
    fw3 start
    iptables -S FORWARD | grep -q '^-A FORWARD -i lan0 .*zone_lan_forward'
fi

python3 compat/platform_smoke.py "$directory/oxidepath" --reference "$directory/mihomo" --openwrt --route-recovery \
    --version "$(cat "$directory/VERSION")" --json "$directory/result.json"
