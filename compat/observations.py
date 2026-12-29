"""回环实测和 CI 分片回放使用相同的 JSON 比较规则。"""

TROJAN_LINK = {
    "network": "ws", "ws-opts.max-early-data": "null", "ws-opts.early-data-header-name": "null",
    "ws-opts.v2ray-http-upgrade-fast-open": "null",
}
# 固定版在这些场景中有缺陷，Oxidepath 不照搬，原因见兼容性矩阵。固定版的观测值仍在 `expected.json`，
# 这里只写候选应有的结果。
DEVIATIONS = {
    # #3671：上游 SOCKS5 拒绝后重试。
    "dial-retry-socks5-refused": {"attempts": 3, "echo": True, "same-request": True, "payload-count": 1},
    # #3612：统一延迟的第二次请求没有应答时沿用首次延迟。
    "unified-delay-true-silent-second": {
        "status": 200, "fast": True, "requests": [[0, "HEAD", "/silent-second"]] * 2,
        "headers": {"Host": True, "User-Agent": "Go-http-client/1.1", "Connection": None, "Accept-Encoding": None},
    },
    # #2780、#3293：规则集加载后重新选择上游。
    "dns-rule-set-loading-after": {"flags": "8580", "upstreams": ["provider"]},
    # #2578：前置拨号选中直连时，代理服务器仍由 proxy-server-nameserver 解析。
    **{
        f"dns-direct-dialer-{network}-{via}": {"direct": 0, "forwarded": True, "primary": 0, "proxy": 1}
        for network in ("tcp", "udp")
        for via in ("direct", "group", "named")
    },
    # 清缓存后重新查询，不与清空前尚未应答的同名请求合并。
    "cache-dns-flush-in-flight": {
        "status": 204, "addresses": ["203.0.113.1", "203.0.113.2", "203.0.113.2"], "queries": 2,
    },
    # #3262：跳过解析失败的 STUN 服务器。
    "hysteria2-realm-client-unresolved-stun-tcp": True,
    # #3649：与 share_link_url_cases 一样，接受整段 Base64 带补位的旧式 SS 链接。
    **{
        f"leniency-share-{index}": [{
            "name": name, "type": "Shadowsocks", "udp": True, "uot": False, "xudp": False,
            "tfo": False, "mptcp": False, "smux": False, "interface": "", "routing-mark": 0,
            "dialer-proxy": "",
        }]
        for index, name in (("01", "ss-legacy"), ("77", "ss-legacy-padded"))
    },
    # #3674：Trojan 分享链接保留 `host`。
    **{
        f"provider-link-fields-trojan-{network}-{label}": TROJAN_LINK | {
            "ws-opts.path": path, "ws-opts.headers.Host": host, "ws-opts.v2ray-http-upgrade": upgrade,
        }
        for network, upgrade in (("ws", "null"), ("httpupgrade", "true"))
        for label, path, host in (("host", "/relay", "s.test"), ("both", "", "h.test"))
    },
}


def candidate_baseline(golden):
    """候选应符合的结果，除登记的差异外与固定版相同。"""
    return golden | {name: value for name, value in DEVIATIONS.items() if name in golden}


def same_value(left, right):
    # Python 的 bool 是 int 的子类，即使包在列表或对象中也会与 0、1 相等。
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, dict):
        return (isinstance(right, dict) and left.keys() == right.keys()
                and all(same_value(value, right[key]) for key, value in left.items()))
    if isinstance(left, (list, tuple)):
        return (isinstance(right, type(left)) and len(left) == len(right)
                and all(same_value(a, b) for a, b in zip(left, right)))
    return left == right
