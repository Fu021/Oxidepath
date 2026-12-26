"""复算两地实机 UDP 首包测试，要求每个客户端顺序都有四条完整线路。"""

import argparse
from itertools import permutations, product
import json
import math
from pathlib import Path
import re
from statistics import median

CLIENTS = ("mihomo", "oxidepath", "baseline")
SERVERS = ("mihomo", "oxidepath")
PROTOCOLS = ("hysteria2", "tuic")


def validate(report):
    for key, names in (("client_sha256", CLIENTS), ("server_sha256", SERVERS)):
        digests = report[key]
        if (set(digests) != set(names) or len(set(digests.values())) != len(names)
                or not all(re.fullmatch("[0-9a-f]{64}", d) for d in digests.values())):
            raise ValueError(f"invalid {key}")
    routes = report["routes"]
    if set(routes) != {"A", "B"} or report["pause_ms"] != 250 or report["payload_bytes"] != 80:
        raise ValueError("unexpected measurement plan")
    expected = set(product(range(1, 7), SERVERS, PROTOCOLS))
    for site, rows in routes.items():
        seen, orders = set(), {}
        for row in rows:
            number = row["round"]
            key = number, row["server"], row["protocol"]
            if type(number) is not int or key not in expected or key in seen:
                raise ValueError(f"{site}: invalid or duplicate path")
            seen.add(key)
            order = tuple(row["order"])
            if orders.setdefault(number, order) != order:
                raise ValueError(f"{site}: inconsistent client order")
            if set(row["ms"]) != set(CLIENTS):
                raise ValueError(f"{site}: missing or extra client")
            for times in row["ms"].values():
                if len(times) != 7 or any(type(t) not in (int, float) or not math.isfinite(t) or t <= 0 for t in times):
                    raise ValueError(f"{site}: expected seven valid echoes")
        if seen != expected or set(orders.values()) != set(permutations(CLIENTS)):
            raise ValueError(f"{site}: incomplete paths or client orders")
    return routes


def compare(rows, other, *, later):
    def elapsed(row, client):
        times = row["ms"][client]
        return median(times[1:]) if later else times[0]

    deltas = [elapsed(row, "oxidepath") - elapsed(row, other) for row in rows]
    return len(deltas), sum(d < 0 for d in deltas), median(deltas)


def summarize(report):
    sites = validate(report)
    rows = [r for paths in sites.values() for r in paths]
    groups = [("all", rows), *sites.items()]
    groups.extend((p, [r for r in rows if r["protocol"] == p]) for p in PROTOCOLS)
    out = ["group reference pairs first_faster first_delta_ms later_faster later_delta_ms"]
    for name, paths in groups:
        for reference in ("baseline", "mihomo"):
            count, faster, delta = compare(paths, reference, later=False)
            _, later, repeated = compare(paths, reference, later=True)
            out.append(f"{name} {reference} {count} {faster} {delta:+.3f} {later} {repeated:+.3f}")
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    try:
        print(summarize(json.loads(args.report.read_text())))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(f"invalid report: {error}")


if __name__ == "__main__":
    main()
