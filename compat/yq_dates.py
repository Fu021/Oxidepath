"""Unix 秒和带时区时间戳的转换。"""


def check_dates(check):
    for name, value in {
        "zero": "0", "num": "1740787260", "negative": "-12345", "string": '"1740787260"',
        "float": "1.5", "invalid": "hello", "empty": '""', "bool": "false", "null": "null",
        "list": "[1, 2]", "map": "{a: 1}", "day": "2030-12-31", "future": "4102444800",
    }.items():
        for key, expr in {
            "unix": "from_unix", "alias": "fromunix", "kind": "from_unix | tag",
            "round": "from_unix | to_unix", "json": "from_unix | @json",
        }.items():
            check(f"date-epoch-{name}-{key}", expr, data=value + "\n")
    for name, value in {
        "zero": "1970-01-01T00:00:00Z",
        "negative": "1969-12-31T23:59:59Z",
        "fraction": "2000-01-01T12:30:59.654321Z",
        "offset": "2026-12-31T10:11:12+05:30",
        "zulu": "2025-03-01T00:01:00Z",
        "date": "2006-01-02",
        "space": "2026-12-31 00:00:00",
        "notz": "2020-06-01T00:00:00",
        "bad": "not-a-date",
        "blank": "",
    }.items():
        for key, expr in {
            "unix": "to_unix", "alias": "tounix", "kind": "to_unix | tag",
            "back": "to_unix | from_unix", "day": 'format_datetime("2006-01-02")',
            "clock": 'format_datetime("15:04:05")',
            "offset": 'format_datetime("2006-01-02T15:04:05Z07:00")',
        }.items():
            check(f"date-time-{name}-{key}", expr, data=f'"{value}"\n')
    for name, fmt in {
        "local": "01/02/2006 15:04:05", "packed": "20060102-150405", "short": "06-01-02",
        "month": "Jan _2 2006", "long": "Monday, January 2 2006", "weekday": "Mon 2 Jan",
        "hour": "3:04 PM", "date": "2006.1.2", "timezone": "Z0700 -07:00 -0700 MST",
        "frac": "05.000", "trailing": "05.999999999", "literal": "first % 2006", "empty": "",
        "unicode": "2006年01月02日 15时04分",
    }.items():
        check("date-layout-" + name, f'format_datetime("{fmt}")', data='"2024-02-03T15:06:07.123400Z"\n')
    for name, expr in {
        "missing": '.missing | to_unix',
        "number": "123 | to_unix",
        "date": ".time | to_unix",
        "string": ".time | to_unix | to_string",
        "computed": '.time | format_datetime("2006" + "-01")',
        "epoch": ".updated | from_unix",
        "day": '.updated | from_unix | format_datetime("2006-01-02")',
        "set": ".updated |= from_unix",
        "renew": ".updated = (.time | to_unix)",
        "zone": '.time | tz("UTC")',
        "custom": '.day | with_dtf("2006-01-02"; to_unix)',
        "custom-out": '.updated | with_dtf("2006"; from_unix)',
        "date-tag": ".time | tag",
        "date-format-tag": '.time | format_datetime("2006-01-02") | tag',
        "current": "now | tag",
        "current-kind": "now | to_unix | tag",
        "current-check": "now | to_unix > 0",
    }.items():
        check("date-query-" + name, expr, data="time: 2026-12-31T12:00:00Z\nday: '2026-12-31'\nupdated: 42\n")
    for n, expr in {
        "from-quoted": '"2025-03-01T01:00:00Z" | format_datetime("2006") | tag',
        "format-quoted": '"2025-03-01T01:00:00Z" | format_datetime("2006")',
        "format-default": '"2025-03-01T01:00:00Z" | format_datetime("2006-01-02")',
        "from-int": '.updated | from_unix | tag',
        "zoned": '.time | tz("UTC") | tag',
        "zoned-change": '.offset | tz("UTC")',
        "offset-short": '.offset | format_datetime("Z07 MST -07")',
        "offset-long": '.offset | format_datetime("Z07:00 MST -0700")',
        "from-zone": '.time | with_dtf("2006"; to_unix)',
        "from-custom": '.custom | with_dtf("02/01/2006 15:04"; to_unix)',
        "from-custom-ts": '.custom | with_dtf("02/01/2006 15:04"; format_datetime("2006-01-02T15:04:05"))',
        "to-custom": '.time | with_dtf("2006"; format_datetime("2006-01-02T15:04:05"))',
        "neg-frac": '(-1.5) | from_unix',
        "offset-colon": '.offset | format_datetime("15:04:05.000000000Z07:00")',
        "invalid-day": '"2026-02-31" | to_unix',
        "invalid-month": '"2026-13-01" | to_unix',
        "invalid-time": '"2026-00-01T10:11:12Z" | to_unix',
        "invalid-year": '"202" | to_unix',
        "future": '.updated |= from_unix | .updated | tag',
        "date-iso": '.time | format_datetime("Monday, 02 January 2006")',
        "short-year": '.time | format_datetime("2006") | tag',
        "utc-default": '.offset | tz("UTC") | format_datetime("2006-01-02T15:04:05Z07:00")',
        "blank-format": '.time | format_datetime("") | tag',
        "empty-expr": '.time | format_datetime("2006-01-02 15:04:05") | tag',
        "epoch-date": '.date | to_unix',
        "offset-calc": '.offset | to_unix | from_unix',
        "now-column": 'now | column',
        "now-tag": 'now | tag',
        "now-layout": 'now | format_datetime("2006") | length',
    }.items():
        check("date-extra-" + n, expr,
              data="time: 2026-12-31T12:00:00Z\noffset: 2026-12-31T17:30:00+05:30\n"
                   "updated: 42\ndate: 2026-12-31\ncustom: '31/12/2026 12:00'\n")
    for name, zone in {
        "utc": "UTC", "shanghai": "Asia/Shanghai", "berlin": "Europe/Berlin",
        "chicago": "America/Chicago", "toronto": "America/Toronto", "tokyo": "Asia/Tokyo",
        "india": "Asia/Kolkata", "gmt": "Etc/GMT+4", "bad": "NoSuch/TimeZone",
    }.items():
        for key, expr in {
            "summer": f'.summer | tz("{zone}")',
            "winter": f'.winter | tz("{zone}")',
            "winter-utc": f'.winter | tz("{zone}") | to_unix',
            "tag": f'.summer | tz("{zone}") | tag',
            "local": f'.summer | tz("{zone}") | format_datetime("2006-01-02 15:04:05 -0700")',
            "from-number": f'.updated | from_unix | tz("{zone}")',
        }.items():
            check(f"date-zone-{name}-{key}", expr, data="summer: 2024-07-12T19:30:00Z\n"
                  f"winter: 2024-01-10T02:00:00+02:30\nupdated: 1740787260\nzone: {zone}\n")
    for name, expr in {
        "layout": '.layout as $fmt | .day | with_dtf($fmt; to_unix)',
        "zone": '.zone as $zone | .time | tz($zone)',
        "day": '.day | with_dtf("2006/01/02"; to_unix)',
        "time": '.time | with_dtf("2006-01-02T15:04:05Z07:00"; to_unix)',
        "nested": '[(.day | with_dtf("2006/01/02"; to_unix)), (.time | to_unix)]',
        "offset-utc": '.withzone | with_dtf("2006-01-02 15:04 -0700"; to_unix)',
        "epoch": '.time | to_unix | from_unix | tz("Europe/Berlin")',
        "month": '.time | format_datetime("January")',
        "unix-list": '[.times[] | to_unix]',
        "edit": '.time |= tz("Asia/Shanghai")',
    }.items():
        check("date-local-" + name, expr, data="layout: 2006/01/02\nday: '2024/01/02'\n"
              "zone: Asia/Shanghai\ntime: 2024-01-02T15:04:05Z\nwithzone: '2024-01-02 16:04 +0100'\n"
              "times: ['2024-08-01', '2025-06-02']\n")

    for name, expr in {
        "before": '.before | tz("America/New_York")',
        "after": '.after | tz("America/New_York")',
        "after-unix": '.after | tz("America/New_York") | to_unix',
        "before-utc": '.before | tz("America/New_York") | tz("UTC")',
        "tz-empty": '.after | tz("")',
        "utc-local": '.after | tz("Local")',
        "utc-invalid": '.missing | tz("UTC")',
        "bad-both": '.missing | tz("invalid")',
        "date": '.day | tz("Asia/Shanghai")',
        "subsec": '.fraction | tz("Europe/Paris")',
        "subsec-utc": '.fraction | tz("UTC")',
        "subsec-epoch": '.fraction | to_unix',
        "tz-quoted": '"2024-03-10T07:00:00Z" | tz("Asia/Shanghai")',
        "zone-layout": '.date | with_dtf("02/01/2006"; tz("Europe/Paris"))',
        "short-layout": '.day | with_dtf("2006-01-02"; format_datetime("02 Jan 06"))',
    }.items():
        check("date-transition-" + name, expr, data="before: 2024-03-10T06:59:59Z\nafter: 2024-03-10T07:00:00Z\n"
              "day: 2024-03-10\nfraction: 2024-03-10T07:00:00.125Z\ndate: 10/03/2024\n")
    for name, expr in {
        "zone-iso": '.d | tz("America/New_York")',
        "zone-out": '.d | tz("America/New_York") | tag',
        "zone-with-dtf": '.fmt | with_dtf("02/01/2006 15:04"; tz("America/New_York"))',
        "zone-dtf-tag": '.fmt | with_dtf("02/01/2006 15:04"; tz("America/New_York") | tag)',
        "zone-dtf-format": '.fmt | with_dtf("02/01/2006 15:04"; tz("America/New_York") | format_datetime("02 Jan 2006"))',
        "zone-bad-absolute": '.d | tz("/zone")',
        "zone-bad-parent": '.d | tz("..")',
        "zone-int": '.d | tz(1)',
        "zone-string": '.d | tz("GMT")',
        "zone-expr": '.d | tz("Asia" + "/Tokyo")',
        "zone-dst": '.d | tz("America/New_York") | format_datetime("MST")',
        "zone-name": '.d | tz("Europe/Berlin") | format_datetime("MST")',
        "zone-dtz": '.d | tz("Asia/Kathmandu") | format_datetime("Z07:00")',
        "zone-origin": '.d | tz("UTC") | line',
        "zone-implicit": '.d | tz("Etc/UTC") | tag',
        "custom-frac": '.fraction | with_dtf("2006-01-02 15:04:05.000"; format_datetime("15:04:05.000"))',
    }.items():
        check("date-region-" + name, expr, data="d: 2024-08-01T02:00:00Z\nfmt: '01/08/2024 02:00'\n"
              "fraction: '2024-08-01 02:00:00.023'\n")
