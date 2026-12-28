"""内联订阅 override-expr 的字符、分隔符和数值转换。只检查配置和控制器结果。"""

import json

from controller_cases import LOOPBACK, SECRET, request
from reload_cases import available_ports, wait_for_controller


def expressions():
    for label, text in (
        ("ascii", "eu-West-02"), ("latin", "Straße Köln ß ẞ"), ("turkish", "İZMİR iı"),
        ("sigma", "ΣΟΣ ΚΟΣΜΟΣ ΦΩΣ ΏΣ"), ("greek", "ΟΣ Θεσσαλονίκη"),
        ("iota", "ᾀᾇᾈᾏᾐᾗᾘᾟᾠᾧᾨᾯᾳᾼῃῌῳῼ"), ("marks", "ᾲᾴᾶᾷῂῄῆῇῒΐῖῗῢΰῤῦῧῲῴῶῷ"),
        ("ligature", "oﬃce ﬂoor ﬁ ĳſ ǅ ǋ ǲ ǳ"), ("diaeresis", "ΐΰǰ"), ("armenian", "և ﬓ"),
        ("georgian", "ქართული ბგდ პარიზი"), ("cyrillic", "Москва"), ("fullwidth", "Ｔｗ－１２"),
        ("combining", "i\u0307 İ ı i ß e\u0301"), ("mixed", "東京 🇯🇵／Singapore／europe"),
    ):
        for command in ("upcase", "downcase"):
            yield f"{command}-{label}", text, f".name |= {command}"

    for label, text in (
        ("ascii", "us-1"), ("hyphen", "-uk-1-"), ("doubled", "us--01"), ("chinese", "上海02"),
        ("single", "港"), ("flags", "🇭🇰港"), ("joiner", "a👩‍💻b"), ("combining", "e\u0301"),
        ("space", "\u2002北 京\u3000"),
    ):
        yield f"split-{label}", text, '.name |= (split("") | join("/"))'
        yield f"reverse-{label}", text, '.name |= (split("") | reverse | join(""))'
        yield f"length-{label}", text, ".name |= (length | tostring)"
    yield "split-empty", "n", '.name = ("" | split("") | length | tostring)'
    yield "split-first", "JP", '.name = (.name | split("") | .[0])'
    yield "split-last", "HK", '.name = (.name | split("") | .[-1])'
    yield "split-sort", "港USAゞ票", '.name |= (split("") | sort | join(" "))'
    yield "split-sep", "-us--1-", '.name |= (split("-") | join("_"))'
    yield "split-wide", "a／b／c", '.name |= (split("／") | join(":"))'
    yield "split-map", "eu:İ:ß", '.name |= (split(":") | map(upcase) | join("-"))'
    yield "trim", "\u00a0 丨东京 \u3000", ".name |= trim"
    yield "join", "n", '.name = (["v",null,12,true,[],{}] | join("/"))'
    yield "sort", "n", '.name = ([1,"2",3,"4"] | sort | join("/"))'
    yield "unique", "n", '.name = ([1,"1",1,"A","a"] | unique | join("/"))'

    for label, text in (
        ("leading-zeros", "0012"), ("legacy-octal", "071"), ("decimal", "09"), ("signed", "-0032"),
        ("plus", "+123"), ("trailing-dot", "17."), ("fraction", ".127"), ("leading-dot", "-.50"),
        ("exp-sign", "1e+02"), ("exp-neg", "2.15e-3"), ("exp-five", "1e5"), ("exp-six", "1000000.0"),
        ("before-six", "999999.5"), ("negative-six", "-1234567.8"), ("large", "1000000000000.125"),
        ("small", "-0.00001"), ("before-small", "-0.0001"), ("tiny", "1.25e-125"),
        ("negative-zero", "-0"), ("float-negative-zero", "-0.0"), ("positive-inf", "+Inf"),
        ("negative-inf", "-Inf"), ("infinity", "Infinity"), ("nan", "NaN"), ("signed-nan", "+NaN"),
        ("overflow", "1.8e+309"), ("underflow", "-1e-355"), ("precise", "1.234567890123456789"),
        ("big-int", "9007199254740993"), ("max", "9223372036854775807"), ("larger", "9223372036854775808"),
        ("underscore", "1_250"), ("leading", "_12"), ("trailing", "12_"), ("double", "1__2"),
        ("separated", "1_2.3_4"), ("negative", "-2_1"), ("exponent", "1.0e1_2"), ("pre-dot", "1_.2"),
        ("post-dot", "1._2"), ("pre-exp", "1_e2"), ("post-exp-sign", "1e+_2"), ("space", " 23 "),
        ("binary", "0b11"), ("octal", "0o17"), ("upper-octal", "0O20"), ("octal-sep", "0o1_1"),
        ("hex", "0x1a"), ("upper-hex", "0XFF"), ("hex-neg", "-0x1A"), ("hex-sign", "0x-B"),
        ("hex-sep", "0x1_f"), ("hex-first", "0x_f"), ("hex-fraction", "0x1.fP+3"),
        ("hex-power", "0X1p8"), ("hex-signed", "-0x1.0p-4"), ("hex-underscore", "0x_A.B_Cp+0_3"),
        ("hex-invalid", "0x1_.0p+2"), ("hex-missing", "0x1.p"), ("hex-no-exp", "0x1.2"),
        ("hex-big", "0x1.fffffffffffffp1023"), ("hex-infinite", "0x1p1024"),
        ("hex-small", "0x1p-1074"), ("hex-half", "0x1p-1075"), ("hex-tie", "0x1.00000000000008p+0"),
        ("hex-above-tie", "0x1.000000000000080001p+0"), ("hex-zero", "-0x0p1000"),
    ):
        yield f"number-{label}", text, ".name |= (tonumber | tostring)"
        if label in {"leading-zeros", "exp-five", "negative-zero", "max", "larger", "negative",
                     "hex-fraction", "hex", "signed", "underscore", "separated", "octal", "float-negative-zero"}:
            yield f"type-{label}", text, ".name |= (tonumber | type)"

    yield "divide-ascii", "us-1", '.name = ((.name / "") | join(":"))'
    yield "divide-glyph", "香港👩‍💻", '.name = ((.name / "") | join("/"))'
    yield "divide-empty", "n", '.name = (("" / "") | length | tostring)'
    yield "divide-nonempty", "n", '.name = (("" / "-") | length | tostring)'
    yield "split-nonempty", "n", '.name = ("" | split(":") | length | tostring)'
    yield "split-literal", "A...B.", '.name |= (split(".") | join("/"))'

    for label, text in (
        ("inf", "Inf"), ("nan", "NaN"), ("neg-inf", "-Inf"), ("negative-zero", "-0.0"),
        ("exp", "1.23e+8"), ("small", "0.0000125"), ("integer", "1234567"), ("underflow", "-1.2e-324"),
    ):
        yield f"join-{label}", text, '.name = ([.name | tonumber] | join("/"))'
        yield f"prefix-{label}", text, '.name = ("v" + (.name | tonumber))'
        yield f"suffix-{label}", text, '.name = ((.name | tonumber) + "v")'
        yield f"interpolate-{label}", text, r'.name = "port-\(.name | tonumber)"'
        yield f"length-number-{label}", text, ".name |= (tonumber | length | tostring)"

    for label, text in (
        ("hex-half-neg", "-0x1p-1075"), ("hex-sub", "0x1.0000000000001p-1075"),
        ("hex-round-down", "0x1.0000000000000800000000p+0"), ("hex-subnormal", "0x1.fffffffffffffp-1023"),
        ("hex-dot", "0x.ffP0"), ("hex-prefix", "0x_.ffP0"), ("hex-underscored", "0x_1.p1"),
        ("hex-neg-sign", "0x-1p1"), ("hex-big-exp", "0x1p+100000000000000"), ("hex-little-exp", "0x1p-100001"),
        ("hex-empty", "0x.p1"), ("hex-zero-exp", "0x0p1000000"), ("hex-dot-only", "0x1.p1"),
        ("round-down", "1000000000000000.25"), ("round-up", "1000000000000000.75"),
        ("exp-tie", "140737488355328.125"), ("lowercase-inf", "inf"), ("upper-case", "NAN"),
        ("inf-short", "+INFINITY"), ("neg-nan", "-NaN"), ("prefixed-sep", "+_2"),
    ):
        yield f"number-{label}", text, ".name |= (tonumber | tostring)"


def exercise_provider_text(binary, running_process, check_config):
    results, providers = {}, {}
    node = {"type": "socks5", "server": LOOPBACK, "port": 9}
    for label, name, expression in expressions():
        key = f"provider-text-{label}"
        assert key not in results and key not in providers
        provider = {
            "type": "inline", "payload": [{"name": name, **node}],
            "override": {"override-expr": [expression]},
        }
        checked = check_config(binary, json.dumps({"proxy-providers": {key: provider}}, ensure_ascii=False))
        if checked["exit"]:
            results[key] = checked
        else:
            providers[key] = provider

    mixed, controller = available_ports(2)
    config = {
        "mixed-port": mixed, "external-controller": f"{LOOPBACK}:{controller}", "secret": SECRET,
        "log-level": "silent", "proxy-providers": providers, "rules": ["MATCH,DIRECT"],
    }
    with running_process(binary, json.dumps(config, ensure_ascii=False), mixed):
        wait_for_controller(controller)
        response = request(controller, "/providers/proxies")
        assert response["status"] == 200
        entries = response["body"]["providers"]
        for key in providers:
            results[key] = [node["name"] for node in entries[key]["proxies"] or []]
    return results
