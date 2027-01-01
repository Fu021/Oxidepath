"""从固定版 mihomo 源码生成配置解码用的字段表。

固定版用 `common/structure` 解码代理节点、命名监听器、代理组、代理订阅和规则集：按结构体
标签取键，键名没有精确匹配时忽略大小写再找（节点和监听器还把 `_` 视为 `-`），并按目标字段的
Go 类型做弱类型转换。脚本读取 `compat/reference.json` 固定提交的源码，提取这些入口用到的结构体、
字段键名与类型，展开匿名嵌入的结构体，生成 `src/config/structure/schema.rs`。

源码目录默认取 Go 模块缓存中的 `github.com/metacubex/mihomo@<版本>`，可先运行
`go mod download github.com/metacubex/mihomo@<版本>` 获取，也可用 `--source` 指定。
"""

import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "src/config/structure/schema.rs"
MODULE = "github.com/metacubex/mihomo"
INTS = {"int", "int8", "int16", "int32", "int64"}
UINTS = {"uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "byte"}
FLOATS = {"float32", "float64"}
# Standard library types whose decoding the structure decoder sees through.
STD = {"time.Duration": "Int"}


class Package:
    def __init__(self, path):
        self.path = path
        self.types = {}
        self.text_unmarshalers = set()


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def parse_imports(text):
    imports = {}
    for block in re.findall(r"^import\s*\((.*?)\)", text, re.S | re.M):
        for line in block.splitlines():
            match = re.match(r'\s*(?:(\w+|\.|_)\s+)?"([^"]+)"', line)
            if match:
                alias, path = match.groups()
                imports[alias or path.rsplit("/", 1)[-1]] = path
    for alias, path in re.findall(r'^import\s+(?:(\w+)\s+)?"([^"]+)"', text, re.M):
        imports[alias or path.rsplit("/", 1)[-1]] = path
    return imports


def struct_body(text, start):
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : index]
    raise ValueError("unbalanced struct")


def load(source):
    packages = {}
    for file in source.rglob("*.go"):
        if file.name.endswith("_test.go") or "/test/" in file.as_posix():
            continue
        relative = file.parent.relative_to(source).as_posix()
        path = MODULE if relative == "." else f"{MODULE}/{relative}"
        package = packages.setdefault(path, Package(path))
        raw = file.read_text(errors="ignore")
        imports = parse_imports(raw)
        text = strip_comments(raw)
        for match in re.finditer(r"^type\s+(\w+)(?:\[[^\]]*\])?\s+struct\s*\{", text, re.M):
            body = struct_body(text, match.end() - 1)
            package.types[match.group(1)] = ("struct", body, imports)
        for match in re.finditer(r"^type\s+(\w+)\s*=?\s*([^\s{(][^\n]*)$", text, re.M):
            name, target = match.groups()
            if not target.startswith("struct") and not target.startswith("interface"):
                package.types.setdefault(name, ("named", target.strip(), imports))
        for block in re.findall(r"^type\s*\((.*?)^\)", text, re.S | re.M):
            for line in block.splitlines():
                match = re.match(r"\s*(\w+)\s*=?\s*([\w.\[\]*]+)\s*$", line)
                if match:
                    package.types.setdefault(match.group(1), ("named", match.group(2), imports))
        for name in re.findall(r"^func\s*\(\s*\w*\s*\*?(\w+)\s*\)\s*UnmarshalText\(", text, re.M):
            package.text_unmarshalers.add(name)
    return packages


def split_fields(body):
    """Yields (names, type, tag) per field declaration line of a struct body."""
    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        tag = ""
        match = re.search(r"`([^`]*)`\s*$", line)
        if match:
            tag = match.group(1)
            line = line[: match.start()].strip()
        if re.fullmatch(r"\*?[\w.]+", line):
            yield [], line, tag
            continue
        match = re.match(r"([\w\s,]+?)\s+(\S.*)$", line)
        if match:
            names = [name.strip() for name in match.group(1).split(",")]
            yield names, match.group(2).strip(), tag


class Generator:
    def __init__(self, packages, tag):
        self.packages = packages
        self.tag = tag
        self.structs = []
        self.index = {}

    def lookup(self, expression, package, imports):
        if "." in expression:
            alias, name = expression.split(".", 1)
            path = imports.get(alias)
            if path is None or path not in self.packages:
                return None, None, expression if path is None else f"{path}.{name}"
            return self.packages[path], name, None
        return package, expression, None

    def kind(self, expression, package, imports, depth=0):
        expression = expression.strip()
        if depth > 20:
            return "Other"
        while expression.startswith("*"):
            expression = expression[1:]
        if expression in ("[]byte", "[]uint8"):
            return "Other"
        if expression.startswith("[]"):
            element = self.kind(expression[2:], package, imports, depth + 1)
            return f"List(&{element})"
        if expression.startswith("map["):
            depth_count, end = 0, 3
            for end, character in enumerate(expression[3:], 3):
                depth_count += {"[": 1, "]": -1}.get(character, 0)
                if depth_count == 0:
                    break
            element = self.kind(expression[end + 1:], package, imports, depth + 1)
            # map[string]any 也要求外层为映射，每个值都要通过映射解码器的空值检查。
            return f"Map(&{element})"
        if expression.startswith(("[", "func", "chan", "interface", "any", "struct")):
            return "Other"
        if expression == "bool":
            return "Bool"
        if expression in INTS:
            return "Int"
        if expression in UINTS:
            return "Uint"
        if expression in FLOATS:
            return "Float"
        if expression == "string":
            return "Str"
        target, name, external = self.lookup(expression, package, imports)
        if target is None:
            full = external or expression
            for std, kind in STD.items():
                if full == std or full.endswith("/" + std):
                    return kind
            return "Other"
        if name in target.text_unmarshalers:
            return "Other"
        declaration = target.types.get(name)
        if declaration is None:
            return "Other"
        form, value, file_imports = declaration
        if form == "struct":
            return f"Struct({self.struct(target, name)})"
        return self.kind(value, target, file_imports, depth + 1)

    def fields(self, package, name, seen=()):
        form, body, imports = package.types[name]
        fields = []
        for names, expression, tag in split_fields(body):
            options = re.search(rf'\b{self.tag}:"([^"]*)"', tag)
            parts = options.group(1).split(",") if options else [""]
            if not names:
                # An embedded struct, squashed into the parent like the structure decoder does.
                target, embedded, _ = self.lookup(expression.lstrip("*"), package, imports)
                if target is not None and target.types.get(embedded, ("",))[0] == "struct":
                    key = (target.path, embedded)
                    if key not in seen:
                        fields += self.fields(target, embedded, (*seen, key))
                continue
            if parts[0] == "-" or "remain" in parts[1:]:
                continue
            for field in names:
                if not field[0].isupper():
                    continue
                kind = self.kind(expression, package, imports)
                if "squash" in parts[1:] and kind.startswith("Struct("):
                    target, embedded, _ = self.lookup(expression.lstrip("*"), package, imports)
                    fields += self.fields(target, embedded, seen)
                    continue
                # An untagged field is matched by its Go name ignoring case and reported by
                # that name; `config/structure.rs` stores it in lower case for typed options.
                fields.append((parts[0] or field, kind, "omitempty" not in parts[1:]))
        return fields

    def struct(self, package, name):
        key = (package.path, name)
        if key not in self.index:
            self.index[key] = len(self.structs)
            self.structs.append(None)
            self.structs[self.index[key]] = (f"{package.path.removeprefix(MODULE + '/')}.{name}", self.fields(package, name))
        return self.index[key]


def roots(source, packages, generators):
    """Maps each decoder entry to the struct it decodes."""
    entries = {}
    parser = strip_comments((source / "adapter/parser.go").read_text())
    proxies = re.findall(r'case\s+((?:"[^"]+",?\s*)+):\s*\n\s*\w+\s*:=\s*&outbound\.(\w+)\{', parser)
    entries["proxy"] = [
        (kind, generators["proxy"].struct(packages[f"{MODULE}/adapter/outbound"], struct))
        for kinds, struct in proxies
        for kind in re.findall(r'"([^"]+)"', kinds)
    ]
    listener = strip_comments((source / "listener/parse.go").read_text())
    listeners = re.findall(r'case\s+((?:"[^"]+",?\s*)+):\s*\n\s*\w+\s*:=\s*(?:&IN\.(\w+)\{|IN\.Default(\w+)\(\))', listener)
    entries["inbound"] = [
        (kind, generators["inbound"].struct(packages[f"{MODULE}/listener/inbound"], struct))
        for kinds, literal, constructed in listeners
        for struct in [literal or constructed]
        for kind in re.findall(r'"([^"]+)"', kinds)
    ]
    groups = packages[f"{MODULE}/adapter/outboundgroup"]
    entries["group"] = generators["group"].struct(groups, "GroupCommonOption")
    group_parser = strip_comments((source / "adapter/outboundgroup/parser.go").read_text())
    entries["group-kinds"] = [
        (kind, generators["group"].struct(groups, struct))
        for kind, struct in re.findall(r'case\s+"([^"]+)":\s*\n\s*\w+\s*:=\s*(\w+)\{\}', group_parser)
    ]
    entries["proxy-provider"] = generators["provider"].struct(packages[f"{MODULE}/adapter/provider"], "proxyProviderSchema")
    entries["rule-provider"] = generators["provider"].struct(packages[f"{MODULE}/rules/provider"], "ruleProviderSchema")
    return entries


def render(version, commit, generators, entries):
    lines = [
        f"// Generated by compat/structure_schema.py from mihomo {version} ({commit}). Do not edit.",
        "",
        "use super::Kind::{self, *};",
        "",
    ]
    for tag, generator in generators.items():
        constant = tag.upper().replace("-", "_")
        lines.append(f"pub(super) static {constant}: &[&[(&str, Kind, bool)]] = &[")
        for name, fields in generator.structs:
            lines.append(f"    // {name}")
            body = ", ".join(f'("{key}", {kind}, {str(required).lower()})' for key, kind, required in fields)
            lines.append(f"    &[{body}],")
        lines.append("];")
        lines.append("")
    for tag, function in (("proxy", "proxy"), ("inbound", "listener"), ("group-kinds", "group")):
        lines.append(f"pub(super) fn {function}(kind: &str) -> Option<usize> {{")
        lines.append("    Some(match kind {")
        for kind, index in entries[tag]:
            lines.append(f'        "{kind}" => {index},')
        lines.append("        _ => return None,")
        lines.append("    })")
        lines.append("}")
        lines.append("")
    lines.append(f"pub(super) const GROUP_COMMON: usize = {entries['group']};")
    lines.append(f"pub(super) const PROXY_PROVIDER: usize = {entries['proxy-provider']};")
    lines.append(f"pub(super) const RULE_PROVIDER: usize = {entries['rule-provider']};")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, help="mihomo source tree of the pinned version.")
    parser.add_argument("--check", action="store_true", help="Fail if the generated file is out of date.")
    args = parser.parse_args()
    reference = json.loads((ROOT / "compat/reference.json").read_text())
    version, commit = reference["version"], reference["commit"]
    source = args.source or Path.home() / f"go/pkg/mod/{MODULE}@{version}"
    if not (source / "adapter/parser.go").exists():
        sys.exit(f"missing mihomo {version} source at {source}")
    packages = load(source)
    generators = {tag: Generator(packages, tag) for tag in ("proxy", "inbound", "group", "provider")}
    entries = roots(source, packages, generators)
    rendered = render(version, commit, generators, entries)
    if args.check:
        if OUTPUT.read_text() != rendered:
            sys.exit(f"{OUTPUT.relative_to(ROOT)} is out of date")
        return
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(rendered)


if __name__ == "__main__":
    main()
