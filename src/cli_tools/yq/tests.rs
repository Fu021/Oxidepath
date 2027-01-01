use super::*;

fn arguments(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|v| v.to_string()).collect()
}

fn query(args: &[&str], input: &str) -> Result<String> {
    let options = Options::parse(&arguments(args))?;
    let expression = expression::parse(&options.expression)?;
    let docs: Vec<_> = input::documents(input, Format::Yaml, false)?
        .into_iter()
        .enumerate()
        .map(|(index, (value, _))| input::Document {
            value,
            index,
            file_index: 0,
            name: "-",
        })
        .collect();
    let results = eval::evaluate(&expression, &docs, &options)?;
    output::render(&results, &options, options.output.for_path("-"))
}

#[test]
fn arithmetic_preserves_the_left_radix_and_groups_from_the_right() {
    let data = "mask: 0o640\nclass: 0x2f\nvalue: 0644\n";
    assert_eq!(query(&[".mask + 2"], data).unwrap(), "0o642\n");
    assert_eq!(query(&[".class + 2"], data).unwrap(), "0x31\n");
    assert_eq!(query(&[".value + 2"], data).unwrap(), "646\n");
    assert_eq!(query(&["3 + 0xff"], data).unwrap(), "258\n");
    assert_eq!(query(&["10 - 4 - 2"], data).unwrap(), "8\n");
    assert_eq!(query(&["8 / 2 + 2"], data).unwrap(), "2\n");
    assert_eq!(query(&["(8 / 2) + 2"], data).unwrap(), "6\n");
    assert!(query(&[".mask / 2"], data).is_err());
    assert!(query(&[".value += 9223372036854775807"], data).is_err());
}

#[test]
fn float_results_retain_their_json_type_and_decimal_spelling() {
    let data = "ratio: 2.00\nthreshold: 1.5e-3\n";
    assert_eq!(query(&["1 / 10000000"], data).unwrap(), "1e-07\n");
    assert_eq!(query(&["500000.0 * 2"], data).unwrap(), "1e+06\n");
    assert_eq!(
        query(
            &["-oj", "-I0", "[.ratio, .threshold, .ratio * 3, 6 / 3]"],
            data
        )
        .unwrap(),
        "[2.00,1.5e-3,6.0,2.0]\n"
    );
}

#[test]
fn arithmetic_distinguishes_missing_fields_from_explicit_nulls() {
    let data = "enabled: false\nreserve: null\nport: 80 # listen\n";
    assert_eq!(query(&[".missing - 2"], data).unwrap(), "");
    assert_eq!(query(&[".reserve - 2"], data).unwrap(), "2\n");
    assert_eq!(query(&[".missing + .port"], data).unwrap(), "80\n");
    assert_eq!(query(&["[.port * 2]"], data).unwrap(), "- 160 # listen\n");
    assert!(query(&[".enabled > .port"], data).is_err());
}

#[test]
fn division_writes_integral_and_fractional_ports_and_keeps_failed_edits_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    let edit = |expr: &str| execute(&arguments(&["-i", expr, file.to_str().unwrap()]));
    fs::write(&file, "proxies: [{port: 80}, {port: 443}]\n").unwrap();
    edit("(.proxies[].port) |= . / 2").unwrap();
    let expected = "proxies: [{port: 40}, {port: 221.5}]\n";
    assert_eq!(fs::read_to_string(&file).unwrap(), expected);
    assert!(edit(".proxies[0].port += 9223372036854775807").is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), expected);
}

#[test]
fn repetition_checks_the_output_byte_budget_before_allocating() {
    assert_eq!(query(&[r#""边" * 2"#], "{}").unwrap(), "边边\n");
    assert_eq!(query(&[r#"3 * "a""#], "{}").unwrap(), "aaa\n");
    assert!(query(&[r#""边" * 50000000"#], "{}").is_err());
    assert!(query(&[r#""a" * -1"#], "{}").is_err());
}

#[test]
fn nested_filters_update_only_the_matching_nodes() {
    let source = "proxies:\n  - {name: a, port: 10}\n  - {name: b, port: 20}\n";
    let expr = r#"(.proxies[] | select(.name == "b")).port |= . + 1"#;
    assert_eq!(query(&[expr], source).unwrap(), source.replace("20", "21"));
    let expr = "del(.proxies[] | select(.port >= 10))";
    assert_eq!(query(&[expr], source).unwrap(), "proxies: []\n");
}

#[test]
fn eval_all_keeps_the_order_of_the_inputs_and_bound_values() {
    let source = "role: client\nitems: [1]\n---\nrole: server\nitems: [2]\n";
    let expr = ". as $item ireduce ({}; . *+ $item)";
    assert_eq!(
        query(&["ea", expr], source).unwrap(),
        "role: server\nitems: [1, 2]\n"
    );
    let expr = ".role as $n | .items[] | $n";
    assert_eq!(query(&["-N", expr], source).unwrap(), "client\nserver\n");
}

#[test]
fn quoted_keys_scalars_and_documents_keep_their_type() {
    let source = "a.b: '001'\n---\na.b: false\n";
    assert_eq!(
        query(&["-oj", "-I0", r#".["a.b"]"#], source).unwrap(),
        "\"001\"\nfalse\n"
    );
    assert_eq!(
        query(&["-0", "-N", r#"."a.b""#], source).unwrap(),
        "001\0false\0"
    );
}

#[test]
fn file_and_environment_operators_can_be_disabled() {
    let files = query(&["--security-disable-file-ops", "load_str(\"-\")"], "v: 1");
    assert_eq!(files.unwrap_err(), "file operations have been disabled");
    let env = query(&["--security-disable-env-ops", "strenv(PATH)"], "v: 1");
    assert_eq!(env.unwrap_err(), "env operations have been disabled");
}

#[test]
fn null_input_does_not_require_a_file() {
    let opts = Options::parse(&arguments(&["-n", ".port = 8080"])).unwrap();
    assert!(opts.null_input);
    let docs = [input::Document::empty()];
    let rows = eval::evaluate(&expression::parse(&opts.expression).unwrap(), &docs, &opts).unwrap();
    assert_eq!(
        output::render(&rows, &opts, Format::Yaml).unwrap(),
        "port: 8080\n"
    );
}

#[test]
fn edits_keep_comments_multiline_text_and_file_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    let original =
        "# top\ndns: # details\n  enable: false # state\n  text: | # message\n    hi\n# tail\n";
    fs::write(&file, original).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    }
    execute(&arguments(&[
        "-i",
        ".dns.enable = true",
        file.to_str().unwrap(),
    ]))
    .unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        original.replace("false", "true")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o640);
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn failed_edits_leave_the_original_file_intact() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    for (source, expr) in [
        ("mode: rule\n", ".mode = ["),
        ("mode: rule\n", "select(.mode == \"none\")"),
        ("mode: rule\n", "unknown_operation(.)"),
        ("mode: rule\n", ".items[1000000] = 1"),
        ("mode: rule\n", ".unseen"),
        ("a: [\n", ".a = true"),
        ("a: &v {name: item}\nb: *v\n", "del(.a)"),
        ("a: &v {name: item}\nb: *v\n", ".a anchor=\"other\""),
        ("a: &v {name: item}\nb: *v\n", ".b alias=\"missing\""),
        // 删除最近的同名锚点后 YAML 仍合法，但别名会改指向第一个模板。
        ("one: &x 1\ntwo: &x 2\na: *x\n", "del(.two)"),
        ("one: &x 1\ntwo: &x 1\na: *x\n", "del(.two)"),
        ("a: \"false\"\n", ".a"),
    ] {
        fs::write(&file, source).unwrap();
        let result = execute(&arguments(&["-i", "-e", expr, file.to_str().unwrap()]));
        assert!(result.is_err(), "unexpected write for {expr}");
        assert_eq!(fs::read_to_string(&file).unwrap(), source);
    }
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn stale_edits_do_not_overwrite_a_concurrent_change() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    fs::write(&file, "v: 2\n").unwrap();
    assert!(replace(file.to_str().unwrap(), "v: 1\n", "v: 3\n", "").is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "v: 2\n");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn nesting_and_alias_limits_apply_before_output() {
    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_DEPTH + 1),
        "]".repeat(MAX_DEPTH + 1)
    );
    assert!(input::documents(&deep, Format::Yaml, false).is_err());
    let mut aliases = String::from("v0: &v0 [1]\n");
    for i in 1..=MAX_DEPTH {
        aliases.push_str(&format!("v{i}: &v{i} [*v{}]\n", i - 1));
    }
    assert!(input::documents(&aliases, Format::Yaml, false).is_err());
    assert!(expression::parse(&format!(".{}", "?".repeat(512))).is_err());
    assert!(expression::parse(&format!("{}1{}", "(".repeat(100), ")".repeat(100))).is_err());
}

#[test]
fn dynamic_selectors_keep_their_input_and_target() {
    let source = "index: 1\nproxies:\n  - {name: a}\n  - {name: b}\n";
    assert_eq!(query(&[".proxies[.index].name"], source).unwrap(), "b\n");
    assert_eq!(
        query(&[".proxies | .[length - 1].name"], source).unwrap(),
        "b\n"
    );
    assert_eq!(
        query(&[r#""proxies" as $k | .[$k][1,0].name"#], source).unwrap(),
        "b\na\n"
    );
    assert_eq!(
        query(&[r#"(.proxies[.index].name | parent.name) = "c""#], source).unwrap(),
        source.replace("name: b", "name: c")
    );
    assert_eq!(query(&[".proxies[:1] | .[].name"], source).unwrap(), "a\n");
    assert_eq!(
        query(&[".proxies[-9999:9999] | length"], source).unwrap(),
        "2\n"
    );
    assert_eq!(query(&[".proxies[1:0]"], source).unwrap(), "[]\n");
    assert_eq!(query(&[".name[0:1]"], "name: 测试\n").unwrap(), "测\n");
    assert_eq!(query(&[".proxies[0:1] = []"], source).unwrap(), source);
    assert!(query(&[".proxies[-3]"], source).is_err());
}

#[test]
fn predicates_and_collections_preserve_order_and_missing_values() {
    let source = "- {name: b, type: ss, port: 1080}\n- {name: a, type: direct}\n- {name: c, type: ss, port: 2080}\n";
    for (expr, expected) in [
        ("group_by(.type) | .[].[] | .name", "b\nc\na\n"),
        (r#"first(.type=="direct").name"#, "a\n"),
        ("pick([1,0,1]) | .[].name", "a\nb\na\n"),
        ("omit([1]) | .[].name", "b\nc\n"),
        ("any_c(.port>5000)", "false\n"),
        ("all_c(.port)", "true\n"),
        ("all_c(has(\"port\"))", "false\n"),
        ("filter(has(\"port\")) | .[].name", "b\nc\n"),
        ("[., .] | flatten(1) | length", "3\n"),
        ("[.[], .[]] | length", "6\n"),
        (".[0] | .name, .[1].name", "b\na\n"),
    ] {
        assert_eq!(query(&[expr], source).unwrap(), expected, "{expr}");
    }
    assert_eq!(
        query(&["all_c(.port)"], "- port: 1\n- port: null\n").unwrap(),
        "false\n"
    );
}

#[test]
fn ordering_uses_every_key_while_grouping_uses_the_first_scalar_spelling() {
    let source = r#"items: [{name: c, port: 80}, {name: a, port: 80}, {name: b, port: 40}]"#;
    assert_eq!(
        query(&[".items | sort_by(.port, .name) | map(.name)"], source).unwrap(),
        "[b, a, c]\n"
    );
    assert_eq!(
        query(&[".items | map(.name, .port)"], source).unwrap(),
        "[c, a, b, 80, 80, 40]\n"
    );
    let ports = r#"[80, "80", 80.0, "80.0", 80, 080]"#;
    assert_eq!(query(&["unique"], ports).unwrap(), "[80, 80.0, 080]\n");
    assert_eq!(
        query(&["group_by(.) | map(length)"], ports).unwrap(),
        "- 3\n- 2\n- 1\n"
    );
    let mixed = "nodes: [{n: 5}, {n: null}, {n: ~}]\n";
    assert_eq!(query(&[".nodes |= sort_by(.n[])"], mixed).unwrap(), mixed);
}

#[test]
fn stable_sort_spans_multiple_runs_and_does_not_require_a_total_order() {
    let entries: Vec<_> = (0..137)
        .map(|n| format!("{{p: {}, n: {n}}}", n % 7))
        .collect();
    let source = format!("[{}]", entries.join(", "));
    let mut positions: Vec<usize> = (0..entries.len()).collect();
    positions.sort_by_key(|n| n % 7);
    let sorted = positions.iter().map(usize::to_string).collect::<Vec<_>>();
    assert_eq!(
        query(&["sort_by(.p) | map(.n)"], &source).unwrap(),
        format!("[{}]\n", sorted.join(", "))
    );
    let cyclic = format!(r#"[{}]"#, [r#"2, 10, "11""#; 80].join(", "));
    assert_eq!(query(&["sort | length"], &cyclic).unwrap(), "240\n");
}

#[test]
fn decimal_ties_and_yaml_only_numbers_survive_json_output() {
    assert_eq!(
        query(&["1125899906842625 / 8"], "{}").unwrap(),
        "1.4073748835532812e+14\n"
    );
    assert_eq!(
        query(&["-oj", "-I0", "."], "rate: +1.2e-9\n").unwrap(),
        "{\"rate\":0.0000000012}\n"
    );
    assert_eq!(
        query(&[r#""00090" | tonumber | tag"#], "{}").unwrap(),
        "!!int\n"
    );
    assert_eq!(
        query(&[r#""0b101" | tonumber"#], "{}").unwrap_err(),
        "cannot convert value to number"
    );
    assert_eq!(query(&["[] | .[5] - 2"], "{}").unwrap(), "2\n");
}

#[test]
fn regexp_matches_and_template_data_are_bounded_and_typed() {
    assert_eq!(
        query(&[r#".name | match("试").offset"#], "name: 测试\n").unwrap(),
        "3\n"
    );
    assert_eq!(
        query(
            &[r#".name | capture("(?P<value>[a-z]+)").value"#],
            "name: 1ab\n"
        )
        .unwrap(),
        "ab\n"
    );
    assert_eq!(
        query(&[r#".name | match("ab";"g") | .offset"#], "name: ab_ab\n").unwrap(),
        "0\n3\n"
    );
    assert_eq!(
        query(&[r#".name | @uri | @urid"#], "name: hello 世界/a+b\n").unwrap(),
        "hello 世界/a+b\n"
    );
    assert_eq!(
        query(&[r#".name | envsubst"#], "name: $$NAME\n").unwrap(),
        "$NAME\n"
    );
    assert!(
        query(
            &["--security-disable-env-ops", ".name | envsubst"],
            "name: $PATH"
        )
        .is_err()
    );
    assert!(query(&["--security-disable-env-ops", ".[strenv(PATH)]"], "key: 1").is_err());
}

#[test]
fn styles_and_comments_survive_edits_and_validation() {
    let source = "mode: rule # current\n";
    assert_eq!(
        query(&[".mode | line_comment"], source).unwrap(),
        "current\n"
    );
    assert_eq!(
        query(
            &[r#".mode style="double" | .mode line_comment="active""#],
            source
        )
        .unwrap(),
        "mode: \"rule\" # active\n"
    );
    assert_eq!(
        query(&[r#".mode line_comment="""#], source).unwrap(),
        "mode: rule\n"
    );
    assert!(query(&[r#".mode style="other""#], source).is_err());
}

#[test]
fn merge_order_is_distinct_for_queries_and_expansion() {
    let source = "a: &one {port: 1}\nb: &two {port: 2}\nnode:\n  port: 3\n  <<: [*one, *two]\n";
    assert_eq!(query(&[".node.port"], source).unwrap(), "2\n");
    assert_eq!(query(&["explode(.) | .node.port"], source).unwrap(), "1\n");
    let flag = "--yaml-fix-merge-anchor-to-spec";
    for expr in [".node.port", "explode(.) | .node.port"] {
        assert_eq!(query(&[flag, expr], source).unwrap(), "3\n");
    }
}

#[test]
fn alias_updates_follow_the_anchor_even_when_a_name_is_reused() {
    let source = "one: &id {x: 1}\na: *id\ntwo: &id {x: 2}\nb: *id\n";
    assert_eq!(
        query(&[".a.x = 42 | [.one.x, .a.x, .two.x, .b.x]"], source).unwrap(),
        "- 42\n- 42\n- 2\n- 2\n"
    );
    assert_eq!(
        query(&["del(.a) | .b.x = 33 | .two.x"], source).unwrap(),
        "33\n"
    );
    assert!(input::documents(source, Format::Yaml, true).is_ok());
}

#[test]
fn json_expands_the_current_value_and_recursive_descent_stops_at_aliases() {
    let source = "base: &current {name: 1}\ncopy: *current\n";
    assert_eq!(
        query(&[".base.name = 9 | @json"], source).unwrap(),
        "{\"base\":{\"name\":9},\"copy\":{\"name\":9}}\n"
    );
    assert_eq!(
        query(&[".. | kind"], source).unwrap(),
        "map\nmap\nscalar\nalias\n"
    );
    assert_eq!(
        query(&[".copy.name | path"], source).unwrap(),
        "- base\n- name\n"
    );
}

#[test]
fn with_keeps_edits_when_the_last_step_is_a_projection() {
    let source = "proxies:\n  - {name: a}\n  - {name: b}\n";
    let expr = r#"with(.proxies[]; .name += "!" | .pos=key | .name)"#;
    assert_eq!(
        query(&[expr], source).unwrap(),
        "proxies:\n  - {name: a!, pos: 0}\n  - {name: b!, pos: 1}\n"
    );
    assert_eq!(
        query(&["with(.dns; .port | . += 1 | key)"], "dns: {port: 53}\n").unwrap(),
        "dns: {port: 54}\n"
    );
}

#[test]
fn renaming_keys_preserves_descendants_and_value_paths() {
    let source = "a:\n  b: [1, 2]\nc: true\n";
    assert_eq!(
        query(&["(... | select(is_key)) |= upcase"], source).unwrap(),
        "A:\n  B: [1, 2]\nC: true\n"
    );
    assert_eq!(
        query(&[".a.b | key | parent | keys"], source).unwrap(),
        "- b\n"
    );
}

#[test]
fn computed_arrays_keep_their_own_indices_without_writing_to_the_input() {
    let source = "a: [2, 7]\n";
    assert_eq!(
        query(&[r#"(["x","y"] | .[0]) = 3"#], source).unwrap(),
        source
    );
    assert_eq!(query(&["[10, 5, 5] | min | key"], source).unwrap(), "1\n");
    assert_eq!(query(&[".a | max | path"], source).unwrap(), "- a\n- 1\n");
}

#[test]
fn setpath_creates_missing_containers_and_limits_sparse_arrays() {
    assert_eq!(
        query(&[r#"setpath(["proxies",1,"name"]; .id)"#], "id: b\n").unwrap(),
        "id: b\nproxies:\n  - null\n  - name: b\n"
    );
    assert_eq!(
        query(&[r#"setpath(["a",-1]; 10)"#], "a: [2, 7]\n").unwrap(),
        "a: [2, 10]\n"
    );
    assert!(
        query(&[r#"setpath(["x", 600000, 600000]; 1)"#], "{}\n")
            .unwrap_err()
            .contains("array index")
    );
    assert!(query(&[r#"setpath(["x", true]; "x")"#], "{}\n").is_err());
    let path = vec!["0"; MAX_DEPTH + 1].join(",");
    assert!(query(&[&format!("setpath([{path}]; 1)")], "null\n").is_err());
}

#[test]
fn process_front_matter_preserves_the_exact_body_and_checks_only_the_header() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("profile.md");
    let header = "---\n# profile\nname: old\n";
    let body = "---\r\n# 标题\r\n\r\nThis is not: [YAML\r\n---\r\nlast";
    let original = format!("{header}{body}");
    fs::write(&file, &original).unwrap();
    let mut args = arguments(&[
        "-i",
        "-f",
        "process",
        r#".name="new""#,
        file.to_str().unwrap(),
    ]);
    execute(&args).unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        original.replacen("old", "new", 1)
    );
    args[2] = "extract".into();
    execute(&args).unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        header.replace("old", "new")
    );
}

#[test]
fn invalid_front_matter_edits_do_not_truncate_a_document() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("profile.md");
    for (mode, source, expr) in [
        ("process", "---\nx: [broken\n---\nbody\n", ".x = 42"),
        ("process", "x: 1\n...\nnot YAML\n", ".x = 42"),
        ("process", "x: 1\n---\nbody", "select(false)"),
        ("proces", "x: 1\n---\nbody", ".x = 42"),
        ("process", "x: 1\n---\nbody", r#"setpath(["x", true]; .)"#),
    ] {
        fs::write(&file, source).unwrap();
        let args = arguments(&["-i", "-f", mode, expr, file.to_str().unwrap()]);
        assert!(execute(&args).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), source);
    }
}

#[test]
fn with_copies_a_snapshot_when_referencing_an_ancestor() {
    let source = "nodes: [{name: a}, {name: b}]\n";
    let expr = "with(.nodes[]; .copy = parent)";
    assert_eq!(
        query(&[expr], source).unwrap(),
        "nodes: [{name: a, copy: [{name: a}, {name: b}]}, {name: b, copy: [{name: a}, {name: b}]}]\n"
    );
}

#[test]
fn anchor_updates_round_trip_across_templates_and_documents() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    let original = "# config\nbase: &tpl {name: &label edge, port: 80}\nnode: *tpl\nalias: *label\n---\nbase: &tpl {port: 81}\nnode: *tpl\n";
    fs::write(&file, original).unwrap();
    let path = file.to_str().unwrap();
    execute(&arguments(&["-i", ".node.port = 8888", path])).unwrap();
    let text = fs::read_to_string(&file).unwrap();
    assert_eq!(text, original.replace("80", "8888").replace("81", "8888"));
    assert_eq!(query(&[".node.port"], &text).unwrap(), "8888\n---\n8888\n");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn alias_key_repairs_leave_all_scalar_content_unchanged() {
    let source = "name: &key mode\n*key: direct\nnote: |\n  *key: literal\nquoted: '*key: quoted'\n# *key: comment\nnext: { *key: rule }\n";
    let formatted = source.replace("{ *key: rule }", "{*key: rule}");
    assert_eq!(query(&["."], source).unwrap(), formatted);
    assert_eq!(query(&[".next.mode"], source).unwrap(), "rule\n");
    assert!(input::documents("name: &key mode\n*missing: direct", Format::Yaml, false).is_err());
}

#[test]
fn in_place_json_compares_the_expanded_merge_instead_of_the_yaml_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    fs::write(&file, "base: &x {port: 80}\nnode: {<<: *x}\n").unwrap();
    execute(&arguments(&[
        "-i",
        "--yaml-fix-merge-anchor-to-spec",
        "-oj",
        "-I=0",
        ".base.port = 81",
        file.to_str().unwrap(),
    ]))
    .unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "{\"base\":{\"port\":81},\"node\":{\"port\":81}}\n"
    );
}

#[test]
fn merge_modifiers_work_together_on_profile_lists() {
    let input = "a: [{name: base, port: 9}, end]\nb: [{port: 10, extra: a}, new, three]\n";
    for (flags, expected) in [
        ("d?", "[{name: base, port: 10}, new, three]"),
        ("?d", "[{name: base, port: 10}, new, three]"),
        ("nd", "[{name: base, port: 9, extra: a}, end, three]"),
        ("?n", "[{name: base, port: 9}, end]"),
        (
            "+d",
            "[{name: base, port: 10, extra: a}, new, three, new, three]",
        ),
    ] {
        let expr = format!(".a *{flags} .b");
        assert_eq!(
            query(&[&expr], input).unwrap(),
            format!("{expected}\n"),
            "{expr}"
        );
    }
    assert_eq!(
        query(&[".a *d?= .b"], input).unwrap_err(),
        "'*d?' expects 2 args but there is 1"
    );
}

#[test]
fn merge_only_fills_absent_or_null_fields_when_requested() {
    let input = "a: {dns: {enable: false}, port: null}\nb: {dns: {enable: true, ttl: 3}, port: 80, extra: yes}\n";
    assert_eq!(
        query(&[".a *n .b"], input).unwrap(),
        "{dns: {enable: false, ttl: 3}, port: 80, extra: yes}\n"
    );
    assert_eq!(
        query(&[".a *?n .b"], input).unwrap(),
        "{dns: {enable: false}, port: 80}\n"
    );
    assert_eq!(
        query(
            &[".a *+ .b"],
            "a: {dns: {servers: no}}\nb: {dns: {servers: [one]}}\n"
        )
        .unwrap_err(),
        "!!seq (b.dns.servers) cannot be added to a !!str (a.dns.servers)"
    );
}

#[test]
fn merge_accepts_negative_indexes_and_bounds_total_sparse_growth() {
    let input = "a: {x: [{port: 80}, {port: 90}]}\nb: {x: {'-1': {tls: true}}}\n";
    assert_eq!(
        query(&[".a *n .b"], input).unwrap(),
        "{x: [{port: 80}, {port: 90, tls: true}]}\n"
    );
    let input = format!(
        "a: {{x: [], y: []}}\nb: {{x: {{'1': 1}}, y: {{'{}': 2}}}}\n",
        super::MAX_ITEMS - 1
    );
    assert_eq!(
        query(&[".a *n .b"], &input).unwrap_err(),
        "sequence result is too large"
    );
}

#[test]
fn merge_retains_quoting_and_uses_incoming_comments_when_present() {
    let input = "a:\n  # left\n  key: 'old' # first\nb:\n  # right\n  key: \"new\" # second\n";
    assert_eq!(
        query(&[".a * .b"], input).unwrap(),
        "# right\nkey: 'new' # second\n"
    );
    assert_eq!(
        query(&[".a *n .b"], input).unwrap(),
        "# left\nkey: 'old' # first\n"
    );
}

#[test]
fn explicit_tags_keep_their_kind_and_can_be_replaced_during_merge() {
    let input = "a: !left {key: !one old}\nb: !right {key: !two fresh}\n";
    assert_eq!(
        query(&[".a * .b"], input).unwrap(),
        "!left {key: !one fresh}\n"
    );
    assert_eq!(
        query(&[".a *c .b"], input).unwrap(),
        "!right {key: !two fresh}\n"
    );
    assert_eq!(query(&[".a | kind"], input).unwrap(), "map\n");
    assert_eq!(query(&[".a.key | tag"], input).unwrap(), "!one\n");
    assert_eq!(query(&[".a | type"], input).unwrap(), "!left\n");
}

#[test]
fn annotations_on_anchors_are_distinct_from_the_alias() {
    let input = "name: &n !node base\nref: *n\nvalues: &v !list [a, b]\nitems: *v\n";
    assert_eq!(query(&["."], input).unwrap(), input);
    assert_eq!(query(&[".ref | tag"], input).unwrap(), "\n");
    assert_eq!(query(&[".name | style"], input).unwrap(), "tagged\n");
    assert_eq!(
        query(
            &["-o=json", "-I=0", "."],
            "x: !!str 23\ny: !!int '42'\nz: !flag false\n"
        )
        .unwrap(),
        "{\"x\":\"23\",\"y\":42,\"z\":false}\n"
    );
    assert!(query(&[".name tag = \"!node\\nhello\""], input).is_err());
}

#[test]
fn editing_yaml_checks_explicit_tags_before_replacing_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    for source in [
        "a: !!str 1\n",
        "a: !!map {name: item}\n",
        "a: !node &n {name: node}\nref: *n\n",
        "a: !server # old\n  key: value\n",
    ] {
        fs::write(&file, source).unwrap();
        execute(&arguments(&["-i", ".b = 2", file.to_str().unwrap()])).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!(text, source.replace("!node &n", "&n !node") + "b: 2\n");
        assert!(execute(&arguments(&["-i", "-o=json", ".", file.to_str().unwrap()])).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
    }
    fs::write(&file, "a: !!str 1\n").unwrap();
    assert!(execute(&arguments(&["-i", "-P", ".", file.to_str().unwrap()])).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "a: !!str 1\n");
}

#[test]
fn source_locations_survive_filtering_deletion_and_in_place_replacement() {
    let input = "# header\nproxies:\n- name: first\n- name: second\n  port: 443\n";
    let expr = r#"delpaths([["proxies",0]]) | .proxies[0].port += 1 | .proxies[].port | [line,column,.,key,parents | length]"#;
    assert_eq!(
        query(&["-o=json", "-I0", expr], input).unwrap(),
        "[5,9,444,\"port\",3]\n"
    );
    let expr = ".proxies[].name | [line,column,(key | column)]";
    assert_eq!(
        query(&["-o=json", "-I0", expr], input).unwrap(),
        "[3,9,3]\n[4,9,3]\n"
    );
    assert_eq!(
        query(&["-o=json", "-I0", ".missing | [line,column]"], input).unwrap(),
        "[0,0]\n"
    );
}

#[test]
fn tagged_and_block_tokens_start_at_their_yaml_indicators() {
    let source = "text: >- # note\n  hello\n  world\nn: !!str 3\na: &item [a, b]\nb: *item\n";
    let expr = ".[] | [line,column]";
    assert_eq!(
        query(&["-o=json", "-I0", expr], source).unwrap(),
        "[1,7]\n[4,4]\n[5,4]\n[6,4]\n"
    );
    let input = "n: {中文: [一, 二]}\n";
    assert_eq!(
        query(&["-o=json", "-I0", r#".n."中文"[] | [line,column]"#], input).unwrap(),
        "[1,10]\n[1,13]\n"
    );
}

#[test]
fn collect_groups_each_projected_row_and_combines_whole_documents() {
    let source = "role: client\n---\nrole: server\n";
    let expr = "[document_index, file_index, .role, line]";
    assert_eq!(
        query(&["ea", "-o=json", "-I0", expr], source).unwrap(),
        "[0,0,\"client\",1,1,0,\"server\",3]\n"
    );
    assert_eq!(
        query(&["ea", "-o=json", "-I0", ".role | [.,line]"], source).unwrap(),
        "[\"client\",1]\n[\"server\",3]\n"
    );
}

#[test]
fn delete_paths_preserves_order_and_bounds_total_array_growth() {
    let source = "[a, b, c]\n";
    for (expr, expected) in [
        ("delpaths([[0],[1]])", "[\"b\"]\n"),
        ("delpaths([[1],[0]])", "[\"c\"]\n"),
        ("delpaths([[0],[0]])", "[\"c\"]\n"),
        ("delpaths([[-1]])", "[\"a\",\"b\"]\n"),
        ("delpaths([[5]])", "[\"a\",\"b\",\"c\",null,null]\n"),
        ("delpaths([[]])", ""),
    ] {
        assert_eq!(
            query(&["-o=json", "-I0", expr], source).unwrap(),
            expected,
            "{expr}"
        );
    }
    for expr in [
        "delpaths([[-4]])",
        "delpaths([[false]])",
        "delpaths([[999999999999]])",
        "delpaths([1])",
    ] {
        assert!(query(&[expr], source).is_err(), "{expr}");
    }
    assert!(
        query(
            &[r#"delpaths([["a",600000],["b",600000]])"#],
            "a: []\nb: []\n"
        )
        .unwrap_err()
        .contains("too large")
    );
    let path = vec!["1"; MAX_DEPTH + 1].join(",");
    assert!(query(&[&format!("delpaths([[{path}]])")], source).is_err());
}

#[test]
fn conditionals_preserve_paths_and_only_evaluate_taken_branches() {
    let input = "- {name: a, port: 80}\n- {name: b, port: 443}\n- {name: c, port: 1}\n";
    let select = r#".[] | if .port == 80 then .name elif .port == 443 then .port else "other" end"#;
    assert_eq!(query(&[select], input).unwrap(), "a\n443\nother\n");
    let edit = r#"(.[] | if .port == 80 then .port else select(false) end) = 8080"#;
    assert_eq!(
        query(&[edit], input).unwrap(),
        input.replacen("80", "8080", 1)
    );
    let lazy = r#"if . then if false then 2 else 1 end else load("absent") end"#;
    assert_eq!(
        query(&["--security-disable-file-ops", lazy], input).unwrap(),
        "1\n"
    );
    assert_eq!(query(&["if false then 0 end"], input).unwrap(), input);
    assert_eq!(
        query(&["if .[] then 1 else 0 end"], "[true, null, 0]\n").unwrap(),
        "1\n0\n1\n"
    );
    assert!(query(&["if true then 1"], input).is_err());
}

#[test]
fn dynamic_expressions_share_scope_and_write_through_the_selected_path() {
    let input = "field: .port\nport: 123\n";
    assert_eq!(query(&[".field as $f | eval($f)"], input).unwrap(), "123\n");
    assert_eq!(
        query(&["eval(.field) += 10"], input).unwrap(),
        "field: .port\nport: 133\n"
    );
    assert_eq!(
        query(&[r#"eval("eval(.field)") | path"#], input).unwrap(),
        "- port\n"
    );
    assert_eq!(
        query(&[r#".[] | eval(".")"#], "[1,2]\n").unwrap(),
        "1\n2\n1\n2\n1\n2\n1\n2\n"
    );
}

#[test]
fn dynamic_expressions_keep_resource_and_access_limits() {
    let call = "eval(.expression)";
    for (flag, body, error) in [
        (
            "--security-disable-env-ops",
            "strenv(OXIDE_YQ_TEST)",
            "env operations have been disabled",
        ),
        (
            "--security-disable-file-ops",
            "load_str(\"test\")",
            "file operations have been disabled",
        ),
    ] {
        assert_eq!(
            query(&[flag, call], &format!("expression: {body}\n")).unwrap_err(),
            error
        );
    }
    assert!(
        query(&[call], "expression: eval(.expression)\n")
            .unwrap_err()
            .contains("too deeply nested")
    );
    let large = "- {v: 1}\n".repeat(101);
    assert!(query(&[r#".[] | eval(".v")"#], &large).is_err());
}

#[test]
fn split_documents_separates_rendering_from_input_identity() {
    let input = "v: [a, b]\n---\nv: [c, d]\n";
    assert_eq!(
        query(&[".v[] | split_doc"], input).unwrap(),
        "a\n---\nb\n---\nc\n---\nd\n"
    );
    assert_eq!(
        query(&[".v[] | splitDoc | di"], input).unwrap(),
        "0\n1\n0\n1\n"
    );
    assert_eq!(
        query(&["ea", ".v[] | split_doc | di"], input).unwrap(),
        "0\n1\n2\n3\n"
    );
    assert_eq!(
        query(&["-N", ".v[] | split_doc"], input).unwrap(),
        "a\nb\nc\nd\n"
    );
    assert_eq!(query(&[".v[] | split_doc | parent"], input).unwrap(), "");
}

#[test]
fn pivot_preserves_order_and_bounds_sparse_results() {
    assert_eq!(
        query(&["pivot"], "[{b: 2}, {a: 3}, {a: 4, b: 5}]\n").unwrap(),
        "b:\n  - 2\n  -\n  - 5\na:\n  -\n  - 3\n  - 4\n"
    );
    assert_eq!(
        query(&["-oj", "-I0", "pivot"], "[[1], [2, 3]]\n").unwrap(),
        "[[1,2],[null,3]]\n"
    );
    assert!(query(&["pivot"], "[{}, []]\n").is_err());
    let sparse: String = (0..1001).map(|i| format!("- name{i}: 1\n")).collect();
    assert_eq!(
        query(&["pivot"], &sparse).unwrap_err(),
        "sequence result is too large"
    );
}

#[test]
fn string_encoders_and_empty_separators() {
    assert_eq!(
        query(&[".name | @base64url"], "name: 😊\n").unwrap(),
        "8J-Yig==\n"
    );
    assert_eq!(
        query(&[".name | @base64urld"], "name: 8J-Yig\n").unwrap(),
        "😊\n"
    );
    assert_eq!(
        query(&["@sh"], "it's a test\n").unwrap(),
        "it\\'s' a test'\n"
    );
    assert_eq!(
        query(&["@yaml | @yamld"], "port: 80\n").unwrap(),
        "port: 80\n"
    );
    assert_eq!(query(&[r#"split("")"#], "名字\n").unwrap(), "- 名\n- 字\n");
    assert_eq!(query(&[r#"split("")"#], "\"\"\n").unwrap(), "[]\n");
}

#[test]
fn references_follow_edits_but_copies_keep_their_value() {
    let data = "port: 80\nnodes: [{name: first, port: 81}, {name: last, port: 82}]\n";
    assert_eq!(
        query(
            &[".port ref $p | $p as $old | $p += 1 | [$old, $p, .port]"],
            data
        )
        .unwrap(),
        "- 80\n- 81\n- 81\n"
    );
    assert_eq!(
        query(
            &[".nodes ref $a | $a[1] ref $n | $n.port=443 | .port | $n.port"],
            data
        )
        .unwrap(),
        "443\n"
    );
    assert_eq!(
        query(&[".nodes[].port ref $p | $p += 1 | .nodes[].port"], data).unwrap(),
        "82\n83\n82\n83\n"
    );
    assert_eq!(
        query(&[".nodes[0].port | root | .port"], data).unwrap(),
        "80\n"
    );
}

#[test]
fn unbound_references_do_not_create_missing_fields() {
    let data = "mode: rule\nport: null\n";
    assert_eq!(
        query(&[".dns ref $d | $d.enable = true"], data).unwrap(),
        data
    );
    assert_eq!(
        query(&[".dns ref $d | $d // .mode"], data).unwrap(),
        "rule\n"
    );
    assert_eq!(
        query(&[".port ref $p | $p = 7890"], data).unwrap(),
        "mode: rule\nport: 7890\n"
    );
}

#[test]
fn array_to_map_skips_nulls_and_keeps_the_existing_indices() {
    let data = "[0, null, false]\n";
    assert_eq!(query(&["array_to_map"], data).unwrap(), "0: 0\n2: false\n");
    assert_eq!(
        query(&["arraytomap | keys | .[] | tag"], data).unwrap(),
        "!!int\n!!int\n"
    );
}

#[test]
fn encoded_files_and_errors_respect_file_flags_and_the_write_guard() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("file.txt");
    let file = dir.path().join("config.yaml");
    let source = "mode: rule\n";
    fs::write(&sub, "bW9kZTogcnVsZQo=\r\n").unwrap();
    fs::write(&file, source).unwrap();
    let path = serde_json::to_string(&sub).unwrap();
    let expr = format!("load_base64({path}) | from_yaml | .mode");
    assert_eq!(query(&[&expr], source).unwrap(), "rule\n");
    assert_eq!(
        query(&["--security-disable-file-ops", &expr], source).unwrap_err(),
        "file operations have been disabled"
    );
    assert_eq!(
        execute(&arguments(&[
            "-i",
            r#".mode = "changed" | error("stop")"#,
            file.to_str().unwrap()
        ]))
        .unwrap_err(),
        "stop"
    );
    assert_eq!(fs::read_to_string(file).unwrap(), source);
}

#[test]
fn final_comments_belong_to_the_key_unless_a_blank_line_separates_them() {
    let data = "mode: rule # active\nnodes:\n  - first # note\n# final\n";
    assert_eq!(
        query(&["(.nodes | key) | foot_comment"], data).unwrap(),
        "final\n"
    );
    assert_eq!(
        query(&[r#"... comments = """#], data).unwrap(),
        "mode: rule\nnodes:\n  - first\n"
    );
    assert_eq!(
        query(&["foot_comment"], "mode: rule\n\n# document\n").unwrap(),
        "document\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config.yaml");
    fs::write(&file, "mode: rule\n# listener\nport: 80\n").unwrap();
    execute(&arguments(&[
        "-i",
        r#".mode comments = "test""#,
        file.to_str().unwrap(),
    ]))
    .unwrap();
    assert_eq!(
        fs::read_to_string(&file).unwrap(),
        "mode: rule # test\n# test\n\n# listener\nport: 80\n"
    );
}

#[test]
fn dates_preserve_the_offset_and_keep_layouts_lexically_scoped() {
    let data = "t: 2025-03-01T05:31:00+05:30\nlocal: '02/01/1970'\n";
    assert_eq!(query(&[".t | to_unix"], data).unwrap(), "1740787260\n");
    assert_eq!(
        query(&[".t | tounix | fromunix"], data).unwrap(),
        "2025-03-01T00:01:00Z\n"
    );
    assert_eq!(
        query(
            &[r#".t | format_datetime("02 Jan 2006 15:04 -0700")"#],
            data
        )
        .unwrap(),
        "01 Mar 2025 05:31 +0530\n"
    );
    assert_eq!(
        query(
            &[r#"[(.local | with_dtf("02/01/2006"; to_unix)), (.t | to_unix)]"#],
            data
        )
        .unwrap(),
        "- 86400\n- 1740787260\n"
    );
    assert_eq!(
        query(&["from_unix"], "-1.5\n").unwrap(),
        "1969-12-31T23:59:58Z\n"
    );
    assert!(query(&["to_unix"], "2027-02-29\n").is_err());
    assert!(query(&["to_unix"], "时间\n").is_err());
}

#[test]
fn named_zones_follow_clock_changes_and_layout_scope() {
    let input = "before: 2024-03-10T06:59:59Z\nafter: 2024-03-10T07:00:00Z\n";
    assert_eq!(
        query(&[r#".[] | tz("America/New_York")"#], input).unwrap(),
        "2024-03-10T01:59:59-05:00\n2024-03-10T03:00:00-04:00\n"
    );
    assert_eq!(
        query(&[r#".after | tz("Asia/Kathmandu") | to_unix"#], input).unwrap(),
        "1710054000\n"
    );
    assert_eq!(
        query(
            &[r#"with_dtf("02/01/2006 15:04"; tz("America/New_York"))"#],
            "'01/08/2024 02:00'\n"
        )
        .unwrap(),
        "31/07/2024 22:00\n"
    );
    assert!(query(&[r#".after | tz("NoSuch/Zone")"#], input).is_err());
}

#[test]
fn eval_all_uses_each_documents_keys_without_redirecting_edits() {
    let data = "nodes: [{name: a}, {name: b}]\nkey: 0\n---\nnodes: [{name: c}]\nkey: 1\n";
    assert_eq!(
        query(&["ea", ".nodes[.key].name"], data).unwrap(),
        "a\nb\n---\nc\nnull\n"
    );
    assert_eq!(
        query(&["ea", ".nodes[0] as $n | $n.name"], data).unwrap(),
        "a\na\n---\nc\nc\n"
    );
    assert_eq!(
        query(&["ea", ".nodes[] | .name ref $n | $n |= upcase | $n"], data).unwrap(),
        "A\nB\n---\nC\n"
    );
    assert_eq!(
        query(
            &[".nodes[].port ref $p | $p += 1 | [$p, .nodes[0].port]"],
            "nodes: [{port: 1}, {port: 2}]\n"
        )
        .unwrap(),
        "- 2\n- 2\n- 3\n- 2\n"
    );
}
