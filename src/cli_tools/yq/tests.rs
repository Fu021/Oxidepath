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
        .map(|(index, (value, explicit))| input::Document {
            value,
            explicit,
            index,
            file_index: 0,
            name: "-",
        })
        .collect();
    let results = eval::evaluate(&expression, &docs, &options)?;
    output::render(&results, &docs, &options, options.output.for_path("-"))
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
        output::render(&rows, &docs, &opts, Format::Yaml).unwrap(),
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
        ("a: &v {name: item}\nb: *v\n", ".b.name = 3"),
        ("a: !!str 1\n", ".b = 2"),
        ("a: !!map {name: item}\n", ".b = 2"),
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
    assert!(replace(file.to_str().unwrap(), "v: 1\n", "v: 3\n").is_err());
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
