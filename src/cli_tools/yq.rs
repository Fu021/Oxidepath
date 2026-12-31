//! YAML and JSON command-line queries and edits, independent of the proxy runtime.
mod anchors;
mod eval;
mod expression;
mod input;
mod metadata;
mod node;
mod ops;
mod options;
mod output;
mod strings;
#[cfg(test)]
mod tests;

use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use options::{Format, Options};

type Result<T> = std::result::Result<T, String>;

const MAX_DEPTH: usize = 128;
const MAX_ITEMS: usize = 1_000_000;
const MAX_BYTES: usize = 128 * 1024 * 1024;

const HELP: &str = r#"Usage: oxidepath yq [eval|eval-all] [flags] [expression] [files...]
Read YAML or JSON from files or standard input. Use - for standard input.

  -p, --input-format   auto, yaml, json, base64, base64url, uri
  -o, --output-format  auto, yaml, json, base64, base64url, uri, shell
  -I, --indent         Indentation width (default 2)
  -P, --prettyPrint    Write block-style YAML
  -r, --unwrapScalar   Write scalar values without quotes (default for YAML)
  -e, --exit-status    Fail on empty, false or null results
  -i, --inplace        Update the first input file
  -n, --null-input     Evaluate without reading input
  -N, --no-doc         Suppress YAML document separators
  -0, --nul-output     Separate values with NUL
      --yaml-fix-merge-anchor-to-spec  Give explicit keys and earlier maps precedence
      --expression     Explicit expression
      --from-file      Read the expression from a file

Examples:
  oxidepath yq '.proxies[].name' config.yaml
  oxidepath yq -i '.mixed-port = 7890' config.yaml
  oxidepath yq -o=json -I=0 '.dns' config.yaml"#;

pub(crate) fn run(args: &[String]) -> i32 {
    match execute(args) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("Error: {message}");
            1
        }
    }
}

fn read_file(name: &str) -> Result<String> {
    if name == "-" {
        return io::read_to_string(io::stdin().lock()).map_err(|error| error.to_string());
    }
    fs::read_to_string(name).map_err(|error| {
        let reason = match error.kind() {
            io::ErrorKind::NotFound => "no such file or directory".into(),
            io::ErrorKind::PermissionDenied => "permission denied".into(),
            io::ErrorKind::IsADirectory => "is a directory".into(),
            _ => error.to_string(),
        };
        format!("open {name}: {reason}")
    })
}

fn execute(args: &[String]) -> Result<()> {
    let options = Options::parse(args)?;
    if options.help {
        println!("{HELP}");
        return Ok(());
    }
    if options.version {
        println!("oxidepath yq {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let expr = expression::parse(&options.expression)?;
    let mut docs = Vec::new();
    let mut first = None;
    if options.null_input {
        docs.push(input::Document::empty());
    } else {
        for (file_index, path) in options.files.iter().enumerate() {
            let text = read_file(path)?;
            let format = options.input.for_path(&options.files[0]);
            let values = input::documents(&text, format, options.in_place)
                .map_err(|error| format!("bad file '{path}': {error}"))?;
            for (index, (value, explicit)) in values.into_iter().enumerate() {
                docs.push(input::Document {
                    value,
                    explicit,
                    file_index,
                    index,
                    name: path,
                });
            }
            if options.in_place && file_index == 0 {
                first = Some(text);
            }
        }
    }
    let results = eval::evaluate(&expr, &docs, &options)?;
    let mut budget = node::Budget::default();
    for row in &results {
        budget.visit(&row.node, 0)?;
    }
    let output = options.output.for_path(&options.files[0]);
    let text = output::render(&results, &docs, &options, output)?;
    let missing = options.exit_status && !results.iter().any(|row| row.node.truthy());
    if let Some(original) = first {
        if !missing {
            if results.is_empty() {
                return Err("refusing to overwrite the input with an empty result".into());
            }
            if matches!(output, Format::Yaml | Format::Json) {
                let check = input::documents(&text, output, false)?;
                if check.len() != results.len()
                    || check.iter().zip(&results).any(|((value, _), row)| {
                        !value.equal(&row.node)
                            || output == Format::Yaml && value.comments() != row.node.comments()
                    })
                {
                    return Err(
                        "cannot write this result without changing its structure or comments"
                            .into(),
                    );
                }
            }
            replace(&options.files[0], &original, &text)?;
        }
    } else {
        io::stdout()
            .lock()
            .write_all(text.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    if missing {
        Err("no matches found".into())
    } else {
        Ok(())
    }
}

fn replace(path: &str, original: &str, output: &str) -> Result<()> {
    let path = Path::new(path).canonicalize().map_err(|e| e.to_string())?;
    if !fs::metadata(&path).map_err(|e| e.to_string())?.is_file() {
        return Err("can only update a regular file".into());
    }
    let mut file = crate::files::temporary_for(&path, 0o600).map_err(|e| e.to_string())?;
    file.write_all(output.as_bytes())
        .map_err(|e| e.to_string())?;
    file.as_file().sync_all().map_err(|e| e.to_string())?;
    if fs::read_to_string(&path).map_err(|e| e.to_string())? != original {
        return Err("input changed while evaluating expression".into());
    }
    file.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}
