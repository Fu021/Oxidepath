//! YAML and JSON command-line queries and edits, independent of the proxy runtime.
mod anchors;
mod eval;
mod expression;
mod input;
mod metadata;
mod node;
mod numbers;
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

use options::{Format, FrontMatter, Options};

type Result<T> = std::result::Result<T, String>;

const MAX_DEPTH: usize = 128;
const MAX_ITEMS: usize = 1_000_000;
const MAX_BYTES: usize = 128 * 1024 * 1024;

const HELP: &str = r#"Usage: oxidepath yq [eval|eval-all] [flags] [expression] [files...]
Read YAML or JSON from files or standard input. Use - for standard input.

  -p, --input-format   auto, yaml, json, base64, base64url, uri
  -o, --output-format  auto, yaml, json, base64, base64url, uri, shell
  -f, --front-matter   Extract YAML (extract) or preserve the following body (process)
      --header-preprocess  Keep leading comments, blank lines and document markers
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
      --security-disable-env-ops   Disable environment operations
      --security-disable-file-ops  Disable file operations in expressions

Examples:
  oxidepath yq '.proxies[].name' config.yaml
  oxidepath yq '.proxies[] | split_doc' config.yaml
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
    let output = options.output.for_path(&options.files[0]);
    let mut docs = Vec::new();
    let mut original = String::new();
    let mut body_at = 0;
    let mut trailing_error = None;
    if options.null_input {
        docs.push(input::Document::empty());
    } else {
        for (file_index, path) in options.files.iter().enumerate() {
            let text = read_file(path)?;
            let format = options.input.for_path(&options.files[0]);
            let input = if file_index == 0 && options.front != FrontMatter::Off {
                input::front_matter(&text)
            } else {
                &text
            };
            let parsed = input::source(
                input,
                format,
                options.in_place && output != Format::Yaml,
                options.header_preprocess,
            )
            .map_err(|error| format!("bad file '{path}': {error}"))?;
            if options.in_place
                && parsed.has_anchors
                && !matches!(output, Format::Yaml | Format::Json)
            {
                return Err("cannot verify anchors in this output format".into());
            }
            if let Some(error) = parsed.trailing_error {
                let message = format!("bad file '{path}': {error}");
                if options.in_place || options.all {
                    return Err(message);
                }
                trailing_error = Some(message);
            }
            for (index, (value, _)) in parsed.values.into_iter().enumerate() {
                docs.push(input::Document {
                    value,
                    file_index,
                    index,
                    name: path,
                });
            }
            if file_index == 0 && (options.in_place || options.front == FrontMatter::Process) {
                // Keep the original bytes for the stale-write check and
                // borrow any Markdown body directly from the first file.
                body_at = if options.front == FrontMatter::Process {
                    input.len()
                } else {
                    text.len()
                };
                original = text;
            }
            if trailing_error.is_some() {
                break;
            }
        }
    }
    let results = eval::evaluate(&expr, &docs, &options)?;
    let mut budget = node::Budget::default();
    for row in &results {
        budget.visit(&row.node, 0)?;
    }
    let text = output::render(&results, &options, output)?;
    let missing = options.exit_status && !results.iter().any(|row| row.node.truthy());
    let body = if results.is_empty() {
        ""
    } else {
        &original[body_at..]
    };
    if options.in_place {
        if !missing {
            if results.is_empty() {
                return Err("refusing to overwrite the input with an empty result".into());
            }
            if matches!(output, Format::Yaml | Format::Json) {
                let check =
                    input::source(&text, output, false, options.header_preprocess)?.complete()?;
                let error = "cannot write this result without changing its structure or comments";
                if check.len() != results.len() {
                    return Err(error.into());
                }
                for ((value, _), row) in check.iter().zip(&results) {
                    let matches = if output == Format::Yaml {
                        anchors::same_yaml(&row.node, value)
                    } else {
                        value.equal(&anchors::expanded(&row.node, &options)?)
                    };
                    if !matches {
                        return Err(error.into());
                    }
                }
            }
            replace(&options.files[0], &original, &text, body)?;
        }
    } else {
        let mut stdout = io::stdout().lock();
        stdout
            .write_all(text.as_bytes())
            .and_then(|()| stdout.write_all(body.as_bytes()))
            .map_err(|e| e.to_string())?;
    }
    if let Some(error) = trailing_error {
        Err(error)
    } else if missing {
        Err("no matches found".into())
    } else {
        Ok(())
    }
}

fn replace(path: &str, original: &str, output: &str, body: &str) -> Result<()> {
    let path = Path::new(path).canonicalize().map_err(|e| e.to_string())?;
    if !fs::metadata(&path).map_err(|e| e.to_string())?.is_file() {
        return Err("can only update a regular file".into());
    }
    let mut file = crate::files::temporary_for(&path, 0o600).map_err(|e| e.to_string())?;
    file.write_all(output.as_bytes())
        .and_then(|()| file.write_all(body.as_bytes()))
        .map_err(|e| e.to_string())?;
    file.as_file().sync_all().map_err(|e| e.to_string())?;
    if fs::read_to_string(&path).map_err(|e| e.to_string())? != original {
        return Err("input changed while evaluating expression".into());
    }
    file.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}
