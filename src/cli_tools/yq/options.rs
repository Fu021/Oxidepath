use std::{fs, path::Path};

use super::{Result, read_file};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Format {
    #[default]
    Auto,
    Yaml,
    Json,
    Base64,
    Base64Url,
    Uri,
    Shell,
}

impl Format {
    fn parse(text: &str, output: bool) -> Result<Self> {
        Ok(match text {
            "a" | "auto" => Self::Auto,
            "yaml" | "y" => Self::Yaml,
            "json" | "j" => Self::Json,
            "base64" => Self::Base64,
            "base64url" => Self::Base64Url,
            "uri" => Self::Uri,
            "shell" | "s" if output => Self::Shell,
            _ => {
                return Err(format!(
                    "unknown format '{text}' please use [yaml|y|json|j|base64|base64url|uri|shell|s]"
                ));
            }
        })
    }

    pub(super) fn for_path(self, path: &str) -> Self {
        if self != Self::Auto {
            return self;
        }
        if Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            Self::Json
        } else {
            Self::Yaml
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum FrontMatter {
    #[default]
    Off,
    Extract,
    Process,
}

pub(super) struct Options {
    pub(super) front: FrontMatter,
    pub(super) header_preprocess: bool,
    pub(super) expression: String,
    pub(super) files: Vec<String>,
    pub(super) all: bool,
    pub(super) input: Format,
    pub(super) output: Format,
    pub(super) indent: usize,
    pub(super) unwrap: Option<bool>,
    pub(super) pretty: bool,
    pub(super) compact: bool,
    pub(super) no_doc: bool,
    pub(super) nul: bool,
    pub(super) exit_status: bool,
    pub(super) in_place: bool,
    pub(super) null_input: bool,
    pub(super) strict_merge: bool,
    pub(super) warned_merge: std::cell::Cell<bool>,
    pub(super) no_env: bool,
    pub(super) no_files: bool,
    pub(super) interpolate: bool,
    pub(super) separator: String,
    pub(super) help: bool,
    pub(super) version: bool,
}

fn toggle(value: Option<&str>) -> Result<bool> {
    match value {
        Some("false" | "False" | "FALSE" | "0" | "f" | "F") => Ok(false),
        None | Some("true" | "True" | "TRUE" | "1" | "t" | "T") => Ok(true),
        Some(text) => Err(format!("invalid boolean value {text:?}")),
    }
}

impl Options {
    pub(super) fn parse(args: &[String]) -> Result<Self> {
        let mut opts = Self {
            front: FrontMatter::Off,
            header_preprocess: true,
            expression: String::new(),
            files: Vec::new(),
            all: false,
            input: Format::Auto,
            output: Format::Auto,
            indent: 2,
            unwrap: None,
            pretty: false,
            compact: false,
            no_doc: false,
            nul: false,
            exit_status: false,
            in_place: false,
            null_input: false,
            strict_merge: false,
            warned_merge: std::cell::Cell::new(false),
            no_env: false,
            no_files: false,
            interpolate: true,
            separator: "_".into(),
            help: false,
            version: false,
        };
        let mut args = args.iter().map(String::as_str);
        let mut command = false;
        let mut expression = None;
        let mut from_file = None;
        let mut front_mode = None;
        while let Some(arg) = args.next() {
            if arg == "--" {
                opts.files.extend(args.map(str::to_string));
                break;
            }
            if arg == "-" || !arg.starts_with('-') {
                if !command
                    && opts.files.is_empty()
                    && matches!(arg, "eval" | "e" | "eval-all" | "ea" | "help")
                {
                    command = true;
                    opts.all = matches!(arg, "eval-all" | "ea");
                    opts.help = arg == "help";
                } else {
                    opts.files.push(arg.to_string());
                }
                continue;
            }
            let long = arg.starts_with("--");
            let mut rest = &arg[if long { 2 } else { 1 }..];
            while !rest.is_empty() {
                let (name, tail) = if long {
                    rest.split_at(rest.find('=').unwrap_or(rest.len()))
                } else {
                    rest.split_at(rest.chars().next().unwrap().len_utf8())
                };
                let needs_value = matches!(
                    name,
                    "p" | "input-format"
                        | "f"
                        | "front-matter"
                        | "o"
                        | "output-format"
                        | "I"
                        | "indent"
                        | "expression"
                        | "from-file"
                        | "shell-key-separator"
                );
                let value = if needs_value {
                    rest = "";
                    Some(if tail.is_empty() {
                        args.next()
                            .ok_or_else(|| format!("flag needs an argument: {arg}"))?
                    } else {
                        tail.strip_prefix('=').unwrap_or(tail)
                    })
                } else if let Some(value) = tail.strip_prefix('=') {
                    rest = "";
                    Some(value)
                } else {
                    rest = tail;
                    None
                };
                let enabled = || toggle(value);
                match name {
                    "h" | "help" => opts.help = enabled()?,
                    "V" | "version" => opts.version = enabled()?,
                    "e" | "exit-status" => opts.exit_status = enabled()?,
                    "i" | "inplace" => opts.in_place = enabled()?,
                    "n" | "null-input" => opts.null_input = enabled()?,
                    "P" | "prettyPrint" => opts.pretty = enabled()?,
                    "c" | "yaml-compact-seq-indent" => opts.compact = enabled()?,
                    "N" | "no-doc" => opts.no_doc = enabled()?,
                    "0" | "nul-output" => opts.nul = enabled()?,
                    "M" | "no-colors" => {
                        enabled()?;
                    }
                    "r" | "unwrapScalar" => opts.unwrap = Some(enabled()?),
                    "p" | "input-format" => opts.input = Format::parse(value.unwrap(), false)?,
                    "o" | "output-format" => opts.output = Format::parse(value.unwrap(), true)?,
                    "j" | "tojson" => {
                        eprintln!("Flag --tojson has been deprecated, please use -o=json instead");
                        if enabled()? {
                            opts.output = Format::Json;
                        }
                    }
                    "I" | "indent" => {
                        opts.indent = value
                            .unwrap()
                            .parse::<usize>()
                            .map_err(|_| "invalid indent")?
                            .min(64);
                    }
                    "f" | "front-matter" => front_mode = value,
                    "header-preprocess" => opts.header_preprocess = enabled()?,
                    "expression" => expression = value,
                    "from-file" => from_file = value,
                    "shell-key-separator" => opts.separator = value.unwrap().to_string(),
                    "string-interpolation" => opts.interpolate = enabled()?,
                    "yaml-fix-merge-anchor-to-spec" => opts.strict_merge = enabled()?,
                    "security-disable-env-ops" => opts.no_env = enabled()?,
                    "security-disable-file-ops" => opts.no_files = enabled()?,
                    _ => return Err(format!("unknown flag: {arg}")),
                }
            }
        }
        if opts.help || opts.version {
            return Ok(opts);
        }
        opts.front = match front_mode {
            None | Some("") => FrontMatter::Off,
            Some("process") => FrontMatter::Process,
            Some("extract") => FrontMatter::Extract,
            // The reference treats other strings as extract. Refuse to
            // truncate a file because of a typo in the write-back mode.
            Some(_) if opts.in_place => {
                return Err("front matter mode must be extract or process".into());
            }
            Some(_) => FrontMatter::Extract,
        };
        if let Some(path) = from_file {
            opts.expression = read_file(path)?;
        } else if let Some(text) = expression {
            opts.expression = text.to_string();
        } else if let Some(first) = opts.files.first()
            && (opts.null_input
                || first != "-" && !fs::metadata(first).is_ok_and(|file| file.is_file()))
        {
            opts.expression = opts.files.remove(0);
        }
        if opts.in_place
            && (opts.null_input
                || opts.expression.is_empty()
                || opts.files.first().is_none_or(|path| path == "-"))
        {
            return Err("write in place flag only applicable when giving an expression and at least one file".into());
        }
        if opts.expression.trim().is_empty() {
            opts.expression = ".".into();
        }
        if opts.files.is_empty() {
            opts.files.push("-".into());
        }
        Ok(opts)
    }
}
