#![recursion_limit = "256"]
// The thread locals are constant already. On Android clippy misses that.
#![cfg_attr(target_os = "android", allow(clippy::missing_const_for_thread_local))]

mod age;
mod cachefile;
mod cli_tools;
mod config;
mod controller;
mod dns;
mod egress;
mod files;
mod go_base64;
mod go_netip;
mod go_number;
mod go_regexp;
mod go_time;
mod go_url;
mod http_files;
mod inbound;
mod iptables;
mod logging;
mod memory;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod netlink;
mod ntp;
mod outbound;
#[cfg(any(target_os = "android", test))]
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
mod packages;
mod process;
mod ranges;
mod regexp2;
mod rules;
mod runtime;
mod tunnel;

use std::{
    env,
    error::Error,
    ffi::OsString,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use config::{Config, ControllerOverrides};
use rules::geodata::Geodata;

const USAGE: &str = "Usage: oxidepath [-t] [-d directory] [-f file|-]\n\
                     -t  Check the configuration and exit\n\
                     -d  Set the default configuration directory\n\
                     -f  Read a YAML file or use - for standard input\n\
                     -config  Read a Base64-encoded YAML configuration\n\
                     -ext-ctl  Override the controller address\n\
                     -ext-ctl-tls  Override the HTTPS controller address\n\
                     -ext-ctl-unix  Override the controller Unix socket\n\
                     -ext-ctl-pipe  Override the controller named pipe on Windows\n\
                     -ext-ctl-routing-mark  Override the controller socket mark\n\
                     -ext-ui  Override the external UI directory\n\
                     -secret  Override the controller secret\n\
                     -post-up  Run a shell command after startup\n\
                     -post-down  Run a shell command before exit\n\
                     -m  Use GeoIP .dat files unless geodata-mode is set\n\
                     -ext-ctl-pipe  Accepted for mihomo compatibility\n\
                     -age-secret-key  Set age secret keys that decrypt the configuration\n\
                     -v  Print the version\n\
                     age keygen|keygen-pq|convert|decrypt|encrypt  Manage age keys and encrypted files\n\
                     yq [eval|eval-all] [flags] [expression] [files...]  Query and edit YAML or JSON\n\
                     convert-ruleset <behavior> <format> <source> <target>  Convert a rule set to or from MRS\n\
                     generate <kind>  Print new keys (uuid, ss-password, reality-keypair, wg-keypair,\n\
                     \x20                ech-keypair, vless-mlkem768, vless-x25519, sudoku-keypair,\n\
                     \x20                sudoku-v2-keypair, sudoku-v2-user)";

#[derive(Default)]
struct Options {
    directory: Option<PathBuf>,
    file: Option<PathBuf>,
    config: Option<OsString>,
    controller: Option<String>,
    controller_tls: Option<String>,
    controller_unix: Option<PathBuf>,
    controller_pipe: Option<String>,
    controller_routing_mark: Option<i64>,
    external_ui: Option<PathBuf>,
    secret: Option<String>,
    post_up: Option<String>,
    post_down: Option<String>,
    age_secret_key: Option<String>,
    check: bool,
    version: bool,
    geodata_mode: bool,
}

/// How argument parsing ends, following Go's `flag.ExitOnError`.
enum FlagOutcome {
    Help,
    /// Status 2 after printing the message and usage.
    Invalid(String),
}

/// Go's `strconv.ParseBool`.
fn go_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Go's `strconv.ParseInt(value, 0, 64)`: optional sign, then a 0x, 0o, 0b
/// or leading-zero octal prefix; underscores only after a prefix.
fn go_int(value: &str) -> Option<i64> {
    let (negative, digits) = match value.as_bytes().first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    let lower = digits.to_ascii_lowercase();
    let (radix, body, prefixed) = if let Some(rest) = lower.strip_prefix("0x") {
        (16, rest.to_owned(), true)
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8, rest.to_owned(), true)
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2, rest.to_owned(), true)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, lower[1..].to_owned(), true)
    } else {
        (10, lower.clone(), false)
    };
    if body.contains('_') && !prefixed {
        return None;
    }
    let body = body.replace('_', "");
    if body.is_empty() || body.starts_with(['+', '-']) {
        return None;
    }
    let magnitude = i128::from_str_radix(&body, radix).ok()?;
    i64::try_from(if negative { -magnitude } else { magnitude }).ok()
}

/// Parses flags like Go's `flag` package: parsing stops at the first
/// argument that is not a flag, or after `--`, and later arguments are ignored.
fn parse_flags(arguments: Vec<OsString>) -> Result<Options, FlagOutcome> {
    let mut options = Options::default();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy().into_owned();
        if text.len() < 2 || !text.starts_with('-') {
            break;
        }
        let dashes = if text.starts_with("--") { 2 } else { 1 };
        if text == "--" {
            break;
        }
        let body = &text[dashes..];
        if body.is_empty() || body.starts_with(['-', '=']) {
            return Err(FlagOutcome::Invalid(format!("bad flag syntax: {text}")));
        }
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (body, None),
        };
        let boolean = |target: &mut bool| -> Result<(), FlagOutcome> {
            *target = match &inline {
                Some(value) => go_bool(value).ok_or_else(|| {
                    FlagOutcome::Invalid(format!(
                        "invalid boolean value {value:?} for -{name}: parse error"
                    ))
                })?,
                None => true,
            };
            Ok(())
        };
        match name {
            "t" => boolean(&mut options.check)?,
            "v" => boolean(&mut options.version)?,
            "m" => boolean(&mut options.geodata_mode)?,
            "h" | "help" => return Err(FlagOutcome::Help),
            "d"
            | "f"
            | "config"
            | "age-secret-key"
            | "ext-ui"
            | "ext-ctl"
            | "ext-ctl-tls"
            | "ext-ctl-unix"
            | "ext-ctl-pipe"
            | "ext-ctl-routing-mark"
            | "secret"
            | "post-up"
            | "post-down" => {
                let value = match inline {
                    Some(value) => OsString::from(value),
                    None => arguments.next().ok_or_else(|| {
                        FlagOutcome::Invalid(format!("flag needs an argument: -{name}"))
                    })?,
                };
                let text = value.to_string_lossy().into_owned();
                match name {
                    "d" => options.directory = Some(value.into()),
                    "f" => options.file = Some(value.into()),
                    "config" => options.config = Some(value),
                    "ext-ui" => options.external_ui = Some(value.into()),
                    "ext-ctl" => options.controller = Some(text),
                    "ext-ctl-tls" => options.controller_tls = Some(text),
                    "ext-ctl-unix" => options.controller_unix = Some(value.into()),
                    "ext-ctl-pipe" => options.controller_pipe = Some(text),
                    "ext-ctl-routing-mark" => {
                        options.controller_routing_mark = Some(go_int(&text).ok_or_else(|| {
                            FlagOutcome::Invalid(format!(
                                "invalid value {text:?} for flag -{name}: parse error"
                            ))
                        })?);
                    }
                    "secret" => options.secret = Some(text),
                    "post-up" => options.post_up = Some(text),
                    "post-down" => options.post_down = Some(text),
                    "age-secret-key" => options.age_secret_key = Some(text),
                    _ => unreachable!(),
                }
            }
            _ => {
                return Err(FlagOutcome::Invalid(format!(
                    "flag provided but not defined: -{name}"
                )));
            }
        }
    }
    Ok(options)
}

fn default_directory() -> PathBuf {
    if let Some(config_home) = env::var_os("XDG_CONFIG_HOME").filter(|value| !value.is_empty()) {
        return PathBuf::from(config_home).join("oxidepath");
    }
    env::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("oxidepath")
}

fn configuration_location(options: &Options) -> (PathBuf, PathBuf) {
    let directory = options
        .directory
        .clone()
        .or_else(|| env::var_os("CLASH_HOME_DIR").map(PathBuf::from))
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(default_directory);
    let path = options
        .file
        .clone()
        .or_else(|| env::var_os("CLASH_CONFIG_FILE").map(PathBuf::from))
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| directory.join("config.yaml"));
    (directory, path)
}

fn initialize_configuration(directory: &Path, path: &Path) -> io::Result<()> {
    if fs::metadata(directory).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
        fs::create_dir_all(directory)?;
    }
    if !fs::metadata(path).is_err_and(|error| error.kind() == io::ErrorKind::NotFound) {
        return Ok(());
    }
    logging::print(
        config::LogLevel::Info,
        "Can't find config, create a initial config file",
    );
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut builder = tempfile::Builder::new();
    builder.prefix(".oxidepath-config-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o644));
    }
    let mut file = builder.tempfile_in(parent)?;
    file.write_all(b"mixed-port: 7890")?;
    match file.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error.error),
    }
}

fn read_configuration(
    directory: &Path,
    path: &mut PathBuf,
    encoded: Option<OsString>,
) -> Result<(String, bool), Box<dyn Error>> {
    let supplied = if let Some(encoded) = encoded {
        let encoded = encoded
            .into_string()
            .map_err(|_| "configuration is not valid Base64")?;
        Some(String::from_utf8(crate::go_base64::STD.decode(encoded)?)?)
    } else if path.as_os_str() == "-" {
        let mut input = String::new();
        io::stdin().read_to_string(&mut input)?;
        Some(input)
    } else {
        None
    };
    if let Some(input) = supplied {
        if !input.is_empty() {
            return Ok((input, true));
        }
        *path = PathBuf::from("config.yaml");
    } else {
        initialize_configuration(directory, path)?;
    }
    let input = fs::read_to_string(path.as_path())
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?;
    if input.is_empty() {
        return Err(format!("configuration file {} is empty", path.display()).into());
    }
    Ok((input, false))
}

/// `-t` 按 mihomo 的格式输出：失败时先写一条错误日志，再打印结论，以状态 1 退出。
fn check_configuration(
    directory: &Path,
    mut path: PathBuf,
    encoded: Option<OsString>,
    geodata_mode: bool,
) -> ! {
    let mut from_memory = false;
    let result = read_configuration(directory, &mut path, encoded).and_then(|(input, memory)| {
        from_memory = memory;
        Config::parse_with_geodata(
            &input,
            directory,
            Geodata::new(directory, geodata_mode),
            Some(&ControllerOverrides::default()),
        )
        .map(drop)
    });
    // mihomo 对内存中的配置显示默认文件名，对文件显示所读的路径。
    let shown = if from_memory || path.as_os_str() == "-" {
        PathBuf::from("config.yaml")
    } else {
        path
    };
    match result {
        Ok(()) => {
            println!("configuration file {} test is successful", shown.display());
            std::process::exit(0);
        }
        Err(error) => {
            logging::print(config::LogLevel::Error, &error.to_string());
            if from_memory {
                println!("configuration test failed");
            } else {
                println!("configuration file {} test failed", shown.display());
            }
            std::process::exit(1);
        }
    }
}

/// Joins a relative path to the working directory and removes `.` and `..` like Go's `filepath.Join`.
fn clean_absolute(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir().unwrap_or_default().join(path)
    };
    let mut cleaned = PathBuf::new();
    for component in joined.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                cleaned.pop();
            }
            component => cleaned.push(component),
        }
    }
    cleaned
}

fn run() -> Result<(), Box<dyn Error>> {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let subcommand = arguments.first().and_then(|first| first.to_str());
    if let Some(command @ ("generate" | "convert-ruleset" | "age" | "yq")) = subcommand {
        let rest: Vec<String> = arguments[1..]
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        std::process::exit(match command {
            "generate" => cli_tools::generate(&rest),
            "age" => cli_tools::age(&rest),
            "yq" => cli_tools::yq::run(&rest),
            _ => cli_tools::convert_ruleset(&rest),
        });
    }
    let options = match parse_flags(arguments) {
        Ok(options) => options,
        Err(FlagOutcome::Help) => {
            eprintln!("{USAGE}");
            return Ok(());
        }
        Err(FlagOutcome::Invalid(message)) => {
            eprintln!("{message}\n{USAGE}");
            std::process::exit(2);
        }
    };
    if options.version {
        println!("oxidepath {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // As in mihomo, keys that fail to parse are still kept and make encrypted
    // configurations fail to decrypt.
    let age_secret_key = options
        .age_secret_key
        .clone()
        .or_else(|| env::var("CLASH_AGE_SECRET_KEY").ok())
        .filter(|key| !key.is_empty());
    if let Some(key) = age_secret_key {
        if let Err(error) = age::verify_secret_key(&key) {
            eprintln!("Parse age-secret-key error: {error}");
        }
        age::set_global_secret_keys(vec![key]);
    }

    let (directory, mut path) = configuration_location(&options);
    // mihomo 用 `filepath.Join` 把相对路径接到工作目录后再清理，不经过路径中不存在的目录。
    if path.is_relative() && path.as_os_str() != "-" {
        path = clean_absolute(&path);
    }
    let encoded = options
        .config
        .or_else(|| env::var_os("CLASH_CONFIG_STRING"))
        .filter(|value| !value.is_empty());
    if options.check {
        check_configuration(&directory, path, encoded, options.geodata_mode);
    }
    let (input, from_memory) = read_configuration(&directory, &mut path, encoded)?;
    let overrides = ControllerOverrides {
        address: options
            .controller
            .or_else(|| env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER").ok())
            .filter(|value| !value.is_empty()),
        tls_address: options
            .controller_tls
            .or_else(|| env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS").ok())
            .filter(|value| !value.is_empty()),
        unix_path: options
            .controller_unix
            .or_else(|| env::var_os("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX").map(PathBuf::from))
            .filter(|value| !value.as_os_str().is_empty()),
        pipe: options
            .controller_pipe
            .or_else(|| env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE").ok())
            .filter(|value| !value.is_empty()),
        ui_path: options
            .external_ui
            .or_else(|| env::var_os("CLASH_OVERRIDE_EXTERNAL_UI_DIR").map(PathBuf::from))
            .filter(|value| !value.as_os_str().is_empty()),
        routing_mark: options
            .controller_routing_mark
            .or_else(|| {
                env::var("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK")
                    .ok()?
                    .parse()
                    .ok()
            })
            .filter(|mark| *mark != 0),
        secret: options
            .secret
            .or_else(|| env::var("CLASH_OVERRIDE_SECRET").ok())
            .filter(|value| !value.is_empty()),
    };
    cachefile::migrate(&directory);
    let config = Config::parse_with_geodata(
        &input,
        &directory,
        Geodata::new(&directory, options.geodata_mode),
        Some(&overrides),
    )
    .map_err(|error| {
        logging::fatal(&format!("Parse config error: {error}"));
        Box::new(Reported) as Box<dyn Error>
    })?;
    // 调试构建中深层入站→出站 future 链会超过 tokio 默认 2 MiB 的工作线程栈；
    // 只保留虚拟地址空间，未触及的页不占用内存。
    let restart = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(WORKER_STACK_SIZE)
        .enable_all()
        .build()?
        .block_on(runtime::run(
            config,
            directory,
            path,
            runtime::SignalReload {
                contents: from_memory.then_some(input),
                overrides,
            },
            runtime::Scripts {
                post_up: options
                    .post_up
                    .or_else(|| env::var("CLASH_POST_UP").ok())
                    .filter(|script| !script.is_empty()),
                post_down: options
                    .post_down
                    .or_else(|| env::var("CLASH_POST_DOWN").ok())
                    .filter(|script| !script.is_empty()),
            },
        ))?;
    if let Some(executable) = restart {
        // 失败时已按 mihomo 记过 fatal 日志。
        execute_restart(executable).map_err(|_| Reported)?;
    }
    Ok(())
}

fn execute_restart(executable: PathBuf) -> io::Result<()> {
    let mut arguments = env::args_os();
    let original_command = arguments.next();
    let arguments: Vec<_> = arguments.collect();
    // mihomo：`restarting: %q %q`，第二项是 `os.Args[1:]` 的 Go 切片写法。
    logging::print(
        config::LogLevel::Info,
        &format!(
            "restarting: {} [{}]",
            logging::go_quote(&executable.to_string_lossy()),
            arguments
                .iter()
                .map(|argument| logging::go_quote(&argument.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    );
    let mut command = Command::new(executable);
    command.args(arguments);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        if let Some(original_command) = original_command {
            command.arg0(original_command);
        }
        let error = command.exec();
        logging::fatal(&format!("restarting: {}", logging::go_errno(&error)));
        Err(error)
    }
    #[cfg(not(unix))]
    {
        let _ = original_command;
        command.spawn().map(|_| ()).inspect_err(|error| {
            logging::fatal(&format!("restarting: {}", logging::go_errno(error)));
        })
    }
}

/// 已按 mihomo 格式写到标准输出的错误，`main` 只需以状态 1 退出。
#[derive(Debug)]
struct Reported;

impl std::fmt::Display for Reported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("error already reported")
    }
}

impl Error for Reported {}

const WORKER_STACK_SIZE: usize = 8 << 20;

fn main() -> ExitCode {
    memory::configure();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is::<Reported>() => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("oxidepath: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod naming {
    use std::path::Path;

    /// 代码中只有这些位置可以出现 mihomo：用来指代参照实现，而不是本项目自身的名称。
    const ALLOWED: &[(&str, &str)] = &[("src/main.rs", "Accepted for mihomo compatibility")];
    /// 拆开书写，避免检查命中自身。
    const NAME: &str = concat!("mi", "homo");

    fn scan(directory: &Path, root: &Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, root, found);
                continue;
            }
            if path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            for (index, line) in std::fs::read_to_string(&path).unwrap().lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if code.to_ascii_lowercase().contains(NAME)
                    && !ALLOWED
                        .iter()
                        .any(|(file, text)| *file == relative && line.contains(text))
                {
                    found.push(format!("{relative}:{}: {}", index + 1, line.trim()));
                }
            }
        }
    }

    #[test]
    fn code_uses_own_name() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut found = Vec::new();
        scan(&root.join("src"), root, &mut found);
        assert!(
            found.is_empty(),
            "use oxidepath for project-owned names:\n{}",
            found.join("\n")
        );
    }
}
