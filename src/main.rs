mod config;
mod controller;
mod dns;
mod egress;
mod http_files;
mod inbound;
mod iptables;
mod ntp;
mod outbound;
mod process;
mod ranges;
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

use base64::{Engine, engine::general_purpose::STANDARD};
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
                     -ext-ctl-routing-mark  Override the controller socket mark\n\
                     -ext-ui  Override the external UI directory\n\
                     -secret  Override the controller secret\n\
                     -v  Print the version";

#[derive(Default)]
struct Options {
    directory: Option<PathBuf>,
    file: Option<PathBuf>,
    config: Option<OsString>,
    controller: Option<String>,
    controller_tls: Option<String>,
    controller_unix: Option<PathBuf>,
    controller_routing_mark: Option<i64>,
    external_ui: Option<PathBuf>,
    secret: Option<String>,
    check: bool,
}

fn next_path(arguments: &mut impl Iterator<Item = OsString>, flag: &str) -> io::Result<PathBuf> {
    arguments
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{flag} needs a path")))
}

fn next_text(arguments: &mut impl Iterator<Item = OsString>, flag: &str) -> io::Result<String> {
    arguments
        .next()
        .and_then(|value| value.into_string().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("{flag} needs a value")))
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
            .map_err(|_| "configuration is not valid Base64")?
            .replace(['\r', '\n'], "");
        Some(String::from_utf8(STANDARD.decode(encoded)?)?)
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

fn run() -> Result<(), Box<dyn Error>> {
    let mut options = Options::default();
    let mut arguments = env::args_os().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("-h" | "--help") => {
                println!("{USAGE}");
                return Ok(());
            }
            Some("-v" | "--version") => {
                println!("oxidepath {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("--") => break,
            Some("-t" | "--t") => options.check = true,
            Some("-d" | "--d") => options.directory = Some(next_path(&mut arguments, "-d")?),
            Some("-f" | "--f") => options.file = Some(next_path(&mut arguments, "-f")?),
            Some("-config" | "--config") => {
                options.config = Some(
                    arguments
                        .next()
                        .ok_or("-config needs a Base64-encoded configuration")?,
                );
            }
            Some("-ext-ctl" | "--ext-ctl") => {
                options.controller = Some(next_text(&mut arguments, "-ext-ctl")?);
            }
            Some("-ext-ctl-tls" | "--ext-ctl-tls") => {
                options.controller_tls = Some(next_text(&mut arguments, "-ext-ctl-tls")?);
            }
            Some("-ext-ctl-unix" | "--ext-ctl-unix") => {
                options.controller_unix = Some(next_path(&mut arguments, "-ext-ctl-unix")?);
            }
            Some("-ext-ui" | "--ext-ui") => {
                options.external_ui = Some(next_path(&mut arguments, "-ext-ui")?);
            }
            Some("-ext-ctl-routing-mark" | "--ext-ctl-routing-mark") => {
                let mark = next_text(&mut arguments, "-ext-ctl-routing-mark")?;
                options.controller_routing_mark = Some(mark.parse()?);
            }
            Some("-secret" | "--secret") => {
                options.secret = Some(next_text(&mut arguments, "-secret")?);
            }
            Some(value) => match value.split_once('=') {
                Some(("-t" | "--t", value)) => {
                    options.check = match value {
                        "1" | "t" | "T" | "true" | "TRUE" | "True" => true,
                        "0" | "f" | "F" | "false" | "FALSE" | "False" => false,
                        _ => return Err(format!("-t expects a boolean, got {value:?}").into()),
                    };
                }
                Some(("-d" | "--d", value)) => options.directory = Some(value.into()),
                Some(("-f" | "--f", value)) => options.file = Some(value.into()),
                Some(("-config" | "--config", value)) => options.config = Some(value.into()),
                Some(("-ext-ctl" | "--ext-ctl", value)) => {
                    options.controller = Some(value.to_owned())
                }
                Some(("-ext-ctl-tls" | "--ext-ctl-tls", value)) => {
                    options.controller_tls = Some(value.to_owned())
                }
                Some(("-ext-ctl-unix" | "--ext-ctl-unix", value)) => {
                    options.controller_unix = Some(value.into())
                }
                Some(("-ext-ui" | "--ext-ui", value)) => options.external_ui = Some(value.into()),
                Some(("-ext-ctl-routing-mark" | "--ext-ctl-routing-mark", value)) => {
                    options.controller_routing_mark = Some(value.parse()?);
                }
                Some(("-secret" | "--secret", value)) => options.secret = Some(value.to_owned()),
                _ => return Err(format!("Unknown argument {argument:?}\n{USAGE}").into()),
            },
            _ => return Err(format!("Unknown argument {argument:?}\n{USAGE}").into()),
        }
    }

    let (directory, mut path) = configuration_location(&options);
    let encoded = options
        .config
        .or_else(|| env::var_os("CLASH_CONFIG_STRING"))
        .filter(|value| !value.is_empty());
    let (input, from_memory) = read_configuration(&directory, &mut path, encoded)?;
    let overrides = if options.check {
        ControllerOverrides::default()
    } else {
        ControllerOverrides {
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
                .or_else(|| {
                    env::var_os("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX").map(PathBuf::from)
                })
                .filter(|value| !value.as_os_str().is_empty()),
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
        }
    };
    let config = Config::parse_with_geodata(
        &input,
        &directory,
        Geodata::new(&directory),
        Some(&overrides),
    )?;
    if options.check {
        println!("configuration test is successful");
        return Ok(());
    }
    let restart = tokio::runtime::Builder::new_multi_thread()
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
        ))?;
    if let Some(executable) = restart {
        execute_restart(executable)?;
    }
    Ok(())
}

fn execute_restart(executable: PathBuf) -> io::Result<()> {
    let mut command = Command::new(executable);
    let mut arguments = env::args_os();
    let original_command = arguments.next();
    command.args(arguments);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        if let Some(original_command) = original_command {
            command.arg0(original_command);
        }
        Err(command.exec())
    }
    #[cfg(not(unix))]
    {
        let _ = original_command;
        command.spawn().map(|_| ())
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("oxidepath: {error}");
            ExitCode::FAILURE
        }
    }
}
