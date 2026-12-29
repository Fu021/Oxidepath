//! Top-level `iptables`: TPROXY rules and policy routes that mihomo installs
//! on Linux, issued as the same `ip`, `sysctl` and `iptables` commands.

use std::sync::Mutex;

use serde::Deserialize;

use crate::config::LogLevel;

/// The mark and table used by the policy route for diverted packets.
const PROXY_FWMARK: &str = "0x2d0";
const PROXY_ROUTE_TABLE: &str = "0x2d0";
/// Default routing mark for the proxy's own sockets while the rules are active.
const DEFAULT_ROUTING_MARK: u32 = 2158;

#[derive(Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(crate) struct Settings {
    enable: bool,
    inbound_interface: String,
    bypass: Vec<String>,
    dns_redirect: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            inbound_interface: "lo".into(),
            bypass: Vec::new(),
            dns_redirect: true,
        }
    }
}

/// What applying the configuration does with the rules.
pub(crate) enum Plan {
    Disabled,
    Install(Install),
    /// mihomo logs the reason and exits with status 2.
    Fail(String),
}

#[derive(Clone)]
pub(crate) struct Install {
    interface: String,
    bypass: Vec<String>,
    tproxy_port: u16,
    dns_redirect: bool,
    dns_port: u16,
}

impl Plan {
    pub(crate) fn new(
        settings: Settings,
        tproxy_port: i64,
        dns_enabled: bool,
        dns_listen: &str,
        tun_enabled: bool,
    ) -> Self {
        if !cfg!(any(target_os = "linux", target_os = "android")) || !settings.enable {
            return Self::Disabled;
        }
        if tun_enabled {
            return Self::Fail("when tun is enabled, iptables cannot be set automatically".into());
        }
        if tproxy_port == 0 {
            return Self::Fail("tproxy-port must be greater than zero".into());
        }
        let mut dns_port = 0;
        if settings.dns_redirect {
            if !dns_enabled {
                return Self::Fail("DNS server must be enable".into());
            }
            match parse_addr_port(dns_listen) {
                Some(port) => dns_port = port,
                None => return Self::Fail("DNS server must be correct".into()),
            }
        }
        let interface = if settings.inbound_interface.is_empty() {
            "lo".into()
        } else {
            settings.inbound_interface
        };
        Self::Install(Install {
            interface,
            bypass: settings.bypass,
            // mihomo converts the configured integer with uint16().
            tproxy_port: tproxy_port as u16,
            dns_redirect: settings.dns_redirect,
            dns_port,
        })
    }
}

/// Go's `netip.ParseAddrPort`: a literal IP (IPv6 in brackets) and a port.
fn parse_addr_port(text: &str) -> Option<u16> {
    text.parse::<std::net::SocketAddr>()
        .ok()
        .map(|address| address.port())
}

/// Rules installed by the last successful apply, as mihomo's package state.
static ACTIVE: Mutex<Option<Active>> = Mutex::new(None);

struct Active {
    interface: String,
    tproxy_port: u16,
    dns_redirect: bool,
    dns_port: u16,
}

/// Removes previous rules and installs the planned ones. A failed plan ends
/// the process with status 2, as mihomo does.
pub(crate) async fn apply(plan: &Plan) {
    let install = match plan {
        Plan::Disabled => None,
        Plan::Install(install) => Some(install.clone()),
        Plan::Fail(reason) => {
            // mihomo removes the previous rules before validating.
            cleanup().await;
            fail(reason);
        }
    };
    let installing = install.is_some();
    let result = tokio::task::spawn_blocking(move || {
        cleanup_blocking();
        install.map_or(Ok(()), |install| install_rules(&install))
    })
    .await
    .unwrap_or(Ok(()));
    match result {
        Err(reason) => fail(&reason),
        Ok(()) if installing => log(LogLevel::Info, "[IPTABLES] Setting iptables completed"),
        Ok(()) => {}
    }
}

fn log(level: LogLevel, message: &str) {
    crate::logging::print(level, message);
}

fn fail(reason: &str) -> ! {
    log(
        LogLevel::Error,
        &format!("[IPTABLES] setting iptables failed: {reason}"),
    );
    std::process::exit(2)
}

/// Removes the rules on shutdown.
pub(crate) async fn cleanup() {
    let _ = tokio::task::spawn_blocking(cleanup_blocking).await;
}

fn install_rules(install: &Install) -> Result<(), String> {
    if command("iptables -V").is_err() {
        return Err(format!(
            "current operations system [{}] are not support iptables or command iptables does not exist",
            std::env::consts::OS
        ));
    }
    crate::egress::replace_default_mark(0, DEFAULT_ROUTING_MARK);
    let interface = install.interface.as_str();
    *ACTIVE.lock().unwrap() = Some(Active {
        interface: interface.into(),
        tproxy_port: install.tproxy_port,
        dns_redirect: install.dns_redirect,
        dns_port: install.dns_port,
    });
    let tport = install.tproxy_port;
    let dport = install.dns_port;
    let mark = go_hex(crate::egress::current_default_mark());

    run(&format!(
        "ip -f inet rule add fwmark {PROXY_FWMARK} lookup {PROXY_ROUTE_TABLE}"
    ));
    run(&format!(
        "ip -f inet route add local default dev {interface} table {PROXY_ROUTE_TABLE}"
    ));

    if interface != "lo" {
        run("sysctl -w net.ipv4.ip_forward=1");
        run(&format!(
            "iptables -t filter -A FORWARD -o {interface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        ));
        run(&format!(
            "iptables -t filter -A FORWARD -o {interface} -j ACCEPT"
        ));
        run(&format!(
            "iptables -t filter -A FORWARD -i {interface} ! -o {interface} -j ACCEPT"
        ));
        run(&format!(
            "iptables -t filter -A FORWARD -i {interface} -o {interface} -j ACCEPT"
        ));
    }

    run("iptables -t mangle -N oxidepath_divert");
    run("iptables -t mangle -F oxidepath_divert");
    run(&format!(
        "iptables -t mangle -A oxidepath_divert -j MARK --set-mark {PROXY_FWMARK}"
    ));
    run("iptables -t mangle -A oxidepath_divert -j ACCEPT");

    run("iptables -t mangle -N oxidepath_prerouting");
    run("iptables -t mangle -F oxidepath_prerouting");
    run("iptables -t mangle -A oxidepath_prerouting -s 172.17.0.0/16 -j RETURN");
    if install.dns_redirect {
        run("iptables -t mangle -A oxidepath_prerouting -p udp --dport 53 -j ACCEPT");
        run("iptables -t mangle -A oxidepath_prerouting -p tcp --dport 53 -j ACCEPT");
    }
    run("iptables -t mangle -A oxidepath_prerouting -m addrtype --dst-type LOCAL -j RETURN");
    add_local_networks("oxidepath_prerouting", &install.bypass);
    run("iptables -t mangle -A oxidepath_prerouting -p tcp -m socket -j oxidepath_divert");
    run("iptables -t mangle -A oxidepath_prerouting -p udp -m socket -j oxidepath_divert");
    run(&format!(
        "iptables -t mangle -A oxidepath_prerouting -p tcp -j TPROXY --on-port {tport} --tproxy-mark {PROXY_FWMARK}/{PROXY_FWMARK}"
    ));
    run(&format!(
        "iptables -t mangle -A oxidepath_prerouting -p udp -j TPROXY --on-port {tport} --tproxy-mark {PROXY_FWMARK}/{PROXY_FWMARK}"
    ));
    run("iptables -t mangle -A PREROUTING -j oxidepath_prerouting");

    if install.dns_redirect {
        run(&format!(
            "iptables -t nat -I PREROUTING ! -s 172.17.0.0/16 ! -d 127.0.0.0/8 -p tcp --dport 53 -j REDIRECT --to {dport}"
        ));
        run(&format!(
            "iptables -t nat -I PREROUTING ! -s 172.17.0.0/16 ! -d 127.0.0.0/8 -p udp --dport 53 -j REDIRECT --to {dport}"
        ));
    }

    if interface != "lo" {
        run(&format!(
            "iptables -t nat -A POSTROUTING -o {interface} -m addrtype ! --src-type LOCAL -j MASQUERADE"
        ));
    }

    run("iptables -t mangle -N oxidepath_output");
    run("iptables -t mangle -F oxidepath_output");
    run(&format!(
        "iptables -t mangle -A oxidepath_output -m mark --mark {mark} -j RETURN"
    ));
    if install.dns_redirect {
        run(
            "iptables -t mangle -A oxidepath_output -p udp -m multiport --dports 53,123,137 -j ACCEPT",
        );
        run("iptables -t mangle -A oxidepath_output -p tcp --dport 53 -j ACCEPT");
    }
    run("iptables -t mangle -A oxidepath_output -m addrtype --dst-type LOCAL -j RETURN");
    run("iptables -t mangle -A oxidepath_output -m addrtype --dst-type BROADCAST -j RETURN");
    add_local_networks("oxidepath_output", &install.bypass);
    run(&format!(
        "iptables -t mangle -A oxidepath_output -p tcp -j MARK --set-mark {PROXY_FWMARK}"
    ));
    run(&format!(
        "iptables -t mangle -A oxidepath_output -p udp -j MARK --set-mark {PROXY_FWMARK}"
    ));
    run(&format!(
        "iptables -t mangle -I OUTPUT -o {interface} -j oxidepath_output"
    ));

    if install.dns_redirect {
        run("iptables -t nat -N oxidepath_dns_output");
        run("iptables -t nat -F oxidepath_dns_output");
        run(&format!(
            "iptables -t nat -A oxidepath_dns_output -m mark --mark {mark} -j RETURN"
        ));
        run("iptables -t nat -A oxidepath_dns_output -s 172.17.0.0/16 -j RETURN");
        run(&format!(
            "iptables -t nat -A oxidepath_dns_output -p udp -j REDIRECT --to-ports {dport}"
        ));
        run(&format!(
            "iptables -t nat -A oxidepath_dns_output -p tcp -j REDIRECT --to-ports {dport}"
        ));
        run("iptables -t nat -I OUTPUT -p tcp --dport 53 -j oxidepath_dns_output");
        run("iptables -t nat -I OUTPUT -p udp --dport 53 -j oxidepath_dns_output");
    }
    Ok(())
}

fn cleanup_blocking() {
    let Some(active) = ACTIVE.lock().unwrap().take() else {
        return;
    };
    if active.interface.is_empty() || active.tproxy_port == 0 {
        return;
    }
    log(LogLevel::Warning, "Cleanup tproxy linux iptables");
    crate::egress::replace_default_mark(DEFAULT_ROUTING_MARK, 0);
    if command("iptables -t mangle -L oxidepath_divert").is_err() {
        return;
    }
    let interface = active.interface.as_str();
    let dport = active.dns_port;

    run(&format!(
        "ip -f inet rule del fwmark {PROXY_FWMARK} lookup {PROXY_ROUTE_TABLE}"
    ));
    run(&format!(
        "ip -f inet route del local default dev {interface} table {PROXY_ROUTE_TABLE}"
    ));

    if interface != "lo" {
        run(&format!(
            "iptables -t filter -D FORWARD -i {interface} ! -o {interface} -j ACCEPT"
        ));
        run(&format!(
            "iptables -t filter -D FORWARD -i {interface} -o {interface} -j ACCEPT"
        ));
        run(&format!(
            "iptables -t filter -D FORWARD -o {interface} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        ));
        run(&format!(
            "iptables -t filter -D FORWARD -o {interface} -j ACCEPT"
        ));
    }

    if active.dns_redirect {
        run(&format!(
            "iptables -t nat -D PREROUTING ! -s 172.17.0.0/16 ! -d 127.0.0.0/8 -p tcp --dport 53 -j REDIRECT --to {dport}"
        ));
        run(&format!(
            "iptables -t nat -D PREROUTING ! -s 172.17.0.0/16 ! -d 127.0.0.0/8 -p udp --dport 53 -j REDIRECT --to {dport}"
        ));
    }
    run("iptables -t mangle -D PREROUTING -j oxidepath_prerouting");

    if interface != "lo" {
        run(&format!(
            "iptables -t nat -D POSTROUTING -o {interface} -m addrtype ! --src-type LOCAL -j MASQUERADE"
        ));
    }

    run(&format!(
        "iptables -t mangle -D OUTPUT -o {interface} -j oxidepath_output"
    ));
    if active.dns_redirect {
        run("iptables -t nat -D OUTPUT -p tcp --dport 53 -j oxidepath_dns_output");
        run("iptables -t nat -D OUTPUT -p udp --dport 53 -j oxidepath_dns_output");
    }

    run("iptables -t mangle -F oxidepath_prerouting");
    run("iptables -t mangle -X oxidepath_prerouting");
    run("iptables -t mangle -F oxidepath_divert");
    run("iptables -t mangle -X oxidepath_divert");
    run("iptables -t mangle -F oxidepath_output");
    run("iptables -t mangle -X oxidepath_output");
    if active.dns_redirect {
        run("iptables -t nat -F oxidepath_dns_output");
        run("iptables -t nat -X oxidepath_dns_output");
    }
}

fn add_local_networks(chain: &str, bypass: &[String]) {
    for network in bypass {
        if network.parse::<ipnet::IpNet>().is_err() {
            log(
                LogLevel::Warning,
                &format!("[IPTABLES] invalid CIDR address: {network}"),
            );
            continue;
        }
        run(&format!(
            "iptables -t mangle -A {chain} -d {network} -j RETURN"
        ));
    }
    for network in [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    ] {
        run(&format!(
            "iptables -t mangle -A {chain} -d {network} -j RETURN"
        ));
    }
}

/// Go's `%#x` for the int32 routing mark.
fn go_hex(mark: u32) -> String {
    let signed = mark as i32;
    if signed < 0 {
        format!("-{:#x}", signed.unsigned_abs())
    } else {
        format!("{signed:#x}")
    }
}

fn run(line: &str) {
    log(LogLevel::Debug, &format!("[IPTABLES] {line}"));
    if let Err(error) = command(line) {
        log(LogLevel::Warning, &format!("[IPTABLES] exec cmd: {error}"));
    }
}

/// Splits on single spaces like mihomo's `cmd.ExecCmd` and waits for exit.
fn command(line: &str) -> Result<String, String> {
    let mut words = line.split(' ');
    let program = words.next().unwrap_or_default();
    let output = std::process::Command::new(program)
        .args(words)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|error| match error.kind() {
            // Go's `exec.Command` reports a missing program from its PATH lookup.
            std::io::ErrorKind::NotFound => {
                format!("exec: {program:?}: executable file not found in $PATH, ")
            }
            _ => format!("{error}, "),
        })?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    if output.status.success() {
        return Ok(text);
    }
    // Go's `*exec.ExitError`, then the combined output.
    let status = match output.status.code() {
        Some(code) => format!("exit status {code}"),
        #[cfg(unix)]
        None => {
            use std::os::unix::process::ExitStatusExt;
            format!("signal: {}", output.status.signal().unwrap_or_default())
        }
        #[cfg(not(unix))]
        None => output.status.to_string(),
    };
    Err(format!("{status}, {text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_listen_requires_a_literal_address() {
        assert_eq!(parse_addr_port("127.0.0.1:1053"), Some(1053));
        assert_eq!(parse_addr_port("[::1]:53"), Some(53));
        assert_eq!(parse_addr_port(":53"), None);
        assert_eq!(parse_addr_port("localhost:53"), None);
    }

    #[test]
    fn marks_print_like_go() {
        assert_eq!(go_hex(2158), "0x86e");
        assert_eq!(go_hex(0), "0x0");
        assert_eq!(go_hex(u32::MAX), "-0x1");
    }
}
