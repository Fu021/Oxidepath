//! ZeroTier outbound following mihomo `adapter/outbound/zerotier.go`: a leaf
//! node joins one network on first use and dials through a private IP stack.
mod identity;
mod link;
mod netconf;
mod node;
mod packet;
mod rules;
mod transport;
mod world;

use std::{
    io,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Deserializer, de::Error as _};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use super::{
    Dialing, HealthHistory,
    group::invalid,
    ip_dns::RemoteDns,
    ip_session::{Association, Session, StackSettings},
    scalar::{Scalar, default_on_null, flag, strings, text},
    wireguard::StackOptions,
};
use crate::{
    config::Config,
    dns::Resolver,
    tunnel::{BoxedProxyStream, Target, check_dialer_cycle, statistics::make_id},
};
use identity::{Address, Identity};
use netconf::NetworkConfig;
use node::{Command, Handle, Settings, Status};
use transport::{Fallback, Transport};
use world::World;

const DEFAULT_STATE_DIR: &str = "zerotier";
const MAX_TRACE_LEVEL: u64 = 30;
const DEFAULT_RELAY: &str = "204.80.128.1:443";

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) struct ZeroTierOptions {
    #[serde(deserialize_with = "text")]
    name: String,
    #[serde(default, deserialize_with = "text")]
    network: String,
    #[serde(default, deserialize_with = "text")]
    state_dir: String,
    #[serde(default, deserialize_with = "text")]
    identity_secret: String,
    #[serde(default, deserialize_with = "text")]
    planet: String,
    #[serde(default, deserialize_with = "integer")]
    mtu: i64,
    #[serde(default, deserialize_with = "default_on_null")]
    ip_stack: StackOptions,
    #[serde(default, deserialize_with = "integer")]
    physical_mtu: i64,
    #[serde(default, deserialize_with = "flag")]
    udp: bool,
    #[serde(default, deserialize_with = "flag")]
    remote_dns_resolve: bool,
    #[serde(default, deserialize_with = "strings")]
    dns: Vec<String>,
    #[serde(default, deserialize_with = "flag")]
    low_bandwidth: bool,
    #[serde(default, deserialize_with = "flag")]
    encrypted_hello: bool,
    #[serde(default, deserialize_with = "integer")]
    primary_port: i64,
    #[serde(default, deserialize_with = "integer")]
    secondary_port: i64,
    #[serde(default, deserialize_with = "text")]
    tcp_fallback_mode: String,
    #[serde(default, deserialize_with = "text")]
    tcp_fallback_relay: String,
    #[serde(default, deserialize_with = "default_on_null")]
    orbit: Vec<OrbitOptions>,
    #[serde(default, deserialize_with = "text")]
    remote_trace_target: String,
    #[serde(default, deserialize_with = "unsigned")]
    remote_trace_level: u64,
    #[serde(default)]
    dialer_proxy: String,
    #[serde(flatten)]
    dialing: Dialing,
}

#[derive(Deserialize)]
struct OrbitOptions {
    #[serde(default, deserialize_with = "text")]
    world: String,
    #[serde(default, deserialize_with = "text")]
    seed: String,
}

fn integer<'de, D: Deserializer<'de>>(input: D) -> Result<i64, D::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .integer()
            .ok_or_else(|| D::Error::custom("invalid ZeroTier integer")),
    }
}

fn unsigned<'de, D: Deserializer<'de>>(input: D) -> Result<u64, D::Error> {
    match Option::<Scalar>::deserialize(input)? {
        None => Ok(0),
        Some(value) => value
            .unsigned()
            .ok_or_else(|| D::Error::custom("invalid ZeroTier integer")),
    }
}

/// Go's `encoding/hex` error for the first invalid byte.
fn hex_error(text: &str) -> Option<String> {
    let byte = text.bytes().find(|b| !b.is_ascii_hexdigit())?;
    let rune = char::from(byte);
    let quoted = if rune.is_ascii_graphic() || rune == ' ' || byte >= 0xa0 {
        format!("'{rune}'")
    } else {
        format!("'\\x{byte:02x}'")
    };
    Some(format!(
        "encoding/hex: invalid byte: U+{:04X} {quoted}",
        u32::from(byte)
    ))
}

fn parse_network(text: &str) -> io::Result<u64> {
    const INVALID: &str = "invalid ZeroTier network ID";
    if text.len() != 16 {
        return Err(invalid(INVALID));
    }
    if let Some(error) = hex_error(text) {
        return Err(invalid(format!("{INVALID}: {error}")));
    }
    let network = u64::from_str_radix(text, 16).map_err(|_| invalid(INVALID))?;
    if network == 0 || (!netconf::is_adhoc(network) && netconf::controller_of(network).reserved()) {
        return Err(invalid(INVALID));
    }
    Ok(network)
}

/// Go's `net.SplitHostPort` followed by the transport's relay checks.
fn parse_relay(relay: &str) -> io::Result<Target> {
    let failure =
        |reason: String| invalid(format!("invalid ZeroTier TCP fallback relay: {reason}"));
    let missing = || failure(format!("address {relay}: missing port in address"));
    let (host, port) = if let Some(rest) = relay.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| failure(format!("address {relay}: missing ']' in address")))?;
        let tail = &rest[end + 1..];
        let port = tail.strip_prefix(':').ok_or_else(|| {
            if tail.is_empty() {
                missing()
            } else {
                failure(format!("address {relay}: missing port in address"))
            }
        })?;
        (&rest[..end], port)
    } else {
        let colon = relay.rfind(':').ok_or_else(missing)?;
        let host = &relay[..colon];
        if host.contains(':') {
            return Err(failure(format!(
                "address {relay}: too many colons in address"
            )));
        }
        (host, &relay[colon + 1..])
    };
    match port.parse() {
        Ok(number @ 1..) if !host.is_empty() && !port.starts_with('+') => Ok(Target {
            host: host.into(),
            port: number,
        }),
        _ => Err(failure("relay host and port must be non-zero".into())),
    }
}

pub(crate) struct ZeroTier {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub udp: bool,
    pub dialer_proxy: String,
    pub dialing: Dialing,
    pub server: Target,
    shared: Arc<Shared>,
}

struct Shared {
    name: String,
    network: u64,
    identity: Option<Identity>,
    planet: World,
    orbits: Vec<(u64, Address)>,
    state_dir: PathBuf,
    mtu: u32,
    physical_mtu: usize,
    primary_port: u16,
    secondary_port: Option<u16>,
    fallback: Fallback,
    relay: Target,
    trace: Option<(Address, u64)>,
    low_bandwidth: bool,
    encrypted_hello: bool,
    remote_dns_resolve: bool,
    dns: Option<Arc<RemoteDns>>,
    stack: StackSettings,
    dialer_proxy: String,
    dialing: Dialing,
    runtime: Mutex<Option<Runtime>>,
}

struct Runtime {
    handle: Handle,
    session: Option<Attached>,
}

struct Attached {
    generation: u64,
    config: Arc<NetworkConfig>,
    session: Arc<Session>,
    dns: Option<Arc<RemoteDns>>,
}

impl ZeroTier {
    pub(super) fn new(options: ZeroTierOptions, directory: &Path) -> io::Result<Self> {
        let network = parse_network(&options.network)?;
        let identity = if options.identity_secret.is_empty() {
            None
        } else {
            let identity = Identity::parse(&options.identity_secret)
                .map_err(|e| invalid(format!("parse ZeroTier identity-secret: {e}")))?;
            if !identity.has_private() {
                return Err(invalid(
                    "ZeroTier identity-secret must contain private keys: ZeroTier identity has no private key",
                ));
            }
            identity
                .validate()
                .map_err(|e| invalid(format!("validate ZeroTier identity-secret: {e}")))?;
            Some(identity)
        };
        let (min_mtu, max_mtu) = (i64::from(netconf::MIN_MTU), i64::from(netconf::MAX_MTU));
        if options.mtu != 0 && !(min_mtu..=max_mtu).contains(&options.mtu) {
            return Err(invalid(format!(
                "ZeroTier MTU must be between {min_mtu} and {max_mtu}"
            )));
        }
        let (min_physical, max_physical) = (packet::MIN_PHYSICAL_MTU, packet::MAX_PHYSICAL_MTU);
        if options.physical_mtu != 0
            && !(min_physical..=max_physical).contains(&options.physical_mtu)
        {
            return Err(invalid(format!(
                "ZeroTier physical MTU must be between {min_physical} and {max_physical}"
            )));
        }
        let planet = if options.planet.is_empty() {
            world::default_planet()
        } else {
            let (path, _) =
                crate::controller::ui::check_safe_path(directory, Path::new(&options.planet))?;
            let data = std::fs::read(&path).map_err(|e| {
                invalid(format!(
                    "read ZeroTier planet: open {}: {}",
                    path.display(),
                    go_io_error(&e)
                ))
            })?;
            world::parse_planet(&data)
                .map_err(|e| invalid(format!("parse ZeroTier planet: {e}")))?
        };
        let mut orbits: Vec<(u64, Address)> = Vec::new();
        for orbit in &options.orbit {
            let (id, seed) = world::parse_orbit(&orbit.world, &orbit.seed).map_err(invalid)?;
            if orbits.iter().any(|(existing, _)| *existing == id) {
                return Err(invalid(format!("duplicate ZeroTier orbit world {id:016x}")));
            }
            orbits.push((id, seed));
        }
        let fallback = match options.tcp_fallback_mode.as_str() {
            "" | "auto" => Fallback::Auto,
            "force" => Fallback::Force,
            "disable" => Fallback::Disable,
            mode => {
                return Err(invalid(format!(
                    "invalid ZeroTier TCP fallback mode {mode:?}; expected auto, force, or disable"
                )));
            }
        };
        let mode = options.ip_stack.mode().to_ascii_lowercase();
        if !matches!(mode.as_str(), "" | "auto" | "gvisor" | "mips") {
            return Err(invalid(format!(
                "invalid IP stack mode {mode:?}; expected auto, gvisor, or mips"
            )));
        }
        let congestion = options.ip_stack.congestion().to_ascii_lowercase();
        if !options.ip_stack.valid_congestion() {
            return Err(invalid(format!(
                "invalid IP stack congestion controller {congestion:?}; expected cubic, reno, bbr, or bbr3"
            )));
        }
        let trace = if options.remote_trace_target.is_empty() {
            None
        } else {
            let target = Address::parse(&options.remote_trace_target).ok_or_else(|| {
                invalid("ZeroTier remote trace target must be a 10-digit node ID")
            })?;
            Some((target, options.remote_trace_level))
        };
        if options.remote_trace_level > MAX_TRACE_LEVEL {
            return Err(invalid(format!(
                "ZeroTier remote trace level must be between 0 and {MAX_TRACE_LEVEL}"
            )));
        }
        let dns = (options.remote_dns_resolve && !options.dns.is_empty())
            .then(|| RemoteDns::new(&options.dns).map(Arc::new))
            .transpose()?;
        let state_dir = if options.state_dir.is_empty() {
            let instance = Sha256::digest(options.name.as_bytes());
            Path::new(DEFAULT_STATE_DIR).join(format!(
                "{}-{}",
                options.network,
                hex::encode(&instance[..6])
            ))
        } else {
            PathBuf::from(&options.state_dir)
        };
        let (state_dir, _) = crate::controller::ui::check_safe_path(directory, &state_dir)?;
        if !(0..=65535).contains(&options.primary_port) {
            return Err(invalid("ZeroTier primary port must be between 0 and 65535"));
        }
        if !(-1..=65535).contains(&options.secondary_port) {
            return Err(invalid(
                "ZeroTier secondary port must be between -1 and 65535",
            ));
        }
        if options.secondary_port != -1
            && options.primary_port != 0
            && options.primary_port == options.secondary_port
        {
            return Err(invalid("ZeroTier primary and secondary ports must differ"));
        }
        let relay = if options.tcp_fallback_relay.is_empty() {
            DEFAULT_RELAY
        } else {
            &options.tcp_fallback_relay
        };
        let relay = parse_relay(relay)?;
        let shared = Arc::new(Shared {
            network,
            identity,
            planet,
            orbits,
            state_dir,
            mtu: options.mtu as u32,
            physical_mtu: if options.physical_mtu == 0 {
                packet::DEFAULT_PHYSICAL_MTU
            } else {
                options.physical_mtu as usize
            },
            name: options.name.clone(),
            primary_port: options.primary_port as u16,
            secondary_port: u16::try_from(options.secondary_port).ok(),
            fallback,
            relay,
            trace,
            low_bandwidth: options.low_bandwidth,
            encrypted_hello: options.encrypted_hello,
            remote_dns_resolve: options.remote_dns_resolve,
            dns,
            stack: options.ip_stack.settings(),
            dialer_proxy: options.dialer_proxy.clone(),
            dialing: options.dialing.clone(),
            runtime: Mutex::new(None),
        });
        Ok(Self {
            server: Target {
                host: options.network,
                port: 0,
            },
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            udp: options.udp,
            dialer_proxy: options.dialer_proxy,
            dialing: options.dialing,
            shared,
        })
    }

    pub async fn connect(
        &self,
        target: &Target,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(BoxedProxyStream, IpAddr)> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        let (session, dns, check) = Box::pin(self.shared.ready(config, resolver)).await?;
        Box::pin(session.connect_checked(
            &self.dialing,
            dns.as_ref(),
            target,
            config,
            resolver,
            &*check,
        ))
        .await
    }

    pub async fn associate(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Association> {
        if !self.dialer_proxy.is_empty() {
            check_dialer_cycle(&self.name)?;
        }
        let (session, dns, check) = Box::pin(self.shared.ready(config, resolver)).await?;
        session
            .associate_checked(&self.dialing, dns.as_ref(), Some(check))
            .await
    }
}

type Check = Arc<dyn Fn(IpAddr) -> io::Result<()> + Send + Sync>;

fn go_io_error(error: &io::Error) -> String {
    match error.kind() {
        io::ErrorKind::NotFound => "no such file or directory".into(),
        io::ErrorKind::PermissionDenied => "permission denied".into(),
        io::ErrorKind::IsADirectory => "is a directory".into(),
        _ => error.to_string(),
    }
}

impl Shared {
    async fn ready(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<(Arc<Session>, Option<Arc<RemoteDns>>, Check)> {
        let mut runtime = self.runtime.lock().await;
        if runtime.is_none() {
            *runtime = Some(self.start(config, resolver).await?);
        }
        let current = runtime.as_mut().unwrap();
        let mut status = current.handle.status.clone();
        let failed_before = matches!(status.borrow().1, Status::Failed(_));
        let attached = current.session.as_ref().map(|a| a.generation);
        if failed_before || attached.is_none() {
            let _ = current.handle.commands.send(Command::Refresh);
        }
        let mut seen_failure = !failed_before;
        let (generation, network) = loop {
            let (generation, state) = status.borrow_and_update().clone();
            match state {
                Status::Ready(network) => break (generation, network),
                Status::Failed(reason) if seen_failure => {
                    current.session = None;
                    return Err(io::Error::other(reason));
                }
                _ => {}
            }
            status
                .changed()
                .await
                .map_err(|_| io::Error::other("ZeroTier outbound closed"))?;
            seen_failure = true;
        };
        let mtu = self.effective_mtu(network.mtu);
        let reuse = current.session.as_ref().is_some_and(|attached| {
            attached.generation == generation
                || (attached.config.assigned == network.assigned
                    && self.effective_mtu(attached.config.mtu) == mtu
                    && attached.session.running())
        });
        if !reuse {
            let session = Session::new(
                &network.assigned,
                mtu as usize,
                self.stack,
                network.assigned[0].addr(),
            )
            .await?;
            let commands = current.handle.commands.clone();
            let sink = current.handle.sink.clone();
            session.attach(
                network.assigned[0].addr(),
                move |inputs, mut packets| async move {
                    *sink.lock().unwrap() = Some(inputs);
                    while let Some(packet) = packets.recv().await {
                        if commands.send(Command::Packet(packet)).is_err() {
                            break;
                        }
                    }
                    Ok(())
                },
            );
            current.session = Some(Attached {
                generation,
                config: network.clone(),
                session,
                dns: None,
            });
        }
        let attached = current.session.as_mut().unwrap();
        attached.generation = generation;
        if self.remote_dns_resolve && attached.config != network {
            attached.config = network.clone();
            attached.dns = None;
        }
        if self.remote_dns_resolve && attached.dns.is_none() {
            attached.dns = match &self.dns {
                Some(dns) => Some(dns.clone()),
                None if !network.dns_servers.is_empty() => {
                    let servers: Vec<String> = network
                        .dns_servers
                        .iter()
                        .map(|s| {
                            if s.port() == 0 {
                                s.ip().to_string()
                            } else {
                                s.to_string()
                            }
                        })
                        .collect();
                    Some(Arc::new(RemoteDns::new(&servers).map_err(|e| {
                        io::Error::other(format!("parse ZeroTier controller DNS servers: {e}"))
                    })?))
                }
                None => None,
            };
        }
        let link = current.handle.link.clone();
        let check: Check = Arc::new(move |address| {
            let view = link.lock().unwrap();
            match &view.link {
                Some(link) => link.validate(address).map(|_| ()).map_err(io::Error::other),
                None => Err(io::Error::other("ZeroTier stack is not ready")),
            }
        });
        Ok((attached.session.clone(), attached.dns.clone(), check))
    }

    fn effective_mtu(&self, network: u32) -> u32 {
        let mtu = if network == 0 {
            netconf::DEFAULT_MTU
        } else {
            network.clamp(netconf::MIN_MTU, netconf::MAX_MTU)
        };
        if self.mtu != 0 && self.mtu < mtu {
            self.mtu
        } else {
            mtu
        }
    }

    fn load_identity(&self) -> io::Result<Identity> {
        if let Some(identity) = &self.identity {
            return Ok(identity.clone());
        }
        let secret_path = self.state_dir.join("identity.secret");
        let public_path = self.state_dir.join("identity.public");
        if let Ok(data) = std::fs::read_to_string(&secret_path)
            && !data.is_empty()
        {
            let identity = Identity::parse(&data).map_err(io::Error::other)?;
            identity.validate().map_err(io::Error::other)?;
            if let Ok(public) = std::fs::read_to_string(&public_path)
                && !public.is_empty()
                && public != identity.public_string()
            {
                let _ = node::write_private(&public_path, identity.public_string().as_bytes());
            }
            return Ok(identity);
        }
        let identity = tokio::task::block_in_place(Identity::generate);
        if let Some(secret) = identity.secret_string() {
            let _ = node::write_private(&secret_path, secret.as_bytes());
        }
        let _ = node::write_private(&public_path, identity.public_string().as_bytes());
        Ok(identity)
    }

    async fn start(
        &self,
        config: &Arc<Config>,
        resolver: Option<&Arc<Resolver>>,
    ) -> io::Result<Runtime> {
        create_private_dir(&self.state_dir)?;
        let identity = self.load_identity()?;
        let mut planet = self.planet.clone();
        if let Ok(data) = std::fs::read(self.state_dir.join("planet"))
            && let Ok(cached) = world::parse_planet(&data)
            && planet.replaced_by(&cached)
        {
            planet = cached;
        }
        let (transport, datagrams) = Transport::open(transport::Options {
            name: self.name.clone(),
            dialer_proxy: self.dialer_proxy.clone(),
            dialing: self.dialing.clone(),
            primary_port: self.primary_port,
            secondary_port: self.secondary_port,
            fallback: self.fallback,
            relay: self.relay.clone(),
            config: Arc::downgrade(config),
            resolver: resolver.map(Arc::downgrade),
        });
        let handle = node::start(
            Settings {
                identity,
                planet,
                orbits: self.orbits.clone(),
                network: self.network,
                physical_mtu: self.physical_mtu,
                low_bandwidth: self.low_bandwidth,
                encrypted_hello: self.encrypted_hello,
                trace: self.trace,
                state: self.state_dir.clone(),
            },
            transport,
            datagrams,
            {
                let limit = self.mtu;
                Box::new(move |mtu| {
                    let mtu = if mtu == 0 {
                        netconf::DEFAULT_MTU
                    } else {
                        mtu.clamp(netconf::MIN_MTU, netconf::MAX_MTU)
                    };
                    if limit != 0 && limit < mtu {
                        limit
                    } else {
                        mtu
                    }
                })
            },
        );
        Ok(Runtime {
            handle,
            session: None,
        })
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_ids_follow_the_reference() {
        assert_eq!(
            parse_network("8056c2e21c000001").unwrap(),
            0x8056_c2e2_1c00_0001
        );
        assert!(parse_network("8056C2E21C000001").is_ok());
        assert!(parse_network("ff00160016000000").is_ok());
        assert!(parse_network("ffffffffff000001").is_ok());
        assert!(parse_network("0000000000000001").is_err());
        assert_eq!(
            parse_network("8056c2e21c00000z").unwrap_err().to_string(),
            "invalid ZeroTier network ID: encoding/hex: invalid byte: U+007A 'z'"
        );
    }

    #[test]
    fn relays_split_like_go() {
        assert!(parse_relay("relay.example:443").is_ok());
        assert!(parse_relay("[2001:db8::1]:443").is_ok());
        assert_eq!(
            parse_relay("relay.example").err().unwrap().to_string(),
            "invalid ZeroTier TCP fallback relay: address relay.example: missing port in address"
        );
        for relay in [":443", "relay.example:0", "relay.example:https"] {
            assert_eq!(
                parse_relay(relay).err().unwrap().to_string(),
                "invalid ZeroTier TCP fallback relay: relay host and port must be non-zero"
            );
        }
    }
}
