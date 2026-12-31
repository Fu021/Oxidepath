//! `tailscaled.state` in the layout tsnet's file store uses, so identities move both ways.
use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::keys::{NetworkLock, Private};

const STATE_FILE: &str = "tailscaled.state";
const LOG_CONFIG: &str = "tailscaled.log.conf";

/// What the node keeps between runs.
pub(super) struct Persisted {
    pub machine: Private,
    pub node: Option<Private>,
    pub network_lock: NetworkLock,
    pub node_id: String,
    pub profile: String,
    pub created: String,
    pub logged_out: bool,
}

/// Login details recorded with the profile.
#[derive(Clone, Default)]
pub(super) struct Login {
    pub user_id: i64,
    pub login_name: String,
    pub display_name: String,
    pub magic_dns: String,
    pub domain: String,
}

/// Preferences written to the profile.
pub(super) struct Prefs<'a> {
    pub control_url: &'a str,
    pub hostname: &'a str,
    pub advertise_tags: &'a [String],
    pub route_all: bool,
    pub exit_node_ip: &'a str,
    pub exit_node_id: &'a str,
    pub allow_lan: bool,
}

pub(super) fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options.open(&temporary)?;
        file.write_all(data)?;
    }
    fs::rename(&temporary, path)
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)
}

pub(super) struct Store {
    directory: PathBuf,
    entries: BTreeMap<String, Vec<u8>>,
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

impl Store {
    pub(super) fn open(directory: &Path) -> io::Result<Self> {
        create_private_dir(directory)?;
        let mut entries = BTreeMap::new();
        if let Ok(text) = fs::read(directory.join(STATE_FILE))
            && let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&text)
        {
            for (key, value) in map {
                if let Some(decoded) = value
                    .as_str()
                    .and_then(|v| crate::go_base64::STD.decode(v).ok())
                {
                    entries.insert(key, decoded);
                }
            }
        }
        let log = directory.join(LOG_CONFIG);
        if !log.exists() {
            let private = random_hex(32);
            let public = hex::encode(Sha256::digest(hex::decode(&private).unwrap()));
            let text = format!(
                "{{\n\t\"Collection\": \"tailnode.log.tailscale.io\",\n\t\"PrivateID\": \"{private}\",\n\t\"PublicID\": \"{public}\"\n}}\n"
            );
            write_private(&log, text.as_bytes())?;
        }
        Ok(Self {
            directory: directory.to_owned(),
            entries,
        })
    }

    /// The log ID reported as `Hostinfo.BackendLogID`.
    pub(super) fn backend_log_id(&self) -> String {
        fs::read(self.directory.join(LOG_CONFIG))
            .ok()
            .and_then(|text| serde_json::from_slice::<Value>(&text).ok())
            .and_then(|value| value.get("PublicID")?.as_str().map(str::to_owned))
            .unwrap_or_else(|| random_hex(32))
    }

    fn get_text(&self, key: &str) -> Option<String> {
        self.entries
            .get(key)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    fn save(&self) -> io::Result<()> {
        let map: BTreeMap<&String, String> = self
            .entries
            .iter()
            .map(|(key, value)| (key, STANDARD.encode(value)))
            .collect();
        let text = serde_json::to_vec_pretty(&map).map_err(io::Error::other)?;
        write_private(&self.directory.join(STATE_FILE), &text)
    }

    /// Loads the machine key (creating it) and the current profile's login.
    pub(super) fn load(&mut self) -> io::Result<Persisted> {
        let machine = match self
            .get_text("_machinekey")
            .and_then(|t| Private::parse(&t))
        {
            Some(key) => key,
            None => {
                let key = Private::generate();
                self.entries
                    .insert("_machinekey".into(), key.text().into_bytes());
                self.save()?;
                key
            }
        };
        let mut persisted = Persisted {
            machine,
            node: None,
            network_lock: NetworkLock::generate(),
            node_id: String::new(),
            profile: String::new(),
            created: String::new(),
            logged_out: false,
        };
        let Some(current) = self.get_text("_current-profile") else {
            return Ok(persisted);
        };
        persisted.profile = current.trim_start_matches("profile-").to_owned();
        if let Some(prefs) = self
            .entries
            .get(&current)
            .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        {
            let config = &prefs["Config"];
            persisted.node = config["PrivateNodeKey"]
                .as_str()
                .and_then(Private::parse)
                .filter(|key| !key.is_zero());
            if let Some(lock) = config["NetworkLockKey"]
                .as_str()
                .and_then(NetworkLock::parse)
            {
                persisted.network_lock = lock;
            }
            persisted.node_id = config["NodeID"].as_str().unwrap_or_default().to_owned();
            persisted.logged_out = prefs["LoggedOut"].as_bool().unwrap_or(false);
        }
        if let Some(profiles) = self
            .entries
            .get("_profiles")
            .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        {
            persisted.created = profiles[&persisted.profile]["Created"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
        }
        Ok(persisted)
    }

    /// Records a successful login under the current (or a new) profile.
    pub(super) fn save_login(
        &mut self,
        persisted: &mut Persisted,
        prefs: &Prefs<'_>,
        login: &Login,
    ) -> io::Result<()> {
        if persisted.profile.is_empty() {
            persisted.profile = random_hex(2);
        }
        if persisted.created.is_empty() {
            persisted.created =
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        }
        let id = persisted.profile.clone();
        let key = format!("profile-{id}");
        let node = persisted
            .node
            .as_ref()
            .map(Private::text)
            .unwrap_or_else(|| Private([0; 32]).text());
        let document = json!({
            "ControlURL": prefs.control_url,
            "RouteAll": prefs.route_all,
            "ExitNodeID": prefs.exit_node_id,
            "ExitNodeIP": prefs.exit_node_ip,
            "InternalExitNodePrior": "",
            "ExitNodeAllowLANAccess": prefs.allow_lan,
            "CorpDNS": true,
            "RunSSH": false,
            "RunWebClient": false,
            "WantRunning": true,
            "LoggedOut": false,
            "ShieldsUp": false,
            "AdvertiseTags": (!prefs.advertise_tags.is_empty()).then_some(prefs.advertise_tags),
            "Hostname": prefs.hostname,
            "NotepadURLs": false,
            "AdvertiseRoutes": null,
            "AdvertiseServices": null,
            "Sync": null,
            "NoSNAT": false,
            "NoStatefulFiltering": true,
            "NetfilterMode": 2,
            "AutoUpdate": {"Check": true, "Apply": null},
            "AppConnector": {"Advertise": false},
            "PostureChecking": false,
            "NetfilterKind": "",
            "RemoteConfig": false,
            "DriveShares": null,
            "Config": {
                "PrivateNodeKey": node,
                "OldPrivateNodeKey": Private([0; 32]).text(),
                "UserProfile": {"ID": login.user_id, "LoginName": login.login_name, "DisplayName": login.display_name},
                "NetworkLockKey": persisted.network_lock.text(),
                "NodeID": persisted.node_id,
            },
        });
        let profiles = json!({
            id.clone(): {
                "ID": id,
                "Name": login.login_name,
                "NetworkProfile": {"MagicDNSName": login.magic_dns, "DomainName": login.domain, "DisplayName": ""},
                "Key": key,
                "UserProfile": {"ID": login.user_id, "LoginName": login.login_name, "DisplayName": login.display_name},
                "NodeID": persisted.node_id,
                "LocalUserID": "",
                "ControlURL": prefs.control_url,
                "Created": persisted.created,
            }
        });
        let prefs_text = serde_json::to_string_pretty(&document).map_err(io::Error::other)?;
        self.entries
            .insert(key.clone(), tabs(&prefs_text).into_bytes());
        self.entries
            .insert("_current-profile".into(), key.into_bytes());
        self.entries
            .insert("_profiles".into(), profiles.to_string().into_bytes());
        self.save()?;
        let cache = self
            .directory
            .join("profile-data")
            .join(&id)
            .join("netmap-cache");
        create_private_dir(&cache)
    }
}

/// Go's `MarshalIndent(v, "", "\t")` indentation from serde's two spaces.
fn tabs(text: &str) -> String {
    text.lines()
        .map(|line| {
            let trimmed = line.trim_start_matches(' ');
            let depth = (line.len() - trimmed.len()) / 2;
            format!("{}{trimmed}", "\t".repeat(depth))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_survives_reload() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(directory.path()).unwrap();
        let mut persisted = store.load().unwrap();
        persisted.node = Some(Private::generate());
        persisted.node_id = "7".into();
        let prefs = Prefs {
            control_url: "https://control.example",
            hostname: "edge",
            advertise_tags: &[],
            route_all: true,
            exit_node_ip: "",
            exit_node_id: "",
            allow_lan: false,
        };
        store
            .save_login(&mut persisted, &prefs, &Login::default())
            .unwrap();
        let mut reopened = Store::open(directory.path()).unwrap();
        let loaded = reopened.load().unwrap();
        assert_eq!(loaded.machine.0, persisted.machine.0);
        assert_eq!(loaded.node.unwrap().0, persisted.node.unwrap().0);
        assert_eq!(loaded.node_id, "7");
        assert_eq!(loaded.profile, persisted.profile);
        assert!(
            directory
                .path()
                .join("profile-data")
                .join(&loaded.profile)
                .join("netmap-cache")
                .is_dir()
        );
    }
}
