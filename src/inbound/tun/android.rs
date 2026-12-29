//! Turns the Android users and packages of the configuration into user IDs.

use std::{io, sync::Arc};

use super::{Config, networks};
use crate::{
    config::LogLevel,
    logging,
    packages::{Packages, USER_RANGE},
};

/// The configuration with the user IDs that must not be routed into the TUN.
pub(super) fn with_package_rules(config: &Config) -> io::Result<Config> {
    let extra = &config.extra;
    let no_packages = extra.include_package.is_empty() && extra.exclude_package.is_empty();
    // An app that opened the device itself also selects the apps that use it.
    if extra.file_descriptor > 0 || (extra.include_android_user.is_empty() && no_packages) {
        return Ok(config.clone());
    }
    // Only root may read the list, and some systems have none, so do not ask for it needlessly.
    let packages = if no_packages {
        Arc::default()
    } else {
        Packages::load().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("build android rules: read packages list: {error}"),
            )
        })?
    };
    let mut installed = std::fs::read_dir("/data/user")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|user: &u32| *user < u32::MAX / USER_RANGE)
        .collect::<Vec<_>>();
    if installed.is_empty() {
        installed.push(0);
    }
    apply(config, &packages, installed).map_err(io::Error::other)
}

fn apply(config: &Config, packages: &Packages, installed: Vec<u32>) -> Result<Config, String> {
    let mut result = config.clone();
    let extra = &config.extra;
    let mut users = Vec::with_capacity(extra.include_android_user.len());
    for user in &extra.include_android_user {
        // A number beyond the user ID range would wrap around to IDs of another user.
        let user = u32::try_from(*user)
            .ok()
            .filter(|user| *user < u32::MAX / USER_RANGE)
            .ok_or_else(|| format!("build android rules: invalid Android user {user}"))?;
        users.push(user);
    }
    users.sort_unstable();
    users.dedup();
    if users.is_empty() {
        users = installed;
    } else {
        let ranges = users
            .iter()
            .map(|user| {
                let first = user * USER_RANGE;
                format!("{first}:{}", first + USER_RANGE - 1)
            })
            .collect::<Vec<_>>();
        for (first, last) in networks::uid_exclusions(&[], &ranges, &[], &[])? {
            result.exclude_uid_range.push(format!("{first}:{last}"));
        }
    }
    let of_all_users = |id: u32| {
        users
            .iter()
            .map(move |user| user * USER_RANGE + id % USER_RANGE)
    };
    for name in &extra.include_package {
        match packages.shared_id(name).or_else(|| packages.id(name)) {
            Some(id) => result.include_uid.extend(of_all_users(id)),
            None => log_missing("include", name),
        }
    }
    for name in &extra.exclude_package {
        let shared = packages.shared_id(name);
        let own = packages.id(name);
        for id in [shared, own].into_iter().flatten() {
            result.exclude_uid.extend(of_all_users(id));
        }
        if shared.is_none() && own.is_none() {
            log_missing("exclude", name);
        }
    }
    result.uid_exclusions = networks::uid_exclusions(
        &result.include_uid,
        &result.include_uid_range,
        &result.exclude_uid,
        &result.exclude_uid_range,
    )?;
    Ok(result)
}

fn log_missing(action: &str, name: &str) {
    logging::print(
        LogLevel::Error,
        &format!("[TUN] package to {action} not found: {name}"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_and_users_become_uid_exclusions() {
        let packages = Packages::parse(
            br#"<packages>
                <package name="a" userId="10001" />
                <package name="b" userId="10002" />
                <shared-user name="s" userId="10003" />
            </packages>"#,
        )
        .unwrap();
        let excluded = |options: serde_json::Value| {
            let raw: super::super::RawTun = serde_json::from_value(options).unwrap();
            let config = raw.parse(&Default::default(), true).unwrap();
            apply(&config, &packages, vec![0, 10])
                .unwrap()
                .uid_exclusions
        };
        assert_eq!(
            excluded(serde_json::json!({"enable": true, "exclude-package": ["a", "s", "missing"]})),
            [
                (10_001, 10_001),
                (10_003, 10_003),
                (1_010_001, 1_010_001),
                (1_010_003, 1_010_003)
            ]
        );
        assert_eq!(
            excluded(
                serde_json::json!({"enable": true, "include-android-user": [0], "include-package": ["b"]})
            ),
            [(0, 10_001), (10_003, u32::MAX - 1)]
        );
        assert_eq!(
            excluded(serde_json::json!({"enable": true, "include-android-user": [10]})),
            [(0, 999_999), (1_100_000, u32::MAX - 1)]
        );
    }
}
