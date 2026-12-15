use std::{
    collections::VecDeque,
    io,
    ops::RangeInclusive,
    time::{Duration, Instant},
};

use rand::Rng;
use serde::Deserialize;

use super::{choose_value, range, text};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    #[serde(deserialize_with = "text")]
    rekey_after_time: String,
    #[serde(deserialize_with = "text")]
    rekey_timeout: String,
    #[serde(deserialize_with = "text")]
    reject_after_time: String,
    #[serde(deserialize_with = "text")]
    keepalive_timeout: String,
    #[serde(deserialize_with = "text")]
    max_handshake_attempts: String,
}

impl Options {
    pub(super) fn configured(&self) -> bool {
        [
            &self.rekey_after_time,
            &self.rekey_timeout,
            &self.reject_after_time,
            &self.keepalive_timeout,
            &self.max_handshake_attempts,
        ]
        .iter()
        .any(|value| !value.is_empty())
    }

    pub(super) fn compile(&self) -> io::Result<Profile> {
        Ok(Profile {
            rekey_after_time: configured_range(&self.rekey_after_time, 120)?,
            rekey_timeout: configured_range(&self.rekey_timeout, 5)?,
            reject_after_time: configured_range(&self.reject_after_time, 180)?,
            keepalive_timeout: configured_range(&self.keepalive_timeout, 10)?,
            max_handshake_attempts: configured_range(&self.max_handshake_attempts, 18)?,
        })
    }
}

fn configured_range(text: &str, default: u32) -> io::Result<RangeInclusive<u32>> {
    let interval = range(text, default)?;
    Ok(if *interval.end() == 0 {
        default..=default
    } else {
        interval
    })
}

#[derive(Clone)]
pub(super) struct Profile {
    rekey_after_time: RangeInclusive<u32>,
    rekey_timeout: RangeInclusive<u32>,
    reject_after_time: RangeInclusive<u32>,
    keepalive_timeout: RangeInclusive<u32>,
    max_handshake_attempts: RangeInclusive<u32>,
}

pub(in crate::outbound::wireguard) struct Timers {
    profile: Profile,
    last_initiation: Option<Instant>,
    retry: Option<Retry>,
    session: Option<Session>,
    unanswered: Option<Instant>,
    keepalive: Option<Instant>,
    needs_keepalive: bool,
    refresh: bool,
    force: bool,
    persistent: Option<(Duration, Instant)>,
    receive_keys: VecDeque<(u32, Instant)>,
}

struct Retry {
    deadline: Option<Instant>,
    remaining: u64,
}

struct Session {
    since: Instant,
    expiry: Instant,
    initiator: bool,
    refreshed_on_receive: bool,
}

pub(in crate::outbound::wireguard) enum Action {
    Keepalive,
    Handshake,
    Retry,
}

impl Timers {
    pub(super) fn new(profile: Profile, keepalive: u16) -> Self {
        let interval = Duration::from_secs(u64::from(keepalive));
        Self {
            profile,
            last_initiation: None,
            retry: None,
            session: None,
            unanswered: None,
            keepalive: None,
            needs_keepalive: false,
            refresh: false,
            force: false,
            persistent: (keepalive != 0).then(|| (interval, Instant::now() + interval)),
            receive_keys: VecDeque::new(),
        }
    }

    pub(in crate::outbound::wireguard) fn exhausted(&self) -> bool {
        self.retry
            .as_ref()
            .is_some_and(|retry| retry.deadline.is_none())
    }

    pub(in crate::outbound::wireguard) fn allow_new_handshake(&mut self) {
        self.retry = None;
        self.force = true;
    }

    /// amneziawg-go clears the attempt counter whenever data or a key refresh
    /// asks for a handshake, even when the initiation itself is rate-limited,
    /// so a round in progress keeps retrying instead of giving up.
    pub(in crate::outbound::wireguard) fn restart_attempts(&mut self) {
        if let Some(retry) = &mut self.retry
            && retry.deadline.is_some()
        {
            retry.remaining =
                u64::from(choose_value(&self.profile.max_handshake_attempts, true)) + 1;
        }
    }

    pub(in crate::outbound::wireguard) fn session_expired(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| Instant::now() >= session.expiry)
    }

    // Before a handshake, encapsulate() queues its input as application data.
    pub(in crate::outbound::wireguard) fn can_send_keepalive(&self) -> bool {
        self.session.is_some() && !self.session_expired()
    }

    pub(in crate::outbound::wireguard) fn request_refresh(&mut self) {
        self.refresh = true;
    }

    fn may_initiate(&self, now: Instant) -> bool {
        self.last_initiation.is_none_or(|last| {
            now.duration_since(last) >= seconds(*self.profile.rekey_timeout.start())
        })
    }

    pub(in crate::outbound::wireguard) fn sent(&mut self, packet: &[u8], keepalive: bool) {
        let kind = packet[0];
        if kind == super::COOKIE {
            return;
        }
        let now = Instant::now();
        match kind {
            super::INITIATION => {
                let timeout = seconds(choose_value(&self.profile.rekey_timeout, true)) + jitter();
                let round = self.retry.get_or_insert_with(|| Retry {
                    deadline: None,
                    remaining: u64::from(choose_value(&self.profile.max_handshake_attempts, true))
                        + 1,
                });
                round.deadline = Some(now + timeout);
                self.last_initiation = Some(now);
                self.refresh = false;
            }
            super::RESPONSE => self.session_established(false, now, index_at(packet, 4)),
            super::TRANSPORT if !keepalive && packet.len() > super::PACKET_SIZES[3] => {
                let rekey = seconds(choose_value(&self.profile.rekey_after_time, true));
                self.refresh |= self.session.as_ref().is_some_and(|session| {
                    session.initiator && now.duration_since(session.since) > rekey
                });
                if self.unanswered.is_none() {
                    let keepalive = seconds(*self.profile.keepalive_timeout.end());
                    let timeout = seconds(choose_value(&self.profile.rekey_timeout, true));
                    self.unanswered = Some(now + keepalive + timeout + jitter());
                }
            }
            _ => {}
        }
        self.keepalive = None;
        self.reschedule_persistent(now);
    }

    pub(in crate::outbound::wireguard) fn received(&mut self, packet: &[u8], is_data: bool) {
        let now = Instant::now();
        self.unanswered = None;
        self.reschedule_persistent(now);
        if packet[0] == super::RESPONSE {
            self.session_established(true, now, index_at(packet, 8));
        }
        if is_data {
            if self.keepalive.is_some() {
                self.needs_keepalive = true;
            } else {
                self.schedule_keepalive(now);
            }
            if let Some(session) = self.session.as_mut()
                && session.initiator
                && !session.refreshed_on_receive
            {
                let reject = choose_value(&self.profile.reject_after_time, true);
                let threshold = reject
                    .saturating_sub(*self.profile.keepalive_timeout.start())
                    .saturating_sub(*self.profile.rekey_timeout.start());
                if now.duration_since(session.since) > seconds(threshold) {
                    // The receive-side refresh is a one-shot attempt. A recent
                    // handshake suppresses it instead of scheduling it for later.
                    session.refreshed_on_receive = true;
                    self.refresh |= self.may_initiate(now);
                }
            }
        }
    }

    pub(in crate::outbound::wireguard) fn permits_receive(&self, packet: &[u8]) -> bool {
        if packet[0] != super::TRANSPORT {
            return true;
        }
        let index = index_at(packet, 4);
        self.receive_keys
            .iter()
            .rev()
            .find(|(receiver, _)| *receiver == index)
            .is_none_or(|(_, expiry)| Instant::now() < *expiry)
    }

    pub(in crate::outbound::wireguard) fn tick(&mut self) -> Option<Action> {
        let now = Instant::now();
        if std::mem::take(&mut self.force) {
            return Some(Action::Retry);
        }
        if self.refresh
            && self
                .retry
                .as_ref()
                .is_some_and(|retry| retry.deadline.is_some())
        {
            self.refresh = false;
            self.restart_attempts();
        }
        if let Some(retry) = &mut self.retry
            && retry.deadline.is_some_and(|deadline| now >= deadline)
        {
            retry.deadline = None;
            if retry.remaining == 0 {
                self.keepalive = None;
            } else {
                retry.remaining -= 1;
                return Some(Action::Retry);
            }
        }
        if self.retry.is_none()
            && (self.refresh || self.unanswered.is_some_and(|deadline| now >= deadline))
            && self.may_initiate(now)
        {
            self.unanswered = None;
            return Some(Action::Handshake);
        }
        if self.keepalive.is_some_and(|deadline| now >= deadline) {
            self.keepalive = None;
            if std::mem::take(&mut self.needs_keepalive) {
                self.schedule_keepalive(now);
            }
            return Some(Action::Keepalive);
        }
        if let Some((interval, deadline)) = &mut self.persistent
            && now >= *deadline
        {
            *deadline = now + *interval;
            return Some(Action::Keepalive);
        }
        None
    }

    fn session_established(&mut self, initiator: bool, now: Instant, receiver: u32) {
        // amneziawg-go expires keys at the upper bound of the range, while the
        // receive-side refresh threshold picks a random value from it.
        let expiry = now + seconds(*self.profile.reject_after_time.end());
        self.session = Some(Session {
            since: now,
            expiry,
            initiator,
            refreshed_on_receive: false,
        });
        self.retry = None;
        self.refresh = false;
        if self.receive_keys.len() == 8 {
            self.receive_keys.pop_front();
        }
        self.receive_keys.push_back((receiver, expiry));
    }

    fn schedule_keepalive(&mut self, now: Instant) {
        let interval = seconds(choose_value(&self.profile.keepalive_timeout, true));
        self.keepalive = Some(now + interval);
    }

    fn reschedule_persistent(&mut self, now: Instant) {
        if let Some((interval, deadline)) = &mut self.persistent {
            *deadline = now + *interval;
        }
    }
}

fn index_at(packet: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(packet[offset..offset + 4].try_into().unwrap())
}

fn seconds(value: u32) -> Duration {
    Duration::from_secs(u64::from(value))
}

fn jitter() -> Duration {
    Duration::from_millis(rand::rng().random_range(0..334))
}

#[cfg(test)]
mod tests {
    use super::{Action, Options, Timers};

    #[test]
    fn suppressed_receive_refresh_is_not_deferred_until_expiry() {
        let options = Options {
            reject_after_time: "1".into(),
            rekey_timeout: "1".into(),
            ..Options::default()
        };
        let mut timers = Timers::new(options.compile().unwrap(), 0);
        let now = std::time::Instant::now();
        timers.last_initiation = Some(now);
        timers.session_established(true, now - std::time::Duration::from_millis(1), 1);
        timers.received(&[super::super::TRANSPORT], true);
        assert!(timers.session.as_ref().unwrap().refreshed_on_receive);
        timers.last_initiation = None;
        assert!(timers.tick().is_none());
        timers.request_refresh();
        assert!(matches!(timers.tick(), Some(Action::Handshake)));
    }

    #[test]
    fn data_during_a_round_restarts_the_attempt_count() {
        let options = Options {
            rekey_timeout: "1".into(),
            max_handshake_attempts: "1".into(),
            ..Options::default()
        };
        let mut timers = Timers::new(options.compile().unwrap(), 0);
        let mut initiation = [0; 148];
        initiation[0] = super::super::INITIATION;
        timers.sent(&initiation, false);
        timers.retry.as_mut().unwrap().remaining = 0;
        timers.restart_attempts();
        assert_eq!(timers.retry.as_ref().unwrap().remaining, 2);
        timers.retry.as_mut().unwrap().deadline = None;
        timers.restart_attempts();
        assert!(timers.exhausted());
    }

    #[test]
    fn keys_expire_at_the_upper_bound_of_a_range() {
        let options = Options {
            reject_after_time: "1-4".into(),
            ..Options::default()
        };
        let mut timers = Timers::new(options.compile().unwrap(), 0);
        let now = std::time::Instant::now();
        for _ in 0..16 {
            timers.session_established(true, now, 1);
            let expiry = timers.session.as_ref().unwrap().expiry;
            assert_eq!(expiry, now + std::time::Duration::from_secs(4));
            assert_eq!(timers.receive_keys.back(), Some(&(1, expiry)));
        }
    }

    #[test]
    fn padded_keepalive_does_not_start_a_data_timeout() {
        let mut timers = Timers::new(Options::default().compile().unwrap(), 1);
        assert!(!timers.can_send_keepalive());
        timers.session_established(true, std::time::Instant::now(), 1);
        assert!(timers.can_send_keepalive());
        let mut frame = [0; 49];
        frame[0] = super::super::TRANSPORT;
        timers.sent(&frame, true);
        assert!(timers.unanswered.is_none());
        timers.sent(&frame, false);
        let deadline = timers.unanswered.unwrap();
        timers.sent(&frame, true);
        assert_eq!(timers.unanswered, Some(deadline));
    }
}
