use std::{io, sync::Arc};

use serde::Deserialize;

use crate::tunnel::statistics::make_id;

use super::{Dialing, HealthHistory, loopback::Detector};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    name: String,
    #[serde(flatten)]
    dialing: Dialing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LocalKind {
    Direct,
    Dns,
    Reject,
}

impl LocalKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Dns => "Dns",
            Self::Reject => "Reject",
        }
    }
}

pub(crate) struct Local {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub dialing: Dialing,
    pub kind: LocalKind,
    pub loopback: Option<Arc<Detector>>,
}

impl Local {
    pub(super) fn new(options: Options, kind: LocalKind) -> io::Result<Self> {
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            dialing: if kind == LocalKind::Reject {
                Dialing::default()
            } else {
                options.dialing
            },
            loopback: if kind == LocalKind::Direct {
                Detector::new()
            } else {
                None
            },
            kind,
        })
    }
}
