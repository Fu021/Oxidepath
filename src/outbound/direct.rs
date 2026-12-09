use std::io;

use serde::Deserialize;

use crate::tunnel::statistics::make_id;

use super::{Dialing, HealthHistory};

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub(super) struct Options {
    name: String,
    #[serde(flatten)]
    dialing: Dialing,
}

pub(crate) struct Direct {
    pub name: String,
    pub id: String,
    pub health: HealthHistory,
    pub dialing: Dialing,
}

impl Direct {
    pub(super) fn new(options: Options) -> io::Result<Self> {
        if options.name.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct requires a name",
            ));
        }
        Ok(Self {
            name: options.name,
            id: make_id(),
            health: HealthHistory::default(),
            dialing: options.dialing,
        })
    }
}
