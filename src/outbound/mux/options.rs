use std::io;

use serde::Deserialize;
use serde_json::{Map, Value};

use super::brutal::Rates;
use crate::outbound::{group::invalid, hysteria2::bytes_per_second, scalar::Scalar};

pub(super) struct Options {
    pub enabled: bool,
    pub protocol: String,
    pub max_connections: i64,
    pub min_streams: i64,
    pub max_streams: i64,
    pub padding: bool,
    pub statistic: bool,
    pub only_tcp: bool,
    pub brutal: Option<Rates>,
}

impl Options {
    pub(super) fn parse(values: &Map<String, Value>) -> io::Result<Self> {
        let fields = Fields(values);
        Ok(Self {
            enabled: fields.flag("enabled")?,
            protocol: fields.text("protocol")?,
            max_connections: fields.integer("max-connections")?,
            min_streams: fields.integer("min-streams")?,
            max_streams: fields.integer("max-streams")?,
            padding: fields.flag("padding")?,
            statistic: fields.flag("statistic")?,
            only_tcp: fields.flag("only-tcp")?,
            brutal: fields.brutal("brutal-opts")?,
        })
    }
}

#[derive(Default)]
pub(crate) struct ListenerOptions {
    pub padding: bool,
    pub brutal: Option<Rates>,
}

pub(crate) fn listener_options(options: Option<Value>) -> io::Result<ListenerOptions> {
    let Some(options) = options else {
        return Ok(ListenerOptions::default());
    };
    let fields = Fields(
        options
            .as_object()
            .ok_or_else(|| invalid("mux-option must be a mapping"))?,
    );
    Ok(ListenerOptions {
        brutal: fields.brutal("brutal")?,
        padding: fields.flag("padding")?,
    })
}

struct Fields<'a>(&'a Map<String, Value>);

impl Fields<'_> {
    // Both decoders prefer the exact tag before trying a case-insensitive match.
    fn get(&self, key: &str) -> Option<&Value> {
        self.0
            .get(key)
            .or_else(|| {
                self.0
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(key))
                    .map(|(_, value)| value)
            })
            .filter(|value| !value.is_null())
    }

    fn flag(&self, key: &str) -> io::Result<bool> {
        match self.get(key) {
            None => Ok(false),
            Some(Value::Bool(value)) => Ok(*value),
            Some(Value::Number(value)) if value.is_i64() || value.is_u64() => {
                Ok(value.as_i64() != Some(0))
            }
            _ => Err(invalid(format!("{key} must be a boolean or integer"))),
        }
    }

    fn integer(&self, key: &str) -> io::Result<i64> {
        let Some(value) = self.get(key) else {
            return Ok(0);
        };
        Scalar::deserialize(value)
            .map_err(invalid)?
            .integer()
            .ok_or_else(|| invalid(format!("invalid {key}")))
    }

    fn text(&self, key: &str) -> io::Result<String> {
        let Some(value) = self.get(key) else {
            return Ok(String::new());
        };
        Scalar::deserialize(value)
            .map_err(invalid)?
            .text()
            .map_err(invalid)
    }

    fn brutal(&self, key: &str) -> io::Result<Option<Rates>> {
        let Some(value) = self.get(key) else {
            return Ok(None);
        };
        let fields = Fields(
            value
                .as_object()
                .ok_or_else(|| invalid(format!("{key} must be a mapping")))?,
        );
        // The reference validates both rates even when Brutal is disabled.
        let send = bytes_per_second(&fields.text("up")?);
        let receive = bytes_per_second(&fields.text("down")?);
        Ok(fields.flag("enabled")?.then_some(Rates { send, receive }))
    }
}
