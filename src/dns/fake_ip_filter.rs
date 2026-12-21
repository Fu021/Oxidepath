use std::{collections::HashMap, error::Error};

use super::hosts::DomainSet;
use crate::rules::{Condition, RuleSources, geodata::GeoSite, provider::RuleProvider};

#[derive(Default)]
pub(super) enum FilterMode {
    #[default]
    Blacklist,
    Whitelist,
    Rule,
}

crate::config::case_insensitive!(FilterMode "invalid mode" {
    "blacklist" => Blacklist,
    "whitelist" => Whitelist,
    "rule" => Rule,
});

pub(super) enum Filter {
    Domains {
        patterns: DomainSet,
        rule_sets: Vec<String>,
        geosites: Vec<GeoSite>,
        synthesize_matches: bool,
    },
    Rules(Vec<Rule>),
}

pub(super) struct Rule {
    matcher: Matcher,
    synthesize: bool,
}

enum Matcher {
    Any,
    Domain(Condition),
    RuleSet(String),
}

impl Filter {
    pub(super) fn parse(
        mode: FilterMode,
        values: Vec<String>,
        sources: RuleSources<'_>,
    ) -> Result<Self, Box<dyn Error>> {
        Ok(match mode {
            FilterMode::Rule => Self::Rules(
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        Rule::parse(value, sources)
                            .map_err(|error| format!("dns.fake-ip-filter[{index}]: {error}"))
                    })
                    .collect::<Result<_, _>>()?,
            ),
            FilterMode::Blacklist | FilterMode::Whitelist => {
                let mut patterns = DomainSet::default();
                let mut rule_sets = Vec::new();
                let mut geosites = Vec::new();
                for value in values {
                    let mut fields = value.split(':');
                    let prefix = fields.next().unwrap_or_default();
                    match (prefix.to_ascii_lowercase().as_str(), fields.next()) {
                        ("rule-set", Some(names)) => {
                            for name in names.split(',') {
                                rule_sets.push(rule_set(name, sources.providers)?);
                            }
                        }
                        ("geosite", Some(names)) => {
                            for name in names.split(',') {
                                geosites.push(sources.geodata.site(name)?);
                            }
                        }
                        _ if !patterns.insert(&value) => {
                            return Err(format!("invalid domain pattern {value:?}").into());
                        }
                        _ => {}
                    }
                }
                Self::Domains {
                    patterns,
                    rule_sets,
                    geosites,
                    synthesize_matches: matches!(mode, FilterMode::Whitelist),
                }
            }
        })
    }

    pub(super) fn synthesize(&self, host: &str, providers: &HashMap<String, RuleProvider>) -> bool {
        let domain = crate::rules::rule_domain(host);
        let host = domain.as_ref();
        match self {
            Self::Domains {
                patterns,
                rule_sets,
                geosites,
                synthesize_matches,
            } => {
                let matched = patterns.contains(host)
                    || geosites.iter().any(|site| site.matches(host))
                    || rule_sets
                        .iter()
                        .any(|name| providers[name].matches_domain(host));
                matched == *synthesize_matches
            }
            Self::Rules(rules) => rules
                .iter()
                .find(|rule| match &rule.matcher {
                    Matcher::Any => true,
                    Matcher::Domain(condition) => condition.matches_domain(host),
                    Matcher::RuleSet(name) => providers[name].matches_domain(host),
                })
                .is_none_or(|rule| rule.synthesize),
        }
    }
}

impl Rule {
    fn parse(text: &str, sources: RuleSources<'_>) -> Result<Self, Box<dyn Error>> {
        let fields: Vec<_> = text
            .split(',')
            .map(|field| field.trim_matches(' '))
            .collect();
        let kind = fields[0].to_ascii_uppercase();
        let (matcher, action) = match (kind.as_str(), &fields[1..]) {
            ("MATCH", [action, ..]) => (Matcher::Any, *action),
            ("DOMAIN-REGEX", [payload @ .., action]) => (
                Matcher::Domain(Condition::parse_domain(
                    &kind,
                    &payload.join(","),
                    sources.geodata,
                )?),
                *action,
            ),
            ("RULE-SET", [name, action, ..]) => (
                Matcher::RuleSet(rule_set(name, sources.providers)?),
                *action,
            ),
            (_, [payload, action, ..]) => (
                Matcher::Domain(Condition::parse_domain(&kind, payload, sources.geodata)?),
                *action,
            ),
            _ => return Err("missing fake-IP filter rule payload or action".into()),
        };
        Ok(Self {
            matcher,
            synthesize: match action.to_ascii_lowercase().as_str() {
                "fake-ip" => true,
                "real-ip" => false,
                _ => return Err(format!("invalid fake-IP filter action {action:?}").into()),
            },
        })
    }
}

fn rule_set(
    name: &str,
    providers: &HashMap<String, RuleProvider>,
) -> Result<String, Box<dyn Error>> {
    let provider = providers
        .get(name)
        .ok_or_else(|| format!("unknown rule set {name:?}"))?;
    if !provider.supports_domain_matching() {
        return Err(format!("expected a domain or classical rule set: {name:?}").into());
    }
    Ok(name.to_owned())
}
