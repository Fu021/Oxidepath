use std::{collections::HashMap, error::Error};

use super::domain_set::DomainSet;
use crate::rules::{
    Condition, Match, RuleSources, geodata::GeoSite, lists::DomainList, provider::RuleProvider,
};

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
    /// `seed` holds the fallback addresses mihomo adds to the blacklist and whitelist sets.
    pub(super) fn parse(
        mode: FilterMode,
        values: Vec<String>,
        seed: DomainSet,
        sources: RuleSources<'_>,
    ) -> Result<Self, Box<dyn Error>> {
        Ok(match mode {
            FilterMode::Rule => Self::Rules(
                values
                    .iter()
                    .enumerate()
                    .map(|(index, value)| {
                        Rule::parse(value, sources).map_err(|error| {
                            format!("dns.fake-ip-filter[{index}] [{value}] error: {error}")
                        })
                    })
                    .collect::<Result<_, _>>()?,
            ),
            FilterMode::Blacklist | FilterMode::Whitelist => {
                let list = DomainList::parse(&values, seed, "dns.fake-ip-filter", sources)?;
                Self::Domains {
                    patterns: list.patterns,
                    rule_sets: list.rule_sets,
                    geosites: list.sites,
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
    /// mihomo `parseFakeIPRules`：按 `ParseRulePayload(规则, true)` 拆分后先查动作，
    /// 再查规则集，最后解析规则并要求为域名类规则或 `MATCH`。
    fn parse(text: &str, sources: RuleSources<'_>) -> Result<Self, String> {
        let fields: Vec<_> = text.split(',').map(str::trim).collect();
        let kind = fields[0].to_ascii_uppercase();
        let (payload, action, parameters) = match (kind.as_str(), &fields[1..]) {
            (_, []) => (String::new(), "", &[][..]),
            ("MATCH", [action, ..]) => (String::new(), *action, &[][..]),
            (kind, [rest @ .., action]) if crate::rules::joins_payload(kind) => {
                (rest.join(","), *action, &[][..])
            }
            (_, [payload]) => ((*payload).to_owned(), "", &[][..]),
            (_, [payload, action, parameters @ ..]) => ((*payload).to_owned(), *action, parameters),
        };
        let action = action.to_ascii_lowercase();
        let synthesize = match action.as_str() {
            "fake-ip" => true,
            "real-ip" => false,
            _ => {
                return Err(format!(
                    "invalid action '{action}', must be 'fake-ip' or 'real-ip'"
                ));
            }
        };
        if kind == "RULE-SET" {
            let provider = sources
                .providers
                .get(&payload)
                .ok_or_else(|| format!("rule-set '{payload}' not found"))?;
            if !provider.supports_domain_matching() {
                return Err(format!(
                    "rule-set behavior is {}, must be domain or classical",
                    provider.behavior_name()
                ));
            }
            provider.warn_fake_ip_rule();
        }
        let matcher = if kind == "MATCH" {
            Matcher::Any
        } else {
            match Match::parse(&kind, &payload, parameters, sources).map_err(|e| e.to_string())? {
                Match::RuleSet { name, .. } => Matcher::RuleSet(name),
                Match::Condition(condition) if is_domain_rule(&kind) => {
                    condition.log_initial(&payload, &action);
                    Matcher::Domain(condition)
                }
                _ => {
                    return Err(format!(
                        "rule type '{kind}' not supported, only domain-based rules allowed"
                    ));
                }
            }
        };
        Ok(Self {
            matcher,
            synthesize,
        })
    }
}

fn is_domain_rule(kind: &str) -> bool {
    matches!(
        kind,
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-REGEX"
            | "DOMAIN-WILDCARD"
            | "GEOSITE"
    )
}
