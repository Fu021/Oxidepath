use ipnet::IpNet;

use super::IpRanges;
use crate::{
    dns::{domain::lower_simple, domain_set::DomainSet},
    rules::{Condition, IpMatcher, Match},
};

/// 短于此数的连续规则逐条保存，不建立集合。
const MIN_GROUP: usize = 8;

/// classical 规则集。连续的同类规则合并为集合，查找次数与占用不随条数线性增长。
///
/// 只合并相邻规则：IP 规则可能触发域名解析，跨越它们移动其他规则会改变是否解析。
#[derive(Default)]
pub struct Classical {
    entries: Vec<Entry>,
    run: Vec<Match>,
}

pub enum Entry {
    Rule(Match),
    Domains(DomainSet),
    Networks {
        ranges: IpRanges,
        source: bool,
        no_resolve: bool,
    },
}

#[derive(PartialEq)]
enum Group {
    Domain,
    Network { source: bool, no_resolve: bool },
}

impl Group {
    fn of(rule: &Match) -> Option<Self> {
        let Match::Condition(condition) = rule else {
            return None;
        };
        match condition {
            Condition::Domain(name) | Condition::DomainSuffix(name) if plain_domain(name) => {
                Some(Self::Domain)
            }
            Condition::Ip {
                matcher: IpMatcher::Cidr(_),
                source,
                no_resolve,
            } => Some(Self::Network {
                source: *source,
                no_resolve: *no_resolve,
            }),
            _ => None,
        }
    }
}

/// 名称作为域名集合条目时含义不变，即不含通配符和空标签。
fn plain_domain(name: &str) -> bool {
    !name.contains(['*', '+'])
        && !name.contains(char::is_whitespace)
        && name.split('.').all(|label| !label.is_empty())
        && lower_simple(name) == name
}

impl Classical {
    pub(super) fn push(&mut self, rule: Match) {
        let group = Group::of(&rule);
        if self
            .run
            .last()
            .is_some_and(|last| group.is_none() || Group::of(last) != group)
        {
            self.close_run();
        }
        if group.is_some() {
            self.run.push(rule);
        } else {
            self.entries.push(Entry::Rule(rule));
        }
    }

    pub(super) fn finish(mut self) -> Self {
        self.close_run();
        self.entries.shrink_to_fit();
        self.run = Vec::new();
        self
    }

    fn close_run(&mut self) {
        let group = self.run.first().and_then(Group::of);
        let entry = match group {
            Some(Group::Domain) if self.run.len() >= MIN_GROUP => {
                let mut domains = DomainSet::default();
                for rule in self.run.drain(..) {
                    match rule {
                        Match::Condition(Condition::Domain(name)) => domains.insert(&name),
                        Match::Condition(Condition::DomainSuffix(name)) => {
                            domains.insert(&format!("+.{name}"))
                        }
                        _ => unreachable!("domain run"),
                    };
                }
                Entry::Domains(domains.finish())
            }
            Some(Group::Network { source, no_resolve }) if self.run.len() >= MIN_GROUP => {
                let networks: Vec<IpNet> = self
                    .run
                    .drain(..)
                    .map(|rule| match rule {
                        Match::Condition(Condition::Ip {
                            matcher: IpMatcher::Cidr(network),
                            ..
                        }) => network,
                        _ => unreachable!("network run"),
                    })
                    .collect();
                Entry::Networks {
                    ranges: IpRanges::from_networks(networks),
                    source,
                    no_resolve,
                }
            }
            _ => {
                self.entries.extend(self.run.drain(..).map(Entry::Rule));
                return;
            }
        };
        self.entries.push(entry);
    }

    pub(in crate::rules) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub(super) fn matches_domain(&self, host: &str) -> bool {
        self.entries.iter().any(|entry| match entry {
            Entry::Rule(rule) => rule.matches_domain(host),
            Entry::Domains(domains) => domains.contains(host),
            Entry::Networks { .. } => false,
        })
    }

    pub(super) fn matches_ip(&self, address: std::net::IpAddr) -> bool {
        self.entries.iter().any(|entry| match entry {
            Entry::Rule(rule) => rule.matches_ip(address),
            Entry::Domains(_) => false,
            Entry::Networks { ranges, source, .. } => !source && ranges.contains(address),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_only_adjacent_rules_of_one_kind() {
        let mut rules = Classical::default();
        let domain = |name: String| Match::Condition(Condition::Domain(name));
        let suffix = |name: String| Match::Condition(Condition::DomainSuffix(name));
        for index in 0..10 {
            rules.push(domain(format!("d{index}.test")));
            rules.push(suffix(format!("s{index}.test")));
        }
        rules.push(suffix("odd*.test".into()));
        for index in 0..10u8 {
            rules.push(Match::Condition(Condition::Ip {
                matcher: IpMatcher::Cidr(format!("10.{index}.0.0/16").parse().unwrap()),
                source: false,
                no_resolve: index >= 9,
            }));
        }
        rules.push(domain("last.test".into()));
        let rules = rules.finish();
        assert!(matches!(
            rules.entries(),
            [
                Entry::Domains(_),
                Entry::Rule(_),
                Entry::Networks {
                    no_resolve: false,
                    ..
                },
                Entry::Rule(_),
                Entry::Rule(_),
            ]
        ));
        for (host, expected) in [
            ("d3.test", true),
            ("a.d3.test", false),
            ("s3.test", true),
            ("a.b.s3.test", true),
            (".s3.test", true),
            ("xs3.test", false),
            ("last.test", true),
            ("", false),
        ] {
            assert_eq!(rules.matches_domain(host), expected, "{host}");
        }
        assert!(rules.matches_ip("10.3.1.1".parse().unwrap()));
        assert!(rules.matches_ip("10.9.1.1".parse().unwrap()));
        assert!(!rules.matches_ip("10.10.1.1".parse().unwrap()));
    }
}
