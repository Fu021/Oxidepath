use std::{borrow::Cow, error::Error};

use super::{Match, RuleContext, RuleSources};

pub(crate) struct Logical {
    operator: Operator,
    children: Vec<Match>,
    payload: String,
}

#[derive(Clone, Copy)]
pub(super) enum Operator {
    And,
    Or,
    Not,
}

impl Operator {
    pub(super) fn from_kind(kind: &str) -> Option<Self> {
        match kind {
            "AND" => Some(Self::And),
            "OR" => Some(Self::Or),
            "NOT" => Some(Self::Not),
            _ => None,
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::And => "AND",
            Self::Or => "OR",
            Self::Not => "NOT",
        }
    }
}

impl Logical {
    pub(super) fn parse(
        operator: Operator,
        payload: &str,
        sources: RuleSources<'_>,
    ) -> Result<Self, Box<dyn Error>> {
        let body = payload
            .strip_prefix('(')
            .and_then(|body| body.strip_suffix(')'))
            .ok_or("payload format error")?;
        check_parentheses(payload)?;
        let children = parse_children(body, sources)?;
        if matches!(operator, Operator::Not) && children.len() != 1 {
            return Err("not rule must contain one rule".into());
        }
        let descriptions = children.iter().map(|child| {
            let (kind, payload) = child.description();
            format!("({kind},{payload})")
        });
        let (prefix, separator) = match operator {
            Operator::And => ("", " && "),
            Operator::Or => ("", " || "),
            Operator::Not => ("!", ""),
        };
        let payload = descriptions.collect::<Vec<_>>().join(separator);
        Ok(Self {
            operator,
            children,
            payload: format!("({prefix}{payload})"),
        })
    }

    pub(super) fn description(&self) -> (&'static str, Cow<'_, str>) {
        (self.operator.kind(), Cow::Borrowed(&self.payload))
    }

    pub(super) async fn matches(
        &self,
        flow: &mut RuleContext<'_>,
        swap: bool,
        allow_resolve: bool,
    ) -> bool {
        if matches!(self.operator, Operator::Not) {
            return !Box::pin(self.children[0].matches_with(flow, swap, allow_resolve)).await;
        }
        let expected = matches!(self.operator, Operator::And);
        for child in &self.children {
            if Box::pin(child.matches_with(flow, swap, allow_resolve)).await != expected {
                return !expected;
            }
        }
        expected
    }

    /// 只看域名或 IP 时的匹配结果，供 DNS 与嗅探选项引用的 classical 规则集使用。
    pub(super) fn evaluate(&self, test: impl Fn(&Match) -> bool) -> bool {
        match self.operator {
            Operator::Not => !test(&self.children[0]),
            Operator::And => self.children.iter().all(test),
            Operator::Or => self.children.iter().any(test),
        }
    }
}

/// mihomo 先检查整段负载的括号是否配对，再解析子规则。
pub(super) fn check_parentheses(payload: &str) -> Result<(), Box<dyn Error>> {
    let mut depth = 0usize;
    for byte in payload.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.checked_sub(1).ok_or("missing '('")?,
            _ => {}
        }
    }
    if depth != 0 {
        return Err("format error is missing )".into());
    }
    Ok(())
}

pub(super) fn parse_children(
    body: &str,
    sources: RuleSources<'_>,
) -> Result<Vec<Match>, Box<dyn Error>> {
    let mut children = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (index, byte) in body.bytes().enumerate() {
        match byte {
            b'(' => {
                if depth == 0 {
                    start = index + 1;
                }
                depth += 1;
            }
            b')' => {
                depth = depth.checked_sub(1).ok_or("missing '('")?;
                if depth == 0 {
                    let sub = &body[start..index];
                    let fields = sub.split(',').map(str::trim).collect::<Vec<_>>();
                    let kind = fields[0].to_ascii_uppercase();
                    match kind.as_str() {
                        "MATCH" | "SUB-RULE" => {
                            return Err(
                                format!("unsupported rule type [{kind}] on logic rule").into()
                            );
                        }
                        "" => return Err(format!("[{sub}] format is error").into()),
                        _ => {}
                    }
                    let parameters = &fields[1..];
                    let child = if super::joins_payload(&kind) {
                        let payload = parameters.join(",");
                        let child = Match::parse(&kind, &payload, &[], sources)?;
                        if let Match::Condition(condition) = &child {
                            condition.log_initial(&payload, "");
                        }
                        child
                    } else {
                        let (&payload, parameters) = parameters
                            .split_first()
                            .ok_or_else(|| format!("missing subsequent parameters: {kind}"))?;
                        let child = Match::parse(&kind, payload, parameters, sources)?;
                        if let Match::Condition(condition) = &child {
                            condition.log_initial(payload, "");
                        }
                        child
                    };
                    children.push(child);
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err("format error is missing )".into());
    }
    Ok(children)
}
