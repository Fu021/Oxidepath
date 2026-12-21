use std::error::Error;

use super::{Match, RuleContext, RuleSources};

pub(super) struct Logical {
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
            .ok_or("missing logical rule parentheses")?;
        let children = parse_children(body, sources)?;
        if matches!(operator, Operator::Not) && children.len() != 1 {
            return Err("NOT requires one condition".into());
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

    pub(super) fn description(&self) -> (&'static str, String) {
        (self.operator.kind(), self.payload.clone())
    }

    pub(super) async fn matches(&self, flow: &mut RuleContext<'_>) -> bool {
        if matches!(self.operator, Operator::Not) {
            return !Box::pin(self.children[0].matches(flow)).await;
        }
        let expected = matches!(self.operator, Operator::And);
        for child in &self.children {
            if Box::pin(child.matches(flow)).await != expected {
                return !expected;
            }
        }
        expected
    }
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
                depth = depth
                    .checked_sub(1)
                    .ok_or("unmatched closing parenthesis")?;
                if depth == 0 {
                    let fields = body[start..index]
                        .split(',')
                        .map(str::trim)
                        .collect::<Vec<_>>();
                    let kind = fields[0].to_ascii_uppercase();
                    if matches!(kind.as_str(), "" | "MATCH" | "SUB-RULE") {
                        return Err(format!("unsupported logical condition {kind:?}").into());
                    }
                    let parameters = &fields[1..];
                    let child = if Operator::from_kind(&kind).is_some() {
                        Match::parse(&kind, &parameters.join(","), &[], sources)?
                    } else {
                        let (&payload, parameters) =
                            parameters.split_first().ok_or("missing rule payload")?;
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
        return Err("unmatched opening parenthesis".into());
    }
    Ok(children)
}
