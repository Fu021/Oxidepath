//! String operators used in configuration templates.
use super::{MAX_BYTES, MAX_ITEMS, Result, expression::Expr, node::Node};

fn string<'a>(input: &'a Node, action: &str) -> Result<&'a str> {
    if input.tag() != "!!str" {
        return Err(format!(
            "cannot {action} with {}, can only {action} strings. Hint: Most often you'll want to use '|=' over '=' for this operation",
            input.tag()
        ));
    }
    Ok(input.text().unwrap_or_default())
}

fn details(value: Option<regex::Match<'_>>) -> Vec<(Node, Node)> {
    vec![
        (
            Node::string("string"),
            value.map_or_else(Node::null, |m| Node::string(m.as_str())),
        ),
        (
            Node::string("offset"),
            value.map_or_else(|| Node::int(-1), |m| Node::int(m.start())),
        ),
        (
            Node::string("length"),
            Node::int(value.map_or(0, |m| m.len())),
        ),
    ]
}

/// Offsets and lengths in the reference command are UTF-8 byte counts.
pub(super) fn matches(
    operation: &str,
    input: &Node,
    pattern: &Node,
    flags: Option<&Node>,
) -> Result<Vec<Node>> {
    let global = match flags.and_then(|v| v.text()).unwrap_or_default() {
        "" => false,
        "g" => true,
        other => {
            return Err(format!(
                "'{other}' is not a valid option for match. To ignore case, use an expression like match(\"(?i)cat\")"
            ));
        }
    };
    let value = string(input, "match")?;
    let regex = regex::Regex::new(pattern.text().ok_or("expected a regular expression")?)
        .map_err(|e| e.to_string())?;
    if operation == "test" {
        return Ok(vec![Node::bool(regex.is_match(value))]);
    }
    let mut result = Vec::new();
    let mut budget = super::node::Budget::default();
    for groups in regex.captures_iter(value) {
        if result.len().saturating_add(1).saturating_mul(groups.len()) > MAX_ITEMS {
            return Err("too many regular expression captures".into());
        }
        let named = regex.capture_names().enumerate().skip(1);
        if operation == "capture" {
            result.push(Node::map(
                named
                    .map(|(i, key)| {
                        (
                            Node::string(key.unwrap_or_default()),
                            groups
                                .get(i)
                                .map_or_else(Node::null, |m| Node::string(m.as_str())),
                        )
                    })
                    .collect(),
            ));
        } else {
            let mut object = details(groups.get(0));
            let captures = named
                .map(|(i, key)| {
                    let mut item = details(groups.get(i));
                    if let Some(name) = key {
                        item.push((Node::string("name"), Node::string(name)));
                    }
                    Node::map(item)
                })
                .collect();
            object.push((Node::string("captures"), Node::seq(captures)));
            result.push(Node::map(object));
        }
        budget.visit(result.last().unwrap(), 0)?;
        if !global {
            break;
        }
    }
    Ok(result)
}

#[derive(Default)]
struct EnvOptions {
    no_unset: bool,
    no_empty: bool,
    fail_fast: bool,
}

impl EnvOptions {
    fn apply(&mut self, expr: &Expr) -> Result<()> {
        match expr {
            Expr::Binary(op, a, b) if op == "," => {
                self.apply(a)?;
                self.apply(b)?;
            }
            Expr::Call(flag, args) if args.is_empty() => match flag.as_str() {
                "nu" => self.no_unset = true,
                "ne" => self.no_empty = true,
                "ff" => self.fail_fast = true,
                _ => return Err(format!("invalid envsubst option: {flag}")),
            },
            _ => return Err("invalid envsubst options".into()),
        }
        Ok(())
    }
}

pub(super) fn envsubst(input: &Node, args: &[Expr]) -> Result<Node> {
    let mut options = EnvOptions::default();
    for expr in args {
        options.apply(expr)?;
    }
    let mut result = String::new();
    let mut errors = Vec::new();
    let mut rest = string(input, "substitute")?;
    while let Some((prefix, after)) = rest.split_once('$') {
        result.push_str(prefix);
        if let Some(after) = after.strip_prefix('$') {
            result.push('$');
            rest = after;
            continue;
        }
        let braced = after.starts_with('{');
        let body = after.strip_prefix('{').unwrap_or(after);
        let count = body
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if count == 0 {
            result.push('$');
            rest = after;
            continue;
        }
        let (name, tail) = body.split_at(count);
        let suffix = if braced {
            let (suffix, remaining) = tail.split_once('}').ok_or("unterminated variable")?;
            rest = remaining;
            suffix
        } else {
            rest = tail;
            ""
        };
        let val = std::env::var(name).ok();
        let value = val.as_deref().unwrap_or_default();
        let mut unset = val.is_none();
        let mut op = suffix;
        if let Some(other) = suffix.strip_prefix(':') {
            op = other;
            unset |= value.is_empty();
        }
        let expansion = if let Some(default) = op.strip_prefix('-') {
            if unset { default } else { value }
        } else if let Some(other) = op.strip_prefix('+') {
            if unset { "" } else { other }
        } else if op.is_empty() {
            if val.is_none() && options.no_unset {
                errors.push(format!("variable ${{{name}}} not set"));
            } else if val.is_some() && options.no_empty && value.is_empty() {
                errors.push(format!("variable ${{{name}}} set but empty"));
            }
            value
        } else {
            return Err("unsupported environment substitution".into());
        };
        if options.fail_fast && !errors.is_empty() {
            break;
        }
        if errors.len() > MAX_ITEMS || result.len().saturating_add(expansion.len()) > MAX_BYTES {
            return Err("environment expansion is too large".into());
        }
        result.push_str(expansion);
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }
    result.push_str(rest);
    Ok(Node::string(result))
}
