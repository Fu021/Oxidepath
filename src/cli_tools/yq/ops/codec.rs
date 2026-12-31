//! String-only encoders and their scalar decoders.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE},
};

use super::{Node, Result, text};

pub(super) fn encode(operator: &str, node: &Node) -> Result<Node> {
    if node.tag() != "!!str" {
        let tag = node.reported_tag();
        if operator.starts_with("@base64") {
            return Err(format!(
                "cannot encode {tag} as base64, can only operate on strings"
            ));
        }
        return Err(format!(
            "cannot encode {tag} as URI, can only operate on strings. Please first pipe through another encoding operator to convert the value to a string"
        ));
    }
    let value = text(node)?;
    Ok(Node::string(match operator {
        "@base64" => STANDARD.encode(value),
        "@base64url" => URL_SAFE.encode(value),
        "@sh" => shell_word(value),
        "@uri" => super::super::output::uri(value),
        _ => unreachable!(),
    }))
}

pub(super) fn base64_text(node: &Node, url: bool) -> Result<Node> {
    let mut input = text(node)?.trim().to_owned();
    while !input.len().is_multiple_of(4) {
        input.push('=');
    }
    let encoding = if url {
        crate::go_base64::URL
    } else {
        crate::go_base64::STD
    };
    let bytes = encoding
        .decode_go(input)
        .map_err(|(_, at)| format!("illegal base64 data at input byte {at}"))?;
    Ok(Node::string(
        String::from_utf8(bytes).map_err(|e| e.to_string())?,
    ))
}

// Preserve the safe prefix. A single quote ends a quoted span and is
// escaped outside that span. This produces text only.
fn shell_word(value: &str) -> String {
    let mut quoted = false;
    let mut out = String::new();
    for ch in value.chars() {
        if ch == '\'' {
            if quoted {
                out.push('\'');
                quoted = false;
            }
            out.push('\\');
        } else if !quoted && !ch.is_ascii_alphanumeric() && !"%+,-./:=@_".contains(ch) {
            quoted = true;
            out.push('\'');
        }
        out.push(ch);
    }
    if quoted {
        out.push('\'');
    }
    out
}
