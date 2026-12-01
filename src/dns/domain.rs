pub(crate) fn lower_simple(value: &str) -> String {
    value
        .chars()
        .map(|character| character.to_lowercase().next().unwrap_or(character))
        .collect()
}

pub(crate) fn validate_domain_pattern(pattern: &str) -> Result<String, String> {
    if pattern.is_empty() {
        return Err("domain is empty".into());
    }
    if pattern.ends_with('.') {
        return Err("trailing dot is not allowed".into());
    }
    if pattern.chars().next().is_some_and(char::is_whitespace) {
        return Err("leading whitespace is not allowed".into());
    }
    if pattern.chars().next_back().is_some_and(char::is_whitespace) {
        return Err("trailing whitespace is not allowed".into());
    }

    let lower = lower_simple(pattern);
    let labels: Vec<_> = lower.split('.').collect();
    if let Some(index) = labels.iter().skip(1).position(|label| label.is_empty()) {
        return Err(format!("label {} is empty", index + 2));
    }
    for (index, label) in labels.iter().enumerate() {
        if label.contains('+') {
            if *label != "+" {
                return Err(format!(
                    "\"+\" wildcard must occupy the entire label {}",
                    index + 1
                ));
            }
            if index != 0 {
                return Err("\"+\" wildcard is only allowed in the first label".into());
            }
            if labels.len() == 1 {
                return Err("\"+\" wildcard must be followed by another label".into());
            }
        }
        if label.contains('*') && *label != "*" {
            return Err(format!(
                "\"*\" wildcard must occupy the entire label {}",
                index + 1
            ));
        }
    }
    Ok(lower)
}
