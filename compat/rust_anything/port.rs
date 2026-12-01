#![forbid(unsafe_code)]

mod domain;

pub fn check_domain(domain: String) -> Result<Vec<String>, String> {
    domain::validate_domain_pattern(&domain)
        .map(|pattern| pattern.split('.').map(str::to_owned).collect())
        .map_err(|reason| format!("ErrInvalidDomain: {reason}"))
}
