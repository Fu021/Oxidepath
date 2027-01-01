//! Go's shortest decimal text for configuration expressions.

use serde_json::Number;

/// The 'g' format uses a signed, two-or-more-digit exponent outside
/// the interval [1e-4, 1e6). Preserve -0 and round decimal ties to even.
pub(crate) fn format_float(value: f64) -> String {
    let Some(number) = Number::from_f64(value) else {
        return if value.is_nan() {
            "NaN"
        } else if value.is_sign_negative() {
            "-Inf"
        } else {
            "+Inf"
        }
        .to_owned();
    };
    // serde_json 的最短表示在等距时选择偶数末位。只调整指数范围及位数。
    let mut text = number.to_string();
    if text.ends_with(".0") {
        text.truncate(text.len() - 2);
    }
    if value == 0.0 || (1e-4..1e6).contains(&value.abs()) {
        return text;
    }
    if let Some((mantissa, power)) = text.split_once('e') {
        return format!("{mantissa}e{:+03}", power.parse::<i32>().unwrap());
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    let unsigned = text.trim_start_matches('-');
    let point = unsigned.find('.').unwrap_or(unsigned.len());
    let digits = unsigned.replace('.', "");
    let first = digits.trim_start_matches('0');
    let power = point as i32 - (digits.len() - first.len()) as i32 - 1;
    let head = first.trim_end_matches('0');
    let (leading, rest) = head.split_at(1);
    let dot = if rest.is_empty() { "" } else { "." };
    format!("{sign}{leading}{dot}{rest}e{power:+03}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float_text_preserves_zero_and_uses_shortest_even_mantissa() {
        for (number, expected) in [
            (-0.0, "-0"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (9e5, "900000"),
            (1e6, "1e+06"),
            (-1234567.8, "-1.2345678e+06"),
            ((1u64 << 47) as f64 + 0.125, "1.4073748835532812e+14"),
            (f64::from_bits(1), "5e-324"),
            (f64::MAX, "1.7976931348623157e+308"),
        ] {
            assert_eq!(format_float(number), expected);
        }
    }
}
