//! override-expr 数字字符串的类型、舍入和输出。整数优先，浮点按 Go 的双精度规则处理。
use std::borrow::Cow;

use super::{Number, Val};

pub(super) fn parse(text: &str) -> Option<Val> {
    let (radix, digits) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (16, rest)
        } else if let Some(rest) = text.strip_prefix("0o") {
            (8, rest)
        } else {
            (10, text)
        };
    if let Ok(value) = i64::from_str_radix(digits, radix) {
        return Some(Val::Int(value));
    }
    let unsigned = text.strip_prefix(['-', '+']).unwrap_or(text);
    let value = if let Some(hex) = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
    {
        let magnitude = hexadecimal(hex)?;
        if text.starts_with('-') {
            -magnitude
        } else {
            magnitude
        }
    } else {
        let decimal = without_separators(text, u8::is_ascii_digit)?;
        let number = decimal.parse::<f64>().ok()?;
        // 溢出和带符号的 NaN 不属于能通过配置检查的输入。
        if (number.is_infinite()
            && !unsigned.eq_ignore_ascii_case("inf")
            && !unsigned.eq_ignore_ascii_case("infinity"))
            || (number.is_nan() && !text.eq_ignore_ascii_case("nan"))
        {
            return None;
        }
        number
    };
    Some(Val::Float(value))
}

fn without_separators(text: &str, digit: fn(&u8) -> bool) -> Option<Cow<'_, str>> {
    if !text.contains('_') {
        return Some(Cow::Borrowed(text));
    }
    let bytes = text.as_bytes();
    for (i, byte) in bytes.iter().enumerate() {
        if *byte == b'_'
            && (i == 0 || !digit(&bytes[i - 1]) || !bytes.get(i + 1).is_some_and(digit))
        {
            return None;
        }
    }
    Some(Cow::Owned(text.replace('_', "")))
}

fn hexadecimal(hex: &str) -> Option<f64> {
    let (coeff, power) = hex.split_once(['p', 'P'])?;
    let power = without_separators(power, u8::is_ascii_digit)?;
    let digits = power.strip_prefix(['+', '-']).unwrap_or(&power);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    // 指数本身可能超出整数范围。远小于最小非零值的数按零返回。
    let magnitude = digits.parse::<i64>().unwrap_or(i64::MAX).min(i64::MAX / 2);
    let mut scale = if power.starts_with('-') {
        -magnitude
    } else {
        magnitude
    };
    let coeff = match coeff.strip_prefix('_') {
        Some(rest) if rest.as_bytes().first().is_some_and(u8::is_ascii_hexdigit) => rest,
        _ => coeff,
    };
    let mut fraction = false;
    let mut seen = false;
    let mut tail = false;
    let mut value = 0u64;
    for ch in without_separators(coeff, u8::is_ascii_hexdigit)?.chars() {
        if ch == '.' && !fraction {
            fraction = true;
            continue;
        }
        let digit = u64::from(ch.to_digit(16)?);
        seen = true;
        if fraction {
            scale -= 4;
        }
        // 前 15 个有效十六进制位至少含 57 个二进制位，余下只需记录是否有非零位。
        if value < 1 << 56 {
            value = (value << 4) | digit;
        } else {
            scale += 4;
            tail |= digit != 0;
        }
    }
    if !seen {
        return None;
    }
    rounded(value, scale, tail)
}

// 将 value × 2^scale 舍入到最邻近的 f64，等距时取偶数。tail 表示被截断部分非零。
fn rounded(value: u64, scale: i64, tail: bool) -> Option<f64> {
    let exponent = scale + 63 - i64::from(value.leading_zeros());
    if value == 0 || exponent < -1075 {
        return Some(0.0);
    }
    if exponent > 1023 {
        return None;
    }
    // 含隐含位的有效数字为 53 位。非正规数的最低位固定为 2^-1074。
    let shift = (exponent - 52).max(-1074) - scale;
    let significant = if shift <= 0 {
        value << -shift
    } else {
        let kept = value >> shift;
        let half = 1u64 << (shift - 1);
        let rest = value & ((half << 1) - 1);
        kept + u64::from(rest > half || (rest == half && (tail || kept & 1 != 0)))
    };
    // 用加法合并有效数字，舍入溢出的进位自然进入指数。
    let bits = (((exponent + 1022).max(0) as u64) << 52) + significant;
    let number = f64::from_bits(bits);
    number.is_finite().then_some(number)
}

pub(super) fn format(value: f64) -> String {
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
    fn integer_first_and_decimal_separators() {
        for (text, integer) in [
            ("071", 71),
            ("0o17", 15),
            ("0XFF", 255),
            ("0x-B", -11),
            ("-0", 0),
        ] {
            assert!(
                matches!(parse(text), Some(Val::Int(i)) if i == integer),
                "{text}"
            );
        }
        for (text, float) in [("1_250", 1250.0), ("-2_1.0", -21.0), ("0x_1.8p0_2", 6.0)] {
            assert!(
                matches!(parse(text), Some(Val::Float(f)) if f == float),
                "{text}"
            );
        }
        for input in [
            "+NaN",
            "-NaN",
            "1.8e+309",
            "12_",
            "_1",
            "1__2",
            "1_.2",
            "1e+_3",
            "0b11",
            "-0x1a",
            "0x1.1",
            "0x1p",
            "0x_.1p1",
            "0x_1_p0",
            "0x.p0",
            "0x1p1024",
            "0x1.fffffffffffff8p1023",
        ] {
            assert!(parse(input).is_none(), "{input}");
        }
    }

    #[test]
    fn rounded_hexadecimal_significands() {
        for (text, bits) in [
            ("0x0p12345678901234567890", 0),
            ("-0x1p-1075", (-0.0f64).to_bits()),
            ("0x1.000000000000000000000001p-1075", 1),
            ("0x1.fffffffffffffp-1023", f64::MIN_POSITIVE.to_bits()),
            ("0x1.00000000000008p0", 1.0f64.to_bits()),
            ("0x1.000000000000080001p0", 1.0f64.to_bits() + 1),
            ("0x1.00000000000018p0", 1.0f64.to_bits() + 2),
            ("0x1.fffffffffffffp1023", f64::MAX.to_bits()),
        ] {
            let Some(Val::Float(actual)) = parse(text) else {
                panic!("{text}")
            };
            assert_eq!(actual.to_bits(), bits, "{text}");
        }
    }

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
            assert_eq!(format(number), expected);
        }
    }

    #[test]
    fn hex_input_and_decimal_output_round_trip_across_exponent_range() {
        for power in 0..=2046_u64 {
            let scale = power.max(1) as i32 - 1023 - 52;
            for fraction in [0, 1, 0x0005_5555_5555_5555, (1 << 52) - 1] {
                let significand = if power == 0 {
                    fraction
                } else {
                    fraction | (1 << 52)
                };
                let hex = format!("0x{significand:x}p{scale}");
                let Some(Val::Float(actual)) = parse(&hex) else {
                    panic!("{hex}")
                };
                assert_eq!(actual.to_bits(), (power << 52) | fraction, "{hex}");
                let text = format(actual);
                assert_eq!(
                    text.parse::<f64>().unwrap().to_bits(),
                    actual.to_bits(),
                    "{text}"
                );
            }
        }
    }
}
