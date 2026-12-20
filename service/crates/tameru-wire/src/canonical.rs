//! Canonical JSON identical to `tameru/foundation/canonical_json.py`:
//! `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
//! allow_nan=False)` encoded UTF-8.
//!
//! Python `ensure_ascii` escapes every non-ASCII code point as `\uXXXX`
//! (non-BMP as a surrogate pair), plus `\" \\ \b \f \n \r \t` and `\u00XX`
//! for other C0 controls. Rust `String` ordering is UTF-8 byte order which
//! equals Unicode code-point order, matching Python's `sort_keys`.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Serialize `value` to the canonical string form. Non-finite floats and
/// values serde_json cannot represent (lone surrogates cannot exist in a
/// `Value`) are rejected by construction; callers must not feed raw wire
/// text through here — canonical form is for digests and envelopes only.
pub fn canonical_dumps(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

/// UTF-8 bytes of the canonical form (what `canonical_bytes` returns).
pub fn canonical_bytes(value: &Value) -> Vec<u8> {
    canonical_dumps(value).into_bytes()
}

/// `sha256_canonical`: hex SHA-256 of the canonical byte form.
pub fn sha256_canonical(value: &Value) -> String {
    hex::encode(Sha256::digest(canonical_bytes(value)))
}

/// `sha256_text`: hex SHA-256 of the UTF-8 bytes of `text`.
pub fn sha256_text(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

/// `sha256_bytes`: hex SHA-256 of raw bytes.
pub fn sha256_bytes(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_number(n, out),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // serde_json preserve_order keeps insertion order; sort by key.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[*key], out);
            }
            out.push('}');
        }
    }
}

fn write_number(n: &serde_json::Number, out: &mut String) {
    if let Some(i) = n.as_i64() {
        out.push_str(&i.to_string());
        return;
    }
    if let Some(u) = n.as_u64() {
        out.push_str(&u.to_string());
        return;
    }
    // f64: Python repr/json.dumps spelling — shortest round-trip digits
    // (the same digits Rust's `{:e}` emits), fixed decimal notation with
    // a mandatory '.' unless the decimal exponent leaves [-4, 16), where
    // signed scientific notation with a zero-padded ≥2-digit exponent is
    // used (`1e-05`, `1.5e+16`).
    let f = n.as_f64().unwrap_or(f64::NAN);
    if !f.is_finite() {
        // allow_nan=False in the Python contract: refuse rather than emit.
        out.push_str("null");
        return;
    }
    write_f64_python(f, out);
}

/// Python `repr(float)` spelling for a finite f64.
fn write_f64_python(f: f64, out: &mut String) {
    if f.is_sign_negative() {
        out.push('-');
    }
    let a = f.abs();
    if a == 0.0 {
        out.push_str("0.0");
        return;
    }
    // LowerExp always yields `d[.ddd]e<exp>` with shortest digits.
    let sci = format!("{a:e}");
    let (mant, exp_s) = sci.split_once('e').expect("LowerExp emits 'e'");
    let exp: i32 = exp_s.parse().expect("exponent is an integer");
    let digits: Vec<u8> = mant.bytes().filter(|b| *b != b'.').collect();
    // CPython decimal-point position: value = 0.digits * 10^decpt.
    let decpt = exp + 1;
    if decpt <= -4 || decpt > 16 {
        // Scientific: d[.ddd]e±XX — exponent always signed, ≥2 digits.
        out.push(digits[0] as char);
        if digits.len() > 1 {
            out.push('.');
            for &d in &digits[1..] {
                out.push(d as char);
            }
        }
        out.push('e');
        out.push(if exp < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exp.abs()));
    } else if decpt <= 0 {
        // 0.000ddd — point left of the first digit.
        out.push_str("0.");
        for _ in 0..(-decpt) {
            out.push('0');
        }
        for &d in &digits {
            out.push(d as char);
        }
    } else if decpt as usize >= digits.len() {
        // Integral value — Python still appends ".0".
        for &d in &digits {
            out.push(d as char);
        }
        for _ in 0..(decpt as usize - digits.len()) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        // Point inside the digit run.
        let split = decpt as usize;
        for &d in &digits[..split] {
            out.push(d as char);
        }
        out.push('.');
        for &d in &digits[split..] {
            out.push(d as char);
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if (c as u32) < 0x7f => out.push(c),
            // ensure_ascii: every non-ASCII code point becomes \uXXXX;
            // non-BMP becomes a UTF-16 surrogate pair like Python.
            c if (c as u32) <= 0xffff => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => {
                let cp = c as u32 - 0x1_0000;
                let hi = 0xd800 + (cp >> 10);
                let lo = 0xdc00 + (cp & 0x3ff);
                out.push_str(&format!("\\u{:04x}\\u{:04x}", hi, lo));
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_matches_python_shape() {
        let v = json!({"b": 1, "a": [true, null, "x"], "c": {"z": 1.5, "y": -2}});
        assert_eq!(
            canonical_dumps(&v),
            r#"{"a":[true,null,"x"],"b":1,"c":{"y":-2,"z":1.5}}"#
        );
    }

    #[test]
    fn ensure_ascii_escapes_non_ascii_and_surrogate_pairs() {
        let v = json!({"s": "café 你好 😀"});
        // Python: json.dumps({"s":"café 你好 😀"}, ensure_ascii=True,
        // sort_keys=True, separators=(",",":"))
        assert_eq!(
            canonical_dumps(&v),
            r#"{"s":"caf\u00e9 \u4f60\u597d \ud83d\ude00"}"#
        );
    }

    #[test]
    fn floats_keep_python_spelling() {
        let v = json!({"a": 1.0, "b": 0.5, "c": 1e20});
        let out = canonical_dumps(&v);
        assert!(out.contains("\"a\":1.0"), "{out}");
        assert!(out.contains("\"b\":0.5"), "{out}");
    }

    #[test]
    fn f64_spelling_matches_python_repr() {
        // Expected strings are Python `json.dumps(float)` output verbatim.
        let cases: &[(f64, &str)] = &[
            (0.0, "0.0"),
            (-0.0, "-0.0"),
            (1.0, "1.0"),
            (-1.0, "-1.0"),
            (0.5, "0.5"),
            (0.0001, "0.0001"),
            (1e-5, "1e-05"),
            (1.5e-5, "1.5e-05"),
            (1e-10, "1e-10"),
            (1e15, "1000000000000000.0"),
            (1e16, "1e+16"),
            (1.5e16, "1.5e+16"),
            (1e20, "1e+20"),
            (1e21, "1e+21"),
            (1e100, "1e+100"),
            (1e-100, "1e-100"),
            (f64::MIN_POSITIVE, "2.2250738585072014e-308"),
            (f64::MAX, "1.7976931348623157e+308"),
            (123.456, "123.456"),
            (9.999e15, "9999000000000000.0"),
            (1.0000000000000002, "1.0000000000000002"),
        ];
        for (f, want) in cases {
            let v = serde_json::Number::from_f64(*f).unwrap();
            let got = canonical_dumps(&Value::Number(v));
            assert_eq!(&got, want, "f64 {f:e}");
        }
    }

    #[test]
    fn sha256_canonical_is_stable() {
        let a = sha256_canonical(&json!({"x": [1, 2]}));
        let b = sha256_canonical(&json!({"x": [1, 2]}));
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
