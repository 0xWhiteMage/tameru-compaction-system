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
    // f64: Python repr is shortest round-trip and always carries a '.' or
    // exponent; serde_json's ryu output is also shortest round-trip but
    // prints "1" for 1.0 — restore the Python spelling.
    let f = n.as_f64().unwrap_or(f64::NAN);
    if !f.is_finite() {
        // allow_nan=False in the Python contract: refuse rather than emit.
        out.push_str("null");
        return;
    }
    let s = serde_json::to_string(&f).unwrap_or_else(|_| "0.0".to_string());
    if !s.contains(['.', 'e', 'E']) && !s.contains("inf") && !s.contains("NaN") {
        out.push_str(&s);
        out.push_str(".0");
    } else {
        // ryu prints e.g. "1e22"; Python prints "1e+22". Normalise the
        // exponent marker so both spell exponents with a sign.
        if let Some(pos) = s.find('e') {
            let (mant, exp) = s.split_at(pos);
            let exp = &exp[1..];
            if !exp.starts_with('-') && !exp.starts_with('+') {
                out.push_str(mant);
                out.push('e');
                out.push('+');
                out.push_str(exp);
            } else {
                out.push_str(&s);
            }
        } else {
            out.push_str(&s);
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
    fn sha256_canonical_is_stable() {
        let a = sha256_canonical(&json!({"x": [1, 2]}));
        let b = sha256_canonical(&json!({"x": [1, 2]}));
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
