//! Strict canonical-JSON parser — the receiving half of `canonical.rs`,
//! mirroring `tameru/model/canonical.py::strict_loads` exactly:
//!
//! * `MAX_INPUT_BYTES` (1 MiB) and `MAX_DEPTH` (100 containers);
//! * `NaN`/`Infinity` tokens and float overflow → `non_finite_number`;
//! * duplicate object keys (checked again after surrogate folding, so an
//!   escaped pair and a literal astral char collide) → `duplicate_key`;
//! * `\uXXXX` escapes are decoded as UTF-16 code units: valid surrogate
//!   pairs fold to the astral code point, lone surrogates →
//!   `lone_surrogate`;
//! * trailing data / bad tokens → `malformed_json`.
//!
//! Error messages name the rule, never the payload.

use serde_json::{Map, Number, Value};
use thiserror::Error;

pub const MAX_INPUT_BYTES: usize = 1_048_576;
pub const MAX_DEPTH: usize = 100;

#[derive(Debug, Error)]
#[error("canonical_json:{rule}")]
pub struct CanonicalError {
    rule: &'static str,
}

impl CanonicalError {
    pub fn rule(&self) -> &'static str {
        self.rule
    }
}

fn err<T>(rule: &'static str) -> Result<T, CanonicalError> {
    Err(CanonicalError { rule })
}

/// Parse `text` under the canonical contract, returning the `Value` that
/// `canonical_dumps` serialises to the canonical byte form.
pub fn strict_loads(text: &str) -> Result<Value, CanonicalError> {
    if text.len() > MAX_INPUT_BYTES {
        return err("input_too_large");
    }
    let mut p = Parser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
    };
    p.ws();
    let v = p.value(1)?;
    p.ws();
    if p.pos != p.bytes.len() {
        return err("malformed_json");
    }
    Ok(v)
}

struct Parser<'a> {
    /// The input as `&str` — kept so literal chars decode ONE char at a
    /// time (O(1) each) instead of re-validating the whole tail per char.
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8) -> Result<(), CanonicalError> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            err("malformed_json")
        }
    }

    /// `depth` is the container depth of the value about to be parsed
    /// (top-level container = 1); scalars ignore it.
    fn value(&mut self, depth: usize) -> Result<Value, CanonicalError> {
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Value::String(self.string()?)),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b'N') => self.constant(), // NaN — Python json.loads accepts the token
            Some(b'I') => self.constant(), // Infinity
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            _ => err("malformed_json"),
        }
    }

    fn lit(&mut self, word: &str, v: Value) -> Result<Value, CanonicalError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(v)
        } else {
            err("malformed_json")
        }
    }

    /// `NaN` / `Infinity` / `-Infinity` parse as constants in Python's
    /// json — always rejected as non-finite here.
    fn constant(&mut self) -> Result<Value, CanonicalError> {
        for word in ["NaN", "Infinity", "-Infinity"] {
            if self.bytes[self.pos..].starts_with(word.as_bytes()) {
                self.pos += word.len();
                return err("non_finite_number");
            }
        }
        err("malformed_json")
    }

    fn object(&mut self, depth: usize) -> Result<Value, CanonicalError> {
        if depth > MAX_DEPTH {
            return err("nesting_too_deep");
        }
        self.pos += 1; // '{'
        let mut map = Map::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return err("malformed_json");
            }
            let key = self.string()?;
            if map.contains_key(&key) {
                return err("duplicate_key");
            }
            self.ws();
            self.expect(b':')?;
            self.ws();
            let v = self.value(depth + 1)?;
            map.insert(key, v);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return err("malformed_json"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, CanonicalError> {
        if depth > MAX_DEPTH {
            return err("nesting_too_deep");
        }
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return err("malformed_json"),
            }
        }
    }

    fn number(&mut self) -> Result<Value, CanonicalError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
            // `-Infinity` is a Python json constant, not a number.
            if self.bytes[self.pos..].starts_with(b"Infinity") {
                self.pos += "Infinity".len();
                return err("non_finite_number");
            }
        }
        // int part: 0 | [1-9][0-9]*
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return err("malformed_json"),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return err("malformed_json");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return err("malformed_json");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        // A digit immediately after the number is malformed JSON.
        if matches!(self.peek(), Some(b'0'..=b'9')) {
            return err("malformed_json");
        }
        let lit =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| CanonicalError {
                rule: "malformed_json",
            })?;
        if !is_float {
            // Python ints are unbounded; we keep i64/u64 and degrade
            // larger magnitudes to f64 (still finite-checked).
            if let Ok(i) = lit.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(u) = lit.parse::<u64>() {
                return Ok(Value::Number(Number::from(u)));
            }
        }
        let f: f64 = lit.parse().map_err(|_| CanonicalError {
            rule: "malformed_json",
        })?;
        if !f.is_finite() {
            return err("non_finite_number");
        }
        Number::from_f64(f)
            .map(Value::Number)
            .ok_or(CanonicalError {
                rule: "non_finite_number",
            })
    }

    /// Decode a JSON string into a Rust `String`, folding `\uXXXX`
    /// surrogate pairs to astral code points and rejecting lone
    /// surrogates — the same fold `model/canonical.py::_clean_string`
    /// performs after `json.loads`.
    fn string(&mut self) -> Result<String, CanonicalError> {
        self.expect(b'"')?;
        // UTF-16 code units, exactly like the Python decoder's view:
        // `\uXXXX` escapes contribute one unit each; literal chars
        // contribute their code point (>0xFFFF stays a single unit).
        let mut units: Vec<u32> = Vec::new();
        loop {
            let b = self.peek().ok_or(CanonicalError {
                rule: "malformed_json",
            })?;
            match b {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' => {
                    self.pos += 1;
                    let e = self.peek().ok_or(CanonicalError {
                        rule: "malformed_json",
                    })?;
                    self.pos += 1;
                    match e {
                        b'"' => units.push(b'"' as u32),
                        b'\\' => units.push(b'\\' as u32),
                        b'/' => units.push(b'/' as u32),
                        b'b' => units.push(0x08),
                        b'f' => units.push(0x0c),
                        b'n' => units.push(b'\n' as u32),
                        b'r' => units.push(b'\r' as u32),
                        b't' => units.push(b'\t' as u32),
                        b'u' => units.push(self.hex4()?),
                        _ => return err("malformed_json"),
                    }
                }
                0x00..=0x1f => return err("malformed_json"),
                _ => {
                    // Literal char: decode exactly ONE UTF-8 char. `pos`
                    // is always on a char boundary (we only advance by
                    // whole chars), so this slice + chars().next() is
                    // O(1) — decoding the whole tail per char made
                    // 1 MiB inputs quadratic.
                    let ch = self.text[self.pos..].chars().next().ok_or(CanonicalError {
                        rule: "malformed_json",
                    })?;
                    units.push(ch as u32);
                    self.pos += ch.len_utf8();
                }
            }
        }
        fold_units(&units)
    }

    fn hex4(&mut self) -> Result<u32, CanonicalError> {
        // All four bytes must be ASCII hex digits BEFORE radix parsing —
        // "\u+041" style inputs must not reach from_str_radix.
        if self.pos + 4 > self.bytes.len()
            || !self.bytes[self.pos..self.pos + 4]
                .iter()
                .all(|b| b.is_ascii_hexdigit())
        {
            return err("malformed_json");
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|_| {
            CanonicalError {
                rule: "malformed_json",
            }
        })?;
        let v = u32::from_str_radix(hex, 16).map_err(|_| CanonicalError {
            rule: "malformed_json",
        })?;
        self.pos += 4;
        Ok(v)
    }
}

/// Fold UTF-16 code units to chars: `D800..DBFF` must be followed by
/// `DC00..DFFF`; anything else in the surrogate range is lone.
fn fold_units(units: &[u32]) -> Result<String, CanonicalError> {
    let mut out = String::with_capacity(units.len());
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        if (0xd800..0xdc00).contains(&u) {
            if i + 1 < units.len() && (0xdc00..=0xdfff).contains(&units[i + 1]) {
                let cp = 0x10000 + ((u - 0xd800) << 10) + (units[i + 1] - 0xdc00);
                out.push(char::from_u32(cp).ok_or(CanonicalError {
                    rule: "malformed_json",
                })?);
                i += 2;
                continue;
            }
            return err("lone_surrogate");
        }
        if (0xdc00..=0xdfff).contains(&u) {
            return err("lone_surrogate");
        }
        out.push(char::from_u32(u).ok_or(CanonicalError {
            rule: "malformed_json",
        })?);
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_parse_is_linear_on_1mib() {
        // ~1 MiB of multibyte literal chars inside one string — the old
        // per-char from_utf8(tail) decode was quadratic and took seconds.
        // Assert SCALING, not an absolute budget: debug test builds are
        // an order of magnitude slower than release, so a fixed-ms
        // threshold is meaningless under `cargo test`.
        fn timed(bytes: usize) -> std::time::Duration {
            let mut s = String::with_capacity(bytes + 2);
            s.push('"');
            while s.len() < bytes {
                s.push('é'); // 2-byte char — exercises the literal-char path
            }
            s.push('"');
            let t0 = std::time::Instant::now();
            let v = strict_loads(&s).expect("valid string parses");
            assert!(matches!(v, Value::String(_)), "{v:?}");
            t0.elapsed()
        }
        let small = timed(256 * 1024);
        let big = timed(MAX_INPUT_BYTES - 2);
        // 4x input: linear ⇒ ~4x, quadratic ⇒ ~16x. Bound at 8x.
        let ratio = big.as_secs_f64() / small.as_secs_f64().max(1e-6);
        assert!(
            ratio < 8.0,
            "strict_loads scaling {ratio:.1}x — must stay linear ({small:?} vs {big:?})"
        );
    }

    #[test]
    fn hex4_rejects_non_hexdigits() {
        // '+'/'-' and non-hex bytes inside \uXXXX are malformed_json,
        // never reach from_str_radix.
        for bad in [r#""\u+041""#, r#""\uzzzz""#, r#""\u12""#, r#""\u004g""#] {
            assert!(strict_loads(bad).is_err(), "{bad} must reject");
        }
        assert!(strict_loads(r#""\u0041""#).is_ok());
        assert!(strict_loads(r#""\u00e9""#).is_ok());
    }
}
