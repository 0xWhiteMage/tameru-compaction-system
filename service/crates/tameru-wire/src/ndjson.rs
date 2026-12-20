//! NDJSON frame codec for Protocol v4 plus a byte-preserving top-level
//! scanner. Frames are carried as raw bytes end-to-end: `\ud800`-style
//! lone-surrogate escapes, non-Latin UTF-8 and opaque payloads are never
//! decoded or re-encoded on the pass-through path, so byte transparency is
//! structural rather than incidental.

use bytes::{Bytes, BytesMut};
use thiserror::Error;

/// §2.5 request cap: a single inbound request frame may not exceed 16 MiB.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// §2.5 response cap: a single outbound response frame may not exceed 32 MiB.
pub const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// SSE/HTTP header cap enforced at the gateway (§2.5 boundary check).
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
/// v4 protocol frame cap (`protocol/v4.py::_MAX_FRAME_BYTES`): a single
/// request frame — including its trailing `\n` — may not exceed 2 MiB.
pub const MAX_V4_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// v4 protocol JSON nesting cap (`protocol/v4.py::_MAX_JSON_DEPTH`).
pub const MAX_V4_JSON_DEPTH: usize = 64;

/// Byte-level JSON depth scan mirroring `v4.py::_exceeds_json_depth`:
/// counts `[`/`{` outside strings only, honoring `\` and `"` escapes.
/// Structural characters are ASCII, so a raw byte scan is UTF-8 safe —
/// multibyte sequence bytes can never alias a delimiter. Runs BEFORE any
/// recursive descent so a nesting bomb is refused before allocation.
pub fn exceeds_json_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for &b in bytes {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max_depth {
                    return true;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[derive(Debug, Error)]
pub enum WireError {
    #[error("frame exceeds {limit} byte cap ({size} bytes)")]
    Oversize { limit: usize, size: usize },
    #[error("unterminated frame: connection closed mid-line")]
    Unterminated,
    #[error("malformed JSON: {0}")]
    Malformed(&'static str),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

/// Accumulates bytes and yields complete `\n`-terminated frames. A frame
/// larger than `cap` is rejected as soon as the cap is crossed — the
/// reader keeps consuming until the newline so the stream stays aligned,
/// but the oversized frame is never surfaced.
pub struct FrameReader {
    buf: BytesMut,
    cap: usize,
    oversize_pending: bool,
}

impl FrameReader {
    pub fn new(cap: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            cap,
            oversize_pending: false,
        }
    }

    /// Feed bytes; returns every complete frame now available (in order).
    /// Oversized frames are dropped and reported via the `Err` slot of the
    /// next `Ok` batch is NOT possible — callers must treat `Err` as fatal
    /// for the connection, matching fail-closed wire semantics.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Bytes>, WireError> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
            let line = self.buf.split_to(pos + 1);
            let body = &line[..line.len() - 1];
            let body = if body.last() == Some(&b'\r') {
                &body[..body.len() - 1]
            } else {
                body
            };
            if self.oversize_pending || body.len() > self.cap {
                self.oversize_pending = false;
                return Err(WireError::Oversize {
                    limit: self.cap,
                    size: body.len().max(self.cap + 1),
                });
            }
            if !body.is_empty() {
                frames.push(Bytes::copy_from_slice(body));
            }
        }
        if self.buf.len() > self.cap {
            self.oversize_pending = true;
            // Drop the buffered partial line: the connection is already
            // doomed (Err is fatal), and keeping it would grow memory
            // without bound while waiting for the frame's '\n'.
            let size = self.buf.len();
            self.buf.clear();
            return Err(WireError::Oversize {
                limit: self.cap,
                size,
            });
        }
        Ok(frames)
    }

    /// Flush any trailing unterminated frame at EOF.
    pub fn finish(mut self) -> Result<Vec<Bytes>, WireError> {
        if self.oversize_pending {
            return Err(WireError::Oversize {
                limit: self.cap,
                size: self.cap + 1,
            });
        }
        if !self.buf.is_empty() {
            let mut body = std::mem::take(&mut self.buf);
            if body.last() == Some(&b'\r') {
                body.truncate(body.len() - 1);
            }
            if body.len() > self.cap {
                return Err(WireError::Oversize {
                    limit: self.cap,
                    size: body.len(),
                });
            }
            if body.is_empty() {
                return Ok(Vec::new());
            }
            return Ok(vec![Bytes::from(body.to_vec())]);
        }
        Ok(Vec::new())
    }
}

/// Write one frame: payload bytes + `\n`. Refuses payloads whose frame
/// (payload + newline) would exceed `cap`, and payloads containing raw
/// `\n`/`\r` which would break frame alignment.
pub fn encode_frame(payload: &[u8], cap: usize) -> Result<BytesMut, WireError> {
    if payload.iter().any(|&b| b == b'\n' || b == b'\r') {
        return Err(WireError::Malformed("embedded_newline"));
    }
    if payload.len() + 1 > cap {
        return Err(WireError::Oversize {
            limit: cap,
            size: payload.len() + 1,
        });
    }
    let mut out = BytesMut::with_capacity(payload.len() + 1);
    out.extend_from_slice(payload);
    out.extend_from_slice(b"\n");
    Ok(out)
}

// ---------------------------------------------------------------------------
// Top-level scanner — tolerant of lone-surrogate escapes because string
// contents are only skipped, never decoded. Collects top-level member keys
// and coarse value kinds; enough for closed-schema validation and op
// dispatch without ever materialising a `serde_json::Value`.
// ---------------------------------------------------------------------------

/// Coarse JSON value kind — used for closed-schema type checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

/// One top-level member of a JSON object frame.
#[derive(Debug, Clone)]
pub struct Member<'a> {
    /// Raw key bytes (the decoded text when ASCII; escapes preserved raw
    /// otherwise — schema keys are always ASCII in practice).
    pub key: &'a str,
    pub kind: JsonKind,
    /// Byte span of the raw value inside the frame (for surgical edits).
    pub value_span: (usize, usize),
}

/// Scan a top-level JSON object. Returns members in document order.
/// Rejects malformed JSON (unbalanced delimiters, bad escapes, trailing
/// garbage). String contents — including `\ud800`-class escapes — are
/// skipped without decoding, so lone surrogates never error.
pub fn scan_object(frame: &[u8]) -> Result<Vec<Member<'_>>, WireError> {
    let mut p = Parser { b: frame, i: 0 };
    p.ws();
    if p.peek() != Some(b'{') {
        return Err(WireError::Malformed("expected object"));
    }
    p.i += 1;
    let mut members = Vec::new();
    p.ws();
    if p.peek() == Some(b'}') {
        p.i += 1;
        p.ws();
        if p.i != frame.len() {
            return Err(WireError::Malformed("trailing data"));
        }
        return Ok(members);
    }
    loop {
        p.ws();
        let key = p.string()?;
        p.ws();
        if p.peek() != Some(b':') {
            return Err(WireError::Malformed("expected ':'"));
        }
        p.i += 1;
        p.ws();
        let start = p.i;
        // depth counts enclosing containers: the top-level object itself
        // is depth 1, matching exceeds_json_depth's bracket counting.
        p.skip_value(1)?;
        let kind = p.kind_of(start);
        members.push(Member {
            key,
            kind,
            value_span: (start, p.i),
        });
        p.ws();
        match p.peek() {
            Some(b',') => {
                p.i += 1;
            }
            Some(b'}') => {
                p.i += 1;
                break;
            }
            _ => return Err(WireError::Malformed("expected ',' or '}'")),
        }
    }
    p.ws();
    if p.i != frame.len() {
        return Err(WireError::Malformed("trailing data"));
    }
    Ok(members)
}

/// Extract the raw bytes of one top-level member's value.
pub fn member_bytes<'a>(frame: &'a [u8], member: &Member<'_>) -> &'a [u8] {
    &frame[member.value_span.0..member.value_span.1]
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }
    /// Scan a JSON string; returns the raw inner bytes as &str when the
    /// contents are plain ASCII/UTF-8 without escapes needing decode.
    /// Escaped keys are returned with escapes intact — schema keys never
    /// contain escapes.
    fn string(&mut self) -> Result<&'a str, WireError> {
        if self.peek() != Some(b'"') {
            return Err(WireError::Malformed("expected string"));
        }
        let start = self.i + 1;
        self.i += 1;
        loop {
            match self.peek() {
                None => return Err(WireError::Malformed("unterminated string")),
                Some(b'"') => {
                    let end = self.i;
                    self.i += 1;
                    let raw = &self.b[start..end];
                    // Keys are ASCII in every schema we validate; if the
                    // raw span is valid UTF-8 return it, else error.
                    return std::str::from_utf8(raw)
                        .map_err(|_| WireError::Malformed("non-utf8 key"));
                }
                Some(b'\\') => {
                    self.i += 1;
                    match self.peek() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                            self.i += 1;
                        }
                        Some(b'u') => {
                            self.i += 1;
                            for _ in 0..4 {
                                match self.peek() {
                                    Some(c) if c.is_ascii_hexdigit() => self.i += 1,
                                    _ => return Err(WireError::Malformed("bad \\u escape")),
                                }
                            }
                        }
                        _ => return Err(WireError::Malformed("bad escape")),
                    }
                }
                Some(c) if c < 0x20 => {
                    return Err(WireError::Malformed("raw control in string"));
                }
                Some(_) => self.i += 1,
            }
        }
    }

    /// `depth` = number of containers already enclosing this value.
    /// Recursive descent is depth-capped so a nesting bomb cannot
    /// overflow the stack even when scan_object is reached directly.
    fn skip_value(&mut self, depth: usize) -> Result<(), WireError> {
        self.ws();
        if matches!(self.peek(), Some(b'{' | b'[')) && depth + 1 > MAX_V4_JSON_DEPTH {
            return Err(WireError::Malformed("nesting_too_deep"));
        }
        match self.peek() {
            Some(b'"') => {
                self.string()?;
                Ok(())
            }
            Some(b'{') => {
                self.i += 1;
                self.ws();
                if self.peek() == Some(b'}') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.ws();
                    self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') {
                        return Err(WireError::Malformed("expected ':'"));
                    }
                    self.i += 1;
                    self.skip_value(depth + 1)?;
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(WireError::Malformed("bad object")),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                self.ws();
                if self.peek() == Some(b']') {
                    self.i += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(());
                        }
                        _ => return Err(WireError::Malformed("bad array")),
                    }
                }
            }
            Some(b't') => self.lit(b"true"),
            Some(b'f') => self.lit(b"false"),
            Some(b'n') => self.lit(b"null"),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(WireError::Malformed("bad value")),
        }
    }

    fn lit(&mut self, word: &[u8]) -> Result<(), WireError> {
        if self.b[self.i..].starts_with(word) {
            self.i += word.len();
            Ok(())
        } else {
            Err(WireError::Malformed("bad literal"))
        }
    }

    fn number(&mut self) -> Result<(), WireError> {
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(WireError::Malformed("bad number")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(WireError::Malformed("bad fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(WireError::Malformed("bad exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.i += 1;
            }
        }
        Ok(())
    }

    fn kind_of(&self, start: usize) -> JsonKind {
        match self.b.get(start).copied() {
            Some(b'n') => JsonKind::Null,
            Some(b't') | Some(b'f') => JsonKind::Bool,
            Some(b'"') => JsonKind::String,
            Some(b'[') => JsonKind::Array,
            Some(b'{') => JsonKind::Object,
            _ => JsonKind::Number,
        }
    }
}

/// Look up a top-level member by exact key.
pub fn member<'a, 'b>(members: &'b [Member<'a>], key: &str) -> Option<&'b Member<'a>> {
    members.iter().find(|m| m.key == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_caps() {
        let mut r = FrameReader::new(8);
        let f = r.feed(b"{\"a\":1}\n{\"bb\":").unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(&f[0][..], b"{\"a\":1}");
        let err = r.feed(b"22}\n").unwrap_err();
        assert!(matches!(err, WireError::Oversize { .. }));
    }

    #[test]
    fn scanner_tolerates_lone_surrogates() {
        // \ud800 lone surrogate inside a string must not error.
        let frame = br#"{"op":"compress","text":"bad \ud800 surrogate","n":1}"#;
        let members = scan_object(frame).unwrap();
        let keys: Vec<&str> = members.iter().map(|m| m.key).collect();
        assert_eq!(keys, ["op", "text", "n"]);
        assert_eq!(members[2].kind, JsonKind::Number);
    }

    #[test]
    fn scanner_rejects_malformed() {
        assert!(scan_object(b"{\"a\":").is_err());
        assert!(scan_object(b"{\"a\":1} trailing").is_err());
        assert!(scan_object(b"[1,2]").is_err());
        assert!(scan_object(b"{\"a\":01}").is_err());
    }

    #[test]
    fn encode_frame_cap() {
        assert!(encode_frame(b"123456789", 8).is_err());
        assert_eq!(
            encode_frame(b"123", 8).unwrap(),
            BytesMut::from(&b"123\n"[..])
        );
    }

    #[test]
    fn encode_frame_rejects_embedded_newlines_and_exact_cap() {
        // Raw \n/\r inside a payload would break frame alignment.
        for bad in [b"a\nb".as_slice(), b"a\rb".as_slice(), b"\n".as_slice()] {
            assert!(matches!(
                encode_frame(bad, 16),
                Err(WireError::Malformed("embedded_newline"))
            ));
        }
        // The '\n' counts against the cap: payload.len() + 1 == cap is
        // legal, one more byte is Oversize.
        assert_eq!(encode_frame(&[b'x'; 7], 8).unwrap().len(), 8);
        assert!(matches!(
            encode_frame(&[b'x'; 8], 8),
            Err(WireError::Oversize { .. })
        ));
    }

    #[test]
    fn scanner_depth_cap_blocks_nesting_bomb() {
        // skip_value is depth-capped even when scan_object runs without
        // a prior exceeds_json_depth pre-check.
        let mut frame = b"{\"pad\":".to_vec();
        frame.extend(std::iter::repeat_n(b'[', 200));
        frame.extend(std::iter::repeat_n(b']', 200));
        frame.push(b'}');
        assert!(matches!(
            scan_object(&frame),
            Err(WireError::Malformed("nesting_too_deep"))
        ));
    }

    #[test]
    fn frame_reader_oversize_buffer_bounded_and_finish_reports() {
        // An over-cap partial line is dropped from the buffer so memory
        // stays bounded while the connection waits for its '\n'.
        let mut r = FrameReader::new(8);
        assert!(matches!(
            r.feed(&[b'x'; 20]),
            Err(WireError::Oversize { .. })
        ));
        // The pending oversize still resolves when the newline lands.
        assert!(matches!(r.feed(b"\n"), Err(WireError::Oversize { .. })));
        // finish() reports a still-pending oversize instead of Ok.
        let mut r2 = FrameReader::new(8);
        let _ = r2.feed(&[b'y'; 20]);
        assert!(matches!(r2.finish(), Err(WireError::Oversize { .. })));
        // Trailing '\r' is stripped and an empty remainder yields no
        // phantom frame.
        let mut r3 = FrameReader::new(8);
        assert!(r3.feed(b"abc\r").unwrap().is_empty());
        assert_eq!(r3.finish().unwrap(), vec![Bytes::from_static(b"abc")]);
        let mut r4 = FrameReader::new(8);
        assert!(r4.feed(b"\r").unwrap().is_empty());
        assert!(r4.finish().unwrap().is_empty());
    }
}
