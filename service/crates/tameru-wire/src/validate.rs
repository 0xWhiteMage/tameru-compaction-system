//! Closed-schema request validation mirroring
//! `tameru/protocol/v4.py::validate_v4_request`: every op has a fixed field
//! set, unknown fields are refused (`unknown_field`), unknown ops are
//! `unknown_kind`, and v4 session ops require `"protocol": 4`.
//!
//! Validation is a *gate*, not a transform: callers keep the raw frame
//! bytes for forwarding so pass-through stays byte-identical.

use crate::ndjson::{
    exceeds_json_depth, scan_object, JsonKind, Member, WireError, MAX_V4_FRAME_BYTES,
    MAX_V4_JSON_DEPTH,
};
use std::collections::HashSet;
use thiserror::Error;

pub const PROTOCOL_V4: u64 = 4;

// v3 ALL_FIELDS (schema.py) unioned with the v4 compress extras.
const V1_FIELDS: &[&str] = &[
    "id",
    "op",
    "text",
    "query",
    "mode",
    "budget_ratio",
    "pin_recent",
    "min_savings_ratio",
    "derive_query",
    "citations",
];
const V2_FIELDS: &[&str] = &[
    "protocol",
    "preset",
    "content_hint",
    "pin_patterns",
    "anchor_errors",
    "prose_brief",
    "strategy",
    "redact_secrets",
    "inline_short_gaps",
];
const V3_FIELDS: &[&str] = &["selector_query", "derive_selector_query"];
const V4_COMPRESS_EXTRA: &[&str] = &[
    "pinned_lines",
    "protected_errors",
    "auth_context",
    "delta_id",
    "correlation_id",
];

fn field_set(parts: &[&'static [&'static str]]) -> HashSet<&'static str> {
    let mut s = HashSet::new();
    for p in parts {
        for f in *p {
            s.insert(*f);
        }
    }
    s
}

static COMPRESS_FIELDS: std::sync::LazyLock<HashSet<&'static str>> =
    std::sync::LazyLock::new(|| field_set(&[V1_FIELDS, V2_FIELDS, V3_FIELDS, V4_COMPRESS_EXTRA]));

const CAPABILITIES_FIELDS: &[&str] = &["id", "op", "protocol"];
const PLAN_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "event",
    "host_mode",
    "prompt_tokens",
    "trigger_tokens",
    "items",
    "cache",
    "policy",
    "steps_since_last_act",
    "K",
    "H",
    "steps_to_trigger",
    "retained_budget_chars",
    "growth_tokens_per_step",
    "margin_steps",
    "replace_compaction",
];
const INGEST_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "event_id",
    "delta_id",
    "correlation_id",
    "role",
    "text",
    "kind",
    "op_kind",
    "record_id",
    "pinned",
    "evidence_refs",
    "auth_context",
];
const STEP_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "event_kind",
    "cache_state",
    "lossy_compress",
    "original_input",
    "query",
    "correlation_id",
];
const RESTORE_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "handle",
    "ref_id",
    "start",
    "end",
    "correlation_id",
];
const RECALL_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "query",
    "limit",
    "max_bytes",
    "exclude_refs",
    "correlation_id",
    "auth_context",
];
const SEARCH_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "handle",
    "ref_id",
    "pattern",
    "regex",
    "case_sensitive",
    "start_line",
    "end_line",
    "context_lines",
    "limit",
    "max_bytes",
    "correlation_id",
    "auth_context",
];
const FIT_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "parts",
    "window",
    "cold",
    "policy",
    "notes",
    "correlation_id",
    "auth_context",
];
const FIT_ADMIT_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "result",
    "policy",
    "correlation_id",
    "auth_context",
];
const IMPORT_FIELDS: &[&str] = &["id", "op", "protocol", "bundle", "correlation_id"];
const EXPORT_HANDOFF_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "pending_effects",
    "workspace_refs",
    "correlation_id",
    "auth_context",
];
const IMPORT_HANDOFF_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "bundle",
    "host_capabilities",
    "required_capabilities",
    "effect_receipts",
    "policy",
    "turns_since_last_handoff",
    "correlation_id",
    "auth_context",
];
const MEASURE_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "text",
    "texts",
    "messages",
    "budget_tokens",
    "correlation_id",
    "auth_context",
];
// Mirrors engine `BARE_SESSION_FIELDS` (v4.py): session_state,
// receipts, export_manifest, projection, and v4 stats share the bare
// envelope plus the optional wire auth_context the engine vets itself.
const BARE_SESSION_FIELDS: &[&str] = &["id", "op", "protocol", "correlation_id", "auth_context"];

// Spike service ops layered on v4 (worker lifecycle + store-facing calls).
const HELLO_FIELDS: &[&str] = &["id", "op", "protocol", "engine_src"];
const RESET_FIELDS: &[&str] = &["id", "op", "protocol", "session", "session_config"];
const VERIFY_PREPARE_FIELDS: &[&str] =
    &["id", "op", "protocol", "commit_request", "correlation_id"];
const PING_FIELDS: &[&str] = &["id", "op", "protocol"];
const SHUTDOWN_FIELDS: &[&str] = &["id", "op", "protocol"];
const VERSION_FIELDS: &[&str] = &["id", "op", "protocol"];
const CANARY_FIELDS: &[&str] = &["id", "op", "protocol", "probe"];
// Service-internal op: re-mints the worker session's active AuthContext
// (principal/rights/epoch) without touching the session or its store.
const SET_AUTH_FIELDS: &[&str] = &[
    "id",
    "op",
    "protocol",
    "principal",
    "rights",
    "epoch",
    "branch",
    "tenant",
];

/// A validated request: op name plus borrowed member view of the frame.
#[derive(Debug)]
pub struct Validated<'a> {
    pub op: &'a str,
    pub members: Vec<Member<'a>>,
    /// Frame index of the `op` member's value span (raw `"..."` bytes).
    pub op_value: (usize, usize),
    /// Decoded member keys, parallel to `members` — escapes normalized,
    /// duplicates already refused. `Member::key` stays raw for span work.
    pub keys: Vec<String>,
}

impl<'a> Validated<'a> {
    /// Member whose DECODED key equals `key` (escaped spellings match).
    pub fn member(&self, key: &str) -> Option<&Member<'a>> {
        self.keys
            .iter()
            .position(|k| k == key)
            .map(|i| &self.members[i])
    }
}

/// Error codes mirror the engine's closed `ProtocolError` vocabulary.
#[derive(Debug, Error)]
pub enum ValidateError {
    #[error("unknown_kind")]
    UnknownKind,
    #[error("unknown_field")]
    UnknownField,
    #[error("unsupported_protocol")]
    UnsupportedProtocol,
    #[error("invalid_request")]
    InvalidRequest,
    #[error("wire: {0}")]
    Wire(#[from] WireError),
}

impl ValidateError {
    /// Fixed identifier safe to put on the wire (never echoes input).
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownKind => "unknown_kind",
            Self::UnknownField => "unknown_field",
            Self::UnsupportedProtocol => "unsupported_protocol",
            Self::InvalidRequest => "invalid_request",
            Self::Wire(_) => "raw_json_invalid",
        }
    }
}

fn op_fields(op: &str) -> Option<HashSet<&'static str>> {
    let set = match op {
        "compress" => return Some(COMPRESS_FIELDS.clone()),
        "capabilities" => field_set(&[CAPABILITIES_FIELDS]),
        "plan" => field_set(&[PLAN_FIELDS]),
        "ingest" => field_set(&[INGEST_FIELDS]),
        "step" => field_set(&[STEP_FIELDS]),
        "restore" => field_set(&[RESTORE_FIELDS]),
        "recall" => field_set(&[RECALL_FIELDS]),
        "search" => field_set(&[SEARCH_FIELDS]),
        "fit" => field_set(&[FIT_FIELDS]),
        "fit_admit" => field_set(&[FIT_ADMIT_FIELDS]),
        "import_manifest" => field_set(&[IMPORT_FIELDS]),
        "export_handoff" => field_set(&[EXPORT_HANDOFF_FIELDS]),
        "import_handoff" => field_set(&[IMPORT_HANDOFF_FIELDS]),
        "measure" => field_set(&[MEASURE_FIELDS]),
        "export_manifest" | "session_state" | "receipts" | "projection" | "stats" => {
            field_set(&[BARE_SESSION_FIELDS])
        }
        "hello" => field_set(&[HELLO_FIELDS]),
        "reset" => field_set(&[RESET_FIELDS]),
        "verify_prepare" => field_set(&[VERIFY_PREPARE_FIELDS]),
        "ping" => field_set(&[PING_FIELDS]),
        "shutdown" => field_set(&[SHUTDOWN_FIELDS]),
        "version" => field_set(&[VERSION_FIELDS]),
        "canary" => field_set(&[CANARY_FIELDS]),
        "set_auth" => field_set(&[SET_AUTH_FIELDS]),
        _ => return None,
    };
    Some(set)
}

/// Ops requiring `"protocol": 4` (everything except `version`, which is
/// the pre-negotiation probe and `ping`/`shutdown` lifecycle calls that
/// predate v4).
fn requires_v4(op: &str) -> bool {
    !matches!(op, "version" | "ping" | "shutdown")
}

/// Validate one NDJSON frame (no trailing newline) per the v4 closed
/// schema plus the spike's service ops. Returns the op and member view.
pub fn validate_frame(frame: &[u8]) -> Result<Validated<'_>, ValidateError> {
    // v4 frame caps mirror v4.py: the frame INCLUDING its trailing '\n'
    // must fit MAX_V4_FRAME_BYTES, and nesting stays within
    // MAX_V4_JSON_DEPTH — both checked before any recursive descent.
    if frame.len() + 1 > MAX_V4_FRAME_BYTES {
        return Err(WireError::Oversize {
            limit: MAX_V4_FRAME_BYTES,
            size: frame.len() + 1,
        }
        .into());
    }
    if exceeds_json_depth(frame, MAX_V4_JSON_DEPTH) {
        return Err(ValidateError::InvalidRequest);
    }
    let members = scan_object(frame)?;
    // Decode every member key: escaped spellings ("o\u0070") normalize to
    // the same key the engine's strict_loads would see, and a duplicate
    // DECODED key fails closed — last-wins dedup is not an option here.
    let mut seen = HashSet::with_capacity(members.len());
    let mut decoded_keys: Vec<String> = Vec::with_capacity(members.len());
    for m in &members {
        let raw = format!("\"{}\"", m.key);
        let key: String = serde_json::from_str(&raw).map_err(|_| ValidateError::InvalidRequest)?;
        if !seen.insert(key.clone()) {
            return Err(ValidateError::InvalidRequest);
        }
        decoded_keys.push(key);
    }
    let op_idx = decoded_keys
        .iter()
        .position(|k| k == "op")
        .ok_or(ValidateError::InvalidRequest)?;
    let op_member = &members[op_idx];
    if op_member.kind != JsonKind::String {
        return Err(ValidateError::InvalidRequest);
    }
    let op_value = op_member.value_span;
    // The op value span covers the quoted string; strip quotes and decode
    // (op names are plain ASCII identifiers — escapes would be malformed).
    let raw = &frame[op_value.0 + 1..op_value.1 - 1];
    let op = std::str::from_utf8(raw).map_err(|_| ValidateError::InvalidRequest)?;
    if op.is_empty()
        || op.len() > 64
        || op
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
    {
        return Err(ValidateError::InvalidRequest);
    }
    let allowed = op_fields(op).ok_or(ValidateError::UnknownKind)?;
    for dk in &decoded_keys {
        if !allowed.contains(dk.as_str()) {
            return Err(ValidateError::UnknownField);
        }
    }
    if requires_v4(op) {
        let proto_idx = decoded_keys
            .iter()
            .position(|k| k == "protocol")
            .ok_or(ValidateError::UnsupportedProtocol)?;
        let pm = &members[proto_idx];
        if pm.kind == JsonKind::Number {
            // Protocol must be the integer 4. The raw span is the
            // number literal; anything but "4" is unsupported.
            let lit = std::str::from_utf8(&frame[pm.value_span.0..pm.value_span.1])
                .map_err(|_| ValidateError::InvalidRequest)?;
            if lit != "4" {
                return Err(ValidateError::UnsupportedProtocol);
            }
        } else {
            return Err(ValidateError::UnsupportedProtocol);
        }
    }
    Ok(Validated {
        op,
        members,
        op_value,
        keys: decoded_keys,
    })
}

/// Convenience: does this validated request carry `correlation_id`, and
/// what is its raw (still-escaped) string content? Used by the pool for
/// correlation checks without decoding the payload.
pub fn correlation_id_raw<'a>(v: &Validated<'a>, frame: &'a [u8]) -> Option<&'a [u8]> {
    let m = v.member("correlation_id")?;
    if m.kind != JsonKind::String {
        return None;
    }
    Some(&frame[m.value_span.0 + 1..m.value_span.1 - 1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compress_v4_accepts_full_field_set() {
        let frame = br#"{"id":"r1","op":"compress","protocol":4,"text":"hi","query":"q","pinned_lines":["x"],"protected_errors":["e"],"auth_context":{"a":1},"delta_id":"d","correlation_id":"c","preset":"p","pin_patterns":["re"],"selector_query":"s","derive_selector_query":true,"mode":"adaptive","budget_ratio":0.5,"pin_recent":3,"min_savings_ratio":0.1,"derive_query":true,"citations":false,"content_hint":"code","anchor_errors":true,"prose_brief":false,"strategy":"extract","redact_secrets":true,"inline_short_gaps":false}"#;
        let v = validate_frame(frame).unwrap();
        assert_eq!(v.op, "compress");
    }

    #[test]
    fn unknown_field_refused() {
        let frame = br#"{"op":"compress","protocol":4,"bogus":1}"#;
        assert!(matches!(
            validate_frame(frame),
            Err(ValidateError::UnknownField)
        ));
    }

    #[test]
    fn unknown_op_refused() {
        let frame = br#"{"op":"teleport","protocol":4}"#;
        assert!(matches!(
            validate_frame(frame),
            Err(ValidateError::UnknownKind)
        ));
    }

    #[test]
    fn protocol_gate() {
        let bad = br#"{"op":"compress","protocol":3,"text":"x"}"#;
        assert!(matches!(
            validate_frame(bad),
            Err(ValidateError::UnsupportedProtocol)
        ));
        let missing = br#"{"op":"compress","text":"x"}"#;
        assert!(matches!(
            validate_frame(missing),
            Err(ValidateError::UnsupportedProtocol)
        ));
        // version/ping/shutdown exempt from the v4 gate
        assert!(validate_frame(br#"{"op":"version"}"#).is_ok());
        assert!(validate_frame(br#"{"op":"ping","protocol":4}"#).is_ok());
    }

    #[test]
    fn lone_surrogate_in_text_passes_gate() {
        let frame = br#"{"op":"compress","protocol":4,"text":"a \ud800 b","correlation_id":"c1"}"#;
        let v = validate_frame(frame).unwrap();
        assert_eq!(v.op, "compress");
        assert!(correlation_id_raw(&v, frame).is_some());
    }

    #[test]
    fn spike_ops_field_sets() {
        assert!(validate_frame(br#"{"op":"hello","protocol":4,"engine_src":"/x"}"#).is_ok());
        assert!(validate_frame(br#"{"op":"reset","protocol":4,"session":"s"}"#).is_ok());
        assert!(validate_frame(
            br#"{"op":"verify_prepare","protocol":4,"commit_request":{},"correlation_id":"c"}"#
        )
        .is_ok());
        assert!(validate_frame(br#"{"op":"canary","protocol":4,"probe":"env"}"#).is_ok());
        assert!(matches!(
            validate_frame(br#"{"op":"reset","protocol":4,"session":"s","extra":1}"#),
            Err(ValidateError::UnknownField)
        ));
    }

    #[test]
    fn projection_op_uses_bare_session_fields() {
        // "projection" is a real v4 op sharing the bare session field
        // set — it must validate, not UnknownKind.
        let v =
            validate_frame(br#"{"op":"projection","protocol":4,"correlation_id":"c1"}"#).unwrap();
        assert_eq!(v.op, "projection");
        assert!(matches!(
            validate_frame(br#"{"op":"projection","protocol":4,"bogus":1}"#),
            Err(ValidateError::UnknownField)
        ));
    }

    #[test]
    fn new_v4_ops_enforce_closed_schemas() {
        let valid_frames: &[(&str, &[u8])] = &[
            (
                "recall",
                br#"{"op":"recall","protocol":4,"query":"timeout","limit":5,"max_bytes":4096,"exclude_refs":["r1"]}"#,
            ),
            (
                "search",
                br#"{"op":"search","protocol":4,"handle":"h1","pattern":"err","regex":false,"context_lines":2}"#,
            ),
            (
                "fit",
                br#"{"op":"fit","protocol":4,"parts":[100],"window":2000,"cold":true}"#,
            ),
            (
                "fit_admit",
                br#"{"op":"fit_admit","protocol":4,"result":{"key":"k","text":"x","ref":"r"}}"#,
            ),
            (
                "export_handoff",
                br#"{"op":"export_handoff","protocol":4,"pending_effects":[],"workspace_refs":["a.py"]}"#,
            ),
            (
                "import_handoff",
                br#"{"op":"import_handoff","protocol":4,"bundle":{},"host_capabilities":["git"]}"#,
            ),
            (
                "measure",
                br#"{"op":"measure","protocol":4,"text":"hello","budget_tokens":1000}"#,
            ),
            (
                "stats",
                br#"{"op":"stats","protocol":4,"correlation_id":"c1"}"#,
            ),
        ];
        for (expected_op, frame) in valid_frames {
            let v = validate_frame(frame).unwrap();
            assert_eq!(v.op, *expected_op);
        }
        let bogus_frames: &[&[u8]] = &[
            br#"{"op":"recall","protocol":4,"query":"x","bogus":1}"#,
            br#"{"op":"search","protocol":4,"handle":"h","pattern":"p","bogus":1}"#,
            br#"{"op":"fit","protocol":4,"parts":[],"window":10,"bogus":1}"#,
            br#"{"op":"fit_admit","protocol":4,"result":{},"bogus":1}"#,
            br#"{"op":"export_handoff","protocol":4,"bogus":1}"#,
            br#"{"op":"import_handoff","protocol":4,"bundle":{},"bogus":1}"#,
            br#"{"op":"measure","protocol":4,"text":"hi","bogus":1}"#,
            br#"{"op":"stats","protocol":4,"bogus":1}"#,
        ];
        for frame in bogus_frames {
            assert!(matches!(
                validate_frame(frame),
                Err(ValidateError::UnknownField)
            ));
        }
    }

    #[test]
    fn frame_size_and_depth_caps_enforced() {
        // The frame INCLUDING its '\n' must fit MAX_V4_FRAME_BYTES.
        let oversized = vec![b'0'; MAX_V4_FRAME_BYTES];
        assert!(matches!(
            validate_frame(&oversized),
            Err(ValidateError::Wire(WireError::Oversize { .. }))
        ));
        // One byte under the cap passes the size gate (then fails JSON
        // parsing — the point is it is NOT an Oversize).
        let mut at_cap = vec![b'0'; MAX_V4_FRAME_BYTES - 1];
        at_cap[0] = b'{';
        assert!(!matches!(
            validate_frame(&at_cap),
            Err(ValidateError::Wire(WireError::Oversize { .. }))
        ));
        // Nesting beyond MAX_V4_JSON_DEPTH is refused before descent.
        let mut deep = b"{\"x\":".to_vec();
        deep.extend(std::iter::repeat_n(b'[', MAX_V4_JSON_DEPTH + 8));
        deep.extend(std::iter::repeat_n(b']', MAX_V4_JSON_DEPTH + 8));
        deep.push(b'}');
        assert!(matches!(
            validate_frame(&deep),
            Err(ValidateError::InvalidRequest)
        ));
    }

    #[test]
    fn decoded_member_keys_normalize_and_duplicates_refused() {
        // An escaped op key still resolves to "op".
        let v = validate_frame(br#"{"o\u0070":"compress","protocol":4,"text":"hi"}"#).unwrap();
        assert_eq!(v.op, "compress");
        assert!(v.member("op").is_some());
        // Two spellings of the same decoded key fail closed.
        assert!(matches!(
            validate_frame(br#"{"op":"compress","protocol":4,"tex\u0074":"a","text":"b"}"#),
            Err(ValidateError::InvalidRequest)
        ));
        // Same for the op key itself.
        assert!(matches!(
            validate_frame(br#"{"op":"ping","o\u0070":"compress","protocol":4}"#),
            Err(ValidateError::InvalidRequest)
        ));
    }
}
