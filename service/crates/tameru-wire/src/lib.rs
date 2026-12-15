//! Tameru Protocol v4 wire codec: byte-transparent NDJSON frames with
//! 16 MiB request / 32 MiB response caps, lone-surrogate-safe scanning,
//! closed-schema validation, and canonical-JSON digests matching
//! `tameru/foundation/canonical_json.py`.

pub mod canonical;
pub mod ndjson;
pub mod strict;
pub mod validate;

pub use canonical::{
    canonical_bytes, canonical_dumps, sha256_bytes, sha256_canonical, sha256_text,
};
pub use ndjson::{
    encode_frame, exceeds_json_depth, member, member_bytes, scan_object, FrameReader, JsonKind,
    Member, WireError, MAX_HEADER_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_V4_FRAME_BYTES,
    MAX_V4_JSON_DEPTH,
};
pub use strict::{
    strict_loads, CanonicalError, MAX_DEPTH as CANONICAL_MAX_DEPTH,
    MAX_INPUT_BYTES as CANONICAL_MAX_INPUT_BYTES,
};
pub use validate::{correlation_id_raw, validate_frame, ValidateError, Validated};
