//! Tameru service-plane authentication and upstream safety.
//!
//! * `TokenRegistry` — bearer token → `Principal` (tenant, branch,
//!   rights, epoch). Tokens are stored only as SHA-256 digests; raw
//!   tokens exist solely at config parse time.
//! * `AuthContext` minting into the `tameru-store` CAS vocabulary.
//! * `ensure_bind_allowed` — loopback-only default bind.
//! * `upstream` — SSRF validator for configured provider upstreams.

pub mod upstream;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::net::SocketAddr;
use tameru_store::types::{AuthContext, STORAGE_RIGHTS};
use thiserror::Error;

/// Closed ``ingest_authority`` ceiling vocabulary: the operator-granted
/// maximum authority wire ingest content may claim. ``user`` means that
/// caller's ``role="user"`` text is treated as the user's own
/// instructions — grant it only to callers you would trust with the
/// user's voice. ``system``/``developer`` are never grantable.
pub const INGEST_AUTHORITIES: [&str; 3] = ["observation", "assistant", "user"];

/// One authenticated caller identity.
#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub tenant: Option<String>,
    pub branch: String,
    pub rights: BTreeSet<String>,
    pub epoch: i64,
    /// Operator-granted ingest ceiling (`observation` default) — carried
    /// into the worker's session_config and every `set_auth` rebind.
    pub ingest_authority: String,
    /// Operator grant for the provider gateway; storage rights never imply it.
    pub provider_access: bool,
}

/// Declarative principal spec (token file / CLI). `token` is consumed at
/// registry build and never retained.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalSpec {
    pub token: String,
    #[serde(default = "default_name")]
    pub principal: String,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default = "default_branch")]
    pub branch: String,
    /// Storage-rights vocabulary; empty = all rights.
    #[serde(default)]
    pub rights: Vec<String>,
    #[serde(default = "default_epoch")]
    pub epoch: i64,
    /// Ingest authority ceiling; absent = `observation`.
    #[serde(default = "default_ingest_authority")]
    pub ingest_authority: String,
    /// Gateway provider-key spend grant; absent = false — empty `rights`
    /// (= all storage rights) never implies it.
    #[serde(default)]
    pub provider_access: bool,
}

// `token` is a credential: Debug must never print it.
impl std::fmt::Debug for PrincipalSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrincipalSpec")
            .field("token", &"[REDACTED]")
            .field("principal", &self.principal)
            .field("tenant", &self.tenant)
            .field("branch", &self.branch)
            .field("rights", &self.rights)
            .field("epoch", &self.epoch)
            .field("ingest_authority", &self.ingest_authority)
            .field("provider_access", &self.provider_access)
            .finish()
    }
}

fn default_name() -> String {
    "local".to_string()
}
fn default_branch() -> String {
    "main".to_string()
}
fn default_epoch() -> i64 {
    1
}
fn default_ingest_authority() -> String {
    "observation".to_string()
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("missing_credentials")]
    MissingCredentials,
    #[error("bad_credentials")]
    BadCredentials,
    #[error("principal_malformed:{0}")]
    PrincipalMalformed(String),
    #[error("empty_registry")]
    EmptyRegistry,
}

#[derive(Debug, Error)]
pub enum BindError {
    #[error("non_loopback_bind_refused")]
    NonLoopbackRefused,
}

/// Token → principal registry. Keys are `sha256(token)` digests so the
/// raw bearer secrets are not retained in memory.
#[derive(Debug, Default)]
pub struct TokenRegistry {
    entries: HashMap<[u8; 32], Principal>,
}

impl TokenRegistry {
    /// Build from principal specs. Fails closed on malformed specs:
    /// empty token, unknown right, empty principal/branch, non-positive
    /// epoch, or a duplicate token.
    pub fn from_specs(specs: &[PrincipalSpec]) -> Result<Self, AuthError> {
        if specs.is_empty() {
            return Err(AuthError::EmptyRegistry);
        }
        let mut entries = HashMap::new();
        for spec in specs {
            if spec.token.is_empty()
                || spec.token.len() > 512
                || spec
                    .token
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(AuthError::PrincipalMalformed("token".into()));
            }
            if spec.principal.trim().is_empty()
                || spec.principal.len() > 128
                || spec.principal.chars().any(|c| c.is_control())
            {
                return Err(AuthError::PrincipalMalformed("principal".into()));
            }
            if spec.branch.trim().is_empty()
                || spec.branch.len() > 256
                || spec.branch.chars().any(|c| c.is_control())
            {
                return Err(AuthError::PrincipalMalformed("branch".into()));
            }
            if let Some(t) = &spec.tenant {
                if t.trim().is_empty() || t.len() > 128 || t.chars().any(|c| c.is_control()) {
                    return Err(AuthError::PrincipalMalformed("tenant".into()));
                }
            }
            if spec.epoch < 1 {
                return Err(AuthError::PrincipalMalformed("epoch".into()));
            }
            if !INGEST_AUTHORITIES.contains(&spec.ingest_authority.as_str()) {
                return Err(AuthError::PrincipalMalformed("ingest_authority".into()));
            }
            let rights: BTreeSet<String> = if spec.rights.is_empty() {
                STORAGE_RIGHTS.iter().map(|s| s.to_string()).collect()
            } else {
                let mut r = BTreeSet::new();
                for right in &spec.rights {
                    if !STORAGE_RIGHTS.contains(&right.as_str()) {
                        return Err(AuthError::PrincipalMalformed(format!("right:{right}")));
                    }
                    r.insert(right.clone());
                }
                r
            };
            let digest: [u8; 32] = Sha256::digest(spec.token.as_bytes()).into();
            let principal = Principal {
                name: spec.principal.clone(),
                tenant: spec.tenant.clone(),
                branch: spec.branch.clone(),
                rights,
                epoch: spec.epoch,
                ingest_authority: spec.ingest_authority.clone(),
                provider_access: spec.provider_access,
            };
            if entries.insert(digest, principal).is_some() {
                return Err(AuthError::PrincipalMalformed("duplicate_token".into()));
            }
        }
        Ok(Self { entries })
    }

    /// Convenience: a single token → one all-rights principal.
    pub fn single_token(token: &str) -> Result<Self, AuthError> {
        Self::from_specs(&[PrincipalSpec {
            token: token.to_string(),
            principal: default_name(),
            tenant: None,
            branch: default_branch(),
            rights: Vec::new(),
            epoch: default_epoch(),
            ingest_authority: default_ingest_authority(),
            // One operator-configured caller sharing the upstream key.
            provider_access: true,
        }])
    }

    /// Load a `[{token, principal, tenant, branch, rights, epoch}]` JSON
    /// array from disk. Reads are capped at 1 MiB — a token file is a
    /// small config artifact, never a bulk input.
    pub fn from_file(path: &std::path::Path) -> Result<Self, AuthError> {
        let file = std::fs::File::open(path)
            .map_err(|_| AuthError::PrincipalMalformed("token_file".into()))?;
        let mut text = String::new();
        file.take(1_048_577)
            .read_to_string(&mut text)
            .map_err(|_| AuthError::PrincipalMalformed("token_file".into()))?;
        if text.len() > 1_048_576 {
            return Err(AuthError::PrincipalMalformed("token_file".into()));
        }
        let specs: Vec<PrincipalSpec> = serde_json::from_str(&text)
            .map_err(|_| AuthError::PrincipalMalformed("token_file".into()))?;
        Self::from_specs(&specs)
    }

    /// `Authorization: Bearer <token>` → principal. Constant-shape
    /// failures: missing header, non-Bearer scheme, unknown token all
    /// surface as the same two codes (no oracle on which failed).
    pub fn authenticate(&self, authorization: Option<&str>) -> Result<Principal, AuthError> {
        let header = authorization.ok_or(AuthError::MissingCredentials)?;
        // Case-insensitive scheme, exactly one space separator — split on
        // the first space so "Bearer  tok" (double space) fails on the
        // whitespace check below rather than being silently trimmed.
        let (scheme, token) = header.split_once(' ').ok_or(AuthError::BadCredentials)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(AuthError::BadCredentials);
        }
        if token.is_empty() || token.len() > 512 || token.contains(char::is_whitespace) {
            return Err(AuthError::BadCredentials);
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        self.entries
            .get(&digest)
            .cloned()
            .ok_or(AuthError::BadCredentials)
    }

    /// Mint the CAS-layer `AuthContext` for store operations under this
    /// principal.
    pub fn auth_context(&self, p: &Principal) -> AuthContext {
        AuthContext {
            principal: p.name.clone(),
            rights: p.rights.clone(),
            branch: p.branch.clone(),
            epoch: p.epoch,
            tenant: p.tenant.clone(),
        }
    }
}

/// Loopback-only bind guard: non-loopback binds require explicit opt-in.
pub fn ensure_bind_allowed(addr: SocketAddr, allow_non_loopback: bool) -> Result<(), BindError> {
    if addr.ip().is_loopback() || allow_non_loopback {
        Ok(())
    } else {
        Err(BindError::NonLoopbackRefused)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_auth_roundtrip() {
        let reg = TokenRegistry::single_token("tok-1").unwrap();
        let p = reg.authenticate(Some("Bearer tok-1")).unwrap();
        assert_eq!(p.name, "local");
        assert!(p.rights.contains("commit"));
        assert!(reg.authenticate(Some("Bearer wrong")).is_err());
        assert!(reg.authenticate(Some("Basic abc")).is_err());
        assert!(reg.authenticate(None).is_err());
    }

    #[test]
    fn specs_validate_closed_rights() {
        let bad = PrincipalSpec {
            token: "t".into(),
            principal: "p".into(),
            tenant: None,
            branch: "b".into(),
            rights: vec!["root".into()],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        };
        assert!(matches!(
            TokenRegistry::from_specs(&[bad]),
            Err(AuthError::PrincipalMalformed(_))
        ));
    }

    #[test]
    fn bind_guard() {
        let loopback: SocketAddr = "127.0.0.1:8787".parse().unwrap();
        let wild: SocketAddr = "0.0.0.0:8787".parse().unwrap();
        assert!(ensure_bind_allowed(loopback, false).is_ok());
        assert!(ensure_bind_allowed(wild, false).is_err());
        assert!(ensure_bind_allowed(wild, true).is_ok());
    }

    fn spec_with(token: &str) -> PrincipalSpec {
        PrincipalSpec {
            token: token.into(),
            principal: "p".into(),
            tenant: None,
            branch: "b".into(),
            rights: vec!["read".into()],
            epoch: 1,
            ingest_authority: "observation".into(),
            provider_access: false,
        }
    }

    #[test]
    fn ingest_authority_is_closed_and_never_elevated() {
        // The ceiling vocabulary is exactly observation/assistant/user —
        // system and developer can never be granted through a spec.
        for bad in [
            "system",
            "developer",
            "tool",
            "user_pin",
            "observation_untrusted",
            "USER",
            "",
        ] {
            let mut s = spec_with("tok");
            s.ingest_authority = bad.into();
            assert!(matches!(
                TokenRegistry::from_specs(&[s]),
                Err(AuthError::PrincipalMalformed(_))
            ));
        }
        for good in INGEST_AUTHORITIES {
            let mut s = spec_with("tok");
            s.ingest_authority = good.into();
            let reg = TokenRegistry::from_specs(&[s]).expect("spec");
            let p = reg.authenticate(Some("Bearer tok")).unwrap();
            assert_eq!(p.ingest_authority, good);
        }
        // Absent field deserialises to the observation ceiling.
        let specs: Vec<PrincipalSpec> =
            serde_json::from_str(r#"[{"token":"t1","principal":"p","branch":"b","epoch":1}]"#)
                .unwrap();
        assert_eq!(specs[0].ingest_authority, "observation");
        let reg = TokenRegistry::from_specs(&specs).unwrap();
        assert_eq!(
            reg.authenticate(Some("Bearer t1"))
                .unwrap()
                .ingest_authority,
            "observation"
        );
    }

    #[test]
    fn provider_access_is_an_explicit_grant() {
        // Absent field -> false, even though empty rights means ALL
        // storage rights — the gateway grant is a separate vocabulary.
        let specs: Vec<PrincipalSpec> =
            serde_json::from_str(r#"[{"token":"t1","principal":"p","branch":"b","epoch":1}]"#)
                .unwrap();
        let reg = TokenRegistry::from_specs(&specs).unwrap();
        assert!(!reg.authenticate(Some("Bearer t1")).unwrap().provider_access);

        // Listing every storage right explicitly still does not grant it.
        let mut s = spec_with("tok-all");
        s.rights = STORAGE_RIGHTS.iter().map(|r| r.to_string()).collect();
        let reg = TokenRegistry::from_specs(&[s]).unwrap();
        assert!(
            !reg.authenticate(Some("Bearer tok-all"))
                .unwrap()
                .provider_access
        );

        // Explicit true survives the round trip.
        let specs: Vec<PrincipalSpec> = serde_json::from_str(
            r#"[{"token":"t2","principal":"p","branch":"b","epoch":1,"provider_access":true}]"#,
        )
        .unwrap();
        let reg = TokenRegistry::from_specs(&specs).unwrap();
        assert!(reg.authenticate(Some("Bearer t2")).unwrap().provider_access);

        // single_token: one operator-configured caller sharing the
        // upstream key keeps gateway access.
        let reg = TokenRegistry::single_token("tok").unwrap();
        assert!(
            reg.authenticate(Some("Bearer tok"))
                .unwrap()
                .provider_access
        );
    }

    #[test]
    fn specs_reject_whitespace_control_and_bad_tenant() {
        // Tokens/principals/branches/tenants are durable identifiers —
        // whitespace and control bytes must fail closed.
        for bad_tok in ["has space", "tab\there", "ctl\u{7}char", "del\u{7f}"] {
            assert!(matches!(
                TokenRegistry::from_specs(&[spec_with(bad_tok)]),
                Err(AuthError::PrincipalMalformed(_))
            ));
        }
        let mut s = spec_with("ok");
        s.principal = "bad\nname".into();
        assert!(matches!(
            TokenRegistry::from_specs(&[s.clone()]),
            Err(AuthError::PrincipalMalformed(_))
        ));
        s.principal = "ok".into();
        s.branch = "bad\tbranch".into();
        assert!(matches!(
            TokenRegistry::from_specs(&[s.clone()]),
            Err(AuthError::PrincipalMalformed(_))
        ));
        for bad_tenant in ["  ", &"x".repeat(129), "ten\nant"] {
            s.branch = "b".into();
            s.tenant = Some(bad_tenant.to_string());
            assert!(matches!(
                TokenRegistry::from_specs(&[s.clone()]),
                Err(AuthError::PrincipalMalformed(_))
            ));
        }
        // Debug never prints the token.
        let dbg = format!("{:?}", spec_with("sekrit-token-123"));
        assert!(!dbg.contains("sekrit-token-123"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
    }

    #[test]
    fn from_file_caps_size_and_rejects_unknown_fields() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tameru-auth-test-{}-big.json", std::process::id()));
        // > 1 MiB must be refused before parsing.
        std::fs::write(&path, format!("[{}]", " ".repeat(1_100_000))).unwrap();
        assert!(TokenRegistry::from_file(&path).is_err());
        let _ = std::fs::remove_file(&path);

        // A typo'd field ("right" instead of "rights") must fail closed —
        // deny_unknown_fields keeps it from silently granting ALL rights.
        let path2 = dir.join(format!("tameru-auth-test-{}-typo.json", std::process::id()));
        std::fs::write(
            &path2,
            r#"[{"token":"t1","principal":"p","branch":"b","right":["read"],"epoch":1}]"#,
        )
        .unwrap();
        assert!(TokenRegistry::from_file(&path2).is_err());
        let _ = std::fs::remove_file(&path2);

        // Unknown fields on an otherwise valid spec are also refused.
        let path3 = dir.join(format!("tameru-auth-test-{}-ok.json", std::process::id()));
        std::fs::write(
            &path3,
            r#"[{"token":"t1","principal":"p","branch":"b","rights":["read"],"epoch":1}]"#,
        )
        .unwrap();
        assert!(TokenRegistry::from_file(&path3).is_ok());
        let _ = std::fs::remove_file(&path3);
    }

    #[test]
    fn bearer_scheme_is_case_insensitive_but_strict() {
        let reg = TokenRegistry::single_token("tok-1").unwrap();
        for ok in [
            "Bearer tok-1",
            "bearer tok-1",
            "BEARER tok-1",
            "bEaReR tok-1",
        ] {
            assert!(reg.authenticate(Some(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "Bearer  tok-1", // double space -> whitespace inside token
            "Bearer\ttok-1", // tab is not the separator
            "Bearer",        // no token at all
            "Token tok-1",   // wrong scheme
            "Bearer tok-1 ", // trailing space inside token
        ] {
            assert!(reg.authenticate(Some(bad)).is_err(), "{bad}");
        }
    }
}
