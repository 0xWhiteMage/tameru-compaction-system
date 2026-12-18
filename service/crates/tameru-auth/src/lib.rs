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
use std::net::SocketAddr;
use tameru_store::types::{AuthContext, STORAGE_RIGHTS};
use thiserror::Error;

/// One authenticated caller identity.
#[derive(Debug, Clone)]
pub struct Principal {
    pub name: String,
    pub tenant: Option<String>,
    pub branch: String,
    pub rights: BTreeSet<String>,
    pub epoch: i64,
}

/// Declarative principal spec (token file / CLI). `token` is consumed at
/// registry build and never retained.
#[derive(Debug, Clone, Deserialize)]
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
            if spec.token.is_empty() || spec.token.len() > 512 {
                return Err(AuthError::PrincipalMalformed("token".into()));
            }
            if spec.principal.trim().is_empty() || spec.principal.len() > 128 {
                return Err(AuthError::PrincipalMalformed("principal".into()));
            }
            if spec.branch.trim().is_empty() || spec.branch.len() > 256 {
                return Err(AuthError::PrincipalMalformed("branch".into()));
            }
            if spec.epoch < 1 {
                return Err(AuthError::PrincipalMalformed("epoch".into()));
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
        }])
    }

    /// Load a `[{token, principal, tenant, branch, rights, epoch}]` JSON
    /// array from disk.
    pub fn from_file(path: &std::path::Path) -> Result<Self, AuthError> {
        let text = std::fs::read_to_string(path)
            .map_err(|_| AuthError::PrincipalMalformed("token_file".into()))?;
        let specs: Vec<PrincipalSpec> = serde_json::from_str(&text)
            .map_err(|_| AuthError::PrincipalMalformed("token_file".into()))?;
        Self::from_specs(&specs)
    }

    /// `Authorization: Bearer <token>` → principal. Constant-shape
    /// failures: missing header, non-Bearer scheme, unknown token all
    /// surface as the same two codes (no oracle on which failed).
    pub fn authenticate(&self, authorization: Option<&str>) -> Result<Principal, AuthError> {
        let header = authorization.ok_or(AuthError::MissingCredentials)?;
        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or(AuthError::BadCredentials)?;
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
}
