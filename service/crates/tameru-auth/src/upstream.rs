//! SSRF-safe upstream validation for provider gateway routes.
//!
//! An upstream is *configured*, never caller-controlled: the gateway only
//! ever connects to URLs validated here at startup. Validation refuses:
//! non-http(s) schemes, embedded credentials (keys come from config, not
//! URLs), missing hosts, and IP literals in ranges that must never be
//! service targets — link-local/metadata (`169.254.0.0/16`, `fe80::/10`),
//! unspecified, multicast, broadcast and CGNAT space.
//!
//! Loopback and RFC-1918 literals stay allowed: local mock upstreams and
//! container-network providers are legitimate deployments. DNS names are
//! resolved by the OS at connect time; rebinding is out of scope for a
//! configured-upstream model (documented in SECURITY.md).

use std::net::IpAddr;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum UpstreamError {
    #[error("bad_url")]
    BadUrl,
    #[error("scheme_not_allowed")]
    SchemeNotAllowed,
    #[error("credentials_in_url")]
    CredentialsInUrl,
    #[error("missing_host")]
    MissingHost,
    #[error("blocked_address")]
    BlockedAddress,
}

/// A validated upstream base URL (no trailing slash) plus optional
/// provider credential injected as `Authorization: Bearer` — the key is
/// only ever sent to THIS upstream and is never logged.
#[derive(Debug, Clone)]
pub struct Upstream {
    pub name: String,
    pub base: String,
    pub api_key: Option<String>,
}

impl Upstream {
    /// Validate `raw` (e.g. `http://127.0.0.1:9100`) and pair it with an
    /// optional provider API key.
    pub fn new(name: &str, raw: &str, api_key: Option<String>) -> Result<Self, UpstreamError> {
        let base = validate_upstream_url(raw)?;
        Ok(Self {
            name: name.to_string(),
            base,
            api_key,
        })
    }
}

/// Parse + vet an upstream base URL; returns the normalized base (scheme
/// + authority + optional path prefix, no trailing slash).
pub fn validate_upstream_url(raw: &str) -> Result<String, UpstreamError> {
    let url = Url::parse(raw.trim()).map_err(|_| UpstreamError::BadUrl)?;
    match url.scheme() {
        "http" | "https" => {}
        _ => return Err(UpstreamError::SchemeNotAllowed),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UpstreamError::CredentialsInUrl);
    }
    url.host().ok_or(UpstreamError::MissingHost)?;
    // `host()` returns the typed host — Ipv4/Ipv6 literals are checked
    // directly (bracketed `host_str` text would defeat `IpAddr` parsing);
    // domain names resolve at connect time (rebinding is documented out
    // of scope for the configured-upstream model).
    let blocked = match url.host() {
        Some(url::Host::Ipv4(v4)) => is_blocked_ip(&IpAddr::V4(v4)),
        Some(url::Host::Ipv6(v6)) => is_blocked_ip(&IpAddr::V6(v6)),
        _ => false,
    };
    if blocked {
        return Err(UpstreamError::BlockedAddress);
    }
    // IPv6 literals arrive bracketed; Url::host_str strips brackets for
    // Ipv6 but keeps them for display — parse handles both forms.
    let mut base = format!("{}://{}", url.scheme(), url.authority());
    let path = url.path().trim_end_matches('/');
    if !path.is_empty() {
        base.push_str(path);
    }
    Ok(base)
}

/// Address ranges that must never be upstream targets.
fn is_blocked_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0                          // 0.0.0.0/8 unspecified
                || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 link-local/metadata
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || o[0] >= 224 // multicast + reserved + broadcast
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            // fe80::/10 link-local
            (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_http_loopback_and_private() {
        assert!(validate_upstream_url("http://127.0.0.1:9100").is_ok());
        assert!(validate_upstream_url("http://localhost:8080/base").is_ok());
        assert!(validate_upstream_url("http://10.0.0.5:9000").is_ok());
        assert!(validate_upstream_url("https://api.example.com/v1").is_ok());
    }

    #[test]
    fn blocks_metadata_and_bad_schemes() {
        assert_eq!(
            validate_upstream_url("http://169.254.169.254/latest"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("http://[fe80::1]/x"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("ftp://example.com"),
            Err(UpstreamError::SchemeNotAllowed)
        );
        assert_eq!(
            validate_upstream_url("file:///etc/passwd"),
            Err(UpstreamError::SchemeNotAllowed)
        );
        assert_eq!(
            validate_upstream_url("http://user:pw@example.com"),
            Err(UpstreamError::CredentialsInUrl)
        );
        assert_eq!(
            validate_upstream_url("http://0.0.0.0:1"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("http://224.0.0.1/"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("http://100.64.1.1/"),
            Err(UpstreamError::BlockedAddress)
        );
    }

    #[test]
    fn normalizes_trailing_slash_and_path() {
        assert_eq!(
            validate_upstream_url("http://127.0.0.1:9/").unwrap(),
            "http://127.0.0.1:9"
        );
        assert_eq!(
            validate_upstream_url("http://h:1/api/v1/").unwrap(),
            "http://h:1/api/v1"
        );
    }
}
