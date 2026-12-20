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

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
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
#[derive(Clone)]
pub struct Upstream {
    pub name: String,
    pub base: String,
    pub api_key: Option<String>,
}

// The api_key is a credential: Debug must never print it.
impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upstream")
            .field("name", &self.name)
            .field("base", &self.base)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Upstream {
    /// Validate `raw` (e.g. `http://127.0.0.1:9100`) and pair it with an
    /// optional provider API key.
    pub fn new(name: &str, raw: &str, api_key: Option<String>) -> Result<Self, UpstreamError> {
        let base = validate_upstream_url(raw)?;
        if let Some(k) = &api_key {
            // The key lands verbatim in an Authorization header — refuse
            // anything that could smuggle header bytes or whitespace.
            if k.is_empty() || k.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(UpstreamError::BadUrl);
            }
        }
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
    // Query/fragment would be silently dropped by the normalized base —
    // refuse them so a configured upstream can't hide request shaping.
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UpstreamError::BadUrl);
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
            // ::1 is loopback (allowed) — and its to_ipv4() form 0.0.0.1
            // sits in the blocked 0.0.0.0/8 range, so allow it BEFORE
            // any IPv4-embedding translation below.
            if v6.is_loopback() {
                return false;
            }
            // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible
            // (::a.b.c.d) literals inherit the IPv4 block rules —
            // ::ffff:169.254.169.254 and ::169.254.169.254 must not
            // smuggle the metadata address past the v4 checks.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_ip(&IpAddr::V4(v4));
            }
            if let Some(v4) = v6.to_ipv4() {
                return is_blocked_ip(&IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 embeds an IPv4 in the
            // low 32 bits — judge the EMBEDDED address, not the v6 form.
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return is_blocked_ip(&IpAddr::V4(v4));
            }
            // fe80::/10 link-local
            (seg[0] & 0xffc0) == 0xfe80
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

    #[test]
    fn blocks_ipv6_encoded_ipv4_and_nat64() {
        // IPv4-mapped and IPv4-compatible literals inherit v4 rules.
        assert_eq!(
            validate_upstream_url("http://[::ffff:169.254.169.254]/"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("http://[::169.254.169.254]/"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("http://[::ffff:100.64.1.1]/"),
            Err(UpstreamError::BlockedAddress)
        );
        // NAT64 well-known prefix embeds the target IPv4 in the low bits.
        assert_eq!(
            validate_upstream_url("http://[64:ff9b::169.254.169.254]/"),
            Err(UpstreamError::BlockedAddress)
        );
        assert_eq!(
            validate_upstream_url("http://[64:ff9b::100.64.1.1]/"),
            Err(UpstreamError::BlockedAddress)
        );
        // Allowed forms stay allowed: ::1 loopback, mapped loopback,
        // NAT64 to a public address, plain private v6.
        assert!(validate_upstream_url("http://[::1]:8080/").is_ok());
        assert!(validate_upstream_url("http://[::ffff:127.0.0.1]/").is_ok());
        assert!(validate_upstream_url("http://[64:ff9b::8.8.8.8]/").is_ok());
        assert!(validate_upstream_url("http://[fd00::1]/").is_ok());
    }

    #[test]
    fn rejects_query_fragment_and_bad_keys() {
        assert_eq!(
            validate_upstream_url("http://example.com/?next=/admin"),
            Err(UpstreamError::BadUrl)
        );
        assert_eq!(
            validate_upstream_url("http://example.com/#frag"),
            Err(UpstreamError::BadUrl)
        );
        // API keys land verbatim in an Authorization header.
        for bad in ["", "has space", "a\nb", "a\rb", "a\0b", "café"] {
            assert_eq!(
                Upstream::new("x", "http://127.0.0.1:1", Some(bad.to_string())).unwrap_err(),
                UpstreamError::BadUrl,
                "key {bad:?} must be rejected"
            );
        }
        assert!(Upstream::new("x", "http://127.0.0.1:1", Some("k-123_ABC".into())).is_ok());
        // Debug must never print the credential.
        let u = Upstream::new("n", "http://127.0.0.1:1", Some("sekrit-123".into())).unwrap();
        let dbg = format!("{u:?}");
        assert!(!dbg.contains("sekrit-123"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
    }
}
