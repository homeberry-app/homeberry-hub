//! Device-authenticated distribution of an operator-provisioned relay route.
use homeberry_hub::Result;
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, path::Path, process::Command};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Configuration {
    endpoint: String,
    route: String,
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_certificate: Option<String>,
}

/// Validates a direct HTTPS remote endpoint (explicit port, no credentials/path/query/fragment).
pub fn validate_direct_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let uri: axum::http::Uri = trimmed.parse().ok()?;
    let authority = uri.authority()?;
    if uri.scheme_str() != Some("https")
        || authority.port_u16().is_none_or(|p| p == 0)
        || authority.as_str().contains('@')
        || uri.query().is_some()
        || !matches!(uri.path(), "" | "/")
        || trimmed.contains('#')
        || trimmed.len() > 1024
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Automatically detects a direct remote HTTPS endpoint for this Hub:
/// 1. Explicit `HOMEBERRY_HUB_REMOTE_URL` / `PRISM_HUB_REMOTE_URL` environment variable.
/// 2. Active Tailscale Funnel TCP passthrough (`tailscale funnel status --json`) forwarding to this Hub.
pub fn detect_direct_endpoint() -> Option<String> {
    for var in ["HOMEBERRY_HUB_REMOTE_URL", "PRISM_HUB_REMOTE_URL"] {
        if let Ok(value) = std::env::var(var)
            && let Some(valid) = validate_direct_endpoint(&value)
        {
            return Some(valid);
        }
    }
    detect_tailscale_funnel_endpoint()
}

fn detect_tailscale_funnel_endpoint() -> Option<String> {
    let output = Command::new("tailscale")
        .args(["funnel", "status", "--json"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_tailscale_funnel_json(&output.stdout)
}

pub fn parse_tailscale_funnel_json(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let allow = value.get("AllowFunnel")?.as_object()?;
    let tcp = value.get("TCP")?.as_object()?;
    for (host_port, enabled) in allow {
        if !enabled.as_bool().unwrap_or(false) {
            continue;
        }
        let (_, port_str) = host_port.rsplit_once(':')?;
        if let Some(tcp_entry) = tcp.get(port_str)
            && let Some(forward) = tcp_entry.get("TCPForward").and_then(|v| v.as_str())
            && forward.ends_with(":8789")
        {
            let candidate = format!("https://{host_port}");
            if let Some(valid) = validate_direct_endpoint(&candidate) {
                return Some(valid);
            }
        }
    }
    None
}

pub fn read(directory: &Path) -> Result<Option<Configuration>> {
    let path = directory.join("relay-access.json");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.len() > 32768 {
        return Err("invalid remote configuration".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("remote configuration must be private".into());
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(32769).read_to_end(&mut bytes)?;
    if bytes.len() > 32768 {
        return Err("remote configuration too large".into());
    }
    let config: Configuration = serde_json::from_slice(&bytes)?;
    let uri: axum::http::Uri = config.endpoint.parse()?;
    let authority = uri.authority().ok_or("missing relay authority")?;
    if uri.scheme_str() != Some("https")
        || authority.port_u16().is_none_or(|p| p == 0)
        || authority.as_str().contains('@')
        || uri.query().is_some()
        || !matches!(uri.path(), "" | "/")
        || config.endpoint.contains('#')
        || [&config.route, &config.token].iter().any(|s| {
            s.len() != 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        || config
            .trusted_certificate
            .as_ref()
            .is_some_and(|s| s.len() > 21848)
    {
        return Err("invalid remote configuration".into());
    }
    Ok(Some(config))
}

#[cfg(test)]
mod tests {
    use super::{parse_tailscale_funnel_json, validate_direct_endpoint};

    #[test]
    fn validates_direct_https_endpoints() {
        assert_eq!(
            validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443"),
            Some("https://vulcan.tailf2d472.ts.net:8443".to_string())
        );
        assert_eq!(
            validate_direct_endpoint("  https://vulcan.tailf2d472.ts.net:8443/  "),
            Some("https://vulcan.tailf2d472.ts.net:8443".to_string())
        );
        assert_eq!(validate_direct_endpoint("http://vulcan.tailf2d472.ts.net:8443"), None);
        assert_eq!(validate_direct_endpoint("https://vulcan.tailf2d472.ts.net"), None);
        assert_eq!(validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443/path"), None);
        assert_eq!(validate_direct_endpoint("https://user@vulcan.tailf2d472.ts.net:8443"), None);
        assert_eq!(validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443?a=1"), None);
        assert_eq!(validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443#frag"), None);
    }

    #[test]
    fn parses_active_tailscale_funnel_tcp_passthrough() {
        let json = br#"{
            "TCP": {
                "8443": {
                    "TCPForward": "127.0.0.1:8789"
                }
            },
            "AllowFunnel": {
                "vulcan.tailf2d472.ts.net:8443": true
            }
        }"#;
        assert_eq!(
            parse_tailscale_funnel_json(json),
            Some("https://vulcan.tailf2d472.ts.net:8443".to_string())
        );
    }

    #[test]
    fn ignores_disabled_or_unrelated_tailscale_funnel_entries() {
        let disabled = br#"{
            "TCP": { "8443": { "TCPForward": "127.0.0.1:8789" } },
            "AllowFunnel": { "vulcan.tailf2d472.ts.net:8443": false }
        }"#;
        assert_eq!(parse_tailscale_funnel_json(disabled), None);

        let wrong_target = br#"{
            "TCP": { "8443": { "TCPForward": "127.0.0.1:9000" } },
            "AllowFunnel": { "vulcan.tailf2d472.ts.net:8443": true }
        }"#;
        assert_eq!(parse_tailscale_funnel_json(wrong_target), None);
    }
}
