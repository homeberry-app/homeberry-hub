//! Device-authenticated distribution of an operator-provisioned relay route.
use homeberry_hub::Result;
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, io::Write, path::Path, process::Command};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Configuration {
    endpoint: String,
    route: String,
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_certificate: Option<String>,
}

impl Configuration {
    pub fn new(
        endpoint: String,
        route: String,
        token: String,
        trusted_certificate: Option<String>,
    ) -> Self {
        Self {
            endpoint,
            route,
            token,
            trusted_certificate,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectRemoteFile {
    endpoint: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteAccessStatus {
    pub effective_endpoint: Option<String>,
    pub source: &'static str,
    pub custom_endpoint: Option<String>,
    pub detected_endpoint: Option<String>,
    pub detected_source: Option<&'static str>,
    pub lan_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<crate::relay_connector::RelayStatus>,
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

/// Reads an admin-configured direct remote endpoint from `<directory>/direct-remote.json`.
pub fn read_custom_direct_endpoint(directory: &Path) -> Result<Option<String>> {
    let path = directory.join("direct-remote.json");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() || metadata.len() > 4096 {
        return Err("invalid direct remote configuration".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err("direct remote configuration must be private".into());
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?.take(4097).read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("direct remote configuration too large".into());
    }
    let config: DirectRemoteFile = serde_json::from_slice(&bytes)?;
    let valid =
        validate_direct_endpoint(&config.endpoint).ok_or("invalid direct remote HTTPS address")?;
    Ok(Some(valid))
}

/// Persists or clears `<directory>/direct-remote.json` (private `0600`, atomic rename).
pub fn write_custom_direct_endpoint(
    directory: &Path,
    endpoint: Option<&str>,
) -> Result<Option<String>> {
    let path = directory.join("direct-remote.json");
    let trimmed = endpoint.map(str::trim).filter(|s| !s.is_empty());
    let Some(raw) = trimmed else {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(None);
    };
    let valid = validate_direct_endpoint(raw).ok_or(
        "Use an HTTPS address with an explicit port and no path, such as https://hub.example.com:8789.",
    )?;
    let payload = serde_json::to_vec(&DirectRemoteFile {
        endpoint: valid.clone(),
    })?;
    let temp = directory.join("direct-remote.json.tmp");
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&temp)?
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&temp)?
        }
    };
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, &path)?;
    Ok(Some(valid))
}

/// Automatically detects a direct remote HTTPS endpoint for this Hub:
/// 1. Explicit `HOMEBERRY_HUB_REMOTE_URL` / `PRISM_HUB_REMOTE_URL` environment variable.
/// 2. Active Tailscale Funnel TCP passthrough (`tailscale funnel status --json`) forwarding to this Hub.
fn detect_automatic_endpoint() -> (Option<String>, Option<&'static str>) {
    for var in ["HOMEBERRY_HUB_REMOTE_URL", "PRISM_HUB_REMOTE_URL"] {
        if let Ok(value) = std::env::var(var)
            && let Some(valid) = validate_direct_endpoint(&value)
        {
            return (Some(valid), Some("env"));
        }
    }
    if let Some(funnel) = detect_tailscale_funnel_endpoint() {
        return (Some(funnel), Some("tailscale_funnel"));
    }
    (None, None)
}

/// Computes the full remote access status for the admin dashboard and device distribution.
#[cfg(test)]
pub fn status(directory: &Path) -> RemoteAccessStatus {
    status_with_relay(directory, None)
}

pub fn status_with_relay(
    directory: &Path,
    relay_status: Option<crate::relay_connector::RelayStatus>,
) -> RemoteAccessStatus {
    let custom_endpoint = read_custom_direct_endpoint(directory).ok().flatten();
    let (detected_endpoint, detected_source) = detect_automatic_endpoint();
    let relay_endpoint = relay_status
        .as_ref()
        .filter(|r| r.enabled)
        .and_then(|r| r.endpoint.clone())
        .or_else(|| read(directory).ok().flatten().map(|c| c.endpoint));

    let (effective_endpoint, source) = if let Some(custom) = custom_endpoint.clone() {
        (Some(custom), "custom")
    } else if let Some(relay_ep) = relay_endpoint {
        (Some(relay_ep), "relay")
    } else if let (Some(detected), Some(src)) = (detected_endpoint.clone(), detected_source) {
        (Some(detected), src)
    } else {
        (None, "none")
    };
    RemoteAccessStatus {
        effective_endpoint,
        source,
        custom_endpoint,
        detected_endpoint,
        detected_source,
        lan_port: 8789,
        relay: relay_status,
    }
}

/// Resolves the effective direct remote endpoint advertised to paired devices on `/v1/remote-access`.
/// When Homeberry Relay is explicitly enabled and no custom direct endpoint is configured,
/// returns `None` so paired devices pick up the relay route cleanly.
pub fn resolve_direct_endpoint(directory: &Path) -> Option<String> {
    if let Ok(Some(custom)) = read_custom_direct_endpoint(directory) {
        return Some(custom);
    }
    if read(directory).ok().flatten().is_some() {
        return None;
    }
    detect_automatic_endpoint().0
}

pub fn write_relay_access(directory: &Path, config: &Configuration) -> Result<()> {
    let payload = serde_json::to_vec_pretty(config)?;
    let path = directory.join("relay-access.json");
    let temp = directory.join("relay-access.json.tmp");
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&temp)?
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&temp)?
        }
    };
    file.write_all(&payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, &path)?;
    Ok(())
}

pub fn clear_relay_access(directory: &Path) {
    let _ = fs::remove_file(directory.join("relay-access.json"));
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
        assert_eq!(
            validate_direct_endpoint("http://vulcan.tailf2d472.ts.net:8443"),
            None
        );
        assert_eq!(
            validate_direct_endpoint("https://vulcan.tailf2d472.ts.net"),
            None
        );
        assert_eq!(
            validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443/path"),
            None
        );
        assert_eq!(
            validate_direct_endpoint("https://user@vulcan.tailf2d472.ts.net:8443"),
            None
        );
        assert_eq!(
            validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443?a=1"),
            None
        );
        assert_eq!(
            validate_direct_endpoint("https://vulcan.tailf2d472.ts.net:8443#frag"),
            None
        );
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

    #[test]
    fn persists_and_clears_custom_direct_endpoint() {
        let dir =
            std::env::temp_dir().join(format!("homeberry-hub-remote-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(super::read_custom_direct_endpoint(&dir).unwrap(), None);
        assert!(super::write_custom_direct_endpoint(&dir, Some("http://bad:8789")).is_err());

        let saved =
            super::write_custom_direct_endpoint(&dir, Some("https://home.example.com:8789/"))
                .unwrap();
        assert_eq!(saved.as_deref(), Some("https://home.example.com:8789"));
        assert_eq!(
            super::read_custom_direct_endpoint(&dir).unwrap().as_deref(),
            Some("https://home.example.com:8789")
        );
        let st = super::status(&dir);
        assert_eq!(st.source, "custom");
        assert_eq!(
            st.effective_endpoint.as_deref(),
            Some("https://home.example.com:8789")
        );

        assert_eq!(
            super::write_custom_direct_endpoint(&dir, None).unwrap(),
            None
        );
        assert_eq!(super::read_custom_direct_endpoint(&dir).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
