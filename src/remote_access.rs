//! Device-authenticated distribution of an operator-provisioned relay route.
use homeberry_hub::Result;
use serde::{Deserialize, Serialize};
use std::{fs, io::Read, path::Path};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Configuration {
    endpoint: String,
    route: String,
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trusted_certificate: Option<String>,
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
