use homeberry_hub::Result;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use serde::Deserialize;
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

use super::ConnectorConfig;

#[derive(Deserialize)]
pub(super) struct EnrollResponse {
    pub(super) relay: String,
    pub(super) server_name: String,
    pub(super) endpoint: String,
    #[serde(default)]
    pub(super) certificate_pem: Option<String>,
    #[serde(default)]
    pub(super) trusted_certificate: Option<String>,
}

pub(super) fn random_32() -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(super) fn decode_hex32(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("expected 32-byte lowercase hex string".into());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

fn write_private_atomic(path: &Path, payload: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let mut file = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)?
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)?
        }
    };
    file.write_all(payload)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn read_connector_config(directory: &Path) -> Result<Option<ConnectorConfig>> {
    let path = directory.join("relay-connector.json");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() > 32768 {
        return Err("invalid relay connector configuration".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("relay connector configuration must be private".into());
        }
    }
    let mut bytes = Vec::new();
    fs::File::open(&path)?.take(32769).read_to_end(&mut bytes)?;
    let cfg: ConnectorConfig = serde_json::from_slice(&bytes)?;
    decode_hex32(&cfg.route)?;
    decode_hex32(&cfg.hub_token)?;
    Ok(Some(cfg))
}

pub(super) fn write_connector_config(directory: &Path, cfg: &ConnectorConfig) -> Result<()> {
    let payload = serde_json::to_vec_pretty(cfg)?;
    write_private_atomic(&directory.join("relay-connector.json"), &payload)
}

pub(super) fn clear_connector_config(directory: &Path) {
    let _ = fs::remove_file(directory.join("relay-connector.json"));
}

pub(super) fn validate_api_url(raw: &str) -> Result<(String, String, u16, bool, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let uri: axum::http::Uri = trimmed
        .parse()
        .map_err(|_| "Enter a valid relay URL such as https://relay.example.com")?;
    let scheme = uri.scheme_str().unwrap_or("");
    let is_https = match scheme {
        "https" => true,
        "http" => {
            let host = uri.host().unwrap_or("");
            if host == "127.0.0.1" || host == "localhost" || host == "::1" {
                false
            } else {
                return Err("Relay API URL must use HTTPS.".into());
            }
        }
        _ => return Err("Relay API URL must start with https://".into()),
    };
    let authority = uri.authority().ok_or("Missing hostname in relay URL.")?;
    if authority.as_str().contains('@') || uri.query().is_some() || trimmed.contains('#') {
        return Err("Relay API URL must not include credentials, query, or fragment.".into());
    }
    let host = authority.host().to_owned();
    let port = authority
        .port_u16()
        .unwrap_or(if is_https { 443 } else { 80 });
    let base_path = uri.path().trim_end_matches('/').to_owned();
    Ok((trimmed.to_owned(), host, port, is_https, base_path))
}

pub(super) async fn http_json_request(
    api_url: &str,
    method: &str,
    path_suffix: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String)> {
    let (_, host, port, is_https, base_path) = validate_api_url(api_url)?;
    let full_path = format!("{base_path}{path_suffix}");
    let host_header = if (is_https && port == 443) || (!is_https && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: homeberry-hub/{}\r\nAccept: application/json\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    let connect_addr = format!("{host}:{port}");
    let raw_response = tokio::time::timeout(Duration::from_secs(15), async {
        let tcp = TcpStream::connect(&connect_addr).await?;
        let mut buf = Vec::new();
        if is_https {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            );
            let server_name = ServerName::try_from(host.clone())?;
            let mut tls = TlsConnector::from(tls_cfg)
                .connect(server_name, tcp)
                .await?;
            tls.write_all(req.as_bytes()).await?;
            tls.flush().await?;
            let mut limited = tls.take(128 * 1024);
            limited.read_to_end(&mut buf).await?;
        } else {
            let mut tcp = tcp;
            tcp.write_all(req.as_bytes()).await?;
            tcp.flush().await?;
            let mut limited = tcp.take(128 * 1024);
            limited.read_to_end(&mut buf).await?;
        }
        Ok::<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>(buf)
    })
    .await
    .map_err(|_| "Timed out contacting relay server.")??;

    let text = String::from_utf8_lossy(&raw_response);
    let (head, raw_body) = text
        .split_once("\r\n\r\n")
        .ok_or("Invalid HTTP response from relay server.")?;
    let status: u16 = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("Could not parse relay HTTP status.")?;
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body_text = if is_chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_owned()
    };
    Ok((status, body_text))
}

fn decode_chunked(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if size == 0 || after_size.len() < size {
            break;
        }
        out.push_str(&after_size[..size]);
        rest = after_size[size..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}
