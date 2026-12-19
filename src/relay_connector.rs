//! Embedded outbound PRLY0001 TLS 1.3 relay connector and zero-knowledge route enrollment.
//!
//! The Hub generates its own 32-byte route ID, Hub token, and Client token locally,
//! sending only SHA-256 hashes of the tokens to the relay provisioning API.
//! Raw capability tokens never touch the relay server; inner Hub TLS remains pinned
//! end-to-end between household devices and this Hub's local gateway port.

use homeberry_hub::{Result, lock_unpoisoned};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    task::JoinSet,
};
use tokio_rustls::TlsConnector;

pub const DEFAULT_RELAY_API_URL: &str = "https://relay.homeberry.app";

const MAGIC: &[u8; 8] = b"PRLY0001";
const ROLE_HUB: u8 = 1;
const READY: u8 = 1;
const MATCHED: u8 = 2;
const WORKER_COUNT: usize = 12;
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const STREAM_LIFETIME: Duration = Duration::from_secs(600);
const MAX_BYTES_PER_DIRECTION: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub api_url: String,
    pub relay: String,
    pub server_name: String,
    pub endpoint: String,
    pub route: String,
    pub hub_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RelayStatus {
    pub enabled: bool,
    pub connected: bool,
    pub active_workers: usize,
    pub api_url: Option<String>,
    pub endpoint: Option<String>,
    pub default_api_url: String,
    pub last_error: Option<String>,
}

pub fn default_api_url() -> String {
    std::env::var("HOMEBERRY_RELAY_API_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY_API_URL.to_owned())
}

fn random_32() -> Result<[u8; 32]> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex32(value: &str) -> Result<[u8; 32]> {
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

fn write_connector_config(directory: &Path, cfg: &ConnectorConfig) -> Result<()> {
    let payload = serde_json::to_vec_pretty(cfg)?;
    write_private_atomic(&directory.join("relay-connector.json"), &payload)
}

fn clear_connector_config(directory: &Path) {
    let _ = fs::remove_file(directory.join("relay-connector.json"));
}

fn validate_api_url(raw: &str) -> Result<(String, String, u16, bool, String)> {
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

async fn http_json_request(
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

#[derive(Deserialize)]
struct EnrollResponse {
    relay: String,
    server_name: String,
    endpoint: String,
    #[serde(default)]
    certificate_pem: Option<String>,
    #[serde(default)]
    trusted_certificate: Option<String>,
}

fn build_relay_tls(cert_pem: Option<&str>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = cert_pem {
        let mut cursor = io::Cursor::new(pem.as_bytes());
        for cert in CertificateDer::pem_reader_iter(&mut cursor) {
            roots.add(cert?)?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(Arc::new(
        ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

async fn forward_bidirectional<A, B>(a: &mut A, b: &mut B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        mut r: R,
        mut w: W,
        activity: watch::Sender<Instant>,
    ) -> Result<()> {
        let mut buf = [0u8; 16384];
        let mut total = 0u64;
        loop {
            let n = r.read(&mut buf).await?;
            if n == 0 {
                let _ = w.shutdown().await;
                return Ok(());
            }
            total += n as u64;
            if total > MAX_BYTES_PER_DIRECTION {
                return Err("relay stream byte limit reached".into());
            }
            activity.send_replace(Instant::now());
            w.write_all(&buf[..n]).await?;
            activity.send_replace(Instant::now());
        }
    }

    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    let (activity, mut updates) = watch::channel(Instant::now());
    let copying = async {
        tokio::try_join!(
            pump(ar, bw, activity.clone()),
            pump(br, aw, activity.clone())
        )?;
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    };
    let idle = async {
        loop {
            tokio::time::timeout(STREAM_IDLE_TIMEOUT, updates.changed())
                .await
                .map_err(|_| io::Error::other("relay stream idle timeout"))?
                .map_err(|_| io::Error::other("relay stream closed"))?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };
    tokio::select! {
        res = copying => res,
        res = idle => { res?; Ok(()) }
        _ = tokio::time::sleep(STREAM_LIFETIME) => Err("relay stream lifetime reached".into()),
    }
}

async fn connect_one_worker(
    cfg: &ConnectorConfig,
    tls: Arc<ClientConfig>,
    local_target: SocketAddr,
    active_workers: &AtomicUsize,
    last_error: &Mutex<Option<String>>,
) -> bool {
    let Ok(route_bytes) = decode_hex32(&cfg.route) else {
        return false;
    };
    let Ok(token_bytes) = decode_hex32(&cfg.hub_token) else {
        return false;
    };
    let Ok(server_name) = ServerName::try_from(cfg.server_name.clone()) else {
        return false;
    };

    let open_res = tokio::time::timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(&cfg.relay).await?;
        let mut stream = TlsConnector::from(tls).connect(server_name, tcp).await?;
        let mut header = Vec::with_capacity(73);
        header.extend_from_slice(MAGIC);
        header.push(ROLE_HUB);
        header.extend_from_slice(&route_bytes);
        header.extend_from_slice(&token_bytes);
        stream.write_all(&header).await?;
        if stream.read_u8().await? != READY {
            return Err(io::Error::other("relay rejected registration").into());
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(stream)
    })
    .await;

    let mut stream = match open_res {
        Ok(Ok(s)) => {
            if let Ok(mut guard) = last_error.lock() {
                *guard = None;
            }
            s
        }
        Ok(Err(err)) => {
            if let Ok(mut guard) = last_error.lock() {
                *guard = Some(format!("Relay connection failed: {err}"));
            }
            return false;
        }
        Err(_) => {
            if let Ok(mut guard) = last_error.lock() {
                *guard = Some("Timed out connecting to relay.".to_owned());
            }
            return false;
        }
    };

    struct ActiveGuard<'a>(&'a AtomicUsize);
    impl Drop for ActiveGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    active_workers.fetch_add(1, Ordering::SeqCst);
    let _guard = ActiveGuard(active_workers);

    let matched = matches!(
        tokio::time::timeout(Duration::from_secs(35), stream.read_u8()).await,
        Ok(Ok(MATCHED))
    );
    if !matched {
        return false;
    }

    let Ok(Ok(mut local)) =
        tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(local_target)).await
    else {
        return false;
    };
    if stream.write_u8(READY).await.is_err() {
        return false;
    }
    let _ = forward_bidirectional(&mut stream, &mut local).await;
    true
}

pub struct RelayConnectorManager {
    directory: PathBuf,
    active_workers: Arc<AtomicUsize>,
    current_config: Arc<Mutex<Option<ConnectorConfig>>>,
    last_error: Arc<Mutex<Option<String>>>,
    reload_tx: watch::Sender<u64>,
}

impl RelayConnectorManager {
    pub fn new(directory: &Path) -> Arc<Self> {
        let existing = read_connector_config(directory).ok().flatten();
        let (reload_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            directory: directory.to_path_buf(),
            active_workers: Arc::new(AtomicUsize::new(0)),
            current_config: Arc::new(Mutex::new(existing)),
            last_error: Arc::new(Mutex::new(None)),
            reload_tx,
        })
    }

    pub fn spawn_loop(self: &Arc<Self>, local_port: u16, events: crate::events::EventLog) {
        let manager = Arc::clone(self);
        let mut reload_rx = self.reload_tx.subscribe();
        let local_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);

        tokio::spawn(async move {
            loop {
                let cfg = lock_unpoisoned(&manager.current_config).clone();
                let Some(cfg) = cfg else {
                    manager.active_workers.store(0, Ordering::SeqCst);
                    if reload_rx.changed().await.is_err() {
                        return;
                    }
                    continue;
                };

                let tls = match build_relay_tls(cfg.certificate_pem.as_deref()) {
                    Ok(t) => t,
                    Err(err) => {
                        if let Ok(mut guard) = manager.last_error.lock() {
                            *guard = Some(format!("Invalid relay TLS certificate: {err}"));
                        }
                        if reload_rx.changed().await.is_err() {
                            return;
                        }
                        continue;
                    }
                };

                events.record(
                    "info",
                    "relay",
                    format!("Outbound relay connector starting for {}", cfg.endpoint),
                );

                let mut workers = JoinSet::new();
                for idx in 0..WORKER_COUNT {
                    let cfg = cfg.clone();
                    let tls = tls.clone();
                    let active_workers = Arc::clone(&manager.active_workers);
                    let last_error = Arc::clone(&manager.last_error);
                    workers.spawn(async move {
                        let mut backoff_secs = 1u64;
                        loop {
                            let started = Instant::now();
                            let matched = connect_one_worker(
                                &cfg,
                                tls.clone(),
                                local_target,
                                &active_workers,
                                &last_error,
                            )
                            .await;
                            if matched {
                                backoff_secs = 1;
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                continue;
                            }
                            if started.elapsed() > Duration::from_secs(10) {
                                backoff_secs = 1;
                            }
                            let jitter = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .subsec_millis() as u64
                                % 250;
                            tokio::time::sleep(Duration::from_millis(
                                backoff_secs * 1000 + (idx as u64) * 150 + jitter,
                            ))
                            .await;
                            backoff_secs = (backoff_secs * 2).min(30);
                        }
                    });
                }

                // Run until config changes or manager drops.
                let changed = reload_rx.changed().await;
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                manager.active_workers.store(0, Ordering::SeqCst);
                if changed.is_err() {
                    return;
                }
            }
        });
    }

    pub fn status(&self) -> RelayStatus {
        let cfg = lock_unpoisoned(&self.current_config).clone();
        let active_workers = self.active_workers.load(Ordering::SeqCst);
        let last_error = lock_unpoisoned(&self.last_error).clone();
        RelayStatus {
            enabled: cfg.is_some(),
            connected: cfg.is_some() && active_workers > 0,
            active_workers,
            api_url: cfg.as_ref().map(|c| c.api_url.clone()),
            endpoint: cfg.as_ref().map(|c| c.endpoint.clone()),
            default_api_url: default_api_url(),
            last_error,
        }
    }

    /// Generates local credentials, registers only SHA-256 token hashes with the relay API,
    /// persists private connector + client configs (`0600`), and activates outbound workers.
    pub async fn enable(
        &self,
        api_url: Option<&str>,
        enrollment_token: Option<&str>,
    ) -> Result<ConnectorConfig> {
        let target_api = api_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(default_api_url);
        let (normalized_api, _, _, _, _) = validate_api_url(&target_api)?;

        // If an older relay route is active, best-effort revoke it first.
        let prev = lock_unpoisoned(&self.current_config).clone();
        if let Some(prev) = prev {
            let _ = revoke_remote(&prev).await;
        }

        let route_bytes = random_32()?;
        let hub_bytes = random_32()?;
        let client_bytes = random_32()?;
        let route_hex = encode_hex(&route_bytes);
        let hub_hex = encode_hex(&hub_bytes);
        let client_hex = encode_hex(&client_bytes);
        let hub_hash = encode_hex(&Sha256::digest(hub_bytes));
        let client_hash = encode_hex(&Sha256::digest(client_bytes));

        let req_body = serde_json::json!({
            "id": route_hex,
            "hub_token_sha256": hub_hash,
            "client_token_sha256": client_hash,
        })
        .to_string();

        let auth_header = enrollment_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| format!("Bearer {t}"));
        let headers: Vec<(&str, &str)> = auth_header
            .as_deref()
            .map(|h| vec![("Authorization", h)])
            .unwrap_or_default();

        let (status, resp_body) = http_json_request(
            &normalized_api,
            "POST",
            "/v1/routes",
            &headers,
            Some(&req_body),
        )
        .await?;
        if status != 201 && status != 200 {
            let msg = serde_json::from_str::<serde_json::Value>(&resp_body)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| format!("Relay server returned HTTP {status}."));
            return Err(msg.into());
        }

        let enrolled: EnrollResponse = serde_json::from_str(&resp_body)
            .map_err(|_| "Unexpected response from relay server.")?;
        if crate::remote_access::validate_direct_endpoint(&enrolled.endpoint).is_none() {
            return Err("Relay returned an invalid HTTPS endpoint.".into());
        }

        let connector_cfg = ConnectorConfig {
            api_url: normalized_api,
            relay: enrolled.relay,
            server_name: enrolled.server_name,
            endpoint: enrolled.endpoint.clone(),
            route: route_hex.clone(),
            hub_token: hub_hex,
            certificate_pem: enrolled.certificate_pem,
        };

        let client_cfg = crate::remote_access::Configuration::new(
            enrolled.endpoint,
            route_hex,
            client_hex,
            enrolled.trusted_certificate,
        );

        write_connector_config(&self.directory, &connector_cfg)?;
        crate::remote_access::write_relay_access(&self.directory, &client_cfg)?;

        *lock_unpoisoned(&self.current_config) = Some(connector_cfg.clone());
        *lock_unpoisoned(&self.last_error) = None;
        self.reload_tx.send_modify(|n| *n = n.wrapping_add(1));

        Ok(connector_cfg)
    }

    pub async fn disable(&self) -> Result<()> {
        let previous = lock_unpoisoned(&self.current_config).take();
        *lock_unpoisoned(&self.last_error) = None;
        clear_connector_config(&self.directory);
        crate::remote_access::clear_relay_access(&self.directory);
        self.reload_tx.send_modify(|n| *n = n.wrapping_add(1));

        if let Some(prev) = previous {
            let _ = revoke_remote(&prev).await;
        }
        Ok(())
    }

    /// Synchronous convenience wrapper for tiny_http (local admin listener).
    pub fn enable_blocking(
        &self,
        api_url: Option<&str>,
        enrollment_token: Option<&str>,
    ) -> Result<ConnectorConfig> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(self.enable(api_url, enrollment_token))
    }

    pub fn disable_blocking(&self) -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(self.disable())
    }
}

async fn revoke_remote(cfg: &ConnectorConfig) -> Result<()> {
    let path = format!("/v1/routes/{}", cfg.route);
    let _ = http_json_request(
        &cfg.api_url,
        "DELETE",
        &path,
        &[("X-Relay-Hub-Token", &cfg.hub_token)],
        None,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_api_urls_strictly() {
        assert!(validate_api_url("https://relay.homeberry.app").is_ok());
        assert!(validate_api_url("https://relay.homeberry.app/").is_ok());
        assert!(validate_api_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_api_url("http://relay.example.com").is_err());
        assert!(validate_api_url("https://user@relay.example.com").is_err());
        assert!(validate_api_url("https://relay.example.com?x=1").is_err());
    }

    #[test]
    fn round_trips_private_connector_config() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = ConnectorConfig {
            api_url: "https://relay.homeberry.app".to_owned(),
            relay: "relay.homeberry.app:8443".to_owned(),
            server_name: "relay.homeberry.app".to_owned(),
            endpoint: "https://relay.homeberry.app:8443".to_owned(),
            route: encode_hex(&[0x11; 32]),
            hub_token: encode_hex(&[0x22; 32]),
            certificate_pem: None,
        };
        write_connector_config(dir.path(), &cfg).unwrap();
        let loaded = read_connector_config(dir.path()).unwrap().unwrap();
        assert_eq!(loaded.route, cfg.route);
        assert_eq!(loaded.endpoint, cfg.endpoint);
        clear_connector_config(dir.path());
        assert!(read_connector_config(dir.path()).unwrap().is_none());
    }
}
