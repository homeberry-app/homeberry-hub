//! Zero-knowledge multi-tenant Cloud Hub (`homeberry-hub serve-cloud`).
//!
//! Architecture & trust boundaries:
//! - Strict per-tenant storage isolation: every household lives under
//!   `<data_dir>/tenants/<64-hex-tenant-id>/` with its own private SQLite DB (`0700`),
//!   its own `PresenceHub`, its own `RelayEventBus`, its own `Enrollments`, and scoped
//!   per-device bearer tokens. Zero shared household SQL tables exist.
//! - Isolated control plane (`<data_dir>/cloud-control.sqlite`, `0600`): stores ONLY
//!   hashed OAuth subject IDs, subscription/grace state, Hub ownership/membership roles
//!   (max 3 Hubs per account), web sessions, and member invites. Never holds notes,
//!   recovery keys, or plaintext.
//! - Zero-knowledge content: reuses `gateway::handle_cloud_device_request` directly so
//!   every backup archive and sync mailbox envelope is validated ciphertext encrypted
//!   on the user's devices before upload.
//! - 30-day read-only grace period: when a subscription lapses, writes and `/v1/stream`
//!   return `402 Payment Required` while backup downloads and encrypted vault exports
//!   remain open for 30 days so users can renew or migrate to self-hosted cleanly.

use crate::cloud_control::{
    AccountEntitlement, CloudAccount, CloudHubRecord, CloudSessionInfo, ControlStore,
    DEFAULT_HUB_QUOTA_BYTES, EntitlementStatus, HubRole, MAX_HUBS_PER_ACCOUNT, TenantWriteAccess,
};
use crate::cloud_oauth::{
    AppleOAuthConfig, AppleOAuthProvider, OAuthProvider, VerifiedOAuthIdentity, pkce_s256,
};
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Path as AxumPath, Query, Request, State},
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{any, get, patch, post},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL},
};
use flate2::{Compression, write::GzEncoder};
use hmac::{Hmac, Mac};
use homeberry_hub::{
    HubConfig, PairRequest, Result, Store, admin_auth, digest, now_seconds, private_directory,
    random_secret,
};
use qrcode::{QrCode, render::svg};
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpListener, sync::Semaphore};
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

type HmacSha256 = Hmac<Sha256>;

/// Official Apple Root CA - G3 (DER), SHA-256:
/// `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`
const APPLE_ROOT_CA_G3_DER: &[u8] = include_bytes!("../assets/AppleRootCA-G3.cer");

const DEFAULT_BUNDLE_IDS: &[&str] = &["net.prismworkspace.Prism", "net.prismworkspace.PrismMac"];
const CLOUD_SESSION_COOKIE: &str = "homeberry_cloud_session";
const CLOUD_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://appleid.apple.com";

#[derive(Clone, Debug)]
pub struct CloudConfig {
    pub listen: SocketAddr,
    pub public_url: String,
    pub data_dir: PathBuf,
    pub tenant_secret: Vec<u8>,
    pub allowed_bundle_ids: Vec<String>,
    pub allowed_product_ids: Vec<String>,
    pub invite_codes: Vec<String>,
    pub admin_subs: Vec<String>,
    pub max_tenants: usize,
    pub apple_oauth: AppleOAuthConfig,
}

impl CloudConfig {
    pub fn from_env() -> Result<Self> {
        let port: u16 = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8080);
        let listen: SocketAddr = std::env::var("CLOUD_LISTEN")
            .unwrap_or_else(|_| format!("0.0.0.0:{port}"))
            .parse()?;

        let public_url = non_empty_env("CLOUD_PUBLIC_URL")
            .or_else(|| {
                non_empty_env("RAILWAY_PUBLIC_DOMAIN").map(|domain| format!("https://{domain}"))
            })
            .unwrap_or_else(|| format!("http://127.0.0.1:{port}"))
            .trim_end_matches('/')
            .to_owned();

        let data_dir = non_empty_env("CLOUD_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if Path::new("/data").exists() {
                    PathBuf::from("/data")
                } else {
                    PathBuf::from("cloud-data")
                }
            });

        private_directory(&data_dir)?;
        let tenant_secret = load_or_create_tenant_secret(&data_dir)?;

        let allowed_bundle_ids = non_empty_env("CLOUD_BUNDLE_IDS")
            .map(|s| split_csv(&s))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_BUNDLE_IDS.iter().map(|s| (*s).to_owned()).collect());

        let allowed_product_ids = non_empty_env("CLOUD_PRODUCT_IDS")
            .map(|s| split_csv(&s))
            .unwrap_or_default();

        let invite_codes = non_empty_env("CLOUD_INVITE_CODES")
            .map(|s| split_csv(&s))
            .unwrap_or_default();

        let admin_subs = non_empty_env("CLOUD_ADMIN_SUBS")
            .map(|s| split_csv(&s))
            .unwrap_or_default();

        let max_tenants = non_empty_env("CLOUD_MAX_TENANTS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);

        let apple_oauth = AppleOAuthConfig::from_env(&public_url, &allowed_bundle_ids);

        Ok(Self {
            listen,
            public_url,
            data_dir,
            tenant_secret,
            allowed_bundle_ids,
            allowed_product_ids,
            invite_codes,
            admin_subs,
            max_tenants,
            apple_oauth,
        })
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn load_or_create_tenant_secret(data_dir: &Path) -> Result<Vec<u8>> {
    if let Some(env_secret) = non_empty_env("CLOUD_TENANT_SECRET") {
        if env_secret.len() < 32 {
            return Err("CLOUD_TENANT_SECRET must be at least 32 characters".into());
        }
        return Ok(env_secret.into_bytes());
    }
    let path = data_dir.join("cloud-tenant-secret.key");
    if path.exists() {
        let raw = fs::read_to_string(&path)?;
        let trimmed = raw.trim();
        if trimmed.len() >= 32 {
            return Ok(trimmed.as_bytes().to_vec());
        }
    }
    let generated = random_secret()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = data_dir.join("cloud-tenant-secret.tmp");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(generated.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, generated.as_bytes())?;
    }
    Ok(generated.into_bytes())
}

pub fn derive_tenant_id(secret: &[u8], namespace: &str, subject: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(namespace.as_bytes());
    mac.update(b":");
    mac.update(subject.as_bytes());
    let bytes = mac.finalize().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn is_valid_tenant_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    x5c: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreKit2Transaction {
    pub original_transaction_id: String,
    pub bundle_id: String,
    pub product_id: String,
    #[serde(default)]
    pub expires_date: Option<i64>,
    #[serde(default)]
    pub revocation_date: Option<i64>,
}

/// Converts a 64-byte raw IEEE P1363 ECDSA P-256 `(r || s)` signature (used by JWS ES256)
/// into ASN.1 DER format expected by X.509/WebPKI signature verification.
fn es256_raw_to_der(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() != 64 {
        return Err("ES256 signature must be 64 bytes".into());
    }
    fn encode_int(bytes: &[u8]) -> Vec<u8> {
        let mut trimmed = bytes;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        let mut out = Vec::with_capacity(trimmed.len() + 3);
        out.push(0x02);
        if trimmed[0] & 0x80 != 0 {
            out.push((trimmed.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(trimmed.len() as u8);
        }
        out.extend_from_slice(trimmed);
        out
    }
    let r = encode_int(&raw[..32]);
    let s = encode_int(&raw[32..]);
    let mut seq = Vec::with_capacity(r.len() + s.len() + 2);
    seq.push(0x30);
    seq.push((r.len() + s.len()) as u8);
    seq.extend_from_slice(&r);
    seq.extend_from_slice(&s);
    Ok(seq)
}

/// Cryptographically verifies an Apple StoreKit 2 JWS transaction against a pinned Root CA
/// (`APPLE_ROOT_CA_G3_DER` in production) using `x5c` chain verification + ES256 leaf signature.
pub fn verify_storekit2_jws_with_root(
    jws: &str,
    root_ca_der: &[u8],
    allowed_bundle_ids: &[String],
    allowed_product_ids: &[String],
    now_unix_secs: u64,
) -> Result<StoreKit2Transaction> {
    let parts: Vec<&str> = jws.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("invalid StoreKit JWS structure".into());
    }
    let header_bytes = BASE64URL
        .decode(parts[0])
        .map_err(|_| "invalid JWS header encoding")?;
    let payload_bytes = BASE64URL
        .decode(parts[1])
        .map_err(|_| "invalid JWS payload encoding")?;
    let sig_raw = BASE64URL
        .decode(parts[2])
        .map_err(|_| "invalid JWS signature encoding")?;

    let header: JwsHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| "invalid JWS header JSON")?;
    if header.alg != "ES256" || header.x5c.is_empty() || header.x5c.len() > 6 {
        return Err("StoreKit JWS must use ES256 with x5c certificate chain".into());
    }

    let mut chain_der: Vec<CertificateDer<'static>> = Vec::with_capacity(header.x5c.len());
    for cert_b64 in &header.x5c {
        let der = BASE64
            .decode(cert_b64.trim())
            .map_err(|_| "invalid x5c certificate encoding")?;
        chain_der.push(CertificateDer::from(der));
    }

    let root_der = CertificateDer::from(root_ca_der);
    let anchor: TrustAnchor<'_> =
        anchor_from_trusted_cert(&root_der).map_err(|_| "invalid root CA trust anchor")?;
    let anchors = [anchor];

    let leaf = EndEntityCert::try_from(&chain_der[0])
        .map_err(|_| "invalid leaf certificate in StoreKit x5c chain")?;
    let intermediates = &chain_der[1..];
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now_unix_secs));

    leaf.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        &anchors,
        intermediates,
        now,
        KeyUsage::client_auth(),
        None,
        None,
    )
    .or_else(|_| {
        leaf.verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &anchors,
            intermediates,
            now,
            KeyUsage::required_if_present(&[
                0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x0b, 0x01,
            ]),
            None,
            None,
        )
    })
    .map_err(|_| "StoreKit x5c certificate chain failed Apple Root CA verification")?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_der = es256_raw_to_der(&sig_raw)?;
    leaf.verify_signature(
        webpki::ring::ECDSA_P256_SHA256,
        signing_input.as_bytes(),
        &sig_der,
    )
    .map_err(|_| "StoreKit JWS signature verification failed")?;

    let tx: StoreKit2Transaction =
        serde_json::from_slice(&payload_bytes).map_err(|_| "invalid StoreKit payload JSON")?;
    if tx.original_transaction_id.trim().is_empty() {
        return Err("missing originalTransactionId in StoreKit transaction".into());
    }
    if !allowed_bundle_ids.is_empty() && !allowed_bundle_ids.iter().any(|b| b == &tx.bundle_id) {
        return Err("StoreKit transaction bundleId is not authorized".into());
    }
    if !allowed_product_ids.is_empty() && !allowed_product_ids.iter().any(|p| p == &tx.product_id) {
        return Err("StoreKit transaction productId is not eligible for Cloud Hub".into());
    }
    if tx.revocation_date.is_some() {
        return Err("StoreKit subscription has been revoked".into());
    }
    if let Some(expires_ms) = tx.expires_date {
        let now_ms = (now_unix_secs as i64) * 1000;
        if expires_ms <= now_ms {
            return Err("StoreKit subscription has expired".into());
        }
    }
    Ok(tx)
}

struct ProvisionRateLimiter {
    window: Instant,
    count: usize,
    limit: usize,
}

impl ProvisionRateLimiter {
    fn new(limit: usize) -> Self {
        Self {
            window: Instant::now(),
            count: 0,
            limit,
        }
    }

    fn allow(&mut self) -> bool {
        if self.window.elapsed() >= Duration::from_secs(60) {
            self.window = Instant::now();
            self.count = 0;
        }
        if self.count >= self.limit {
            return false;
        }
        self.count += 1;
        true
    }
}

#[derive(Clone)]
pub struct CloudState {
    pub config: Arc<CloudConfig>,
    pub tenants_dir: PathBuf,
    pub control_db_path: PathBuf,
    pub root_ca_der: Arc<Vec<u8>>,
    pub apple_oauth: Arc<AppleOAuthProvider>,
    runtimes: Arc<RwLock<HashMap<String, crate::gateway::Service>>>,
    provision_limiter: Arc<Mutex<ProvisionRateLimiter>>,
    bootstrap_lock: Arc<Mutex<()>>,
}

impl CloudState {
    pub fn new(config: CloudConfig) -> Result<Self> {
        Self::new_with_root(config, APPLE_ROOT_CA_G3_DER.to_vec())
    }

    pub fn new_with_root(config: CloudConfig, root_ca_der: Vec<u8>) -> Result<Self> {
        let tenants_dir = config.data_dir.join("tenants");
        private_directory(&tenants_dir)?;
        let control_db_path = config.data_dir.join("cloud-control.sqlite");
        // Ensure control DB initializes cleanly at startup.
        let _ = ControlStore::open(&control_db_path)?;
        let apple_oauth = Arc::new(AppleOAuthProvider::new(config.apple_oauth.clone()));
        Ok(Self {
            config: Arc::new(config),
            tenants_dir,
            control_db_path,
            root_ca_der: Arc::new(root_ca_der),
            apple_oauth,
            runtimes: Arc::new(RwLock::new(HashMap::new())),
            provision_limiter: Arc::new(Mutex::new(ProvisionRateLimiter::new(60))),
            bootstrap_lock: Arc::new(Mutex::new(())),
        })
    }

    fn open_control(&self) -> Result<ControlStore> {
        ControlStore::open(&self.control_db_path)
    }

    fn tenant_dir(&self, tenant_id: &str) -> PathBuf {
        self.tenants_dir.join(tenant_id)
    }

    fn is_admin_subject(&self, subject: &str) -> bool {
        let hashed = digest(subject.as_bytes());
        self.config
            .admin_subs
            .iter()
            .any(|allowed| ct_eq_str(allowed, subject) || ct_eq_str(allowed, &hashed))
    }

    fn is_valid_invite_code(&self, code: &str) -> bool {
        !self.config.invite_codes.is_empty()
            && self
                .config
                .invite_codes
                .iter()
                .any(|c| ct_eq_str(c, code.trim()))
    }

    fn count_existing_tenants(&self) -> usize {
        fs::read_dir(&self.tenants_dir)
            .ok()
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_str().is_some_and(is_valid_tenant_id))
                    .count()
            })
            .unwrap_or(0)
    }

    fn get_or_load_tenant_service(&self, tenant_id: &str) -> Option<crate::gateway::Service> {
        if !is_valid_tenant_id(tenant_id) {
            return None;
        }
        if let Some(existing) = self.runtimes.read().unwrap().get(tenant_id).cloned() {
            return Some(existing);
        }
        let dir = self.tenant_dir(tenant_id);
        if !dir.is_dir() {
            return None;
        }
        let endpoint = format!("{}/t/{tenant_id}", self.config.public_url);
        let service = crate::gateway::Service {
            directory: dir.clone(),
            slots: Arc::new(Semaphore::new(16)),
            gateway: crate::gateway::Gateway {
                endpoint,
                fingerprint: tenant_id.to_owned(),
                alive: Arc::new(AtomicBool::new(true)),
                enrollments: Arc::new(Mutex::new(crate::enrollment::Enrollments::default())),
                events: crate::events::EventLog::default(),
                sessions: Arc::new(admin_auth::AdminSessions::default()),
                presence: Arc::new(Mutex::new(crate::gateway::PresenceHub::default())),
                relay_bus: Arc::new(crate::gateway::RelayEventBus::default()),
                body_guard: Arc::new(crate::gateway::BodyDownloadGuard::default()),
                relay_connector: crate::relay_connector::RelayConnectorManager::new(&dir),
            },
        };
        let mut guard = self.runtimes.write().unwrap();
        let entry = guard
            .entry(tenant_id.to_owned())
            .or_insert_with(|| service.clone());
        Some(entry.clone())
    }

    fn remove_tenant_runtime(&self, tenant_id: &str) {
        if let Some(service) = self.runtimes.write().unwrap().remove(tenant_id) {
            service
                .gateway
                .alive
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn cookie_secure_flag(&self) -> &'static str {
        if self.config.public_url.starts_with("https://") {
            "; Secure"
        } else {
            ""
        }
    }

    fn session_cookie(&self, token: &str) -> String {
        format!(
            "{CLOUD_SESSION_COOKIE}={token}; HttpOnly{}; SameSite=Lax; Path=/; Max-Age=1209600",
            self.cookie_secure_flag()
        )
    }

    fn clear_session_cookie(&self) -> String {
        format!(
            "{CLOUD_SESSION_COOKIE}=; HttpOnly{}; SameSite=Lax; Path=/; Max-Age=0",
            self.cookie_secure_flag()
        )
    }
}

fn cloud_err(status: StatusCode, error: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": error.into() })),
    )
        .into_response()
}

fn cloud_static_response(status: StatusCode, body: Vec<u8>, content_type: &'static str) -> Response {
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(CLOUD_CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

fn extract_cloud_session_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{CLOUD_SESSION_COOKIE}="))
                && !val.is_empty()
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

#[allow(clippy::result_large_err)]
async fn require_session(
    state: &CloudState,
    headers: &axum::http::HeaderMap,
    require_csrf: bool,
) -> std::result::Result<(CloudSessionInfo, String), Response> {
    let Some(token) = extract_cloud_session_cookie(headers) else {
        return Err(cloud_err(StatusCode::UNAUTHORIZED, "sign in required"));
    };
    let token_clone = token.clone();
    let state_clone = state.clone();
    let session = tokio::task::spawn_blocking(move || -> Result<Option<CloudSessionInfo>> {
        let mut control = state_clone.open_control()?;
        control.validate_session(&token_clone)
    })
    .await
    .map_err(|_| cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "session lookup failed"))?
    .map_err(|_| cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "session lookup failed"))?;

    let Some(session) = session else {
        return Err(cloud_err(StatusCode::UNAUTHORIZED, "session expired"));
    };

    if require_csrf {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq_str(csrf, &session.csrf_token) {
            return Err(cloud_err(StatusCode::FORBIDDEN, "invalid CSRF token"));
        }
    }

    Ok((session, token))
}

fn render_qr_svg(code: &str) -> Result<String> {
    let qr = QrCode::new(code.as_bytes()).map_err(|_| "failed to encode QR code")?;
    let image = qr
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#111111"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

fn format_cloud_pairing_code(endpoint: &str, secret: &str, expires: i64) -> String {
    format!("homeberry-cloud:v1|{endpoint}|{secret}|{expires}")
}

#[derive(Serialize)]
struct CloudHealthResponse {
    ok: bool,
    mode: &'static str,
    version: &'static str,
    public_url: String,
    tenants: usize,
    apple_storekit2: bool,
    invite_enabled: bool,
    oauth_configured: bool,
}

async fn handle_health(State(state): State<CloudState>) -> Json<CloudHealthResponse> {
    Json(CloudHealthResponse {
        ok: true,
        mode: "cloud",
        version: env!("CARGO_PKG_VERSION"),
        public_url: state.config.public_url.clone(),
        tenants: state.count_existing_tenants(),
        apple_storekit2: true,
        invite_enabled: !state.config.invite_codes.is_empty(),
        oauth_configured: state.apple_oauth.is_web_configured(),
    })
}

async fn handle_mode(State(state): State<CloudState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "mode": "cloud",
        "version": env!("CARGO_PKG_VERSION"),
        "public_url": state.config.public_url,
        "max_hubs_per_account": MAX_HUBS_PER_ACCOUNT,
        "default_quota_bytes": DEFAULT_HUB_QUOTA_BYTES,
        "apple_storekit2": true,
        "invite_enabled": !state.config.invite_codes.is_empty(),
        "oauth_providers": [state.apple_oauth.info()],
    }))
}

async fn handle_static_asset(request: Request) -> Response {
    let method = request.method().clone();
    if !matches!(method, Method::GET | Method::HEAD) {
        return cloud_err(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let is_head = method == Method::HEAD;
    let path = request.uri().path();
    let (bytes, content_type): (&[u8], &'static str) = match path {
        "/" => (include_bytes!("../web/index.html"), "text/html; charset=utf-8"),
        "/favicon.ico" | "/admin/favicon.svg" => {
            (include_bytes!("../web/favicon.svg"), "image/svg+xml")
        }
        "/admin/app.css" => (include_bytes!("../web/app.css"), "text/css; charset=utf-8"),
        "/admin/app.js" => (
            include_bytes!("../web/app.js"),
            "text/javascript; charset=utf-8",
        ),
        "/admin/brand-mark.svg" => (include_bytes!("../web/hub-mark.svg"), "image/svg+xml"),
        "/admin/brand.js" => (
            include_bytes!("../web/brand.js"),
            "application/javascript",
        ),
        "/admin/pwa.js" => (
            include_bytes!("../web/pwa.js"),
            "text/javascript; charset=utf-8",
        ),
        "/admin/icon-192.png" => (include_bytes!("../web/icon-192.png"), "image/png"),
        "/admin/icon-512.png" => (include_bytes!("../web/icon-512.png"), "image/png"),
        "/admin/apple-touch-icon.png" => {
            (include_bytes!("../web/apple-touch-icon.png"), "image/png")
        }
        "/manifest.webmanifest" => (
            include_bytes!("../web/manifest.webmanifest"),
            "application/manifest+json; charset=utf-8",
        ),
        "/sw.js" => {
            let mut resp = cloud_static_response(
                StatusCode::OK,
                if is_head {
                    Vec::new()
                } else {
                    include_bytes!("../web/sw.js").to_vec()
                },
                "text/javascript; charset=utf-8",
            );
            resp.headers_mut().insert(
                header::HeaderName::from_static("service-worker-allowed"),
                header::HeaderValue::from_static("/"),
            );
            return resp;
        }
        _ => return cloud_err(StatusCode::NOT_FOUND, "not found"),
    };
    cloud_static_response(
        StatusCode::OK,
        if is_head { Vec::new() } else { bytes.to_vec() },
        content_type,
    )
}

async fn handle_apple_oauth_start(State(state): State<CloudState>) -> Response {
    if !state.apple_oauth.is_web_configured() {
        return cloud_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in with Apple web OAuth is not configured on this server yet. Set APPLE_OAUTH_TEAM_ID, APPLE_OAUTH_KEY_ID, APPLE_OAUTH_CLIENT_ID, and APPLE_OAUTH_PRIVATE_KEY.",
        );
    }
    let state_clone = state.clone();
    let created = tokio::task::spawn_blocking(move || -> Result<(String, String, String)> {
        let mut control = state_clone.open_control()?;
        control.create_oauth_state("apple")
    })
    .await;
    let Ok(Ok((oauth_state, nonce, pkce_verifier))) = created else {
        return cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not initialize OAuth state",
        );
    };
    let challenge = pkce_s256(&pkce_verifier);
    let Ok(url) = state
        .apple_oauth
        .build_authorize_url(&oauth_state, &nonce, &challenge)
    else {
        return cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not build Apple sign-in URL",
        );
    };
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = header::HeaderValue::from_str(&url) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

#[derive(Deserialize)]
struct AppleCallbackForm {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct AppleUserPayload {
    #[serde(default)]
    name: Option<AppleUserName>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct AppleUserName {
    #[serde(default, rename = "firstName")]
    first_name: Option<String>,
    #[serde(default, rename = "lastName")]
    last_name: Option<String>,
}

async fn handle_apple_oauth_callback(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let Ok(body) =
        tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 16 * 1024))
            .await
            .unwrap_or(Err(axum::Error::new("timeout")))
    else {
        return redirect_with_error("callback_timeout");
    };
    let Ok(form) = serde_urlencoded::from_bytes::<AppleCallbackForm>(&body) else {
        return redirect_with_error("invalid_callback");
    };
    if form.error.is_some() {
        return redirect_with_error("apple_signin_cancelled");
    }
    let Some(oauth_state) = form.state.filter(|s| !s.is_empty()) else {
        return redirect_with_error("missing_state");
    };
    let state_clone = state.clone();
    let consumed = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.consume_oauth_state(&oauth_state)
    })
    .await;
    let Ok(Ok(Some(state_rec))) = consumed else {
        return redirect_with_error("expired_state");
    };

    let identity_result = if let Some(id_token) = form.id_token.filter(|s| !s.is_empty()) {
        state
            .apple_oauth
            .verify_id_token(&id_token, Some(&state_rec.nonce))
            .await
    } else if let Some(code) = form.code.filter(|s| !s.is_empty()) {
        state
            .apple_oauth
            .exchange_code(&code, &state_rec.nonce)
            .await
    } else {
        Err("missing id_token or code".into())
    };

    let Ok(identity) = identity_result else {
        return redirect_with_error("apple_verification_failed");
    };

    let parsed_user = form
        .user
        .as_deref()
        .and_then(|raw| serde_json::from_str::<AppleUserPayload>(raw).ok());
    let display_name = parsed_user.as_ref().and_then(|u| {
        u.name.as_ref().map(|n| {
            [
                n.first_name.as_deref().unwrap_or(""),
                n.last_name.as_deref().unwrap_or(""),
            ]
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ")
        })
    });
    let email_hint = identity
        .email_hint
        .clone()
        .or_else(|| parsed_user.and_then(|u| u.email));

    let state_clone = state.clone();
    let is_admin = state.is_admin_subject(&identity.subject);
    let session_result = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut control = state_clone.open_control()?;
        let account = control.upsert_oauth_account(
            &identity.provider,
            &identity.subject,
            display_name.as_deref(),
            email_hint.as_deref(),
        )?;
        if is_admin {
            control.set_entitlement(
                &account.id,
                EntitlementStatus::Active,
                "admin_allowlist",
                None,
                None,
            )?;
        }
        let (token, _) = control.create_session(&account.id)?;
        Ok(token)
    })
    .await;

    let Ok(Ok(token)) = session_result else {
        return redirect_with_error("session_create_failed");
    };

    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut()
        .insert(header::LOCATION, header::HeaderValue::from_static("/"));
    if let Ok(val) = header::HeaderValue::from_str(&state.session_cookie(&token)) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

fn redirect_with_error(code: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(val) = header::HeaderValue::from_str(&format!("/?auth_error={code}")) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp
}

async fn handle_cloud_logout(State(state): State<CloudState>, request: Request) -> Response {
    let token = extract_cloud_session_cookie(request.headers());
    if let Some(tok) = token {
        let state_clone = state.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut control) = state_clone.open_control() {
                let _ = control.delete_session(&tok);
            }
        })
        .await;
    }
    let mut resp = (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response();
    if let Ok(val) = header::HeaderValue::from_str(&state.clear_session_cookie()) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
enum ProvisionRequest {
    AppleStorekit2 {
        signed_transaction_jws: String,
        #[serde(default)]
        device_name: Option<String>,
        #[serde(default)]
        hub_name: Option<String>,
        #[serde(default)]
        apple_identity_token: Option<String>,
        #[serde(default)]
        apple_nonce: Option<String>,
    },
    Invite {
        invite_code: String,
        household_seed: String,
        #[serde(default)]
        device_name: Option<String>,
        #[serde(default)]
        hub_name: Option<String>,
        #[serde(default)]
        apple_identity_token: Option<String>,
        #[serde(default)]
        apple_nonce: Option<String>,
    },
}

#[derive(Serialize)]
struct ProvisionResponse {
    ok: bool,
    status: &'static str,
    tenant_id: String,
    endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    is_owner_bootstrap: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    linked_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'static str>,
}

async fn handle_provision(
    State(state): State<CloudState>,
    Json(req): Json<ProvisionRequest>,
) -> Response {
    if !state.provision_limiter.lock().unwrap().allow() {
        return cloud_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many provisioning requests; try again shortly",
        );
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (
        tenant_id,
        raw_device_name,
        raw_hub_name,
        apple_id_token,
        apple_nonce,
        entitlement_source,
        entitlement_tx_hash,
        entitlement_expires_at,
    ) = match req {
        ProvisionRequest::AppleStorekit2 {
            signed_transaction_jws,
            device_name,
            hub_name,
            apple_identity_token,
            apple_nonce,
        } => {
            let Ok(tx) = verify_storekit2_jws_with_root(
                &signed_transaction_jws,
                &state.root_ca_der,
                &state.config.allowed_bundle_ids,
                &state.config.allowed_product_ids,
                now_secs,
            ) else {
                return cloud_err(
                    StatusCode::UNAUTHORIZED,
                    "Apple StoreKit 2 receipt verification failed",
                );
            };
            let id = derive_tenant_id(
                &state.config.tenant_secret,
                "apple",
                &tx.original_transaction_id,
            );
            let tx_hash = digest(tx.original_transaction_id.as_bytes());
            let expires_at = tx.expires_date.map(|ms| ms / 1000);
            (
                id,
                device_name,
                hub_name,
                apple_identity_token,
                apple_nonce,
                "apple_storekit2",
                Some(tx_hash),
                expires_at,
            )
        }
        ProvisionRequest::Invite {
            invite_code,
            household_seed,
            device_name,
            hub_name,
            apple_identity_token,
            apple_nonce,
        } => {
            if state.config.invite_codes.is_empty() {
                return cloud_err(
                    StatusCode::FORBIDDEN,
                    "invite provisioning is not enabled on this Cloud Hub",
                );
            }
            if !state.is_valid_invite_code(&invite_code) {
                return cloud_err(StatusCode::UNAUTHORIZED, "invalid invite code");
            }
            if !is_valid_tenant_id(&household_seed) {
                return cloud_err(
                    StatusCode::BAD_REQUEST,
                    "household_seed must be 64 lowercase hex characters",
                );
            }
            let subject = format!("{}:{}", invite_code.trim(), household_seed);
            let id = derive_tenant_id(&state.config.tenant_secret, "invite", &subject);
            (
                id,
                device_name,
                hub_name,
                apple_identity_token,
                apple_nonce,
                "invite",
                None,
                None,
            )
        }
    };

    // Optional native Sign in with Apple linking during initial provision.
    let verified_apple: Option<VerifiedOAuthIdentity> = if let Some(tok) = apple_id_token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        match state
            .apple_oauth
            .verify_id_token(tok, apple_nonce.as_deref())
            .await
        {
            Ok(id) => Some(id),
            Err(_) => {
                return cloud_err(
                    StatusCode::UNAUTHORIZED,
                    "Sign in with Apple identity token verification failed",
                );
            }
        }
    } else {
        None
    };

    let device_name = raw_device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 60 && !s.chars().any(char::is_control))
        .unwrap_or("Primary Device")
        .to_owned();
    let hub_name = raw_hub_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 48 && !s.chars().any(char::is_control))
        .unwrap_or("Homeberry Cloud Hub")
        .to_owned();

    let state_clone = state.clone();
    let tid = tenant_id.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<(Option<String>, Option<String>)> {
        let _guard = state_clone.bootstrap_lock.lock().unwrap();
        let dir = state_clone.tenant_dir(&tid);
        let is_new_dir = !dir.exists();
        if is_new_dir && state_clone.count_existing_tenants() >= state_clone.config.max_tenants {
            return Err("cloud hub tenant capacity reached".into());
        }
        private_directory(&dir)?;
        let mut store = Store::open(&dir)?;
        store.set_network_enabled(true)?;
        if is_new_dir {
            let _ = store.configure(HubConfig {
                name: hub_name.clone(),
                accepting_backups: true,
            });
        }
        let paired_token = if store.has_paired_devices()? {
            None
        } else {
            let (invitation, _) = store.create_pairing()?;
            let token = random_secret()?;
            store.pair(PairRequest {
                invitation,
                token: token.clone(),
                name: device_name,
            })?;
            Some(token)
        };

        let mut control = state_clone.open_control()?;
        let mut linked_account_id: Option<String> = None;
        if let Some(ref apple) = verified_apple {
            let account = control.upsert_oauth_account(
                &apple.provider,
                &apple.subject,
                None,
                apple.email_hint.as_deref(),
            )?;
            let source = if state_clone.is_admin_subject(&apple.subject) {
                "admin_allowlist"
            } else {
                entitlement_source
            };
            control.set_entitlement(
                &account.id,
                EntitlementStatus::Active,
                source,
                entitlement_tx_hash.as_deref(),
                entitlement_expires_at,
            )?;
            linked_account_id = Some(account.id);
        }
        control.register_or_link_hub(
            &tid,
            &hub_name,
            linked_account_id.as_deref(),
            entitlement_tx_hash.as_deref(),
        )?;
        Ok((paired_token, linked_account_id))
    })
    .await;

    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    match outcome {
        Ok(Ok((Some(token), linked_account_id))) => {
            let _ = state.get_or_load_tenant_service(&tenant_id);
            (
                StatusCode::CREATED,
                Json(ProvisionResponse {
                    ok: true,
                    status: "provisioned",
                    tenant_id,
                    endpoint,
                    token: Some(token),
                    is_owner_bootstrap: true,
                    linked_account_id,
                    message: None,
                }),
            )
                .into_response()
        }
        Ok(Ok((None, linked_account_id))) => (
            StatusCode::OK,
            Json(ProvisionResponse {
                ok: true,
                status: "existing_household",
                tenant_id,
                endpoint,
                token: None,
                is_owner_bootstrap: false,
                linked_account_id,
                message: Some(
                    "This Cloud Hub is already active. Link this device via QR code or approve it from an existing device.",
                ),
            }),
        )
            .into_response(),
        Ok(Err(err)) if err.to_string().contains("capacity") => cloud_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "cloud hub tenant capacity reached",
        ),
        Ok(Err(err)) if err.to_string().contains("Account limit reached") => {
            cloud_err(StatusCode::CONFLICT, err.to_string())
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not provision cloud hub tenant",
        ),
    }
}

#[derive(Deserialize)]
struct AppleNativeAuthRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    signed_transaction_jws: Option<String>,
    #[serde(default)]
    invite_code: Option<String>,
    #[serde(default)]
    link_tenant_id: Option<String>,
    #[serde(default)]
    link_device_token: Option<String>,
    #[serde(default)]
    link_hub_name: Option<String>,
}

/// Native iOS/iPadOS/macOS Sign in with Apple account sync:
/// verifies Apple ID token, optionally records StoreKit 2 / invite entitlement,
/// optionally links an existing device-authed Cloud Hub to this Apple Account,
/// and returns the account's Hubs and entitlement status.
async fn handle_apple_native_auth(
    State(state): State<CloudState>,
    Json(req): Json<AppleNativeAuthRequest>,
) -> Response {
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let verified_tx = if let Some(jws) = req
        .signed_transaction_jws
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        match verify_storekit2_jws_with_root(
            jws,
            &state.root_ca_der,
            &state.config.allowed_bundle_ids,
            &state.config.allowed_product_ids,
            now_secs,
        ) {
            Ok(tx) => Some(tx),
            Err(_) => {
                return cloud_err(
                    StatusCode::UNAUTHORIZED,
                    "Apple StoreKit 2 receipt verification failed",
                );
            }
        }
    } else {
        None
    };

    let invite_valid = req
        .invite_code
        .as_deref()
        .is_some_and(|c| state.is_valid_invite_code(c));
    let is_admin = state.is_admin_subject(&identity.subject);
    let state_clone = state.clone();

    let result = tokio::task::spawn_blocking(
        move || -> Result<(CloudAccount, AccountEntitlement, Vec<serde_json::Value>)> {
            let mut control = state_clone.open_control()?;
            let account = control.upsert_oauth_account(
                &identity.provider,
                &identity.subject,
                req.display_name.as_deref(),
                identity.email_hint.as_deref(),
            )?;

            if is_admin {
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "admin_allowlist",
                    None,
                    None,
                )?;
            } else if let Some(ref tx) = verified_tx {
                let tx_hash = digest(tx.original_transaction_id.as_bytes());
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "apple_storekit2",
                    Some(&tx_hash),
                    tx.expires_date.map(|ms| ms / 1000),
                )?;
            } else if invite_valid {
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "invite",
                    None,
                    None,
                )?;
            }

            if let (Some(tid), Some(dev_tok)) = (
                req.link_tenant_id.as_deref().filter(|s| is_valid_tenant_id(s)),
                req.link_device_token.as_deref().filter(|s| !s.is_empty()),
            ) {
                let dir = state_clone.tenant_dir(tid);
                if dir.is_dir() {
                    let mut store = Store::open(&dir)?;
                    if store.authorize(dev_tok)?.is_some() {
                        let name = req
                            .link_hub_name
                            .clone()
                            .or_else(|| store.config().ok().map(|c| c.name))
                            .unwrap_or_else(|| "Homeberry Cloud Hub".into());
                        let _ = control.register_or_link_hub(tid, &name, Some(&account.id), None);
                        // Preserve active access when linking a legitimately provisioned (e.g. beta invite)
                        // Hub to an Apple Account that does not yet have a separate StoreKit entitlement.
                        if control.evaluate_entitlement(&account.id, now_seconds())?.status
                            == EntitlementStatus::None
                        {
                            let _ = control.set_entitlement(
                                &account.id,
                                EntitlementStatus::Active,
                                "provisioned_hub",
                                None,
                                None,
                            );
                        }
                    }
                }
            }

            let entitlement = control.evaluate_entitlement(&account.id, now_seconds())?;
            let hubs = summarize_account_hubs(&state_clone, &mut control, &account.id)?;
            Ok((account, entitlement, hubs))
        },
    )
    .await;

    match result {
        Ok(Ok((account, entitlement, hubs))) => Json(serde_json::json!({
            "ok": true,
            "account": account,
            "entitlement": entitlement,
            "max_hubs_per_account": MAX_HUBS_PER_ACCOUNT,
            "hubs": hubs,
        }))
        .into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "account sync failed"),
    }
}

#[derive(Deserialize)]
struct DiscoverRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
}

/// Same-Apple-Account Cloud Hub auto-discovery for secondary iPhone/iPad/Mac devices.
/// Returns metadata & endpoints only — NEVER returns device bearer tokens.
async fn handle_cloud_discover(
    State(state): State<CloudState>,
    Json(req): Json<DiscoverRequest>,
) -> Response {
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };
    let state_clone = state.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<serde_json::Value>> {
        let mut control = state_clone.open_control()?;
        let account = control.upsert_oauth_account(
            &identity.provider,
            &identity.subject,
            None,
            identity.email_hint.as_deref(),
        )?;
        summarize_account_hubs(&state_clone, &mut control, &account.id)
    })
    .await;

    match result {
        Ok(Ok(hubs)) => Json(serde_json::json!({ "ok": true, "hubs": hubs })).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "discovery failed"),
    }
}

#[derive(Deserialize)]
struct NativeCreateHubRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    hub_name: Option<String>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    signed_transaction_jws: Option<String>,
    #[serde(default)]
    invite_code: Option<String>,
}

/// In-app creation of an additional Cloud Hub (up to `MAX_HUBS_PER_ACCOUNT = 3`).
async fn handle_native_create_hub(
    State(state): State<CloudState>,
    Json(req): Json<NativeCreateHubRequest>,
) -> Response {
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let verified_tx = if let Some(jws) = req
        .signed_transaction_jws
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        verify_storekit2_jws_with_root(
            jws,
            &state.root_ca_der,
            &state.config.allowed_bundle_ids,
            &state.config.allowed_product_ids,
            now_secs,
        )
        .ok()
    } else {
        None
    };
    let invite_valid = req
        .invite_code
        .as_deref()
        .is_some_and(|c| state.is_valid_invite_code(c));
    let is_admin = state.is_admin_subject(&identity.subject);
    let state_clone = state.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<(CloudHubRecord, String)> {
        let _guard = state_clone.bootstrap_lock.lock().unwrap();
        let mut control = state_clone.open_control()?;
        let account = control.upsert_oauth_account(
            &identity.provider,
            &identity.subject,
            None,
            identity.email_hint.as_deref(),
        )?;
        if is_admin {
            control.set_entitlement(
                &account.id,
                EntitlementStatus::Active,
                "admin_allowlist",
                None,
                None,
            )?;
        } else if let Some(ref tx) = verified_tx {
            let tx_hash = digest(tx.original_transaction_id.as_bytes());
            control.set_entitlement(
                &account.id,
                EntitlementStatus::Active,
                "apple_storekit2",
                Some(&tx_hash),
                tx.expires_date.map(|ms| ms / 1000),
            )?;
        } else if invite_valid {
            control.set_entitlement(
                &account.id,
                EntitlementStatus::Active,
                "invite",
                None,
                None,
            )?;
        }

        let entitlement = control.evaluate_entitlement(&account.id, now_seconds())?;
        if entitlement.status != EntitlementStatus::Active {
            return Err("Active Homeberry Cloud Hub subscription required.".into());
        }
        if control.count_owned_hubs(&account.id)? >= MAX_HUBS_PER_ACCOUNT {
            return Err(format!(
                "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
            )
            .into());
        }
        if state_clone.count_existing_tenants() >= state_clone.config.max_tenants {
            return Err("cloud hub tenant capacity reached".into());
        }
        let seed = random_secret()?;
        let tid = derive_tenant_id(&state_clone.config.tenant_secret, "account-hub", &seed);
        let hub_name = req
            .hub_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Homeberry Cloud Hub")
            .to_owned();
        let device_name = req
            .device_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().count() <= 60 && !s.chars().any(char::is_control))
            .unwrap_or("Primary Device")
            .to_owned();

        let dir = state_clone.tenant_dir(&tid);
        private_directory(&dir)?;
        let mut store = Store::open(&dir)?;
        store.set_network_enabled(true)?;
        let _ = store.configure(HubConfig {
            name: hub_name.clone(),
            accepting_backups: true,
        });
        let (invitation, _) = store.create_pairing()?;
        let token = random_secret()?;
        store.pair(PairRequest {
            invitation,
            token: token.clone(),
            name: device_name,
        })?;
        let record = control.register_or_link_hub(&tid, &hub_name, Some(&account.id), None)?;
        Ok((record, token))
    })
    .await;

    match result {
        Ok(Ok((record, token))) => {
            let _ = state.get_or_load_tenant_service(&record.tenant_id);
            let endpoint = format!("{}/t/{}", state.config.public_url, record.tenant_id);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "tenant_id": record.tenant_id,
                    "name": record.name,
                    "endpoint": endpoint,
                    "token": token,
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => {
            let msg = err.to_string();
            let status = if msg.contains("subscription") {
                StatusCode::PAYMENT_REQUIRED
            } else if msg.contains("limit reached") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            cloud_err(status, msg)
        }
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "hub creation failed"),
    }
}

/// Device-Bearer-authenticated endpoint so an already-paired iPhone/iPad/Mac can mint
/// a 5-minute `homeberry-cloud:v1|...` pairing code + QR SVG directly in-app!
async fn handle_device_create_pairing_code(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    if !is_valid_tenant_id(&tenant_id) {
        return cloud_err(StatusCode::NOT_FOUND, "tenant not found");
    }
    let Some(token) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned)
    else {
        return cloud_err(StatusCode::UNAUTHORIZED, "device bearer token required");
    };
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "tenant not found");
    };
    let dir = service.directory.clone();
    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    let outcome = tokio::task::spawn_blocking(move || -> Result<Option<(String, i64)>> {
        let mut store = Store::open(&dir)?;
        if store.authorize(&token)?.is_none() {
            return Ok(None);
        }
        Ok(Some(store.create_discovery_pairing()?))
    })
    .await;

    match outcome {
        Ok(Ok(Some((secret, expires)))) => {
            let pairing_code = format_cloud_pairing_code(&endpoint, &secret, expires);
            let qr_svg = render_qr_svg(&pairing_code).unwrap_or_default();
            service
                .gateway
                .events
                .record("info", "pair", "Device generated Cloud Hub pairing code");
            Json(serde_json::json!({
                "ok": true,
                "pairing_code": pairing_code,
                "qr_svg": qr_svg,
                "endpoint": endpoint,
                "expires": expires,
            }))
            .into_response()
        }
        Ok(Ok(None)) => cloud_err(StatusCode::UNAUTHORIZED, "invalid or revoked device token"),
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create pairing code",
        ),
    }
}

fn summarize_account_hubs(
    state: &CloudState,
    control: &mut ControlStore,
    account_id: &str,
) -> Result<Vec<serde_json::Value>> {
    let hubs = control.list_hubs_for_account(account_id)?;
    let mut out = Vec::with_capacity(hubs.len());
    for hub in hubs {
        let dir = state.tenant_dir(&hub.tenant_id);
        let (device_count, snapshots, bytes, last_backup, accepting_backups) = if dir.is_dir() {
            if let Ok(mut store) = Store::open(&dir)
                && let Ok(st) = store.admin_status()
            {
                let devices = st["active_vaults"].as_i64().unwrap_or(0);
                let snaps = st["snapshots"].as_i64().unwrap_or(0);
                let b = st["bytes"].as_i64().unwrap_or(0);
                let lb = st["last_backup"].as_str().map(ToOwned::to_owned);
                let acc = st["config"]["accepting_backups"].as_bool().unwrap_or(true);
                (devices, snaps, b, lb, acc)
            } else {
                (0, 0, 0, None, true)
            }
        } else {
            (0, 0, 0, None, true)
        };
        let endpoint = format!("{}/t/{}", state.config.public_url, hub.tenant_id);
        let write_access = control.tenant_write_access(&hub.tenant_id, now_seconds())?;
        let access_state = match write_access {
            TenantWriteAccess::Allowed => "active",
            TenantWriteAccess::GraceReadonly { .. } => "grace_readonly",
            TenantWriteAccess::Expired => "expired",
        };
        out.push(serde_json::json!({
            "tenant_id": hub.tenant_id,
            "name": hub.name,
            "role": hub.role,
            "endpoint": endpoint,
            "quota_bytes": hub.quota_bytes,
            "created_at": hub.created_at,
            "device_count": device_count,
            "snapshots": snapshots,
            "bytes": bytes,
            "last_backup": last_backup,
            "accepting_backups": accepting_backups,
            "access_state": access_state,
        }));
    }
    Ok(out)
}

async fn handle_cloud_me(State(state): State<CloudState>, request: Request) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let state_clone = state.clone();
    let account_id = session.account_id.clone();
    let csrf = session.csrf_token.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut control = state_clone.open_control()?;
        let account = control
            .get_account(&account_id)?
            .ok_or("account not found")?;
        let entitlement = control.evaluate_entitlement(&account_id, now_seconds())?;
        let hubs = summarize_account_hubs(&state_clone, &mut control, &account_id)?;
        let owned_count = control.count_owned_hubs(&account_id)?;
        let total_bytes: i64 = hubs
            .iter()
            .filter_map(|h| h["bytes"].as_i64())
            .sum();
        Ok(serde_json::json!({
            "ok": true,
            "csrf_token": csrf,
            "account": account,
            "entitlement": entitlement,
            "owned_hub_count": owned_count,
            "max_hubs_per_account": MAX_HUBS_PER_ACCOUNT,
            "shared_bytes_used": total_bytes,
            "shared_quota_bytes": DEFAULT_HUB_QUOTA_BYTES,
            "invite_enabled": !state_clone.config.invite_codes.is_empty(),
            "hubs": hubs,
        }))
    })
    .await;

    match result {
        Ok(Ok(val)) => Json(val).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not load account"),
    }
}

#[derive(Deserialize)]
struct RedeemInvitePayload {
    invite_code: String,
}

async fn handle_cloud_redeem_invite(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<RedeemInvitePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invite_code required");
    };
    if !state.is_valid_invite_code(&payload.invite_code) {
        return cloud_err(StatusCode::UNAUTHORIZED, "invalid invite code");
    }
    let state_clone = state.clone();
    let account_id = session.account_id;
    let res = tokio::task::spawn_blocking(move || -> Result<AccountEntitlement> {
        let mut control = state_clone.open_control()?;
        control.set_entitlement(
            &account_id,
            EntitlementStatus::Active,
            "invite",
            None,
            None,
        )?;
        control.evaluate_entitlement(&account_id, now_seconds())
    })
    .await;
    match res {
        Ok(Ok(entitlement)) => {
            Json(serde_json::json!({ "ok": true, "entitlement": entitlement })).into_response()
        }
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not activate invite"),
    }
}

#[derive(Deserialize)]
struct CreateCloudHubPayload {
    #[serde(default)]
    name: Option<String>,
}

async fn handle_cloud_create_hub(State(state): State<CloudState>, request: Request) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok(body) = to_bytes(request.into_body(), 4096).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let payload: CreateCloudHubPayload = if body.is_empty() {
        CreateCloudHubPayload { name: None }
    } else {
        match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => return cloud_err(StatusCode::BAD_REQUEST, "invalid payload"),
        }
    };

    let state_clone = state.clone();
    let account_id = session.account_id;
    let outcome = tokio::task::spawn_blocking(move || -> Result<CloudHubRecord> {
        let _guard = state_clone.bootstrap_lock.lock().unwrap();
        let mut control = state_clone.open_control()?;
        let ent = control.evaluate_entitlement(&account_id, now_seconds())?;
        if ent.status != EntitlementStatus::Active {
            return Err("Active Homeberry Cloud Hub subscription required to create a Hub.".into());
        }
        if control.count_owned_hubs(&account_id)? >= MAX_HUBS_PER_ACCOUNT {
            return Err(format!(
                "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
            )
            .into());
        }
        if state_clone.count_existing_tenants() >= state_clone.config.max_tenants {
            return Err("cloud hub tenant capacity reached".into());
        }
        let seed = random_secret()?;
        let tid = derive_tenant_id(&state_clone.config.tenant_secret, "web-hub", &seed);
        let name = payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Homeberry Cloud Hub")
            .to_owned();
        let dir = state_clone.tenant_dir(&tid);
        private_directory(&dir)?;
        let mut store = Store::open(&dir)?;
        store.set_network_enabled(true)?;
        let _ = store.configure(HubConfig {
            name: name.clone(),
            accepting_backups: true,
        });
        control.register_or_link_hub(&tid, &name, Some(&account_id), None)
    })
    .await;

    match outcome {
        Ok(Ok(record)) => {
            let _ = state.get_or_load_tenant_service(&record.tenant_id);
            let endpoint = format!("{}/t/{}", state.config.public_url, record.tenant_id);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "hub": {
                        "tenant_id": record.tenant_id,
                        "name": record.name,
                        "role": record.role,
                        "endpoint": endpoint,
                        "quota_bytes": record.quota_bytes,
                        "created_at": record.created_at,
                    }
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => {
            let msg = err.to_string();
            let status = if msg.contains("subscription") {
                StatusCode::PAYMENT_REQUIRED
            } else if msg.contains("limit reached") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            cloud_err(status, msg)
        }
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not create hub"),
    }
}

#[allow(clippy::result_large_err)]
async fn require_hub_role(
    state: &CloudState,
    account_id: &str,
    tenant_id: &str,
    owner_only: bool,
) -> std::result::Result<HubRole, Response> {
    if !is_valid_tenant_id(tenant_id) {
        return Err(cloud_err(StatusCode::NOT_FOUND, "hub not found"));
    }
    let state_clone = state.clone();
    let aid = account_id.to_owned();
    let tid = tenant_id.to_owned();
    let role = tokio::task::spawn_blocking(move || -> Result<Option<HubRole>> {
        let mut control = state_clone.open_control()?;
        control.role_for_hub(&aid, &tid)
    })
    .await
    .map_err(|_| cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "role check failed"))?
    .map_err(|_| cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "role check failed"))?;

    let Some(role) = role else {
        return Err(cloud_err(StatusCode::FORBIDDEN, "access denied to this Hub"));
    };
    if owner_only && role != HubRole::Owner {
        return Err(cloud_err(
            StatusCode::FORBIDDEN,
            "Only the Hub Owner can perform this action.",
        ));
    }
    if !owner_only && !role.can_manage_dashboard() {
        return Err(cloud_err(
            StatusCode::FORBIDDEN,
            "Dashboard management requires Hub Owner or Co-Admin role.",
        ));
    }
    Ok(role)
}

async fn handle_cloud_hub_status(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let role = match require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub storage not found");
    };
    let pending_approvals = service.gateway.enrollments.lock().unwrap().list();
    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    let dir = service.directory.clone();
    let state_clone = state.clone();
    let tid = tenant_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut store = Store::open(&dir)?;
        let mut status = store.admin_status()?;
        let mut control = state_clone.open_control()?;
        let write_access = control.tenant_write_access(&tid, now_seconds())?;
        let members = control.list_members(&tid)?;
        let (access_state, grace_until) = match write_access {
            TenantWriteAccess::Allowed => ("active", None),
            TenantWriteAccess::GraceReadonly { grace_until } => {
                ("grace_readonly", Some(grace_until))
            }
            TenantWriteAccess::Expired => ("expired", None),
        };
        if let Some(obj) = status.as_object_mut() {
            obj.insert("tenant_id".into(), serde_json::json!(tid));
            obj.insert("endpoint".into(), serde_json::json!(endpoint));
            obj.insert("role".into(), serde_json::json!(role));
            obj.insert("access_state".into(), serde_json::json!(access_state));
            obj.insert("grace_until".into(), serde_json::json!(grace_until));
            obj.insert("pending_approvals".into(), pending_approvals);
            obj.insert("members".into(), serde_json::json!(members));
            obj.insert("mode".into(), serde_json::json!("cloud"));
        }
        Ok(status)
    })
    .await;

    match result {
        Ok(Ok(val)) => Json(val).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not read hub status"),
    }
}

#[derive(Deserialize)]
struct UpdateHubPayload {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    accepting_backups: Option<bool>,
    #[serde(default)]
    paused: Option<bool>,
}

async fn handle_cloud_update_hub(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Ok(body) = to_bytes(request.into_body(), 4096).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<UpdateHubPayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid update payload");
    };
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let dir = service.directory.clone();
    let state_clone = state.clone();
    let tid = tenant_id.clone();

    let res = tokio::task::spawn_blocking(move || -> Result<(HubConfig, bool)> {
        let mut store = Store::open(&dir)?;
        let mut cfg = store.config()?;
        if let Some(ref name) = payload.name {
            let mut control = state_clone.open_control()?;
            cfg.name = control.rename_hub(&tid, name)?;
        }
        if let Some(acc) = payload.accepting_backups {
            cfg.accepting_backups = acc;
        }
        store.configure(HubConfig {
            name: cfg.name.clone(),
            accepting_backups: cfg.accepting_backups,
        })?;
        let paused = if let Some(p) = payload.paused {
            store.set_paused(p)?
        } else {
            store.is_paused()?
        };
        Ok((cfg, paused))
    })
    .await;

    match res {
        Ok(Ok((cfg, paused))) => {
            if let Some(p) = payload.paused {
                service.gateway.relay_bus.notify_paused(p);
            }
            service
                .gateway
                .events
                .record("info", "config", format!("Updated Hub settings ({})", cfg.name));
            Json(serde_json::json!({ "ok": true, "config": cfg, "paused": paused })).into_response()
        }
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "update failed"),
    }
}

async fn handle_cloud_delete_hub(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return resp;
    }
    state.remove_tenant_runtime(&tenant_id);
    let state_clone = state.clone();
    let tid = tenant_id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut control = state_clone.open_control()?;
        control.delete_hub(&tid)?;
        let dir = state_clone.tenant_dir(&tid);
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => Json(serde_json::json!({ "ok": true, "deleted": tenant_id })).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not delete hub"),
    }
}

#[derive(Deserialize)]
struct LogsQuery {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

async fn handle_cloud_hub_logs(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    Query(filter): Query<LogsQuery>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let q_lower = filter
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let events: Vec<_> = service
        .gateway
        .events
        .recent()
        .into_iter()
        .filter(|e| {
            filter
                .category
                .as_deref()
                .filter(|c| !c.is_empty() && *c != "all")
                .is_none_or(|c| e.category.eq_ignore_ascii_case(c))
        })
        .filter(|e| {
            filter
                .level
                .as_deref()
                .filter(|l| !l.is_empty() && *l != "all")
                .is_none_or(|l| e.level.eq_ignore_ascii_case(l))
        })
        .filter(|e| {
            q_lower.as_deref().is_none_or(|q| {
                e.message.to_ascii_lowercase().contains(q)
                    || e.category.to_ascii_lowercase().contains(q)
            })
        })
        .collect();
    Json(serde_json::json!({ "ok": true, "events": events })).into_response()
}

async fn handle_cloud_hub_pairing(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let dir = service.directory.clone();
    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    let outcome = tokio::task::spawn_blocking(move || -> Result<(String, i64)> {
        let mut store = Store::open(&dir)?;
        store.create_discovery_pairing()
    })
    .await;

    match outcome {
        Ok(Ok((secret, expires))) => {
            let pairing_code = format_cloud_pairing_code(&endpoint, &secret, expires);
            let qr_svg = render_qr_svg(&pairing_code).unwrap_or_default();
            service
                .gateway
                .events
                .record("info", "pair", "Generated web dashboard pairing code");
            Json(serde_json::json!({
                "ok": true,
                "pairing_code": pairing_code,
                "qr_svg": qr_svg,
                "endpoint": endpoint,
                "expires": expires,
            }))
            .into_response()
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create pairing code",
        ),
    }
}

async fn handle_cloud_revoke_device(
    State(state): State<CloudState>,
    AxumPath((tenant_id, device_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let dir = service.directory.clone();
    let dev = device_id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<bool> {
        let mut store = Store::open(&dir)?;
        store.revoke(&dev)
    })
    .await;
    match res {
        Ok(Ok(revoked)) => {
            if revoked {
                service
                    .gateway
                    .events
                    .record("warn", "devices", "Revoked paired device via web dashboard");
            }
            Json(serde_json::json!({ "ok": true, "revoked": revoked })).into_response()
        }
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "revoke failed"),
    }
}

#[derive(Deserialize)]
struct RenameDevicePayload {
    name: String,
}

async fn handle_cloud_rename_device(
    State(state): State<CloudState>,
    AxumPath((tenant_id, device_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<RenameDevicePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "name required");
    };
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let dir = service.directory.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut store = Store::open(&dir)?;
        store.rename_device(&device_id, &payload.name)
    })
    .await;
    match res {
        Ok(Ok(())) => Json(serde_json::json!({ "ok": true })).into_response(),
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "rename failed"),
    }
}

async fn handle_cloud_approve_enroll(
    State(state): State<CloudState>,
    AxumPath((tenant_id, enroll_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    if !service.gateway.enrollments.lock().unwrap().waiting(&enroll_id) {
        return cloud_err(StatusCode::NOT_FOUND, "enrollment request expired or not found");
    }
    let dir = service.directory.clone();
    let pairing = tokio::task::spawn_blocking(move || -> Result<(String, i64)> {
        let mut store = Store::open(&dir)?;
        store.create_discovery_pairing()
    })
    .await;
    let Ok(Ok((code, expires))) = pairing else {
        return cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not approve device");
    };
    if let Err(err) = service
        .gateway
        .enrollments
        .lock()
        .unwrap()
        .approve(&enroll_id, code, expires)
    {
        return cloud_err(StatusCode::BAD_REQUEST, err.to_string());
    }
    service
        .gateway
        .events
        .record("info", "enroll", "Approved pending device via web dashboard");
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn handle_cloud_reject_enroll(
    State(state): State<CloudState>,
    AxumPath((tenant_id, enroll_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    service.gateway.enrollments.lock().unwrap().reject(&enroll_id);
    service
        .gateway
        .events
        .record("info", "enroll", "Rejected pending device via web dashboard");
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn handle_cloud_list_members(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let state_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.list_members(&tenant_id)
    })
    .await;
    match res {
        Ok(Ok(members)) => Json(serde_json::json!({ "ok": true, "members": members })).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not list members"),
    }
}

#[derive(Deserialize)]
struct InviteMemberPayload {
    role: HubRole,
    #[serde(default)]
    label: Option<String>,
}

async fn handle_cloud_invite_member(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return resp;
    }
    let Ok(body) = to_bytes(request.into_body(), 4096).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<InviteMemberPayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid invite payload");
    };
    let state_clone = state.clone();
    let created_by = session.account_id;
    let tid = tenant_id.clone();
    let label = payload.label.unwrap_or_else(|| "Family Member".into());
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.create_member_invite(&tid, payload.role, &label, &created_by)
    })
    .await;

    match res {
        Ok(Ok(invite)) => {
            let invite_url = format!("{}/?invite={}", state.config.public_url, invite.code);
            if let Some(service) = state.get_or_load_tenant_service(&tenant_id) {
                service
                    .gateway
                    .events
                    .record("info", "members", "Created household member invite");
            }
            Json(serde_json::json!({
                "ok": true,
                "invite": invite,
                "invite_url": invite_url,
            }))
            .into_response()
        }
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "invite creation failed"),
    }
}

#[derive(Deserialize)]
struct UpdateMemberRolePayload {
    role: HubRole,
}

async fn handle_cloud_update_member_role(
    State(state): State<CloudState>,
    AxumPath((tenant_id, target_account_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return resp;
    }
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<UpdateMemberRolePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid role payload");
    };
    let state_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.set_member_role(&tenant_id, &target_account_id, payload.role)
    })
    .await;
    match res {
        Ok(Ok(updated)) => Json(serde_json::json!({ "ok": true, "updated": updated })).into_response(),
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "role update failed"),
    }
}

async fn handle_cloud_remove_member(
    State(state): State<CloudState>,
    AxumPath((tenant_id, target_account_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return resp;
    }
    let state_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.remove_member(&tenant_id, &target_account_id)
    })
    .await;
    match res {
        Ok(Ok(removed)) => Json(serde_json::json!({ "ok": true, "removed": removed })).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "member removal failed"),
    }
}

#[derive(Deserialize)]
struct AcceptInvitePayload {
    code: String,
}

async fn handle_cloud_accept_invite(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<AcceptInvitePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "code required");
    };
    let state_clone = state.clone();
    let account_id = session.account_id;
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.accept_member_invite(&payload.code, &account_id)
    })
    .await;
    match res {
        Ok(Ok((tenant_id, role))) => Json(serde_json::json!({
            "ok": true,
            "tenant_id": tenant_id,
            "role": role,
        }))
        .into_response(),
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "invite acceptance failed"),
    }
}

/// Day 1 Self-Hosted Escape Hatch: exports all end-to-end encrypted backup envelopes
/// for a Cloud Hub as a portable `.tar.gz` archive. Allowed during active subscription
/// AND during the 30-day read-only grace period.
async fn handle_cloud_export_vault(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let dir = service.directory.clone();
    let tid = tenant_id.clone();

    let archive_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let mut store = Store::open(&dir)?;
        let cfg = store.config()?;
        let snapshots = store.export_all_snapshots()?;
        let total_bytes: usize = snapshots.iter().map(|s| s.body.len()).sum();

        let manifest = serde_json::json!({
            "format": "homeberry-encrypted-vault-export-v1",
            "hub_name": cfg.name,
            "tenant_id": tid,
            "exported_at_unix": now_seconds(),
            "zero_knowledge": true,
            "snapshot_count": snapshots.len(),
            "total_ciphertext_bytes": total_bytes,
            "snapshots": snapshots.iter().map(|s| serde_json::json!({
                "vault": s.vault,
                "id": s.id,
                "stored_at": s.stored_at,
                "bytes": s.body.len(),
                "path": format!("snapshots/{}/{}.prismbackup", s.vault, s.id),
            })).collect::<Vec<_>>(),
        });
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let readme = format!(
            "Homeberry Encrypted Vault Export\n\
             ================================\n\n\
             Hub: {}\n\
             Exported encrypted snapshots: {} ({} bytes)\n\n\
             All .prismbackup files inside snapshots/ remain end-to-end encrypted with your\n\
             personal Homeberry recovery key. Homeberry Cloud never had access to your notes.\n\n\
             To migrate to a self-hosted Homeberry Hub:\n\
             1. Run `homeberry-hub serve-household` on your Mac, Linux PC, NAS, or Raspberry Pi.\n\
             2. In Homeberry on iPhone, iPad, or Mac, open Settings -> Homeberry Hub -> Switch Hub.\n\
             3. Pair your new self-hosted Hub and complete a fresh encrypted backup.\n\
             4. Keep this archive as an offline cold-storage copy of your previous encrypted backups.\n",
            cfg.name,
            snapshots.len(),
            total_bytes
        );

        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar = tar::Builder::new(encoder);

        let append_entry = |tar: &mut tar::Builder<GzEncoder<Vec<u8>>>,
                            path: &str,
                            data: &[u8]|
         -> Result<()> {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o600);
            header.set_mtime(now_seconds().max(0) as u64);
            header.set_cksum();
            tar.append_data(&mut header, path, data)?;
            Ok(())
        };

        append_entry(&mut tar, "manifest.json", &manifest_bytes)?;
        append_entry(&mut tar, "README.txt", readme.as_bytes())?;
        for s in &snapshots {
            let entry_path = format!("snapshots/{}/{}.prismbackup", s.vault, s.id);
            append_entry(&mut tar, &entry_path, &s.body)?;
        }

        let encoder = tar.into_inner()?;
        let gz_bytes = encoder.finish()?;
        Ok(gz_bytes)
    })
    .await;

    match archive_res {
        Ok(Ok(bytes)) => {
            service
                .gateway
                .events
                .record("info", "backups", "Exported encrypted vault tar.gz archive");
            let short_id = &tenant_id[..12.min(tenant_id.len())];
            let disposition =
                format!("attachment; filename=\"homeberry-vault-{short_id}.tar.gz\"");
            let mut resp = (StatusCode::OK, bytes).into_response();
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/gzip"),
            );
            headers.insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            if let Ok(val) = header::HeaderValue::from_str(&disposition) {
                headers.insert(header::CONTENT_DISPOSITION, val);
            }
            resp
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not build encrypted vault export",
        ),
    }
}

async fn handle_tenant_route(
    State(state): State<CloudState>,
    AxumPath((tenant_id, rest)): AxumPath<(String, String)>,
    mut request: Request,
) -> Response {
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "tenant not found" })),
        )
            .into_response();
    };

    // Strip `/t/{tenant_id}` prefix cleanly while preserving query string.
    let rewritten_path = if let Some(query) = request.uri().query() {
        format!("/{rest}?{query}")
    } else {
        format!("/{rest}")
    };
    let Ok(new_uri) = rewritten_path.parse::<Uri>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid path" })),
        )
            .into_response();
    };
    *request.uri_mut() = new_uri;

    let inner_path = request.uri().path().to_owned();
    // Never expose admin endpoints on public multi-tenant routes.
    if inner_path.starts_with("/admin/") || inner_path == "/" {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not found" })),
        )
            .into_response();
    }

    // Enforce 30-day read-only grace period on mutating writes & live WebSocket stream,
    // while keeping GET backup downloads and status checks open!
    let is_write_or_stream = inner_path == "/v1/stream"
        || (!matches!(*request.method(), Method::GET | Method::HEAD)
            && (inner_path == "/v1/backups"
                || inner_path.starts_with("/v1/backups/")
                || inner_path.starts_with("/v1/relay/")
                || inner_path.starts_with("/v1/manage/")
                || inner_path == "/v1/hub-name"));

    if is_write_or_stream {
        let state_clone = state.clone();
        let tid = tenant_id.clone();
        let access = tokio::task::spawn_blocking(move || -> Result<TenantWriteAccess> {
            let mut control = state_clone.open_control()?;
            control.tenant_write_access(&tid, now_seconds())
        })
        .await;
        match access {
            Ok(Ok(TenantWriteAccess::Allowed)) => {}
            Ok(Ok(TenantWriteAccess::GraceReadonly { grace_until })) => {
                service.gateway.events.record(
                    "warn",
                    "billing",
                    "Blocked write during 30-day read-only grace period (402)",
                );
                return (
                    StatusCode::PAYMENT_REQUIRED,
                    Json(serde_json::json!({
                        "ok": false,
                        "code": "subscription_grace_readonly",
                        "grace_until": grace_until,
                        "error": "Cloud Hub subscription expired — read-only grace period active. Backups remain downloadable for 30 days. Renew or switch to a self-hosted Hub."
                    })),
                )
                    .into_response();
            }
            Ok(Ok(TenantWriteAccess::Expired)) => {
                return (
                    StatusCode::PAYMENT_REQUIRED,
                    Json(serde_json::json!({
                        "ok": false,
                        "code": "subscription_expired",
                        "error": "Cloud Hub subscription expired. Renew in Homeberry or switch to a self-hosted Hub."
                    })),
                )
                    .into_response();
            }
            _ => {}
        }
    }

    let response = crate::gateway::handle_cloud_device_request(service, request).await;
    if inner_path == "/v1/manage/overview" && response.status() == StatusCode::OK {
        if let Ok(body_bytes) = to_bytes(response.into_body(), 512 * 1024).await
            && let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&body_bytes)
        {
            let state_clone = state.clone();
            let tid = tenant_id.clone();
            let linked = tokio::task::spawn_blocking(move || -> bool {
                state_clone
                    .open_control()
                    .and_then(|mut c| c.tenant_has_owner(&tid))
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if let Some(obj) = json.as_object_mut() {
                obj.insert("apple_linked".into(), serde_json::Value::Bool(linked));
            }
            return Json(json).into_response();
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "overview encoding failed" })),
        )
            .into_response();
    }
    response
}

pub fn cloud_router(state: CloudState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/api/mode", get(handle_mode))
        // OAuth flows
        .route("/auth/apple/start", get(handle_apple_oauth_start))
        .route("/auth/apple/callback", post(handle_apple_oauth_callback))
        // Native app Cloud APIs
        .route("/v1/cloud/provision", post(handle_provision))
        .route("/v1/cloud/auth/apple-native", post(handle_apple_native_auth))
        .route("/v1/cloud/discover", post(handle_cloud_discover))
        .route("/v1/cloud/hubs/create", post(handle_native_create_hub))
        .route(
            "/v1/cloud/hubs/{tenant_id}/pairing-code",
            post(handle_device_create_pairing_code),
        )
        // Web Dashboard multi-tenant APIs (session cookie + CSRF)
        .route("/api/cloud/logout", post(handle_cloud_logout))
        .route("/api/cloud/me", get(handle_cloud_me))
        .route("/api/cloud/redeem-invite", post(handle_cloud_redeem_invite))
        .route("/api/cloud/hubs", post(handle_cloud_create_hub))
        .route(
            "/api/cloud/hubs/{tenant_id}",
            patch(handle_cloud_update_hub).delete(handle_cloud_delete_hub),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/status",
            get(handle_cloud_hub_status),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/logs",
            get(handle_cloud_hub_logs),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/pairing",
            post(handle_cloud_hub_pairing),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/export",
            get(handle_cloud_export_vault),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/devices/{device_id}/revoke",
            post(handle_cloud_revoke_device),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/devices/{device_id}",
            patch(handle_cloud_rename_device),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/enroll/{enroll_id}/approve",
            post(handle_cloud_approve_enroll),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/enroll/{enroll_id}/reject",
            post(handle_cloud_reject_enroll),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members",
            get(handle_cloud_list_members),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members/invite",
            post(handle_cloud_invite_member),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members/{account_id}",
            patch(handle_cloud_update_member_role).delete(handle_cloud_remove_member),
        )
        .route(
            "/api/cloud/invites/accept",
            post(handle_cloud_accept_invite),
        )
        // Isolated per-tenant device sync/backup/stream routes
        .route("/t/{tenant_id}/{*rest}", any(handle_tenant_route))
        // Embedded Web Dashboard SPA static assets
        .route("/", get(handle_static_asset).head(handle_static_asset))
        .route(
            "/favicon.ico",
            get(handle_static_asset).head(handle_static_asset),
        )
        .route(
            "/manifest.webmanifest",
            get(handle_static_asset).head(handle_static_asset),
        )
        .route("/sw.js", get(handle_static_asset).head(handle_static_asset))
        .route(
            "/admin/{*asset}",
            get(handle_static_asset).head(handle_static_asset),
        )
        .with_state(state)
}

pub fn run_serve_cloud() -> Result<()> {
    let config = CloudConfig::from_env()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(8)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let state = CloudState::new(config.clone())?;
        let listener = TcpListener::bind(config.listen).await?;
        println!(
            "Homeberry Cloud Hub v{} listening on {} (public: {}, tenants: {}, apple_oauth: {})",
            env!("CARGO_PKG_VERSION"),
            listener.local_addr()?,
            config.public_url,
            state.count_existing_tenants(),
            state.apple_oauth.is_web_configured()
        );
        axum::serve(listener, cloud_router(state)).await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use flate2::read::GzDecoder;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use tower_service::Service as _;

    fn sign_test_jws(
        payload: &serde_json::Value,
        leaf_der: &[u8],
        inter_der: &[u8],
        leaf_key_pkcs8: &[u8],
    ) -> String {
        let header = serde_json::json!({
            "alg": "ES256",
            "x5c": [BASE64.encode(leaf_der), BASE64.encode(inter_der)]
        });
        let h_b64 = BASE64URL.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = BASE64URL.encode(serde_json::to_vec(payload).unwrap());
        let signing_input = format!("{h_b64}.{p_b64}");

        let rng = ring::rand::SystemRandom::new();
        let kp = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            leaf_key_pkcs8,
            &rng,
        )
        .unwrap();
        let sig = kp.sign(&rng, signing_input.as_bytes()).unwrap();
        let s_b64 = BASE64URL.encode(sig.as_ref());
        format!("{signing_input}.{s_b64}")
    }

    fn make_test_pki() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(Vec::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::from_params(&root_params, &root_key);

        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut inter_params = CertificateParams::new(Vec::new()).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
        let inter_issuer = Issuer::from_params(&inter_params, &inter_key);

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec!["storekit.test".to_owned()]).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

        (
            root_cert.der().to_vec(),
            inter_cert.der().to_vec(),
            leaf_cert.der().to_vec(),
            leaf_key.serialize_der(),
        )
    }

    fn test_config(dir: &Path) -> CloudConfig {
        CloudConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "https://cloud.homeberry.app".to_owned(),
            data_dir: dir.to_path_buf(),
            tenant_secret: b"unit-test-cloud-secret-at-least-32-bytes".to_vec(),
            allowed_bundle_ids: vec!["net.prismworkspace.Prism".to_owned()],
            allowed_product_ids: vec!["net.prismworkspace.Prism.cloud_hub.monthly".to_owned()],
            invite_codes: vec!["beta-family-invite".to_owned()],
            admin_subs: vec!["owner-sub-1".to_owned()],
            max_tenants: 16,
            apple_oauth: AppleOAuthConfig {
                team_id: None,
                key_id: None,
                client_id: None,
                private_key_pem: None,
                redirect_uri: "https://cloud.homeberry.app/auth/apple/callback".into(),
                allowed_audiences: vec!["net.prismworkspace.Prism".into()],
            },
        }
    }

    #[test]
    fn apple_root_ca_g3_fingerprint_matches_official_apple_pki() {
        let fp = homeberry_hub::digest(APPLE_ROOT_CA_G3_DER);
        assert_eq!(
            fp,
            "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
        );
    }

    #[test]
    fn verifies_storekit2_jws_chain_and_rejects_tampered_or_expired() {
        let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let future_ms = ((now_secs + 3600) as i64) * 1000;
        let past_ms = ((now_secs - 3600) as i64) * 1000;

        let valid_payload = serde_json::json!({
            "originalTransactionId": "2000000123456789",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "expiresDate": future_ms
        });
        let jws = sign_test_jws(&valid_payload, &leaf_der, &inter_der, &leaf_pkcs8);
        let bundles = vec!["net.prismworkspace.Prism".to_owned()];
        let products = vec!["net.prismworkspace.Prism.cloud_hub.monthly".to_owned()];

        let tx =
            verify_storekit2_jws_with_root(&jws, &root_der, &bundles, &products, now_secs).unwrap();
        assert_eq!(tx.original_transaction_id, "2000000123456789");

        // Wrong root CA fails
        assert!(
            verify_storekit2_jws_with_root(
                &jws,
                APPLE_ROOT_CA_G3_DER,
                &bundles,
                &products,
                now_secs
            )
            .is_err()
        );

        // Tampered payload fails
        let mut parts: Vec<&str> = jws.split('.').collect();
        let tampered_b64 = BASE64URL.encode(
            serde_json::to_vec(&serde_json::json!({
                "originalTransactionId": "9999999999999999",
                "bundleId": "net.prismworkspace.Prism",
                "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
                "expiresDate": future_ms
            }))
            .unwrap(),
        );
        parts[1] = &tampered_b64;
        assert!(
            verify_storekit2_jws_with_root(
                &parts.join("."),
                &root_der,
                &bundles,
                &products,
                now_secs
            )
            .is_err()
        );

        // Expired subscription fails
        let expired_jws = sign_test_jws(
            &serde_json::json!({
                "originalTransactionId": "2000000123456789",
                "bundleId": "net.prismworkspace.Prism",
                "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
                "expiresDate": past_ms
            }),
            &leaf_der,
            &inter_der,
            &leaf_pkcs8,
        );
        assert!(
            verify_storekit2_jws_with_root(&expired_jws, &root_der, &bundles, &products, now_secs)
                .is_err()
        );

        // Revoked transaction fails
        let revoked_jws = sign_test_jws(
            &serde_json::json!({
                "originalTransactionId": "2000000123456789",
                "bundleId": "net.prismworkspace.Prism",
                "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
                "expiresDate": future_ms,
                "revocationDate": past_ms
            }),
            &leaf_der,
            &inter_der,
            &leaf_pkcs8,
        );
        assert!(
            verify_storekit2_jws_with_root(&revoked_jws, &root_der, &bundles, &products, now_secs)
                .is_err()
        );
    }

    #[tokio::test]
    async fn enforces_strict_tenant_isolation_and_replay_protection() {
        let dir = tempfile::tempdir().unwrap();
        let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
        let cfg = test_config(dir.path());
        let state = CloudState::new_with_root(cfg, root_der).unwrap();
        let mut app = cloud_router(state);

        // 1. Provision Tenant A via StoreKit 2 JWS
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let jws_a = sign_test_jws(
            &serde_json::json!({
                "originalTransactionId": "tx-household-alpha",
                "bundleId": "net.prismworkspace.Prism",
                "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
                "expiresDate": ((now_secs + 3600) as i64) * 1000
            }),
            &leaf_der,
            &inter_der,
            &leaf_pkcs8,
        );
        let req_a = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/cloud/provision")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "provider": "apple_storekit2",
                    "signed_transaction_jws": jws_a,
                    "device_name": "Alpha Phone"
                })
                .to_string(),
            ))
            .unwrap();
        let resp_a = app.call(req_a).await.unwrap();
        assert_eq!(resp_a.status(), StatusCode::CREATED);
        let body_a: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp_a.into_body(), 65536).await.unwrap()).unwrap();
        let tenant_a = body_a["tenant_id"].as_str().unwrap().to_owned();
        let token_a = body_a["token"].as_str().unwrap().to_owned();
        assert_eq!(body_a["status"], "provisioned");

        // 2. Replaying Tenant A's StoreKit JWS NEVER mints a rogue token
        let replay_req = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/cloud/provision")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "provider": "apple_storekit2",
                    "signed_transaction_jws": jws_a,
                    "device_name": "Rogue Phone"
                })
                .to_string(),
            ))
            .unwrap();
        let replay_resp = app.call(replay_req).await.unwrap();
        assert_eq!(replay_resp.status(), StatusCode::OK);
        let replay_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(replay_resp.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(replay_body["status"], "existing_household");
        assert!(replay_body.get("token").is_none());

        // 3. Provision Tenant B via invite code
        let req_b = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/cloud/provision")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({
                    "provider": "invite",
                    "invite_code": "beta-family-invite",
                    "household_seed": "b".repeat(64),
                    "device_name": "Beta Mac"
                })
                .to_string(),
            ))
            .unwrap();
        let resp_b = app.call(req_b).await.unwrap();
        assert_eq!(resp_b.status(), StatusCode::CREATED);
        let body_b: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp_b.into_body(), 65536).await.unwrap()).unwrap();
        let tenant_b = body_b["tenant_id"].as_str().unwrap().to_owned();
        let token_b = body_b["token"].as_str().unwrap().to_owned();
        assert_ne!(tenant_a, tenant_b);

        // 4. Tenant A can access its own /v1/backups (200)
        let ok_a = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/t/{tenant_a}/v1/backups"))
            .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.call(ok_a).await.unwrap().status(), StatusCode::OK);

        // 5. Cross-tenant isolation: Tenant A's token is REJECTED (401) on Tenant B
        let cross = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/t/{tenant_b}/v1/backups"))
            .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.call(cross).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );

        // 6. Tenant B can access its own /v1/backups (200)
        let ok_b = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/t/{tenant_b}/v1/backups"))
            .header(header::AUTHORIZATION, format!("Bearer {token_b}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.call(ok_b).await.unwrap().status(), StatusCode::OK);

        // 7. Admin routes are never exposed on public Cloud Hub routes
        let admin_probe = axum::http::Request::builder()
            .method("GET")
            .uri(format!("/t/{tenant_a}/admin/status"))
            .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.call(admin_probe).await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn cloud_dashboard_enforces_three_hub_cap_roles_grace_and_vault_export() {
        let dir = tempfile::tempdir().unwrap();
        let (root_der, _, _, _) = make_test_pki();
        let cfg = test_config(dir.path());
        let state = CloudState::new_with_root(cfg, root_der).unwrap();

        // Seed owner + co-admin + member sessions directly via ControlStore.
        let (owner_cookie, owner_csrf, member_cookie, member_csrf) = {
            let mut control = state.open_control().unwrap();
            let owner = control
                .upsert_oauth_account("apple", "owner-sub-1", Some("Matt"), Some("m@example.com"))
                .unwrap();
            control
                .set_entitlement(
                    &owner.id,
                    EntitlementStatus::Active,
                    "apple_storekit2",
                    None,
                    Some(now_seconds() + 3600),
                )
                .unwrap();
            let (otok, osess) = control.create_session(&owner.id).unwrap();

            let spouse = control
                .upsert_oauth_account("apple", "spouse-sub-2", Some("Kelsie"), None)
                .unwrap();
            let (mtok, msess) = control.create_session(&spouse.id).unwrap();
            (
                format!("{CLOUD_SESSION_COOKIE}={otok}"),
                osess.csrf_token,
                format!("{CLOUD_SESSION_COOKIE}={mtok}"),
                msess.csrf_token,
            )
        };

        let mut app = cloud_router(state.clone());

        // Mode endpoint identifies cloud mode cleanly.
        let mode_resp = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/mode")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mode_resp.status(), StatusCode::OK);
        let mode_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(mode_resp.into_body(), 16384).await.unwrap()).unwrap();
        assert_eq!(mode_json["mode"], "cloud");
        assert_eq!(mode_json["max_hubs_per_account"], 3);

        // Create 3 Cloud Hubs; 4th is rejected with 409 Conflict.
        let mut hub_ids = Vec::new();
        for i in 1..=3 {
            let req = axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "name": format!("Family Hub {i}") }).to_string(),
                ))
                .unwrap();
            let resp = app.call(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::CREATED);
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 16384).await.unwrap()).unwrap();
            hub_ids.push(body["hub"]["tenant_id"].as_str().unwrap().to_owned());
        }
        let fourth = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/hubs")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"Hub 4"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fourth.status(), StatusCode::CONFLICT);

        let tid = hub_ids[0].clone();

        // Owner generates a cloud pairing code and pairs a device via /t/{tid}/v1/pair.
        let pair_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/api/cloud/hubs/{tid}/pairing"))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pair_resp.status(), StatusCode::OK);
        let pair_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(pair_resp.into_body(), 65536).await.unwrap()).unwrap();
        let pairing_code = pair_json["pairing_code"].as_str().unwrap();
        assert!(pairing_code.starts_with("homeberry-cloud:v1|"));
        let secret = pairing_code.split('|').nth(2).unwrap();

        let device_token = "a".repeat(64);
        let paired_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/t/{tid}/v1/pair"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "invitation": secret,
                            "token": device_token,
                            "name": "Matt iPhone"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(paired_resp.status(), StatusCode::OK);

        // Device can mint a new pairing code directly in-app via Bearer token.
        let in_app_pair = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/v1/cloud/hubs/{tid}/pairing-code"))
                    .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(in_app_pair.status(), StatusCode::OK);

        // Upload an encrypted Prism v1 backup envelope.
        let mut fake_envelope = b"PRISM\x01\x02".to_vec();
        fake_envelope.extend_from_slice(&[0x42; 64]);
        let upload_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/t/{tid}/v1/backups"))
                    .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                    .body(Body::from(fake_envelope.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upload_resp.status(), StatusCode::OK);

        // Invite spouse as Co-Admin; Co-Admin can view status & export, but CANNOT delete Hub.
        let invite_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/api/cloud/hubs/{tid}/members/invite"))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"role":"co_admin","label":"Kelsie"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invite_resp.status(), StatusCode::OK);
        let invite_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(invite_resp.into_body(), 16384).await.unwrap())
                .unwrap();
        let invite_code = invite_json["invite"]["code"].as_str().unwrap();

        let accept_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/invites/accept")
                    .header(header::COOKIE, &member_cookie)
                    .header("x-csrf-token", &member_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "code": invite_code }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(accept_resp.status(), StatusCode::OK);

        let coadmin_delete = app
            .call(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/cloud/hubs/{tid}"))
                    .header(header::COOKIE, &member_cookie)
                    .header("x-csrf-token", &member_csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(coadmin_delete.status(), StatusCode::FORBIDDEN);

        // Transition owner entitlement into 30-day read-only grace period:
        // - Backup uploads return 402 Payment Required
        // - Backup downloads (GET) STILL succeed (200)
        // - Encrypted Vault Export (.tar.gz) STILL succeeds (200) and contains manifest + ciphertext!
        {
            let mut control = state.open_control().unwrap();
            let owner = control
                .upsert_oauth_account("apple", "owner-sub-1", None, None)
                .unwrap();
            control
                .set_entitlement(
                    &owner.id,
                    EntitlementStatus::GraceReadonly,
                    "apple_storekit2",
                    None,
                    Some(now_seconds() - 60),
                )
                .unwrap();
        }

        let blocked_write = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/t/{tid}/v1/backups"))
                    .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                    .body(Body::from(fake_envelope.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked_write.status(), StatusCode::PAYMENT_REQUIRED);

        let allowed_read = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/t/{tid}/v1/backups"))
                    .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(allowed_read.status(), StatusCode::OK);

        let export_resp = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/api/cloud/hubs/{tid}/export"))
                    .header(header::COOKIE, &owner_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(export_resp.status(), StatusCode::OK);
        let gz_bytes = to_bytes(export_resp.into_body(), 1024 * 1024).await.unwrap();
        let mut archive = tar::Archive::new(GzDecoder::new(&gz_bytes[..]));
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains(&"manifest.json".to_owned()));
        assert!(names.contains(&"README.txt".to_owned()));
        assert!(names.iter().any(|n| n.ends_with(".prismbackup")));
    }
}
