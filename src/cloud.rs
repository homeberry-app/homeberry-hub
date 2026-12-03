//! Zero-knowledge multi-tenant Cloud Hub (`homeberry-hub serve-cloud`).
//!
//! Architecture & trust boundaries:
//! - Strict per-tenant storage isolation: every household lives under
//!   `<data_dir>/tenants/<64-hex-tenant-id>/` with its own private SQLite DB (`0700`),
//!   its own `PresenceHub`, its own `RelayEventBus`, its own `Enrollments`, and scoped
//!   per-device bearer tokens. Zero shared household SQL tables exist.
//! - Zero-knowledge content: reuses `gateway::handle_cloud_device_request` directly so
//!   every backup archive and sync mailbox envelope is validated ciphertext encrypted
//!   on the user's devices before upload. The Cloud Hub never sees notes, keys, or spaces.
//! - Zero-account provisioning: Apple StoreKit 2 signed JWS transactions are verified
//!   cryptographically against the embedded Apple Root CA - G3 (`x5c` + ES256), deriving
//!   `tenant_id = HMAC-SHA256(CLOUD_TENANT_SECRET, "apple:" + originalTransactionId)`
//!   without storing email addresses, Apple IDs, or names.
//! - Replay-safe ownership: only the first bootstrap of a new tenant mints a vault token.
//!   Subsequent calls for an existing household never silently mint tokens — additional
//!   devices join via owner device approval (`/v1/enroll/...`) or in-person QR linking.

use axum::{
    Json, Router,
    extract::{Path as AxumPath, Request, State},
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL},
};
use hmac::{Hmac, Mac};
use homeberry_hub::{PairRequest, Result, Store, admin_auth, private_directory, random_secret};
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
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

#[derive(Clone, Debug)]
pub struct CloudConfig {
    pub listen: SocketAddr,
    pub public_url: String,
    pub data_dir: PathBuf,
    pub tenant_secret: Vec<u8>,
    pub allowed_bundle_ids: Vec<String>,
    pub allowed_product_ids: Vec<String>,
    pub invite_codes: Vec<String>,
    pub max_tenants: usize,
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

        let max_tenants = non_empty_env("CLOUD_MAX_TENANTS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);

        Ok(Self {
            listen,
            public_url,
            data_dir,
            tenant_secret,
            allowed_bundle_ids,
            allowed_product_ids,
            invite_codes,
            max_tenants,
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
        use std::io::Write;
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

    // Verify certificate chain to pinned Apple Root CA - G3.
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
        // Apple StoreKit signing certificates sometimes omit ExtendedKeyUsage client_auth;
        // verify with explicit EKU OID 1.2.840.113635.100.6.11.1 (App Store receipt/JWS signing)
        // or empty EKU requirement while still strictly verifying chain + validity + root pin.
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

    // Verify ES256 signature over `<header>.<payload>`.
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
    pub root_ca_der: Arc<Vec<u8>>,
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
        Ok(Self {
            config: Arc::new(config),
            tenants_dir,
            root_ca_der: Arc::new(root_ca_der),
            runtimes: Arc::new(RwLock::new(HashMap::new())),
            provision_limiter: Arc::new(Mutex::new(ProvisionRateLimiter::new(30))),
            bootstrap_lock: Arc::new(Mutex::new(())),
        })
    }

    fn tenant_dir(&self, tenant_id: &str) -> PathBuf {
        self.tenants_dir.join(tenant_id)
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
            slots: Arc::new(Semaphore::new(32)),
            gateway: crate::gateway::Gateway {
                endpoint,
                fingerprint: tenant_id.to_owned(),
                alive: Arc::new(AtomicBool::new(true)),
                enrollments: Arc::new(Mutex::new(crate::enrollment::Enrollments::default())),
                events: crate::events::EventLog::default(),
                sessions: Arc::new(admin_auth::AdminSessions::default()),
                presence: Arc::new(Mutex::new(crate::gateway::PresenceHub::default())),
                relay_bus: Arc::new(crate::gateway::RelayEventBus::default()),
                relay_connector: crate::relay_connector::RelayConnectorManager::new(&dir),
            },
        };
        let mut guard = self.runtimes.write().unwrap();
        let entry = guard
            .entry(tenant_id.to_owned())
            .or_insert_with(|| service.clone());
        Some(entry.clone())
    }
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
}

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
enum ProvisionRequest {
    AppleStorekit2 {
        signed_transaction_jws: String,
        #[serde(default)]
        device_name: Option<String>,
    },
    Invite {
        invite_code: String,
        household_seed: String,
        #[serde(default)]
        device_name: Option<String>,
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
    message: Option<&'static str>,
}

fn cloud_err(status: StatusCode, error: &'static str) -> (StatusCode, Json<serde_json::Value>) {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": error })),
    )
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
    })
}

async fn handle_provision(
    State(state): State<CloudState>,
    Json(req): Json<ProvisionRequest>,
) -> std::result::Result<(StatusCode, Json<ProvisionResponse>), (StatusCode, Json<serde_json::Value>)>
{
    if !state.provision_limiter.lock().unwrap().allow() {
        return Err(cloud_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many provisioning requests; try again shortly",
        ));
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (tenant_id, raw_device_name) = match req {
        ProvisionRequest::AppleStorekit2 {
            signed_transaction_jws,
            device_name,
        } => {
            let tx = verify_storekit2_jws_with_root(
                &signed_transaction_jws,
                &state.root_ca_der,
                &state.config.allowed_bundle_ids,
                &state.config.allowed_product_ids,
                now_secs,
            )
            .map_err(|_| {
                cloud_err(
                    StatusCode::UNAUTHORIZED,
                    "Apple StoreKit 2 receipt verification failed",
                )
            })?;
            let id = derive_tenant_id(
                &state.config.tenant_secret,
                "apple",
                &tx.original_transaction_id,
            );
            (id, device_name)
        }
        ProvisionRequest::Invite {
            invite_code,
            household_seed,
            device_name,
        } => {
            if state.config.invite_codes.is_empty() {
                return Err(cloud_err(
                    StatusCode::FORBIDDEN,
                    "invite provisioning is not enabled on this Cloud Hub",
                ));
            }
            let code_ok = state
                .config
                .invite_codes
                .iter()
                .any(|c| ct_eq_str(c, invite_code.trim()));
            if !code_ok {
                return Err(cloud_err(StatusCode::UNAUTHORIZED, "invalid invite code"));
            }
            if !is_valid_tenant_id(&household_seed) {
                return Err(cloud_err(
                    StatusCode::BAD_REQUEST,
                    "household_seed must be 64 lowercase hex characters",
                ));
            }
            let subject = format!("{}:{}", invite_code.trim(), household_seed);
            let id = derive_tenant_id(&state.config.tenant_secret, "invite", &subject);
            (id, device_name)
        }
    };

    let device_name = raw_device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 60 && !s.chars().any(char::is_control))
        .unwrap_or("Primary Device")
        .to_owned();

    let state_clone = state.clone();
    let tid = tenant_id.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Option<String>> {
        let _guard = state_clone.bootstrap_lock.lock().unwrap();
        let dir = state_clone.tenant_dir(&tid);
        let is_new_dir = !dir.exists();
        if is_new_dir && state_clone.count_existing_tenants() >= state_clone.config.max_tenants {
            return Err("cloud hub tenant capacity reached".into());
        }
        private_directory(&dir)?;
        let mut store = Store::open(&dir)?;
        store.set_network_enabled(true)?;
        if store.has_paired_devices()? {
            // Replay protection: never silently mint a token on an already-claimed household.
            return Ok(None);
        }
        let (invitation, _) = store.create_pairing()?;
        let token = random_secret()?;
        store.pair(PairRequest {
            invitation,
            token: token.clone(),
            name: device_name,
        })?;
        Ok(Some(token))
    })
    .await
    .map_err(|_| {
        cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "provisioning task failed",
        )
    })?;

    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    match outcome {
        Ok(Some(token)) => {
            let _ = state.get_or_load_tenant_service(&tenant_id);
            Ok((
                StatusCode::CREATED,
                Json(ProvisionResponse {
                    ok: true,
                    status: "provisioned",
                    tenant_id,
                    endpoint,
                    token: Some(token),
                    is_owner_bootstrap: true,
                    message: None,
                }),
            ))
        }
        Ok(None) => Ok((
            StatusCode::OK,
            Json(ProvisionResponse {
                ok: true,
                status: "existing_household",
                tenant_id,
                endpoint,
                token: None,
                is_owner_bootstrap: false,
                message: Some(
                    "This Cloud Hub is already active. Link this device via QR code or approve it from an existing device.",
                ),
            }),
        )),
        Err(err) if err.to_string().contains("capacity") => Err(cloud_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "cloud hub tenant capacity reached",
        )),
        Err(_) => Err(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not provision cloud hub tenant",
        )),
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

    // Never expose admin endpoints on public multi-tenant routes.
    if request.uri().path().starts_with("/admin/") || request.uri().path() == "/" {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "not found" })),
        )
            .into_response();
    }

    crate::gateway::handle_cloud_device_request(service, request).await
}

pub fn cloud_router(state: CloudState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/v1/cloud/provision", post(handle_provision))
        .route("/t/{tenant_id}/{*rest}", any(handle_tenant_route))
        .with_state(state)
}

pub fn run_serve_cloud() -> Result<()> {
    let config = CloudConfig::from_env()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let state = CloudState::new(config.clone())?;
        let listener = TcpListener::bind(config.listen).await?;
        println!(
            "Homeberry Cloud Hub v{} listening on {} (public: {}, tenants: {})",
            env!("CARGO_PKG_VERSION"),
            listener.local_addr()?,
            config.public_url,
            state.count_existing_tenants()
        );
        axum::serve(listener, cloud_router(state)).await?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::header;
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
            "productId": "net.prismworkspace.cloud.monthly",
            "expiresDate": future_ms
        });
        let jws = sign_test_jws(&valid_payload, &leaf_der, &inter_der, &leaf_pkcs8);
        let bundles = vec!["net.prismworkspace.Prism".to_owned()];
        let products = vec!["net.prismworkspace.cloud.monthly".to_owned()];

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
                "productId": "net.prismworkspace.cloud.monthly",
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
                "productId": "net.prismworkspace.cloud.monthly",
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
                "productId": "net.prismworkspace.cloud.monthly",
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
        let cfg = CloudConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: "https://cloud.homeberry.app".to_owned(),
            data_dir: dir.path().to_path_buf(),
            tenant_secret: b"unit-test-cloud-secret-at-least-32-bytes".to_vec(),
            allowed_bundle_ids: vec!["net.prismworkspace.Prism".to_owned()],
            allowed_product_ids: vec!["net.prismworkspace.cloud.monthly".to_owned()],
            invite_codes: vec!["beta-family-invite".to_owned()],
            max_tenants: 16,
        };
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
                "productId": "net.prismworkspace.cloud.monthly",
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
}
