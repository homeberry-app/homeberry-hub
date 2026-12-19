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

mod apple_jws;
mod auth;
mod config;
mod hubs;
mod members;
mod policy;
#[cfg(test)]
mod tests;
mod webhooks;

pub use config::CloudConfig;
#[cfg(test)]
pub use config::derive_tenant_id;

use crate::cloud_control::{
    CloudSessionInfo, ControlStore, DeletedAccountRecord, MAX_HUBS_PER_ACCOUNT,
    TenantPolicySnapshot, TenantWriteAccess,
};
use crate::cloud_oauth::{AppleOAuthProvider, OAuthProvider};
use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Path as AxumPath, Request, State},
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{any, delete, get, patch, post},
};
use homeberry_hub::{
    Result, Store, admin_auth, digest, now_seconds, private_directory, read_unpoisoned, web_assets,
    write_unpoisoned,
};
use qrcode::{QrCode, render::svg};
use serde::Serialize;
use std::{
    collections::HashMap,
    fs,
    ops::Deref,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock, atomic::AtomicBool},
};
use tokio::{net::TcpListener, sync::Semaphore};

use config::{
    APPLE_ROOT_CA_G3_DER, CLOUD_CSP, CLOUD_SESSION_COOKIE, ct_eq_str, is_valid_tenant_id,
};
use policy::{ProvisionRateLimiter, TenantPolicyCache as PolicyCache};

pub struct CloudStateInner {
    pub config: CloudConfig,
    pub tenants_dir: PathBuf,
    pub control_db_path: PathBuf,
    pub root_ca_der: Vec<u8>,
    pub apple_oauth: AppleOAuthProvider,
    pub policy_cache: PolicyCache,
    pub(in crate::cloud) runtimes: RwLock<HashMap<String, crate::gateway::Service>>,
    pub(in crate::cloud) provision_limiter: Mutex<ProvisionRateLimiter>,
    pub(in crate::cloud) webhook_limiter: Mutex<ProvisionRateLimiter>,
    pub(in crate::cloud) bootstrap_lock: Mutex<()>,
}

#[derive(Clone)]
pub struct CloudState(Arc<CloudStateInner>);

impl Deref for CloudState {
    type Target = CloudStateInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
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
        let apple_oauth = AppleOAuthProvider::new(config.apple_oauth.clone());
        Ok(Self(Arc::new(CloudStateInner {
            config,
            tenants_dir,
            control_db_path,
            root_ca_der,
            apple_oauth,
            policy_cache: PolicyCache::default(),
            runtimes: RwLock::new(HashMap::new()),
            provision_limiter: Mutex::new(ProvisionRateLimiter::new(60)),
            webhook_limiter: Mutex::new(ProvisionRateLimiter::new(240)),
            bootstrap_lock: Mutex::new(()),
        })))
    }

    pub(super) fn open_control(&self) -> Result<ControlStore> {
        ControlStore::open(&self.control_db_path)
    }

    pub(super) fn tenant_dir(&self, tenant_id: &str) -> PathBuf {
        self.tenants_dir.join(tenant_id)
    }

    pub(super) fn is_admin_subject(&self, subject: &str) -> bool {
        let hashed = digest(subject.as_bytes());
        self.config
            .admin_subs
            .iter()
            .any(|allowed| ct_eq_str(allowed, subject) || ct_eq_str(allowed, &hashed))
    }

    pub(super) fn is_valid_invite_code(&self, code: &str) -> bool {
        !self.config.invite_codes.is_empty()
            && self
                .config
                .invite_codes
                .iter()
                .any(|c| ct_eq_str(c, code.trim()))
    }

    pub(super) fn count_existing_tenants(&self) -> usize {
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

    pub(super) fn get_or_load_tenant_service(
        &self,
        tenant_id: &str,
    ) -> Option<crate::gateway::Service> {
        if !is_valid_tenant_id(tenant_id) {
            return None;
        }
        if let Some(existing) = read_unpoisoned(&self.runtimes).get(tenant_id).cloned() {
            return Some(existing);
        }
        let dir = self.tenant_dir(tenant_id);
        if !dir.is_dir() {
            return None;
        }
        let endpoint = format!("{}/t/{tenant_id}", self.config.public_url);
        let state_for_checker = self.clone();
        let tid_for_checker = tenant_id.to_owned();
        let access_checker: crate::gateway::AccessChecker = Arc::new(move || {
            state_for_checker.check_tenant_stream_access_blocking(&tid_for_checker)
        });
        let service = crate::gateway::Service::new(
            dir.clone(),
            Arc::new(Semaphore::new(16)),
            crate::gateway::Gateway::new(crate::gateway::GatewayInner {
                endpoint,
                fingerprint: tenant_id.to_owned(),
                alive: Arc::new(AtomicBool::new(true)),
                enrollments: Arc::new(Mutex::new(crate::enrollment::Enrollments::default())),
                events: crate::events::EventLog::default(),
                sessions: Arc::new(admin_auth::AdminSessions::default()),
                presence: Arc::new(Mutex::new(crate::gateway::PresenceHub::default())),
                relay_bus: Arc::new(crate::gateway::RelayEventBus::default()),
                body_guard: Arc::new(crate::gateway::BodyDownloadGuard::default()),
                rate_limiter: Arc::new(crate::gateway::TenantRateLimiter::default()),
                relay_connector: crate::relay_connector::RelayConnectorManager::new(&dir),
            }),
            Some(self.config.default_quota_bytes),
            Some(access_checker),
        );
        let mut guard = write_unpoisoned(&self.runtimes);
        let entry = guard
            .entry(tenant_id.to_owned())
            .or_insert_with(|| service.clone());
        Some(entry.clone())
    }

    pub(super) fn remove_tenant_runtime(&self, tenant_id: &str) {
        self.policy_cache.invalidate_tenant(tenant_id);
        if let Some(service) = write_unpoisoned(&self.runtimes).remove(tenant_id) {
            service
                .gateway
                .alive
                .store(false, std::sync::atomic::Ordering::SeqCst);
            service
                .gateway
                .relay_bus
                .notify_access_changed("hub_deleted", "deleted", None);
        }
    }

    pub(super) fn purge_tenant_runtime_and_dir(&self, tenant_id: &str) -> Result<()> {
        self.remove_tenant_runtime(tenant_id);
        if is_safe_tenant_path_segment(tenant_id) {
            let dir = self.tenant_dir(tenant_id);
            if dir.exists() {
                fs::remove_dir_all(&dir)?;
            }
        }
        self.remove_tenant_runtime(tenant_id);
        Ok(())
    }

    pub(super) fn finish_account_deletion(
        &self,
        record: DeletedAccountRecord,
    ) -> Result<DeletedAccountRecord> {
        let mut first_err: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        for tid in &record.deleted_tenant_ids {
            if let Err(err) = self.purge_tenant_runtime_and_dir(tid)
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        for (tid, vid) in &record.revoked_member_devices {
            if is_safe_tenant_path_segment(tid) {
                let dir = self.tenant_dir(tid);
                if dir.is_dir()
                    && let Ok(mut store) = Store::open(&dir)
                {
                    let _ = store.revoke(vid);
                }
            }
            if let Some(service) = read_unpoisoned(&self.runtimes).get(tid).cloned() {
                service.gateway.relay_bus.notify_device_revoked(vid);
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(record)
    }

    pub(super) fn delete_account_blocking(&self, account_id: &str) -> Result<DeletedAccountRecord> {
        let record = {
            let mut control = self.open_control()?;
            control.delete_account(account_id)?
        };
        if !record.deleted_account {
            return Ok(record);
        }
        self.finish_account_deletion(record)
    }

    pub(super) fn delete_oauth_account_blocking(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<DeletedAccountRecord> {
        let record = {
            let mut control = self.open_control()?;
            let Some(account_id) = control.find_account_id_by_oauth(provider, subject)? else {
                return Ok(DeletedAccountRecord::default());
            };
            control.delete_account(&account_id)?
        };
        if !record.deleted_account {
            return Ok(record);
        }
        self.finish_account_deletion(record)
    }

    /// Resolves a tenant's cached entitlement + storage quota policy, failing closed with `503`
    /// if the control database is unavailable rather than permitting unverified writes.
    pub(super) async fn resolve_tenant_policy(
        &self,
        tenant_id: &str,
    ) -> std::result::Result<Option<TenantPolicySnapshot>, Box<Response>> {
        if let Some(cached) = self.policy_cache.get(tenant_id) {
            return Ok(Some(cached));
        }
        let state_clone = self.clone();
        let tid = tenant_id.to_owned();
        let leeway = self.config.webhook_expiry_leeway_secs;
        let fetched =
            tokio::task::spawn_blocking(move || -> Result<Option<TenantPolicySnapshot>> {
                let mut control = state_clone.open_control()?;
                control.tenant_policy(&tid, now_seconds(), leeway)
            })
            .await;
        match fetched {
            Ok(Ok(Some(snapshot))) => {
                self.policy_cache
                    .put(tenant_id, snapshot.clone(), now_seconds(), leeway);
                Ok(Some(snapshot))
            }
            Ok(Ok(None)) => Ok(None),
            _ => {
                let mut resp = (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({
                        "ok": false,
                        "code": "control_store_busy",
                        "error": "Cloud Hub control store is temporarily busy; retry shortly."
                    })),
                )
                    .into_response();
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("2"));
                Err(Box::new(resp))
            }
        }
    }

    fn check_tenant_stream_access_blocking(
        &self,
        tenant_id: &str,
    ) -> std::result::Result<(), crate::gateway::AccessDeniedInfo> {
        let policy = if let Some(cached) = self.policy_cache.get(tenant_id) {
            Some(cached)
        } else {
            let now = now_seconds();
            let leeway = self.config.webhook_expiry_leeway_secs;
            let loaded = self
                .open_control()
                .and_then(|mut c| c.tenant_policy(tenant_id, now, leeway));
            match loaded {
                Ok(Some(snapshot)) => {
                    self.policy_cache
                        .put(tenant_id, snapshot.clone(), now, leeway);
                    Some(snapshot)
                }
                Ok(None) => None,
                Err(_) => {
                    // Fail closed if policy check cannot verify active entitlement.
                    return Err(crate::gateway::AccessDeniedInfo {
                        code: "control_store_busy",
                        access_state: "unavailable",
                        grace_until: None,
                        error: "Cloud Hub control store temporarily unavailable.",
                    });
                }
            }
        };
        match policy.map(|p| p.access) {
            Some(TenantWriteAccess::Allowed { .. }) => Ok(()),
            Some(access) => Err(access_denied_info(&access)),
            None => Err(crate::gateway::AccessDeniedInfo {
                code: "subscription_expired",
                access_state: "expired",
                grace_until: None,
                error: "Cloud Hub subscription expired.",
            }),
        }
    }

    /// Invalidates cached policies for all affected tenants and broadcasts an entitlement
    /// downgrade notice on active tenant `RelayEventBus`es so live WebSockets close immediately.
    /// Runs control-plane SQLite lookups off the Tokio async worker thread via `spawn_blocking`.
    pub(super) async fn notify_tenants_of_policy_change(&self, tenant_ids: Vec<String>) {
        if tenant_ids.is_empty() {
            return;
        }
        let state_clone = self.clone();
        let _ = tokio::task::spawn_blocking(move || {
            state_clone.notify_tenants_of_policy_change_blocking(&tenant_ids);
        })
        .await;
    }

    fn notify_tenants_of_policy_change_blocking(&self, tenant_ids: &[String]) {
        if tenant_ids.is_empty() {
            return;
        }
        let now = now_seconds();
        let leeway = self.config.webhook_expiry_leeway_secs;
        let mut control = self.open_control().ok();
        for tid in tenant_ids {
            self.policy_cache.invalidate_tenant(tid);
            let policy = control
                .as_mut()
                .and_then(|c| c.tenant_policy(tid, now, leeway).ok())
                .flatten();
            if let Some(ref snapshot) = policy {
                self.policy_cache.put(tid, snapshot.clone(), now, leeway);
            }
            if let Some(service) = read_unpoisoned(&self.runtimes).get(tid).cloned()
                && let Some(ref snapshot) = policy
                && !snapshot.access.is_allowed()
            {
                let info = access_denied_info(&snapshot.access);
                service.gateway.events.record(
                    "warn",
                    "billing",
                    format!(
                        "Propagated entitlement change to active streams ({})",
                        info.code
                    ),
                );
                service.gateway.relay_bus.notify_access_changed(
                    info.code,
                    info.access_state,
                    info.grace_until,
                );
            }
        }
    }

    pub(super) async fn invalidate_account_tenants(&self, account_id: String) {
        let state_clone = self.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut control) = state_clone.open_control()
                && let Ok(hubs) = control.list_hubs_for_account(&account_id)
            {
                let ids: Vec<String> = hubs.into_iter().map(|h| h.tenant_id).collect();
                state_clone.notify_tenants_of_policy_change_blocking(&ids);
            }
        })
        .await;
    }

    pub(super) fn cookie_secure_flag(&self) -> &'static str {
        if self.config.public_url.starts_with("https://") {
            "; Secure"
        } else {
            ""
        }
    }

    pub(super) fn session_cookie(&self, token: &str) -> String {
        format!(
            "{CLOUD_SESSION_COOKIE}={token}; HttpOnly{}; SameSite=Lax; Path=/; Max-Age=1209600",
            self.cookie_secure_flag()
        )
    }

    pub(super) fn clear_session_cookie(&self) -> String {
        format!(
            "{CLOUD_SESSION_COOKIE}=; HttpOnly{}; SameSite=Lax; Path=/; Max-Age=0",
            self.cookie_secure_flag()
        )
    }
}

pub(super) fn is_safe_tenant_path_segment(tenant_id: &str) -> bool {
    !tenant_id.is_empty()
        && tenant_id != "."
        && tenant_id != ".."
        && !tenant_id.contains(['/', '\\'])
}

pub(super) fn delete_account_json(record: &DeletedAccountRecord) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "deleted_account": record.deleted_account,
        "deleted_hubs": record.deleted_tenant_ids.len() as u64,
        "removed_memberships": record.removed_memberships,
    })
}

pub(super) fn cloud_err(status: StatusCode, error: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": error.into() })),
    )
        .into_response()
}

pub(super) fn cloud_coded_err(
    status: StatusCode,
    code: &'static str,
    error: impl Into<String>,
) -> Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "code": code,
            "error": error.into(),
        })),
    )
        .into_response()
}

pub(super) fn access_denied_info(access: &TenantWriteAccess) -> crate::gateway::AccessDeniedInfo {
    match access {
        TenantWriteAccess::Allowed { .. } => crate::gateway::AccessDeniedInfo {
            code: "active",
            access_state: "active",
            grace_until: None,
            error: "",
        },
        TenantWriteAccess::GraceReadonly {
            grace_until,
            in_billing_retry: true,
        } => crate::gateway::AccessDeniedInfo {
            code: "subscription_billing_retry",
            access_state: "billing_retry",
            grace_until: Some(*grace_until),
            error: "Cloud Hub subscription renewal failed — billing retry and 30-day read-only grace active. Backups remain downloadable while Apple retries payment.",
        },
        TenantWriteAccess::GraceReadonly {
            grace_until,
            in_billing_retry: false,
        } => crate::gateway::AccessDeniedInfo {
            code: "subscription_grace_readonly",
            access_state: "grace_readonly",
            grace_until: Some(*grace_until),
            error: "Cloud Hub subscription expired — read-only grace period active. Backups remain downloadable for 30 days. Renew or switch to a self-hosted Hub.",
        },
        TenantWriteAccess::Revoked { .. } => crate::gateway::AccessDeniedInfo {
            code: "subscription_revoked",
            access_state: "revoked",
            grace_until: None,
            error: "Cloud Hub subscription was refunded or revoked (including Apple Family Sharing changes). Renew in Homeberry or switch to a self-hosted Hub.",
        },
        TenantWriteAccess::Expired => crate::gateway::AccessDeniedInfo {
            code: "subscription_expired",
            access_state: "expired",
            grace_until: None,
            error: "Cloud Hub subscription expired. Renew in Homeberry or switch to a self-hosted Hub.",
        },
    }
}

pub(super) fn access_denied_response(access: &TenantWriteAccess) -> Response {
    let info = access_denied_info(access);
    let mut body = serde_json::json!({
        "ok": false,
        "code": info.code,
        "access_state": info.access_state,
        "error": info.error,
    });
    if let Some(grace_until) = info.grace_until
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("grace_until".into(), serde_json::json!(grace_until));
    }
    if let TenantWriteAccess::GraceReadonly {
        in_billing_retry, ..
    } = access
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "in_billing_retry".into(),
            serde_json::json!(in_billing_retry),
        );
    }
    if let TenantWriteAccess::Revoked {
        revoked_at: Some(ts),
    } = access
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("revoked_at".into(), serde_json::json!(ts));
    }
    (StatusCode::PAYMENT_REQUIRED, Json(body)).into_response()
}

fn cloud_static_response(
    status: StatusCode,
    body: impl Into<Body>,
    content_type: &'static str,
) -> Response {
    let mut response = (status, body.into()).into_response();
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

pub(super) fn extract_cloud_session_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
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

pub(super) async fn require_session(
    state: &CloudState,
    headers: &axum::http::HeaderMap,
    require_csrf: bool,
) -> std::result::Result<(CloudSessionInfo, String), Box<Response>> {
    let Some(token) = extract_cloud_session_cookie(headers) else {
        return Err(Box::new(cloud_err(
            StatusCode::UNAUTHORIZED,
            "sign in required",
        )));
    };
    let token_clone = token.clone();
    let state_clone = state.clone();
    let session = tokio::task::spawn_blocking(move || -> Result<Option<CloudSessionInfo>> {
        let mut control = state_clone.open_control()?;
        control.validate_session(&token_clone)
    })
    .await
    .map_err(|_| {
        Box::new(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session lookup failed",
        ))
    })?
    .map_err(|_| {
        Box::new(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session lookup failed",
        ))
    })?;

    let Some(session) = session else {
        return Err(Box::new(cloud_err(
            StatusCode::UNAUTHORIZED,
            "session expired",
        )));
    };

    if require_csrf {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq_str(csrf, &session.csrf_token) {
            return Err(Box::new(cloud_err(
                StatusCode::FORBIDDEN,
                "invalid CSRF token",
            )));
        }
    }

    Ok((session, token))
}

pub(super) fn render_qr_svg(code: &str) -> Result<String> {
    let qr = QrCode::new(code.as_bytes()).map_err(|_| "failed to encode QR code")?;
    let image = qr
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#111111"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

pub(super) fn format_cloud_pairing_code(endpoint: &str, secret: &str, expires: i64) -> String {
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
        "default_quota_bytes": state.config.default_quota_bytes,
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
    let path = request.uri().path();
    let Some(asset) = web_assets::lookup(path) else {
        return cloud_err(StatusCode::NOT_FOUND, "not found");
    };
    let body: &'static [u8] = if method == Method::HEAD {
        &[]
    } else {
        asset.bytes
    };
    let mut resp = cloud_static_response(StatusCode::OK, body, asset.content_type);
    if asset.is_service_worker {
        resp.headers_mut().insert(
            header::HeaderName::from_static("service-worker-allowed"),
            header::HeaderValue::from_static("/"),
        );
    }
    resp
}

async fn handle_tenant_route(
    State(state): State<CloudState>,
    AxumPath((tenant_id, rest)): AxumPath<(String, String)>,
    mut request: Request,
) -> Response {
    let Some(mut service) = state.get_or_load_tenant_service(&tenant_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "code": "tenant_not_found", "error": "tenant not found" })),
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
            Json(
                serde_json::json!({ "ok": false, "code": "invalid_path", "error": "invalid path" }),
            ),
        )
            .into_response();
    };
    *request.uri_mut() = new_uri;

    let inner_path = request.uri().path().to_owned();
    // Never expose admin endpoints on public multi-tenant routes.
    if inner_path.starts_with("/admin/") || inner_path == "/" {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "code": "not_found", "error": "not found" })),
        )
            .into_response();
    }

    // Resolve cached entitlement & household quota policy (fails closed with 503 if control DB is unavailable).
    let policy = match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(p)) => p,
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    };

    let is_grace_readable = matches!(*request.method(), Method::GET | Method::HEAD)
        && (inner_path == "/v1/backups"
            || inner_path.starts_with("/v1/backups/")
            || inner_path == "/v1/manage/overview");

    match &policy.access {
        TenantWriteAccess::Allowed { .. } => {}
        TenantWriteAccess::GraceReadonly { .. } => {
            if !is_grace_readable {
                let info = access_denied_info(&policy.access);
                service.gateway.events.record(
                    "warn",
                    "billing",
                    format!("Blocked sync/write during read-only grace ({})", info.code),
                );
                return access_denied_response(&policy.access);
            }
        }
        TenantWriteAccess::Revoked { .. } | TenantWriteAccess::Expired => {
            let info = access_denied_info(&policy.access);
            service.gateway.events.record(
                "warn",
                "billing",
                format!("Blocked tenant request ({})", info.code),
            );
            return access_denied_response(&policy.access);
        }
    }

    service.tenant_quota_bytes = Some(policy.quota_bytes);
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
                obj.insert(
                    "access_state".into(),
                    serde_json::json!(policy.access.access_state_str()),
                );
                obj.insert(
                    "grace_until".into(),
                    serde_json::json!(policy.access.grace_until()),
                );
                obj.insert("quota_bytes".into(), serde_json::json!(policy.quota_bytes));
            }
            return Json(json).into_response();
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "overview encoding failed" })),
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
        .route("/auth/apple/start", get(auth::handle_apple_oauth_start))
        .route(
            "/auth/apple/callback",
            post(auth::handle_apple_oauth_callback),
        )
        // App Store Server Notifications V2 & entitlement refresh
        .route(
            "/v1/cloud/webhooks/apple",
            post(webhooks::handle_apple_server_notification_v2),
        )
        .route(
            "/v1/cloud/entitlement/refresh",
            post(webhooks::handle_entitlement_refresh),
        )
        // Native app Cloud APIs
        .route("/v1/cloud/provision", post(auth::handle_provision))
        .route(
            "/v1/cloud/auth/apple-native",
            post(auth::handle_apple_native_auth),
        )
        .route("/v1/cloud/discover", post(auth::handle_cloud_discover))
        .route(
            "/v1/cloud/account/delete",
            post(auth::handle_native_delete_account),
        )
        .route(
            "/v1/cloud/account",
            delete(auth::handle_native_delete_account),
        )
        .route(
            "/v1/cloud/hubs/create",
            post(auth::handle_native_create_hub),
        )
        .route(
            "/v1/cloud/hubs/{tenant_id}/pairing-code",
            post(auth::handle_device_create_pairing_code),
        )
        // Web Dashboard multi-tenant APIs (session cookie + CSRF)
        .route("/api/cloud/logout", post(auth::handle_cloud_logout))
        .route(
            "/api/cloud/me",
            get(hubs::handle_cloud_me).delete(hubs::handle_cloud_delete_me),
        )
        .route(
            "/api/cloud/redeem-invite",
            post(hubs::handle_cloud_redeem_invite),
        )
        .route("/api/cloud/hubs", post(hubs::handle_cloud_create_hub))
        .route(
            "/api/cloud/hubs/{tenant_id}",
            patch(hubs::handle_cloud_update_hub).delete(hubs::handle_cloud_delete_hub),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/status",
            get(hubs::handle_cloud_hub_status),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/logs",
            get(hubs::handle_cloud_hub_logs),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/pairing",
            post(hubs::handle_cloud_hub_pairing),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/export",
            get(hubs::handle_cloud_export_vault),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/devices/{device_id}/revoke",
            post(hubs::handle_cloud_revoke_device),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/devices/{device_id}",
            patch(hubs::handle_cloud_rename_device),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/enroll/{enroll_id}/approve",
            post(hubs::handle_cloud_approve_enroll),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/enroll/{enroll_id}/reject",
            post(hubs::handle_cloud_reject_enroll),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members",
            get(members::handle_cloud_list_members),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members/invite",
            post(members::handle_cloud_invite_member),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members/{account_id}",
            patch(members::handle_cloud_update_member_role)
                .delete(members::handle_cloud_remove_member),
        )
        .route(
            "/api/cloud/invites/accept",
            post(members::handle_cloud_accept_invite),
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
        .worker_threads(4)
        .max_blocking_threads(32)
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
