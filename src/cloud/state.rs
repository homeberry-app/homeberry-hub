use crate::cloud_control::{
    ControlStore, DeletedAccountRecord, TenantPolicySnapshot, TenantWriteAccess,
};
use crate::cloud_oauth::AppleOAuthProvider;
use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{
    Result, Store, admin_auth, digest, lock_unpoisoned, now_seconds, private_directory,
    read_unpoisoned, write_unpoisoned,
};
use std::{
    collections::HashMap,
    fs,
    ops::Deref,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock, atomic::AtomicBool},
};
use tokio::sync::Semaphore;

use super::config::{
    APPLE_ROOT_CA_G3_DER, CLOUD_SESSION_COOKIE, CloudConfig, ct_eq_str, is_valid_tenant_id,
};
use super::http::{access_denied_info, is_safe_tenant_path_segment};
use super::policy::{KeyedRateLimiter, ProvisionRateLimiter, TenantPolicyCache as PolicyCache};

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
    pub(in crate::cloud) auth_limiter: Mutex<ProvisionRateLimiter>,
    pub(in crate::cloud) hub_create_limiter: Mutex<ProvisionRateLimiter>,
    pub(in crate::cloud) invite_limiter: Mutex<ProvisionRateLimiter>,
    pub(in crate::cloud) invite_account_limiter: Mutex<KeyedRateLimiter>,
    pub(in crate::cloud) quota_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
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
            auth_limiter: Mutex::new(ProvisionRateLimiter::new(60)),
            hub_create_limiter: Mutex::new(ProvisionRateLimiter::new(60)),
            invite_limiter: Mutex::new(ProvisionRateLimiter::new(60)),
            invite_account_limiter: Mutex::new(KeyedRateLimiter::new(10)),
            quota_locks: Mutex::new(HashMap::new()),
            bootstrap_lock: Mutex::new(()),
        })))
    }

    pub(super) fn account_quota_lock(&self, owner_account_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = lock_unpoisoned(&self.quota_locks);
        if !guard.contains_key(owner_account_id) && guard.len() > 256 {
            guard.retain(|_, v| Arc::strong_count(v) > 1);
        }
        guard
            .entry(owner_account_id.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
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
