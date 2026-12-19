mod admin;
mod api;
mod rate_limit;
mod stream;
#[cfg(test)]
mod tests;

use axum::{
    Router,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use homeberry_hub::{
    Result, Store, StoreError, admin_auth, digest, is_sqlite_busy_message, private_directory,
    random_secret,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    net::TcpListener,
    ops::Deref,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;

pub(crate) use api::handle_cloud_device_request;
pub use homeberry_sync_relay::presence::PresenceHub;
pub use rate_limit::{BodyDownloadGuard, RateLimitClass, TenantRateLimiter};
#[cfg(test)]
pub(crate) use stream::RelayEventKind;
pub use stream::{AccessChecker, AccessDeniedInfo, RelayEventBus};

#[derive(Serialize, Deserialize)]
struct Identity {
    certificate: String,
    key: String,
    fingerprint: String,
    hostname: String,
}

pub struct GatewayInner {
    pub endpoint: String,
    pub fingerprint: String,
    pub alive: Arc<AtomicBool>,
    pub enrollments: Arc<Mutex<crate::enrollment::Enrollments>>,
    pub events: crate::events::EventLog,
    pub sessions: Arc<admin_auth::AdminSessions>,
    pub presence: Arc<Mutex<PresenceHub>>,
    pub relay_bus: Arc<RelayEventBus>,
    pub body_guard: Arc<BodyDownloadGuard>,
    pub rate_limiter: Arc<TenantRateLimiter>,
    pub relay_connector: Arc<crate::relay_connector::RelayConnectorManager>,
}

#[derive(Clone)]
pub struct Gateway(Arc<GatewayInner>);

impl Gateway {
    pub fn new(inner: GatewayInner) -> Self {
        Self(Arc::new(inner))
    }
}

impl Deref for Gateway {
    type Target = GatewayInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(crate) struct ServiceInner {
    pub(crate) directory: PathBuf,
    pub(crate) slots: Arc<Semaphore>,
    pub(crate) gateway: Gateway,
    pub(crate) access_checker: Option<AccessChecker>,
}

#[derive(Clone)]
pub(crate) struct Service {
    inner: Arc<ServiceInner>,
    pub(crate) tenant_quota_bytes: Option<i64>,
    pub(crate) external_used_bytes: i64,
}

impl Service {
    pub(crate) fn new(
        directory: PathBuf,
        slots: Arc<Semaphore>,
        gateway: Gateway,
        tenant_quota_bytes: Option<i64>,
        access_checker: Option<AccessChecker>,
    ) -> Self {
        Self {
            inner: Arc::new(ServiceInner {
                directory,
                slots,
                gateway,
                access_checker,
            }),
            tenant_quota_bytes,
            external_used_bytes: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_access_checker(mut self, checker: AccessChecker) -> Self {
        let prev = self.inner;
        self.inner = Arc::new(ServiceInner {
            directory: prev.directory.clone(),
            slots: prev.slots.clone(),
            gateway: prev.gateway.clone(),
            access_checker: Some(checker),
        });
        self
    }

    #[cfg(test)]
    pub(crate) fn with_slots(mut self, slots: Arc<Semaphore>) -> Self {
        let prev = self.inner;
        self.inner = Arc::new(ServiceInner {
            directory: prev.directory.clone(),
            slots,
            gateway: prev.gateway.clone(),
            access_checker: prev.access_checker.clone(),
        });
        self
    }

    #[cfg(test)]
    pub(crate) fn with_rate_limiter(mut self, rate_limiter: Arc<TenantRateLimiter>) -> Self {
        let prev_gw = &self.inner.gateway;
        let next_gw = Gateway::new(GatewayInner {
            endpoint: prev_gw.endpoint.clone(),
            fingerprint: prev_gw.fingerprint.clone(),
            alive: prev_gw.alive.clone(),
            enrollments: prev_gw.enrollments.clone(),
            events: prev_gw.events.clone(),
            sessions: prev_gw.sessions.clone(),
            presence: prev_gw.presence.clone(),
            relay_bus: prev_gw.relay_bus.clone(),
            body_guard: prev_gw.body_guard.clone(),
            rate_limiter,
            relay_connector: prev_gw.relay_connector.clone(),
        });
        let prev = self.inner;
        self.inner = Arc::new(ServiceInner {
            directory: prev.directory.clone(),
            slots: prev.slots.clone(),
            gateway: next_gw,
            access_checker: prev.access_checker.clone(),
        });
        self
    }
}

impl Deref for Service {
    type Target = ServiceInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

fn identity(directory: &Path) -> Result<Identity> {
    private_directory(directory)?;
    let path = directory.join("tls-identity.json");
    if path.exists() {
        if fs::symlink_metadata(&path)?.file_type().is_symlink() {
            return Err("TLS identity cannot be a symbolic link".into());
        }
        return Ok(serde_json::from_slice(&fs::read(path)?)?);
    }
    let hostname = format!("homeberry-hub-{}.local", &random_secret()?[..16]);
    let generated = rcgen::generate_simple_self_signed(vec![
        hostname.clone(),
        "localhost".into(),
        "127.0.0.1".into(),
    ])?;
    let result = Identity {
        certificate: generated.cert.pem(),
        key: generated.signing_key.serialize_pem(),
        fingerprint: digest(generated.cert.der().as_ref()),
        hostname,
    };
    let staged = directory.join(format!("tls-identity-{}.tmp", random_secret()?));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&staged)?;
    file.write_all(&serde_json::to_vec(&result)?)?;
    file.sync_all()?;
    match fs::hard_link(&staged, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            fs::remove_file(staged)?;
            return Ok(serde_json::from_slice(&fs::read(path)?)?);
        }
        Err(error) => return Err(error.into()),
    }
    fs::remove_file(staged)?;
    fs::File::open(directory)?.sync_all()?;
    Ok(result)
}

fn error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(serde_json::json!({"error": message}))).into_response()
}

fn coded_error(status: StatusCode, code: &'static str, message: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "ok": false,
            "code": code,
            "error": message,
        })),
    )
        .into_response()
}

fn map_store_error(err: &(dyn std::error::Error + Send + Sync + 'static)) -> Response {
    if let Some(store_err) = err.downcast_ref::<StoreError>() {
        return match store_err {
            StoreError::Busy => {
                let mut resp = coded_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "storage_busy",
                    "Hub storage is temporarily busy; retry shortly.",
                );
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("2"));
                resp
            }
            StoreError::DeviceRevoked => coded_error(
                StatusCode::UNAUTHORIZED,
                "device_revoked",
                "Device access was revoked.",
            ),
            StoreError::RelayRevoked => coded_error(
                StatusCode::GONE,
                "relay_revoked",
                "This sync relay link has been revoked.",
            ),
            StoreError::StaleRelayEnvelope { head } => (
                StatusCode::CONFLICT,
                axum::Json(serde_json::json!({
                    "ok": false,
                    "code": "stale_relay_sequence",
                    "error": "Stale or conflicting relay sequence; fetch the latest head before retrying.",
                    "head": head,
                })),
            )
                .into_response(),
            StoreError::QuotaExceeded {
                kind,
                used_bytes,
                limit_bytes,
            } => (
                StatusCode::INSUFFICIENT_STORAGE,
                axum::Json(serde_json::json!({
                    "ok": false,
                    "code": "storage_quota_exceeded",
                    "quota_kind": kind,
                    "used_bytes": used_bytes,
                    "limit_bytes": limit_bytes,
                    "error": "Household storage quota exceeded.",
                })),
            )
                .into_response(),
            StoreError::PayloadTooLarge { limit_bytes } => (
                StatusCode::PAYLOAD_TOO_LARGE,
                axum::Json(serde_json::json!({
                    "ok": false,
                    "code": "payload_too_large",
                    "limit_bytes": limit_bytes,
                    "error": "Request payload exceeds the maximum allowed size.",
                })),
            )
                .into_response(),
            StoreError::UploadsPaused => coded_error(
                StatusCode::CONFLICT,
                "uploads_paused",
                "New backup uploads are paused on this Hub.",
            ),
            StoreError::CapacityReached(msg) => coded_error(
                StatusCode::INSUFFICIENT_STORAGE,
                "capacity_reached",
                msg,
            ),
            StoreError::InvalidInput(msg) => {
                coded_error(StatusCode::BAD_REQUEST, "invalid_request", msg)
            }
        };
    }
    if is_sqlite_busy_message(&err.to_string()) {
        let mut resp = coded_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_busy",
            "Hub storage is temporarily busy; retry shortly.",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("2"));
        return resp;
    }
    coded_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "request_rejected",
        "Request rejected. Check pairing, access, upload pause or vault capacity.",
    )
}

fn hub_paused_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        axum::Json(serde_json::json!({
            "error": "This Hub is paused.",
            "code": "hub_paused",
            "paused": true
        })),
    )
        .into_response()
}

pub fn start(directory: &Path, address: &str, events: crate::events::EventLog) -> Result<Gateway> {
    let identity = identity(directory)?;
    let mut display_name = Store::open(directory)?.config()?.name;
    while display_name.len() > 48 {
        display_name.pop();
    }
    let listener = TcpListener::bind(address)?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let endpoint = format!("https://{}:{port}", identity.hostname);
    let gateway = Gateway::new(GatewayInner {
        endpoint,
        fingerprint: identity.fingerprint,
        alive: Arc::new(AtomicBool::new(false)),
        enrollments: Arc::new(Mutex::new(crate::enrollment::Enrollments::default())),
        events,
        sessions: Arc::new(admin_auth::AdminSessions::default()),
        presence: Arc::new(Mutex::new(PresenceHub::default())),
        relay_bus: Arc::new(RelayEventBus::default()),
        body_guard: Arc::new(BodyDownloadGuard::default()),
        rate_limiter: Arc::new(TenantRateLimiter::default()),
        relay_connector: crate::relay_connector::RelayConnectorManager::new(directory),
    });
    let copy = gateway.clone();
    let directory = directory.to_path_buf();
    let (ready_send, ready_receive) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        struct AliveGuard(Arc<AtomicBool>);
        impl Drop for AliveGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _guard = AliveGuard(copy.alive.clone());
        let outcome = (|| -> Result<()> {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            runtime.block_on(async {
                let config = axum_server::tls_rustls::RustlsConfig::from_pem(
                    identity.certificate.into_bytes(),
                    identity.key.into_bytes(),
                )
                .await?;
                let daemon = mdns_sd::ServiceDaemon::new()?;
                let mut info = mdns_sd::ServiceInfo::new(
                    "_prism-hub._tcp.local.",
                    &display_name,
                    &format!("{}.", identity.hostname),
                    "",
                    port,
                    &[
                        ("protocol", "1"),
                        ("fingerprint", copy.fingerprint.as_str()),
                    ][..],
                )?
                .enable_addr_auto();
                // Advertise only addresses served by the IPv4 listener.
                info.set_interfaces(vec![mdns_sd::IfKind::IPv4]);
                daemon.register(info)?;
                // Also advertise the LAN HTTPS PWA dashboard for Bonjour web browsers.
                if let Ok(mut web_info) = mdns_sd::ServiceInfo::new(
                    "_https._tcp.local.",
                    &display_name,
                    &format!("{}.", identity.hostname),
                    "",
                    port,
                    &[("path", "/")][..],
                ) {
                    web_info = web_info.enable_addr_auto();
                    web_info.set_interfaces(vec![mdns_sd::IfKind::IPv4]);
                    let _ = daemon.register(web_info);
                }
                copy.events.record(
                    "info",
                    "mdns",
                    format!(
                        "Advertised _prism-hub._tcp.local. and _https._tcp.local. on port {port}"
                    ),
                );
                let app = Router::new()
                    .fallback(any(api::handle))
                    .with_state(Service::new(
                        directory,
                        Arc::new(Semaphore::new(32)),
                        copy.clone(),
                        None,
                        None,
                    ));
                let mut server = axum_server::from_tcp_rustls(listener, config)?;
                copy.alive.store(true, Ordering::SeqCst);
                copy.relay_connector.spawn_loop(port, copy.events.clone());
                copy.events.record(
                    "info",
                    "gateway",
                    format!("TLS 1.3 phone listener ready on port {port}"),
                );
                let _ = ready_send.send(true);
                server
                    .http_builder()
                    .http1()
                    .timer(hyper_util::rt::TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10));
                let result = server.serve(app.into_make_service()).await;
                let _ = daemon.shutdown();
                result?;
                Result::Ok(())
            })
        })();
        copy.alive.store(false, Ordering::SeqCst);
        if let Err(error) = outcome {
            copy.events
                .record("error", "gateway", "TLS listener stopped unexpectedly");
            let _ = ready_send.send(false);
            eprintln!("Hub secure listener stopped: {error}");
        }
    });
    if !ready_receive.recv_timeout(Duration::from_secs(15))? {
        return Err("secure listener could not start".into());
    }
    Ok(gateway)
}
