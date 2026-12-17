use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{
        FromRequest, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use homeberry_hub::{
    HubConfig, MAX_ARCHIVE, PairRequest, Result, Store, StoreError, admin_auth, digest,
    is_sqlite_busy_message, private_directory, random_secret,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

#[derive(Serialize, Deserialize)]
struct Identity {
    certificate: String,
    key: String,
    fingerprint: String,
    hostname: String,
}

pub use homeberry_sync_relay::presence::PresenceHub;

const MAX_WS_CLIENTS: usize = 256;
const MAX_WAIT_CLIENTS: usize = 64;
const MAX_WS_CHANNELS: usize = 256;
const MAX_RECENT_CHANNELS: usize = 1024;
const MAX_WS_PAYLOAD_BYTES: usize = 64 * 1024;
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(65);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
const BODY_REPEAT_WINDOW: Duration = Duration::from_secs(300);
const BODY_REPEAT_MAX_HITS: usize = 4;
const BODY_REPEAT_MAX_ENTRIES: usize = 512;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_WRITE_RATE_LIMIT_PER_MIN: usize = 120;
const DEFAULT_PRESENCE_RATE_LIMIT_PER_MIN: usize = 240;
const RATE_LIMIT_MAX_BUCKETS: usize = 512;

#[derive(Clone, Debug)]
pub struct AccessDeniedInfo {
    pub code: &'static str,
    pub access_state: &'static str,
    pub grace_until: Option<i64>,
    pub error: &'static str,
}

pub type AccessChecker = Arc<dyn Fn() -> std::result::Result<(), AccessDeniedInfo> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RateLimitClass {
    Write,
    Presence,
}

/// Bounded per-device sliding-window rate limiter protecting SQLite and tenant I/O from
/// runaway sync loops or abusive write bursts with clean `429 Too Many Requests` + `Retry-After`.
pub struct TenantRateLimiter {
    write_limit: usize,
    presence_limit: usize,
    buckets: Mutex<HashMap<(String, RateLimitClass), Vec<std::time::Instant>>>,
}

impl Default for TenantRateLimiter {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_WRITE_RATE_LIMIT_PER_MIN,
            DEFAULT_PRESENCE_RATE_LIMIT_PER_MIN,
        )
    }
}

impl TenantRateLimiter {
    pub fn with_limits(write_limit: usize, presence_limit: usize) -> Self {
        Self {
            write_limit: write_limit.max(1),
            presence_limit: presence_limit.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, key: &str, class: RateLimitClass) -> std::result::Result<(), u64> {
        let now = std::time::Instant::now();
        let limit = match class {
            RateLimitClass::Write => self.write_limit,
            RateLimitClass::Presence => self.presence_limit,
        };
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= RATE_LIMIT_MAX_BUCKETS {
            map.retain(|_, hits| {
                hits.retain(|t| now.saturating_duration_since(*t) < RATE_LIMIT_WINDOW);
                !hits.is_empty()
            });
            if map.len() >= RATE_LIMIT_MAX_BUCKETS {
                map.clear();
            }
        }
        let hits = map.entry((key.to_owned(), class)).or_default();
        hits.retain(|t| now.saturating_duration_since(*t) < RATE_LIMIT_WINDOW);
        if hits.len() >= limit {
            let oldest = hits[0];
            let retry_after = RATE_LIMIT_WINDOW
                .saturating_sub(now.saturating_duration_since(oldest))
                .as_secs()
                .clamp(1, 60);
            return Err(retry_after);
        }
        hits.push(now);
        Ok(())
    }
}

/// Circuit breaker preventing a stuck or misbehaving client from repeatedly downloading the
/// exact same immutable relay ciphertext digest over and over and exhausting cloud egress.
#[derive(Default)]
pub struct BodyDownloadGuard {
    hits: Mutex<HashMap<(String, String, String), Vec<std::time::Instant>>>,
}

impl BodyDownloadGuard {
    pub fn check_and_record(
        &self,
        vault: &str,
        channel: &str,
        digest_hex: &str,
    ) -> std::result::Result<(), u64> {
        let now = std::time::Instant::now();
        let Ok(mut map) = self.hits.lock() else {
            return Ok(());
        };
        if map.len() >= BODY_REPEAT_MAX_ENTRIES {
            map.retain(|_, times| {
                times.retain(|t| now.saturating_duration_since(*t) < BODY_REPEAT_WINDOW);
                !times.is_empty()
            });
            if map.len() >= BODY_REPEAT_MAX_ENTRIES {
                map.clear();
            }
        }
        let key = (
            vault.to_owned(),
            channel.to_ascii_lowercase(),
            digest_hex.to_ascii_lowercase(),
        );
        let entry = map.entry(key).or_default();
        entry.retain(|t| now.saturating_duration_since(*t) < BODY_REPEAT_WINDOW);
        if entry.len() >= BODY_REPEAT_MAX_HITS {
            let oldest = entry[0];
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = BODY_REPEAT_WINDOW
                .saturating_sub(elapsed)
                .as_secs()
                .clamp(15, 60);
            return Err(remaining);
        }
        entry.push(now);
        Ok(())
    }
}

fn etag_matches(if_none_match: Option<&str>, digest_hex: &str) -> bool {
    let Some(raw) = if_none_match else {
        return false;
    };
    raw.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        let without_weak = trimmed
            .strip_prefix("W/")
            .or_else(|| trimmed.strip_prefix("w/"))
            .unwrap_or(trimmed)
            .trim();
        let unquoted = without_weak
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(without_weak);
        unquoted.eq_ignore_ascii_case(digest_hex)
    })
}

#[derive(Clone, Debug)]
pub(crate) enum RelayEventKind {
    ChannelUpdated {
        generation: u64,
    },
    Published {
        sender_id: u64,
        payload: String,
    },
    HubPaused {
        paused: bool,
    },
    AccessChanged {
        code: &'static str,
        access_state: &'static str,
        grace_until: Option<i64>,
    },
    DeviceRevoked {
        vault_id: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct RelayNotice {
    pub(crate) channel: String,
    pub(crate) kind: RelayEventKind,
}

pub struct RelayEventBus {
    generation: AtomicU64,
    next_client_id: AtomicU64,
    ws_slots: Arc<Semaphore>,
    wait_slots: Arc<Semaphore>,
    recent: Mutex<HashMap<String, u64>>,
    tx: broadcast::Sender<RelayNotice>,
}

impl Default for RelayEventBus {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            generation: AtomicU64::new(0),
            next_client_id: AtomicU64::new(1),
            ws_slots: Arc::new(Semaphore::new(MAX_WS_CLIENTS)),
            wait_slots: Arc::new(Semaphore::new(MAX_WAIT_CLIENTS)),
            recent: Mutex::new(HashMap::new()),
            tx,
        }
    }
}

impl RelayEventBus {
    fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn alloc_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }

    fn try_acquire_ws_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.ws_slots.clone().try_acquire_owned().ok()
    }

    fn try_acquire_wait_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.wait_slots.clone().try_acquire_owned().ok()
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<RelayNotice> {
        self.tx.subscribe()
    }

    /// Notify every subscribed device on this Hub (or cloud tenant) that a relay channel updated.
    ///
    /// Each paired device has its own distinct `vault_id`, while relay mailboxes are shared across
    /// paired devices by 256-bit `SHA256(capability)` channel hash. Cloud tenant isolation is
    /// enforced by giving each tenant its own `RelayEventBus` instance.
    fn notify(&self, channel: &str) {
        let normalized = channel.to_ascii_lowercase();
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut map) = self.recent.lock() {
            if !map.contains_key(&normalized)
                && map.len() >= MAX_RECENT_CHANNELS
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, g)| **g)
                    .map(|(key, _)| key.clone())
            {
                map.remove(&oldest_key);
            }
            map.insert(normalized.clone(), generation);
        }
        let _ = self.tx.send(RelayNotice {
            channel: normalized,
            kind: RelayEventKind::ChannelUpdated { generation },
        });
    }

    fn publish(&self, channel: &str, sender_id: u64, payload: String) {
        let _ = self.tx.send(RelayNotice {
            channel: channel.to_ascii_lowercase(),
            kind: RelayEventKind::Published { sender_id, payload },
        });
    }

    pub fn notify_paused(&self, paused: bool) {
        let _ = self.tx.send(RelayNotice {
            channel: String::new(),
            kind: RelayEventKind::HubPaused { paused },
        });
    }

    pub fn notify_access_changed(
        &self,
        code: &'static str,
        access_state: &'static str,
        grace_until: Option<i64>,
    ) {
        let _ = self.tx.send(RelayNotice {
            channel: String::new(),
            kind: RelayEventKind::AccessChanged {
                code,
                access_state,
                grace_until,
            },
        });
    }

    pub fn notify_device_revoked(&self, vault_id: impl Into<String>) {
        let _ = self.tx.send(RelayNotice {
            channel: String::new(),
            kind: RelayEventKind::DeviceRevoked {
                vault_id: vault_id.into(),
            },
        });
    }

    fn changed_since(&self, channels: &[String], since: u64) -> Vec<String> {
        let Ok(map) = self.recent.lock() else {
            return Vec::new();
        };
        channels
            .iter()
            .filter(|ch| {
                map.get(&ch.to_ascii_lowercase())
                    .is_some_and(|g| *g > since)
            })
            .cloned()
            .collect()
    }
}

fn valid_hex_channel(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn handle_stream_upgrade(service: Service, request: Request) -> Response {
    if request.headers().contains_key(header::ORIGIN)
        || request.headers().contains_key("sec-fetch-site")
    {
        service.gateway.events.record(
            "warn",
            "stream",
            "Rejected browser-origin WebSocket request",
        );
        return error(StatusCode::FORBIDDEN, "native clients only");
    }
    let authorization = request.headers().get_all(header::AUTHORIZATION);
    if authorization.iter().count() > 1 {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let token = authorization
        .iter()
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_owned);
    let directory = service.directory.clone();
    let authorized = tokio::task::spawn_blocking(move || -> Result<Option<(String, bool)>> {
        let mut store = Store::open(&directory)?;
        if !store.network_enabled()? {
            return Err("local connections are disabled".into());
        }
        let Some(vault) = store.authorize(token.as_deref().unwrap_or(""))? else {
            return Ok(None);
        };
        if !store.vault_active(&vault)? {
            return Ok(None);
        }
        let paused = store.is_paused()?;
        Ok(Some((vault, paused)))
    })
    .await;
    let vault_id = match authorized {
        Ok(Ok(Some((_v, true)))) => {
            return hub_paused_response();
        }
        Ok(Ok(Some((v, false)))) => v,
        Ok(Ok(None)) | Ok(Err(_)) => {
            service
                .gateway
                .events
                .record("warn", "auth", "GET stream -> 401 (unauthorized)");
            return error(StatusCode::UNAUTHORIZED, "Hub access unavailable");
        }
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "Hub is busy; retry later"),
    };
    let Some(ws_permit) = service.gateway.relay_bus.try_acquire_ws_slot() else {
        service
            .gateway
            .events
            .record("warn", "stream", "WebSocket connection limit reached");
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Hub stream busy; retry later",
        );
    };
    let ws = match WebSocketUpgrade::from_request(request, &()).await {
        Ok(upgrade) => upgrade,
        Err(_) => return error(StatusCode::BAD_REQUEST, "expected WebSocket upgrade"),
    };
    service
        .gateway
        .events
        .record("info", "stream", "GET stream -> 101");
    ws.max_message_size(96 * 1024)
        .on_upgrade(move |socket| handle_stream_socket(socket, service, vault_id, ws_permit))
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum StreamClientFrame {
    Subscribe {
        channels: Vec<String>,
        #[serde(default)]
        since: Option<u64>,
    },
    Publish {
        channel: String,
        capability: String,
        payload: String,
    },
    Ping,
}

async fn send_ws_with_timeout(socket: &mut WebSocket, msg: Message, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, socket.send(msg)).await,
        Ok(Ok(()))
    )
}

async fn handle_stream_socket(
    socket: WebSocket,
    service: Service,
    vault_id: String,
    ws_permit: OwnedSemaphorePermit,
) {
    handle_stream_socket_with_timeouts(
        socket,
        service,
        vault_id,
        ws_permit,
        WS_KEEPALIVE_INTERVAL,
        WS_IDLE_TIMEOUT,
        WS_SEND_TIMEOUT,
    )
    .await;
}

async fn handle_stream_socket_with_timeouts(
    mut socket: WebSocket,
    service: Service,
    vault_id: String,
    _ws_permit: OwnedSemaphorePermit,
    keepalive_interval: Duration,
    idle_timeout: Duration,
    send_timeout: Duration,
) {
    let bus = service.gateway.relay_bus.clone();
    let client_id = bus.alloc_client_id();
    let mut rx = bus.subscribe();
    let mut subscribed: HashSet<String> = HashSet::new();
    let mut keepalive = tokio::time::interval(keepalive_interval);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; consume it so pings start at +keepalive_interval.
    keepalive.tick().await;
    let mut auth_check_ticks: u32 = 0;
    let mut last_activity = tokio::time::Instant::now();

    loop {
        let idle_deadline = last_activity + idle_timeout;
        tokio::select! {
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        last_activity = tokio::time::Instant::now();
                        let Ok(frame) = serde_json::from_str::<StreamClientFrame>(&text) else {
                            continue;
                        };
                        match frame {
                            StreamClientFrame::Subscribe { channels, since } => {
                                if channels.len() > MAX_WS_CHANNELS
                                    || !channels.iter().all(|c| valid_hex_channel(c))
                                {
                                    if !send_ws_with_timeout(
                                        &mut socket,
                                        Message::Text(
                                            serde_json::json!({
                                                "type": "error",
                                                "message": "invalid channel list"
                                            }).to_string().into()
                                        ),
                                        send_timeout,
                                    ).await {
                                        break;
                                    }
                                    continue;
                                }
                                subscribed = channels.iter().map(|c| c.to_ascii_lowercase()).collect();
                                let normalized: Vec<String> = subscribed.iter().cloned().collect();
                                let changed = since
                                    .map(|s| bus.changed_since(&normalized, s))
                                    .unwrap_or_default();
                                let reply = serde_json::json!({
                                    "type": "subscribed",
                                    "generation": bus.current_generation(),
                                    "changed": changed,
                                });
                                if !send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(reply.to_string().into()),
                                    send_timeout,
                                ).await {
                                    break;
                                }
                            }
                            StreamClientFrame::Publish { channel, capability, payload } => {
                                let normalized = channel.to_ascii_lowercase();
                                if !valid_hex_channel(&normalized)
                                    || payload.is_empty()
                                    || payload.len() > MAX_WS_PAYLOAD_BYTES
                                    || !digest(capability.as_bytes()).eq_ignore_ascii_case(&normalized)
                                {
                                    if !send_ws_with_timeout(
                                        &mut socket,
                                        Message::Text(
                                            serde_json::json!({
                                                "type": "error",
                                                "message": "invalid publish frame"
                                            }).to_string().into()
                                        ),
                                        send_timeout,
                                    ).await {
                                        break;
                                    }
                                    continue;
                                }
                                bus.publish(&normalized, client_id, payload);
                            }
                            StreamClientFrame::Ping => {
                                if !send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(r#"{"type":"pong"}"#.into()),
                                    send_timeout,
                                ).await {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(data))) => {
                        last_activity = tokio::time::Instant::now();
                        if !send_ws_with_timeout(&mut socket, Message::Pong(data), send_timeout).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_activity = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(Message::Binary(_))) => {
                        last_activity = tokio::time::Instant::now();
                    }
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(notice) => {
                        match notice.kind {
                            RelayEventKind::HubPaused { paused } => {
                                let msg = serde_json::json!({
                                    "type": "hub_paused",
                                    "paused": paused,
                                });
                                let sent = send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(msg.to_string().into()),
                                    send_timeout,
                                ).await;
                                if paused || !sent {
                                    let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                                    break;
                                }
                                continue;
                            }
                            RelayEventKind::AccessChanged {
                                code,
                                access_state,
                                grace_until,
                            } => {
                                let msg = serde_json::json!({
                                    "type": "entitlement_changed",
                                    "code": code,
                                    "access_state": access_state,
                                    "grace_until": grace_until,
                                });
                                let _ = send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(msg.to_string().into()),
                                    send_timeout,
                                ).await;
                                let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                                break;
                            }
                            RelayEventKind::DeviceRevoked { vault_id: target } => {
                                if target == vault_id {
                                    let msg = serde_json::json!({
                                        "type": "device_revoked",
                                        "code": "device_revoked",
                                        "error": "Device access was revoked.",
                                    });
                                    let _ = send_ws_with_timeout(
                                        &mut socket,
                                        Message::Text(msg.to_string().into()),
                                        send_timeout,
                                    ).await;
                                    let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                                    break;
                                }
                                continue;
                            }
                            RelayEventKind::ChannelUpdated { generation } => {
                                if !subscribed.contains(&notice.channel) {
                                    continue;
                                }
                                let msg = serde_json::json!({
                                    "type": "channel_updated",
                                    "channel": notice.channel,
                                    "generation": generation,
                                });
                                if !send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(msg.to_string().into()),
                                    send_timeout,
                                ).await {
                                    break;
                                }
                            }
                            RelayEventKind::Published { sender_id, payload } => {
                                if !subscribed.contains(&notice.channel) || sender_id == client_id {
                                    continue;
                                }
                                let msg = serde_json::json!({
                                    "type": "event",
                                    "channel": notice.channel,
                                    "payload": payload,
                                });
                                if !send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(msg.to_string().into()),
                                    send_timeout,
                                ).await {
                                    break;
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        let msg = serde_json::json!({
                            "type": "resync",
                            "generation": bus.current_generation(),
                        });
                        if !send_ws_with_timeout(
                            &mut socket,
                            Message::Text(msg.to_string().into()),
                            send_timeout,
                        ).await {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                break;
            }
            _ = keepalive.tick() => {
                auth_check_ticks = auth_check_ticks.wrapping_add(1);
                if auth_check_ticks.is_multiple_of(2) {
                    if let Some(checker) = service.access_checker.clone() {
                        match tokio::task::spawn_blocking(move || checker()).await {
                            Ok(Ok(())) => {}
                            Ok(Err(denied)) => {
                                let msg = serde_json::json!({
                                    "type": "entitlement_changed",
                                    "code": denied.code,
                                    "access_state": denied.access_state,
                                    "grace_until": denied.grace_until,
                                });
                                let _ = send_ws_with_timeout(
                                    &mut socket,
                                    Message::Text(msg.to_string().into()),
                                    send_timeout,
                                ).await;
                                let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                                break;
                            }
                            Err(_) => {
                                let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                                break;
                            }
                        }
                    }
                    let directory = service.directory.clone();
                    let vault = vault_id.clone();
                    let still_active = tokio::task::spawn_blocking(move || -> bool {
                        let Ok(mut store) = Store::open(&directory) else {
                            return false;
                        };
                        store.network_enabled().unwrap_or(false)
                            && store.vault_active(&vault).unwrap_or(false)
                            && !store.is_paused().unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false);
                    if !still_active {
                        let _ = send_ws_with_timeout(&mut socket, Message::Close(None), WS_CLOSE_TIMEOUT).await;
                        break;
                    }
                }
                if !send_ws_with_timeout(&mut socket, Message::Ping(Vec::new().into()), send_timeout).await {
                    break;
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct Gateway {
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

#[derive(Clone)]
pub(crate) struct Service {
    pub(crate) directory: PathBuf,
    pub(crate) slots: Arc<Semaphore>,
    pub(crate) gateway: Gateway,
    pub(crate) tenant_quota_bytes: Option<i64>,
    pub(crate) access_checker: Option<AccessChecker>,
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

fn header_eq_single(headers: &axum::http::HeaderMap, name: &str, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    matches!(values.next().and_then(|v| v.to_str().ok()), Some(val) if val == expected)
        && values.next().is_none()
}

fn is_safe_top_level_navigation(
    method: &axum::http::Method,
    path: &str,
    headers: &axum::http::HeaderMap,
) -> bool {
    matches!(*method, axum::http::Method::GET | axum::http::Method::HEAD)
        && path == "/"
        && header_eq_single(headers, "sec-fetch-mode", "navigate")
        && header_eq_single(headers, "sec-fetch-dest", "document")
}

fn admin_response(
    status: StatusCode,
    body: Vec<u8>,
    content_type: &'static str,
    set_cookie: Option<String>,
) -> Response {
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
        header::HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    if let Some(cookie) = set_cookie
        && let Ok(val) = header::HeaderValue::from_str(&cookie)
    {
        headers.insert(header::SET_COOKIE, val);
    }
    response
}

fn admin_json(status: StatusCode, body: serde_json::Value, set_cookie: Option<String>) -> Response {
    admin_response(
        status,
        serde_json::to_vec(&body).unwrap_or_default(),
        "application/json",
        set_cookie,
    )
}

fn session_cookie_header(token: &str) -> String {
    format!(
        "prism_admin_session={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800"
    )
}

fn clear_cookie_header() -> String {
    "prism_admin_session=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0".to_owned()
}

fn extract_cookie_token(request: &Request) -> Option<String> {
    for value in request.headers().get_all(header::COOKIE) {
        if let Ok(raw) = value.to_str()
            && let Some(token) = admin_auth::extract_session_cookie(raw)
        {
            return Some(token);
        }
    }
    None
}

async fn handle_lan_admin(service: Service, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let method = request.method().clone();

    // Opt-in only: if no admin password is configured, keep HTTPS admin routes completely hidden (404).
    let dir_check = service.directory.clone();
    let enabled = tokio::task::spawn_blocking(move || -> Result<bool> {
        Store::open(&dir_check)?.has_admin_password()
    })
    .await;
    if !matches!(enabled, Ok(Ok(true))) {
        return error(StatusCode::NOT_FOUND, "not found");
    }

    // Enforce same-origin browser protection (never enable CORS).
    // HTTP/1.1 sends the `Host` header; HTTP/2 sends the `:authority` pseudo-header on the URI.
    let host_headers: Vec<_> = request
        .headers()
        .get_all(header::HOST)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if host_headers.len() > 1 {
        return admin_json(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "Host header required"}),
            None,
        );
    }
    let host = host_headers
        .first()
        .copied()
        .or_else(|| request.uri().authority().map(|a| a.as_str()))
        .unwrap_or("");
    if host.is_empty() {
        return admin_json(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "Host header required"}),
            None,
        );
    }
    let expected_origin = format!("https://{host}");
    let origins: Vec<_> = request.headers().get_all(header::ORIGIN).iter().collect();
    let foreign_origin = origins.len() > 1
        || origins
            .first()
            .is_some_and(|h| h.to_str().ok() != Some(expected_origin.as_str()));
    let foreign_site = !is_safe_top_level_navigation(&method, &path, request.headers())
        && request
            .headers()
            .get_all("sec-fetch-site")
            .iter()
            .any(|h| !matches!(h.to_str().ok(), Some("same-origin") | Some("none")));
    if foreign_origin || foreign_site {
        return admin_json(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "same-origin admin access required"}),
            None,
        );
    }

    // Static assets & mode discovery (served before auth so the sign-in screen can render cleanly).
    if matches!(method, axum::http::Method::GET | axum::http::Method::HEAD) {
        let is_head = method == axum::http::Method::HEAD;
        match path.as_str() {
            "/api/mode" => {
                return admin_json(StatusCode::OK, serde_json::json!({"mode": "local"}), None);
            }
            "/" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/index.html").to_vec()
                    },
                    "text/html; charset=utf-8",
                    None,
                );
            }
            "/favicon.ico" | "/admin/favicon.svg" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/favicon.svg").to_vec()
                    },
                    "image/svg+xml",
                    None,
                );
            }
            "/admin/app.css" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/app.css").to_vec()
                    },
                    "text/css; charset=utf-8",
                    None,
                );
            }
            "/admin/brand-mark.svg" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/hub-mark.svg").to_vec()
                    },
                    "image/svg+xml",
                    None,
                );
            }
            "/admin/brand.js" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/brand.js").to_vec()
                    },
                    "application/javascript",
                    None,
                );
            }
            "/manifest.webmanifest" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/manifest.webmanifest").to_vec()
                    },
                    "application/manifest+json; charset=utf-8",
                    None,
                );
            }
            "/sw.js" => {
                let mut resp = admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/sw.js").to_vec()
                    },
                    "text/javascript; charset=utf-8",
                    None,
                );
                resp.headers_mut().insert(
                    header::HeaderName::from_static("service-worker-allowed"),
                    header::HeaderValue::from_static("/"),
                );
                return resp;
            }
            "/admin/pwa.js" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/pwa.js").to_vec()
                    },
                    "text/javascript; charset=utf-8",
                    None,
                );
            }
            "/admin/icon-192.png" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/icon-192.png").to_vec()
                    },
                    "image/png",
                    None,
                );
            }
            "/admin/icon-512.png" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/icon-512.png").to_vec()
                    },
                    "image/png",
                    None,
                );
            }
            "/admin/apple-touch-icon.png" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/apple-touch-icon.png").to_vec()
                    },
                    "image/png",
                    None,
                );
            }
            "/admin/app.js" => {
                return admin_response(
                    StatusCode::OK,
                    if is_head {
                        Vec::new()
                    } else {
                        include_bytes!("../web/app.js").to_vec()
                    },
                    "text/javascript; charset=utf-8",
                    None,
                );
            }
            _ => {}
        }
    }

    // All API routes require the custom X-Prism-Admin header (blocks simple/form CSRF).
    let has_admin_header = request
        .headers()
        .get("x-prism-admin")
        .and_then(|v| v.to_str().ok())
        == Some("1");
    if !has_admin_header {
        return admin_json(
            StatusCode::FORBIDDEN,
            serde_json::json!({"error": "admin request header required"}),
            None,
        );
    }

    // Login endpoint (rate-limited, verifies PBKDF2 password hash, issues HttpOnly Secure cookie).
    if method == axum::http::Method::POST && path == "/admin/login" {
        if !service.gateway.sessions.check_rate_limit() {
            return admin_json(
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({"error": "Too many sign-in attempts. Wait a minute and try again."}),
                None,
            );
        }
        let body =
            match tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 512))
                .await
            {
                Ok(Ok(b)) => b,
                _ => {
                    return admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "bounded JSON payload required"}),
                        None,
                    );
                }
            };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct LoginPayload {
            password: String,
        }
        let Ok(payload) = serde_json::from_slice::<LoginPayload>(&body) else {
            return admin_json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error": "invalid sign-in payload"}),
                None,
            );
        };
        let directory = service.directory.clone();
        let verified = tokio::task::spawn_blocking(move || -> Result<bool> {
            Store::open(&directory)?.verify_admin_password(&payload.password)
        })
        .await;
        if matches!(verified, Ok(Ok(true))) {
            match service.gateway.sessions.create_session() {
                Ok(token) => {
                    service.gateway.events.record(
                        "info",
                        "admin",
                        "Admin signed in over LAN HTTPS",
                    );
                    return admin_json(
                        StatusCode::OK,
                        serde_json::json!({"ok": true}),
                        Some(session_cookie_header(&token)),
                    );
                }
                Err(_) => {
                    return admin_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({"error": "could not create session"}),
                        None,
                    );
                }
            }
        }
        service.gateway.sessions.record_failure();
        service
            .gateway
            .events
            .record("warn", "admin", "Failed LAN admin sign-in attempt");
        return admin_json(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "Incorrect password."}),
            None,
        );
    }

    // Logout endpoint (revokes session cookie if present).
    if method == axum::http::Method::POST && path == "/admin/logout" {
        if let Some(token) = extract_cookie_token(&request) {
            service.gateway.sessions.revoke(&token);
        }
        service
            .gateway
            .events
            .record("info", "admin", "Admin signed out of LAN session");
        return admin_json(
            StatusCode::OK,
            serde_json::json!({"ok": true}),
            Some(clear_cookie_header()),
        );
    }

    // All remaining /admin/* endpoints require a valid session cookie.
    let valid_session = extract_cookie_token(&request)
        .is_some_and(|token| service.gateway.sessions.validate(&token));
    if !valid_session {
        return admin_json(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "Sign in required.", "auth_required": true}),
            None,
        );
    }

    if method == axum::http::Method::GET && path == "/admin/logs" {
        return admin_json(
            StatusCode::OK,
            serde_json::json!({"events": service.gateway.events.recent()}),
            None,
        );
    }

    let body = if method == axum::http::Method::POST {
        match tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 2048))
            .await
        {
            Ok(Ok(b)) => b,
            _ => {
                return admin_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "bounded JSON payload required"}),
                    None,
                );
            }
        }
    } else {
        axum::body::Bytes::new()
    };

    let directory = service.directory.clone();
    let gateway = service.gateway.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Response> {
        let mut store = Store::open(&directory)?;
        let status_json = |store: &mut Store| -> Result<serde_json::Value> {
            let mut s = store.admin_status()?;
            s["secure_listener"] = gateway.alive.load(Ordering::SeqCst).into();
            s["lan_session"] = true.into();
            s["remote_access"] = serde_json::to_value(crate::remote_access::status_with_relay(
                &directory,
                Some(gateway.relay_connector.status()),
            ))?;
            Ok(s)
        };
        match (method.as_str(), path.as_str()) {
            ("GET", "/admin/status") => Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None)),
            ("GET", "/admin/update/check") => match crate::updater::check_for_update(None) {
                Ok(info) => Ok(admin_json(
                    StatusCode::OK,
                    serde_json::to_value(info)?,
                    None,
                )),
                Err(error) => Ok(admin_json(
                    StatusCode::BAD_GATEWAY,
                    serde_json::json!({"error": error}),
                    None,
                )),
            },
            ("POST", "/admin/update/apply") => match crate::updater::apply_update(None, false) {
                Ok(applied) => {
                    gateway.events.record(
                        "info",
                        "update",
                        format!("Updated Hub to v{}; restarting service", applied.version),
                    );
                    let response = admin_json(
                        StatusCode::OK,
                        serde_json::to_value(applied)?,
                        None,
                    );
                    crate::updater::schedule_process_restart();
                    Ok(response)
                }
                Err(error) => Ok(admin_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": error}),
                    None,
                )),
            },
            ("GET", p) if p.starts_with("/admin/backups/") => {
                let parts: Vec<_> = p[15..].split('/').collect();
                if !(1..=2).contains(&parts.len())
                    || parts
                        .iter()
                        .any(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    Ok(admin_json(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({"error": "not found"}),
                        None,
                    ))
                } else if parts.len() == 1 {
                    let snapshots = store.recovery_list(parts[0])?;
                    Ok(admin_json(
                        StatusCode::OK,
                        serde_json::json!({"snapshots": snapshots}),
                        None,
                    ))
                } else if let Some(bytes) = store.recovery_get(parts[0], parts[1])? {
                    Ok(admin_response(
                        StatusCode::OK,
                        bytes,
                        "application/octet-stream",
                        None,
                    ))
                } else {
                    Ok(admin_json(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({"error": "not found"}),
                        None,
                    ))
                }
            }
            ("GET", p) if p.starts_with("/admin/pairing/") => {
                let id = &p[15..];
                if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(admin_json(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({"error": "not found"}),
                        None,
                    ))
                } else {
                    let state = store.pairing_status(id)?;
                    Ok(admin_json(
                        StatusCode::OK,
                        serde_json::json!({"state": state}),
                        None,
                    ))
                }
            }
            ("POST", "/admin/pairing") => {
                if gateway.alive.load(Ordering::SeqCst) {
                    let (secret, expires) = store.create_pairing()?;
                    let code = format!(
                        "homeberry-hub:v1|{}|{}|{}|{}",
                        gateway.endpoint, gateway.fingerprint, secret, expires
                    );
                    let qr = qrcode::QrCode::new(code.as_bytes())?
                        .render::<qrcode::render::svg::Color>()
                        .min_dimensions(300, 300)
                        .build();
                    Ok(admin_json(
                        StatusCode::OK,
                        serde_json::json!({
                            "code": code,
                            "qr": qr,
                            "expires": expires,
                            "id": digest(secret.as_bytes()),
                        }),
                        None,
                    ))
                } else {
                    Ok(admin_json(
                        StatusCode::CONFLICT,
                        serde_json::json!({"error": "Secure listener is unavailable."}),
                        None,
                    ))
                }
            }
            ("POST", "/admin/network/disable") => {
                store.set_network_enabled(false)?;
                *gateway.enrollments.lock().unwrap() = crate::enrollment::Enrollments::default();
                gateway
                    .events
                    .record("warn", "admin", "Local connections disabled by admin");
                Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
            }
            ("POST", p) if p.starts_with("/admin/revoke/") => {
                let target = &p[14..];
                if store.revoke(target)? {
                    gateway.relay_bus.notify_device_revoked(target);
                }
                gateway
                    .events
                    .record("warn", "admin", "Device access revoked by admin");
                Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
            }
            ("POST", p) if p.starts_with("/admin/theme/") => {
                store.set_theme_device(&p[13..])?;
                Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
            }
            ("POST", p) if p.starts_with("/admin/devices/") && p.ends_with("/rename") => {
                let id = &p[15..p.len() - 7];
                if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Ok(admin_json(
                        StatusCode::NOT_FOUND,
                        serde_json::json!({"error": "not found"}),
                        None,
                    ));
                }
                let parsed = serde_json::from_slice::<serde_json::Value>(&body);
                let name = parsed
                    .as_ref()
                    .ok()
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str());
                match name {
                    Some(n) if store.rename_device(id, n).is_ok() => {
                        gateway
                            .events
                            .record("info", "admin", "Device renamed by admin");
                        Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
                    }
                    _ => Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "Use a device name between 1 and 60 characters."}),
                        None,
                    )),
                }
            }
            ("POST", "/admin/config") => {
                let Ok(config) = serde_json::from_slice::<HubConfig>(&body) else {
                    return Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "invalid configuration"}),
                        None,
                    ));
                };
                if store.configure(config).is_err() {
                    Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "Use a Hub name between 1 and 60 characters."}),
                        None,
                    ))
                } else {
                    Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
                }
            }
            ("POST", "/admin/remote-access") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct RemoteAccessPayload {
                    endpoint: Option<String>,
                }
                let Ok(payload) = serde_json::from_slice::<RemoteAccessPayload>(&body) else {
                    return Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "invalid remote access payload"}),
                        None,
                    ));
                };
                match crate::remote_access::write_custom_direct_endpoint(
                    &directory,
                    payload.endpoint.as_deref(),
                ) {
                    Ok(saved) => {
                        gateway.events.record(
                            "info",
                            "admin",
                            if saved.is_some() {
                                "Custom remote access address updated"
                            } else {
                                "Remote access reset to automatic detection"
                            },
                        );
                        Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
                    }
                    Err(err) => Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": err.to_string()}),
                        None,
                    )),
                }
            }
            ("POST", "/admin/remote-access/relay/enable") => {
                #[derive(Deserialize, Default)]
                #[serde(deny_unknown_fields)]
                struct RelayEnablePayload {
                    #[serde(default)]
                    api_url: Option<String>,
                    #[serde(default)]
                    enrollment_token: Option<String>,
                }
                let payload = if body.is_empty() {
                    RelayEnablePayload::default()
                } else {
                    match serde_json::from_slice::<RelayEnablePayload>(&body) {
                        Ok(p) => p,
                        Err(_) => {
                            return Ok(admin_json(
                                StatusCode::BAD_REQUEST,
                                serde_json::json!({"error": "invalid relay enable payload"}),
                                None,
                            ));
                        }
                    }
                };
                match gateway.relay_connector.enable_blocking(
                    payload.api_url.as_deref(),
                    payload.enrollment_token.as_deref(),
                ) {
                    Ok(cfg) => {
                        gateway.events.record(
                            "info",
                            "relay",
                            format!("Away-from-home relay enabled ({})", cfg.endpoint),
                        );
                        Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
                    }
                    Err(err) => Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": err.to_string()}),
                        None,
                    )),
                }
            }
            ("POST", "/admin/remote-access/relay/disable") => {
                match gateway.relay_connector.disable_blocking() {
                    Ok(()) => {
                        gateway.events.record(
                            "info",
                            "relay",
                            "Away-from-home relay disabled",
                        );
                        Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
                    }
                    Err(err) => Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": err.to_string()}),
                        None,
                    )),
                }
            }
            ("POST", "/admin/password") => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct PasswordPayload {
                    password: Option<String>,
                }
                let Ok(payload) = serde_json::from_slice::<PasswordPayload>(&body) else {
                    return Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "invalid password payload"}),
                        None,
                    ));
                };
                let disabling = payload.password.as_deref().unwrap_or("").is_empty();
                if let Err(err) = store.set_admin_password(payload.password.as_deref()) {
                    return Ok(admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": err.to_string()}),
                        None,
                    ));
                }
                gateway.sessions.revoke_all();
                if disabling {
                    gateway
                        .events
                        .record("warn", "admin", "LAN admin access disabled by admin");
                    Ok(admin_json(
                        StatusCode::OK,
                        status_json(&mut store)?,
                        Some(clear_cookie_header()),
                    ))
                } else {
                    gateway
                        .events
                        .record("info", "admin", "LAN admin password updated by admin");
                    let fresh_cookie = gateway
                        .sessions
                        .create_session()
                        .ok()
                        .map(|t| session_cookie_header(&t));
                    Ok(admin_json(
                        StatusCode::OK,
                        status_json(&mut store)?,
                        fresh_cookie,
                    ))
                }
            }
            _ => Ok(admin_json(
                StatusCode::NOT_FOUND,
                serde_json::json!({"error": "not found"}),
                None,
            )),
        }
    })
    .await;

    match outcome {
        Ok(Ok(resp)) => resp,
        _ => admin_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"error": "admin request failed"}),
            None,
        ),
    }
}

pub(crate) async fn handle_cloud_device_request(service: Service, request: Request) -> Response {
    handle_inner(service, request, false).await
}

async fn handle(State(service): State<Service>, request: Request) -> Response {
    handle_inner(service, request, true).await
}

async fn handle_inner(service: Service, request: Request, allow_lan_admin: bool) -> Response {
    if request.method() == axum::http::Method::GET && request.uri().path() == "/v1/stream" {
        return handle_stream_upgrade(service, request).await;
    }
    let is_relay_wait =
        request.method() == axum::http::Method::POST && request.uri().path() == "/v1/relay/wait";
    let _permit = if is_relay_wait {
        let Some(permit) = service.gateway.relay_bus.try_acquire_wait_slot() else {
            service.gateway.events.record(
                "warn",
                "gateway",
                "Hub busy (wait concurrency limit reached)",
            );
            return error(StatusCode::SERVICE_UNAVAILABLE, "Hub is busy; retry later");
        };
        permit
    } else {
        let Ok(Ok(permit)) = tokio::time::timeout(
            Duration::from_secs(3),
            service.slots.clone().acquire_owned(),
        )
        .await
        else {
            service.gateway.events.record(
                "warn",
                "gateway",
                "Hub busy (concurrency limit reached)",
            );
            return error(StatusCode::SERVICE_UNAVAILABLE, "Hub is busy; retry later");
        };
        permit
    };
    let path = request.uri().path().to_owned();
    if allow_lan_admin
        && (path == "/"
            || path == "/api/mode"
            || path == "/favicon.ico"
            || path == "/manifest.webmanifest"
            || path == "/sw.js"
            || path.starts_with("/admin/"))
    {
        return handle_lan_admin(service, request).await;
    }
    if request.headers().contains_key(header::ORIGIN)
        || request.headers().contains_key("sec-fetch-site")
    {
        service
            .gateway
            .events
            .record("warn", "gateway", "Rejected browser-origin TLS request");
        return error(StatusCode::FORBIDDEN, "native clients only");
    }
    let method = request.method().clone();
    let method_label = method.as_str().to_owned();
    let category = crate::events::route_category(&path);
    if method == axum::http::Method::POST
        && (path == "/v1/enroll/request" || path == "/v1/enroll/poll")
    {
        let body =
            match tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 4096))
                .await
            {
                Ok(Ok(body)) => body,
                _ => return error(StatusCode::BAD_REQUEST, "invalid enrollment request"),
            };
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Enrollment {
            ticket: String,
            name: Option<String>,
        }
        let input: Enrollment = match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid enrollment request"),
        };
        // Validate and reserve the bounded request before touching persistent state.
        let result = if path.ends_with("/request") {
            let requested = service.gateway.enrollments.lock().unwrap().request(
                &input.ticket,
                input.name.as_deref().unwrap_or(""),
                &service.gateway.fingerprint,
            );
            if requested.is_ok() {
                let directory = service.directory.clone();
                let ticket = input.ticket.clone();
                let initial = tokio::task::spawn_blocking(move || {
                    let mut store = Store::open(&directory)?;
                    let claim = store.create_initial_pairing(&ticket)?;
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
                        claim,
                        store.has_paired_devices()?,
                    ))
                })
                .await;
                let setup_reserved = matches!(&initial, Ok(Ok((None, false))));
                if let Ok(Ok((Some((secret, expires)), _))) = initial {
                    let code = format!(
                        "homeberry-hub:v1|{}|{}|{}|{}",
                        service.gateway.endpoint, service.gateway.fingerprint, secret, expires
                    );
                    let _ = service.gateway.enrollments.lock().unwrap().approve(
                        &digest(input.ticket.as_bytes()),
                        code,
                        expires,
                    );
                }
                if setup_reserved {
                    Ok(serde_json::json!({"state":"setup_in_progress"}))
                } else {
                    service
                        .gateway
                        .enrollments
                        .lock()
                        .unwrap()
                        .poll(&input.ticket)
                }
            } else {
                requested
            }
        } else {
            service
                .gateway
                .enrollments
                .lock()
                .unwrap()
                .poll(&input.ticket)
        };
        let mut response = match result {
            Ok(value) => (StatusCode::OK, axum::Json(value)).into_response(),
            Err(_) => error(
                StatusCode::BAD_REQUEST,
                "Request unavailable. Try again in five minutes.",
            ),
        };
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        return response;
    }
    let relay = path.starts_with("/v1/relay/");
    let if_none_match = request
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let relay_capability = request
        .headers()
        .get("X-Prism-Relay-Capability")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let relay_sequence = request
        .headers()
        .get("X-Prism-Relay-Sequence")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    let remote_access = method == axum::http::Method::GET && path == "/v1/remote-access";
    let pairing = method == axum::http::Method::POST && path == "/v1/pair";
    let enrollment_admin = (method == axum::http::Method::GET && path == "/v1/enroll/requests")
        || (method == axum::http::Method::POST
            && (path == "/v1/enroll/approve" || path == "/v1/enroll/reject"));
    let manage_route = (method == axum::http::Method::GET && path == "/v1/manage/overview")
        || (method == axum::http::Method::POST
            && (path == "/v1/manage/pairing"
                || path == "/v1/manage/backups-enabled"
                || path == "/v1/manage/paused"
                || (path.starts_with("/v1/manage/devices/")
                    && (path.ends_with("/rename") || path.ends_with("/revoke")))));
    let hub_name_route = method == axum::http::Method::POST && path == "/v1/hub-name";
    if !pairing
        && !remote_access
        && !relay
        && !enrollment_admin
        && !manage_route
        && !hub_name_route
        && !((method == axum::http::Method::GET || method == axum::http::Method::POST)
            && (path == "/v1/backups" || path.starts_with("/v1/backups/")))
        && !(method == axum::http::Method::POST && path == "/v1/appearance")
    {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    let authorization = request.headers().get_all(header::AUTHORIZATION);
    if authorization.iter().count() > 1 {
        return error(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let token = authorization
        .iter()
        .next()
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_owned);
    let directory = service.directory.clone();
    let authorized =
        tokio::task::spawn_blocking(move || -> Result<(Option<Store>, Option<String>, bool)> {
            let mut store = Store::open(&directory)?;
            if !store.network_enabled()? {
                return Err("local connections are disabled".into());
            }
            let paused = store.is_paused()?;
            let vault = if pairing {
                None
            } else {
                store.authorize(token.as_deref().unwrap_or(""))?
            };
            // Drop the SQLite handle immediately for long-polling /v1/relay/wait so sleeping
            // waiters hold zero open database connections.
            let reusable_store = if is_relay_wait { None } else { Some(store) };
            Ok((reusable_store, vault, paused))
        })
        .await;
    let (reusable_store, vault, hub_is_paused) = match authorized {
        Ok(Ok((s, v, p))) if pairing || v.is_some() => (s, v, p),
        Ok(Ok((_, None, _))) => {
            service.gateway.events.record(
                "warn",
                "auth",
                format!("{method} {category} -> 401 (unauthorized)"),
            );
            return coded_error(
                StatusCode::UNAUTHORIZED,
                "unauthorized_device",
                "Hub access unavailable",
            );
        }
        Ok(Err(err)) if err.to_string().contains("disabled") => {
            service.gateway.events.record(
                "warn",
                "auth",
                format!("{method} {category} -> 401 (local connections disabled)"),
            );
            return coded_error(
                StatusCode::UNAUTHORIZED,
                "network_disabled",
                "Hub access unavailable",
            );
        }
        _ => {
            service.gateway.events.record(
                "warn",
                "gateway",
                format!("{method} {category} -> 503 (storage busy)"),
            );
            let mut resp = coded_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_busy",
                "Hub is busy; retry later",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("2"));
            return resp;
        }
    };
    let limit = if relay {
        homeberry_hub::MAX_RELAY_BYTES
    } else if remote_access
        || pairing
        || enrollment_admin
        || manage_route
        || hub_name_route
        || path == "/v1/appearance"
    {
        4096
    } else {
        MAX_ARCHIVE
    };
    if request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        .is_some_and(|n| n > limit)
    {
        return coded_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "request too large",
        );
    }
    // Enforce per-device request rate limits on mutating sync/backup/presence writes before
    // buffering large bodies or opening SQLite write transactions.
    if method == axum::http::Method::POST {
        let is_presence_or_wait = path.ends_with("/presence") || path == "/v1/relay/wait";
        let rate_class = if is_presence_or_wait {
            RateLimitClass::Presence
        } else {
            RateLimitClass::Write
        };
        let bucket_key = vault.as_deref().unwrap_or("pairing");
        if let Err(retry_after) = service.gateway.rate_limiter.check(bucket_key, rate_class) {
            service.gateway.events.record(
                "warn",
                category,
                format!("POST {category} -> 429 (rate limited for {retry_after}s)"),
            );
            let mut resp = coded_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many sync requests; retry shortly.",
            );
            if let Ok(val) = header::HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, val);
            }
            return resp;
        }
    }
    let bytes = if method == axum::http::Method::GET {
        axum::body::Bytes::new()
    } else {
        match tokio::time::timeout(
            Duration::from_secs(30),
            to_bytes(request.into_body(), limit),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => {
                let mut cursor: Option<&(dyn std::error::Error + 'static)> = Some(&err);
                let mut oversized = false;
                while let Some(e) = cursor {
                    if e.to_string()
                        .to_ascii_lowercase()
                        .contains("length limit exceeded")
                    {
                        oversized = true;
                        break;
                    }
                    cursor = e.source();
                }
                if oversized {
                    return coded_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "payload_too_large",
                        "request too large",
                    );
                }
                return coded_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "incomplete or invalid request body",
                );
            }
            Err(_) => {
                return coded_error(
                    StatusCode::REQUEST_TIMEOUT,
                    "request_timeout",
                    "request body read timed out",
                );
            }
        }
    };
    if method == axum::http::Method::POST && path == "/v1/relay/wait" {
        if hub_is_paused {
            return hub_paused_response();
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WaitRequest {
            channels: Vec<String>,
            #[serde(default)]
            since: u64,
            #[serde(default = "default_wait_timeout_ms")]
            timeout_ms: u64,
        }
        fn default_wait_timeout_ms() -> u64 {
            20_000
        }
        let Some(wait_vault_id) = vault else {
            return coded_error(StatusCode::UNAUTHORIZED, "unauthorized", "unauthorized");
        };
        let input: WaitRequest = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => return error(StatusCode::BAD_REQUEST, "invalid wait request"),
        };
        if input.channels.is_empty()
            || input.channels.len() > MAX_WS_CHANNELS
            || !input
                .channels
                .iter()
                .all(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return error(StatusCode::BAD_REQUEST, "invalid relay channel list");
        }
        let normalized_channels: Vec<String> = input
            .channels
            .iter()
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let timeout_ms = input.timeout_ms.clamp(1_000, 25_000);
        let bus = service.gateway.relay_bus.clone();
        // Subscribe BEFORE checking recent map so no notification is missed in the race window.
        let mut rx = bus.subscribe();
        let immediate = bus.changed_since(&normalized_channels, input.since);
        if !immediate.is_empty() {
            return axum::Json(serde_json::json!({
                "changed": true,
                "generation": bus.current_generation(),
                "channels": immediate,
            }))
            .into_response();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut matched: Vec<String> = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(notice)) => match notice.kind {
                    RelayEventKind::HubPaused { paused: true } => {
                        return hub_paused_response();
                    }
                    RelayEventKind::AccessChanged {
                        code,
                        access_state,
                        grace_until,
                    } => {
                        return (
                            StatusCode::PAYMENT_REQUIRED,
                            axum::Json(serde_json::json!({
                                "ok": false,
                                "code": code,
                                "access_state": access_state,
                                "grace_until": grace_until,
                                "error": "Cloud Hub subscription access changed.",
                            })),
                        )
                            .into_response();
                    }
                    RelayEventKind::DeviceRevoked { vault_id: target }
                        if target == wait_vault_id =>
                    {
                        return coded_error(
                            StatusCode::UNAUTHORIZED,
                            "device_revoked",
                            "Device access was revoked.",
                        );
                    }
                    RelayEventKind::ChannelUpdated { .. }
                        if normalized_channels.contains(&notice.channel) =>
                    {
                        matched.push(notice.channel);
                        break;
                    }
                    _ => {}
                },
                Ok(Err(broadcast::error::RecvError::Lagged(_))) => {
                    matched = bus.changed_since(&normalized_channels, input.since);
                    if !matched.is_empty() {
                        break;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => break,
            }
        }
        return axum::Json(serde_json::json!({
            "changed": !matched.is_empty(),
            "generation": bus.current_generation(),
            "channels": matched,
        }))
        .into_response();
    }
    let directory = service.directory;
    let gateway = service.gateway.clone();
    let tenant_quota_bytes = service.tenant_quota_bytes;
    let result = tokio::task::spawn_blocking(move || -> Result<Response> {
        let mut store = match reusable_store {
            Some(store) => store,
            None => Store::open(&directory)?,
        };
        if !store.network_enabled()? {
            return Ok(coded_error(
                StatusCode::FORBIDDEN,
                "network_disabled",
                "local connections disabled",
            ));
        }
        if pairing {
            let input = serde_json::from_slice::<PairRequest>(&bytes)?;
            let id = store.pair(input)?;
            return Ok(
                axum::Json(serde_json::json!({"vault":id,"name":store.config()?.name}))
                    .into_response(),
            );
        }
        let vault = vault.ok_or("unauthorized")?;
        // Authorization is rechecked at storage mutations; revocation must also gate reads.
        if !store.vault_active(&vault)? {
            return Ok(coded_error(
                StatusCode::UNAUTHORIZED,
                "device_revoked",
                "device access revoked",
            ));
        }
        let paused = store.is_paused()?;
        let allowed_while_paused = (method == axum::http::Method::POST
            && (path == "/v1/manage/paused" || path == "/v1/manage/pairing"))
            || (method == axum::http::Method::GET
                && (path == "/v1/backups"
                    || path.starts_with("/v1/backups/")
                    || path == "/v1/manage/overview"));
        if paused && !allowed_while_paused {
            return Ok(hub_paused_response());
        }
        if remote_access {
            let direct_endpoint = crate::remote_access::resolve_direct_endpoint(&directory);
            let configuration = match crate::remote_access::read(&directory) {
                Ok(value) => value,
                Err(_) if direct_endpoint.is_some() => None,
                Err(_) => {
                    return Ok(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Remote access setup unavailable",
                    ));
                }
            };
            let mut response = axum::Json(serde_json::json!({
                "directEndpoint": direct_endpoint,
                "relay": configuration
            }))
            .into_response();
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            return Ok(response);
        }
        if relay {
            let parts: Vec<_> = path.trim_start_matches("/v1/relay/").split('/').collect();
            let channel = parts[0];
            if channel.len() != 64 || !channel.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(error(StatusCode::NOT_FOUND, "not found"));
            }
            return match (method.as_str(), parts.as_slice()) {
                ("GET", [_]) => {
                    Ok(
                        axum::Json(store.relay_head(&vault, channel, &relay_capability)?)
                            .into_response(),
                    )
                }
                ("POST", [_]) => {
                    let (head, advanced) = store.relay_put_with_quota(
                        &vault,
                        channel,
                        &relay_capability,
                        relay_sequence,
                        &bytes,
                        tenant_quota_bytes,
                    )?;
                    if advanced {
                        service.gateway.relay_bus.notify(channel);
                    }
                    Ok(axum::Json(head).into_response())
                }
                ("GET", [_, "body"]) => {
                    let head = store.relay_head(&vault, channel, &relay_capability)?;
                    if head.revoked || !head.available || head.id.is_empty() {
                        return Ok(error(StatusCode::NOT_FOUND, "relay snapshot unavailable"));
                    }
                    let etag_value = format!("\"{}\"", head.id);
                    if etag_matches(if_none_match.as_deref(), &head.id) {
                        let mut resp = StatusCode::NOT_MODIFIED.into_response();
                        if let Ok(val) = header::HeaderValue::from_str(&etag_value) {
                            resp.headers_mut().insert(header::ETAG, val);
                        }
                        return Ok(resp);
                    }
                    if let Err(retry_after) =
                        gateway.body_guard.check_and_record(&vault, channel, &head.id)
                    {
                        gateway.events.record(
                            "warn",
                            "relay",
                            format!(
                                "Rate-limited repeated relay body fetch ({} bytes) for {}s",
                                head.bytes, retry_after
                            ),
                        );
                        let mut resp = error(
                            StatusCode::TOO_MANY_REQUESTS,
                            "Repeated download of unchanged relay snapshot rate-limited; retry later.",
                        );
                        if let Ok(val) = header::HeaderValue::from_str(&retry_after.to_string()) {
                            resp.headers_mut().insert(header::RETRY_AFTER, val);
                        }
                        if let Ok(val) = header::HeaderValue::from_str(&etag_value) {
                            resp.headers_mut().insert(header::ETAG, val);
                        }
                        return Ok(resp);
                    }
                    match store.relay_body(&vault, channel, &relay_capability)? {
                        Some(data) => {
                            let mut resp =
                                ([(header::CONTENT_TYPE, "application/octet-stream")], data)
                                    .into_response();
                            if let Ok(val) = header::HeaderValue::from_str(&etag_value) {
                                resp.headers_mut().insert(header::ETAG, val);
                            }
                            Ok(resp)
                        }
                        None => Ok(error(StatusCode::NOT_FOUND, "relay snapshot unavailable")),
                    }
                }
                ("POST", [_, "ack"]) => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Ack {
                        sequence: i64,
                        id: String,
                    }
                    let ack: Ack = serde_json::from_slice(&bytes)?;
                    store.relay_ack(&vault, channel, &relay_capability, ack.sequence, &ack.id)?;
                    Ok(axum::Json(serde_json::json!({"ok":true})).into_response())
                }
                ("POST", [_, "revoke"]) => {
                    store.relay_revoke(&vault, channel, &relay_capability)?;
                    Ok(axum::Json(serde_json::json!({"ok":true})).into_response())
                }
                ("POST", [_, "presence"]) => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct PresenceHeartbeat {
                        sender: String,
                        #[serde(default)]
                        ciphertext: Option<String>,
                        #[serde(default)]
                        leaving: bool,
                    }
                    if bytes.len() > 12 * 1024 {
                        return Ok(error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "presence payload too large",
                        ));
                    }
                    let input: PresenceHeartbeat = serde_json::from_slice(&bytes)?;
                    let peers = service
                        .gateway
                        .presence
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .heartbeat_bound(
                            channel,
                            &relay_capability,
                            &input.sender,
                            input.ciphertext,
                            input.leaving,
                        )?;
                    Ok(axum::Json(serde_json::json!({"peers": peers})).into_response())
                }
                _ => Ok(error(StatusCode::NOT_FOUND, "not found")),
            };
        }
        if enrollment_admin {
            let mut pending = service.gateway.enrollments.lock().unwrap();
            if path == "/v1/enroll/requests" {
                return Ok(
                    axum::Json(serde_json::json!({"requests":pending.list()})).into_response()
                );
            }
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Decision {
                id: String,
            }
            let decision: Decision = serde_json::from_slice(&bytes)?;
            if path == "/v1/enroll/reject" {
                pending.reject(&decision.id);
            } else if pending.waiting(&decision.id) {
                let (secret, expires) = store.create_discovery_pairing()?;
                let approved_code = if gateway.endpoint.contains("/t/") {
                    format!(
                        "homeberry-cloud:v1|{}|{}|{}",
                        gateway.endpoint, secret, expires
                    )
                } else {
                    format!(
                        "homeberry-hub:v1|{}|{}|{}|{}",
                        gateway.endpoint, gateway.fingerprint, secret, expires
                    )
                };
                pending.approve(&decision.id, approved_code, expires)?;
            } else {
                return Ok(error(
                    StatusCode::NOT_FOUND,
                    "request expired or already approved",
                ));
            }
            return Ok(axum::Json(serde_json::json!({"ok":true})).into_response());
        }
        match (method.as_str(), path.as_str()) {
            ("POST", "/v1/backups") => Ok(axum::Json(serde_json::json!({
                "receipt": store.put_with_quota(&vault, &bytes, tenant_quota_bytes)?,
                "durability": "hub-storage",
            }))
            .into_response()),
            ("GET", "/v1/backups") => Ok(axum::Json(
                serde_json::json!({
                    "snapshots": store.list(&vault)?,
                    "hub_name": store.config()?.name,
                    "paused": paused,
                }),
            )
            .into_response()),
            ("GET", "/v1/manage/overview") => {
                let mut status = store.admin_status()?;
                status["current_vault"] = serde_json::Value::String(vault.clone());
                status["remote_access"] = serde_json::to_value(
                    crate::remote_access::status_with_relay(
                        &directory,
                        Some(gateway.relay_connector.status()),
                    ),
                )?;
                let recent: Vec<_> = gateway
                    .events
                    .recent()
                    .into_iter()
                    .take(40)
                    .collect();
                status["events"] = serde_json::to_value(recent)?;
                Ok(axum::Json(status).into_response())
            }
            ("POST", "/v1/manage/pairing") => {
                let (secret, expires) = store.create_pairing()?;
                let code = if gateway.endpoint.contains("/t/") {
                    format!(
                        "homeberry-cloud:v1|{}|{}|{}",
                        gateway.endpoint, secret, expires
                    )
                } else {
                    format!(
                        "homeberry-hub:v1|{}|{}|{}|{}",
                        gateway.endpoint, gateway.fingerprint, secret, expires
                    )
                };
                gateway
                    .events
                    .record("info", "pair", "Pairing code generated from paired device");
                Ok(axum::Json(serde_json::json!({
                    "code": code,
                    "expires": expires,
                }))
                .into_response())
            }
            ("POST", "/v1/manage/paused") => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct HubPausedUpdate {
                    paused: bool,
                }
                let update: HubPausedUpdate = serde_json::from_slice(&bytes)?;
                let next = store.set_paused(update.paused)?;
                gateway.relay_bus.notify_paused(next);
                gateway.events.record(
                    "info",
                    "manage",
                    if next {
                        "Hub paused for all devices"
                    } else {
                        "Hub resumed for all devices"
                    },
                );
                Ok(axum::Json(serde_json::json!({ "paused": next })).into_response())
            }
            ("POST", "/v1/manage/backups-enabled") => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct BackupsEnabledUpdate {
                    accepting_backups: bool,
                }
                let update: BackupsEnabledUpdate = serde_json::from_slice(&bytes)?;
                let mut cfg = store.config()?;
                cfg.accepting_backups = update.accepting_backups;
                store.configure(cfg)?;
                gateway.events.record(
                    "info",
                    "manage",
                    if update.accepting_backups {
                        "Automatic backups resumed from paired device"
                    } else {
                        "Automatic backups paused from paired device"
                    },
                );
                Ok(axum::Json(serde_json::json!({
                    "accepting_backups": store.config()?.accepting_backups,
                }))
                .into_response())
            }
            ("POST", p) if p.starts_with("/v1/manage/devices/") && p.ends_with("/rename") => {
                let id = &p[19..p.len() - 7];
                if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Ok(error(StatusCode::NOT_FOUND, "not found"));
                }
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct DeviceRename {
                    name: String,
                }
                let update: DeviceRename = serde_json::from_slice(&bytes)?;
                store.rename_device(id, &update.name)?;
                gateway
                    .events
                    .record("info", "manage", "Paired device renamed");
                Ok(axum::Json(serde_json::json!({"ok": true})).into_response())
            }
            ("POST", p) if p.starts_with("/v1/manage/devices/") && p.ends_with("/revoke") => {
                let id = &p[19..p.len() - 7];
                if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Ok(error(StatusCode::NOT_FOUND, "not found"));
                }
                if id == vault {
                    return Ok(error(
                        StatusCode::BAD_REQUEST,
                        "Cannot revoke the current device. Use Remove This Hub instead.",
                    ));
                }
                if !store.revoke(id)? {
                    return Ok(error(StatusCode::NOT_FOUND, "device not found"));
                }
                gateway.relay_bus.notify_device_revoked(id);
                gateway
                    .events
                    .record("warn", "manage", "Device access revoked from paired device");
                Ok(axum::Json(serde_json::json!({"ok": true})).into_response())
            }
            ("POST", "/v1/hub-name") => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct HubNameUpdate {
                    name: String,
                }
                let update: HubNameUpdate = serde_json::from_slice(&bytes)?;
                let mut cfg = store.config()?;
                cfg.name = update.name;
                store.configure(cfg)?;
                Ok(axum::Json(serde_json::json!({"hub_name":store.config()?.name})).into_response())
            }
            ("POST", "/v1/appearance") => {
                store.device_appearance(&vault, serde_json::from_slice(&bytes)?)?;
                Ok(axum::Json(serde_json::json!({"saved":true})).into_response())
            }
            ("GET", path) if path.starts_with("/v1/backups/") => {
                let id = &path[12..];
                if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Ok(error(StatusCode::NOT_FOUND, "not found"));
                }
                let etag_value = format!("\"{id}\"");
                if etag_matches(if_none_match.as_deref(), id) {
                    let mut resp = StatusCode::NOT_MODIFIED.into_response();
                    if let Ok(val) = header::HeaderValue::from_str(&etag_value) {
                        resp.headers_mut().insert(header::ETAG, val);
                    }
                    return Ok(resp);
                }
                Ok(match store.get(&vault, id)? {
                    Some(data) => {
                        let mut resp = (
                            [(header::CONTENT_TYPE, "application/octet-stream")],
                            Body::from(data),
                        )
                            .into_response();
                        if let Ok(val) = header::HeaderValue::from_str(&etag_value) {
                            resp.headers_mut().insert(header::ETAG, val);
                        }
                        resp
                    }
                    None => error(StatusCode::NOT_FOUND, "not found"),
                })
            }
            _ => Ok(error(StatusCode::NOT_FOUND, "not found")),
        }
    })
    .await;
    let mut response = match result {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => map_store_error(err.as_ref()),
        Err(_) => {
            let mut resp = coded_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_busy",
                "Hub is temporarily busy; retry shortly.",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, header::HeaderValue::from_static("2"));
            resp
        }
    };
    let status = response.status().as_u16();
    let level = if status >= 500 {
        "error"
    } else if status >= 400 {
        "warn"
    } else {
        "info"
    };
    service.gateway.events.record(
        level,
        category,
        format!("{method_label} {category} -> {status}"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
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
    let gateway = Gateway {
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
    };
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
                let app = Router::new().fallback(any(handle)).with_state(Service {
                    directory,
                    slots: Arc::new(Semaphore::new(32)),
                    gateway: copy.clone(),
                    tenant_quota_bytes: None,
                    access_checker: None,
                });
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_service() -> (tempfile::TempDir, Service) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        store
            .set_admin_password(Some("test-admin-pass-1234"))
            .unwrap();
        let service = Service {
            directory: dir.path().to_path_buf(),
            slots: Arc::new(Semaphore::new(4)),
            gateway: Gateway {
                endpoint: "https://127.0.0.1:8789".into(),
                fingerprint: "test-fingerprint".into(),
                alive: Arc::new(AtomicBool::new(true)),
                enrollments: Arc::new(Mutex::new(crate::enrollment::Enrollments::default())),
                events: crate::events::EventLog::default(),
                sessions: Arc::new(admin_auth::AdminSessions::default()),
                presence: Arc::new(Mutex::new(PresenceHub::default())),
                relay_bus: Arc::new(RelayEventBus::default()),
                body_guard: Arc::new(BodyDownloadGuard::default()),
                rate_limiter: Arc::new(TenantRateLimiter::default()),
                relay_connector: crate::relay_connector::RelayConnectorManager::new(dir.path()),
            },
            tenant_quota_bytes: None,
            access_checker: None,
        };
        (dir, service)
    }

    async fn send_admin_request(
        service: &Service,
        method: axum::http::Method,
        uri: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, String) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8789");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = handle_lan_admin(service.clone(), req).await;
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn top_level_document_navigation_allows_same_site_and_cross_site() {
        let (_dir, service) = test_service();

        let (status, body) = send_admin_request(
            &service,
            axum::http::Method::GET,
            "/",
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<!doctype html>") || body.contains("<!DOCTYPE html>"));

        let (status, _) = send_admin_request(
            &service,
            axum::http::Method::GET,
            "/",
            &[
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, body) = send_admin_request(
            &service,
            axum::http::Method::HEAD,
            "/",
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn mutating_and_api_requests_reject_foreign_fetch_sites() {
        let (_dir, service) = test_service();

        // Non-navigation fetch to `/` with same-site must still be rejected.
        let (status, body) = send_admin_request(
            &service,
            axum::http::Method::GET,
            "/",
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "cors"),
                ("sec-fetch-dest", "empty"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("same-origin admin access required"));

        // Mutating POST to admin API with cross-site or same-site must be rejected.
        for site in ["same-site", "cross-site"] {
            let (status, body) = send_admin_request(
                &service,
                axum::http::Method::POST,
                "/admin/auth/login",
                &[
                    ("sec-fetch-site", site),
                    ("sec-fetch-mode", "cors"),
                    ("x-prism-admin", "1"),
                ],
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(body.contains("same-origin admin access required"));
        }

        // Even a top-level navigation to an admin API endpoint must be rejected.
        let (status, body) = send_admin_request(
            &service,
            axum::http::Method::GET,
            "/admin/status",
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("same-origin admin access required"));

        // POST / even with navigate/document headers must be rejected.
        let (status, body) = send_admin_request(
            &service,
            axum::http::Method::POST,
            "/",
            &[
                ("sec-fetch-site", "same-site"),
                ("sec-fetch-mode", "navigate"),
                ("sec-fetch-dest", "document"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("same-origin admin access required"));
    }

    #[tokio::test]
    async fn pwa_assets_serve_over_lan_https_with_strict_headers() {
        let (_dir, service) = test_service();
        let manifest_req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/manifest.webmanifest")
            .header(header::HOST, "127.0.0.1:8789")
            .body(Body::empty())
            .unwrap();
        let manifest_resp = handle(State(service.clone()), manifest_req).await;
        assert_eq!(manifest_resp.status(), StatusCode::OK);
        assert_eq!(
            manifest_resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/manifest+json; charset=utf-8"
        );
        let manifest_body = to_bytes(manifest_resp.into_body(), 1024 * 64)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&manifest_body).unwrap();
        assert_eq!(parsed["display"], "standalone");

        let sw_req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri("/sw.js")
            .header(header::HOST, "127.0.0.1:8789")
            .body(Body::empty())
            .unwrap();
        let sw_resp = handle(State(service.clone()), sw_req).await;
        assert_eq!(sw_resp.status(), StatusCode::OK);
        assert_eq!(
            sw_resp.headers().get("service-worker-allowed").unwrap(),
            "/"
        );

        for icon in [
            "/admin/icon-192.png",
            "/admin/icon-512.png",
            "/admin/apple-touch-icon.png",
        ] {
            let req = axum::http::Request::builder()
                .method(axum::http::Method::GET)
                .uri(icon)
                .header(header::HOST, "127.0.0.1:8789")
                .body(Body::empty())
                .unwrap();
            let resp = handle(State(service.clone()), req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "image/png"
            );
        }
    }

    #[tokio::test]
    async fn websocket_stream_authenticates_fans_out_events_and_pushes_mailbox_updates() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            Message as WsMsg, client::IntoClientRequest, http::HeaderValue,
        };

        let (dir, service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();
        let (secret_mac, _) = store.create_pairing().unwrap();
        let mac_token = random_secret().unwrap();
        let mac_vault = store
            .pair(PairRequest {
                invitation: secret_mac,
                token: mac_token.clone(),
                name: "Mac".into(),
            })
            .unwrap();
        let (secret_phone, _) = store.create_pairing().unwrap();
        let phone_token = random_secret().unwrap();
        let phone_vault = store
            .pair(PairRequest {
                invitation: secret_phone,
                token: phone_token.clone(),
                name: "iPhone".into(),
            })
            .unwrap();
        let (secret_ipad, _) = store.create_pairing().unwrap();
        let ipad_token = random_secret().unwrap();
        let ipad_vault = store
            .pair(PairRequest {
                invitation: secret_ipad,
                token: ipad_token.clone(),
                name: "iPad".into(),
            })
            .unwrap();
        assert_ne!(mac_vault, phone_vault);
        assert_ne!(phone_vault, ipad_vault);
        let token = mac_token.clone();
        drop(store);

        let app = Router::new()
            .fallback(any(handle))
            .with_state(service.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let url = format!("ws://{addr}/v1/stream");

        // 1. Missing Bearer token -> 401
        let unauth_req = url.as_str().into_client_request().unwrap();
        let unauth_err = tokio_tungstenite::connect_async(unauth_req)
            .await
            .unwrap_err();
        assert!(unauth_err.to_string().contains("401"));

        // 2. Browser Origin header -> 403
        let mut browser_req = url.as_str().into_client_request().unwrap();
        browser_req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        browser_req.headers_mut().insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        let browser_err = tokio_tungstenite::connect_async(browser_req)
            .await
            .unwrap_err();
        assert!(browser_err.to_string().contains("403"));

        // 3. Connect two authorized devices (Mac and iPhone)
        let connect = |auth: &str| {
            let mut req = url.as_str().into_client_request().unwrap();
            req.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {auth}")).unwrap(),
            );
            tokio_tungstenite::connect_async(req)
        };
        let (mut mac_ws, _) = connect(&mac_token).await.unwrap();
        let (mut phone_ws, _) = connect(&phone_token).await.unwrap();

        let cap = "a".repeat(64);
        let channel = digest(cap.as_bytes());

        let sub = serde_json::json!({
            "type": "subscribe",
            "channels": [channel],
        })
        .to_string();
        mac_ws.send(WsMsg::Text(sub.clone().into())).await.unwrap();
        phone_ws.send(WsMsg::Text(sub.into())).await.unwrap();

        let mac_sub: serde_json::Value =
            serde_json::from_str(mac_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(mac_sub["type"], "subscribed");
        let phone_sub: serde_json::Value =
            serde_json::from_str(phone_ws.next().await.unwrap().unwrap().to_text().unwrap())
                .unwrap();
        assert_eq!(phone_sub["type"], "subscribed");

        // 4. Invalid capability is rejected with error and never broadcast
        let bad_pub = serde_json::json!({
            "type": "publish",
            "channel": channel,
            "capability": "b".repeat(64),
            "payload": "ZmFrZQ==",
        })
        .to_string();
        mac_ws.send(WsMsg::Text(bad_pub.into())).await.unwrap();
        let err_reply: serde_json::Value =
            serde_json::from_str(mac_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
        assert_eq!(err_reply["type"], "error");

        // 5. Valid publish fans out immediately to phone (and does not echo to sender)
        let good_pub = serde_json::json!({
            "type": "publish",
            "channel": channel,
            "capability": cap,
            "payload": "dGhlbWUtY2lwaGVydGV4dA==",
        })
        .to_string();
        mac_ws.send(WsMsg::Text(good_pub.into())).await.unwrap();
        let phone_ev: serde_json::Value = serde_json::from_str(
            tokio::time::timeout(Duration::from_secs(2), phone_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .to_text()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(phone_ev["type"], "event");
        assert_eq!(phone_ev["channel"], channel);
        assert_eq!(phone_ev["payload"], "dGhlbWUtY2lwaGVydGV4dA==");

        // 6. Durable mailbox PUT from iPhone pushes channel_updated to Mac (different vault_id!)
        let mut envelope = Vec::new();
        envelope.extend_from_slice(b"PRSMRL01");
        envelope.extend_from_slice(&1u64.to_be_bytes());
        envelope.extend_from_slice(&[7u8; 40]);
        let put_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri(format!("/v1/relay/{channel}"))
            .header(header::AUTHORIZATION, format!("Bearer {phone_token}"))
            .header("X-Prism-Relay-Capability", &cap)
            .header("X-Prism-Relay-Sequence", "1")
            .body(Body::from(envelope))
            .unwrap();
        let put_res = handle(State(service.clone()), put_req).await;
        assert_eq!(put_res.status(), StatusCode::OK);
        let mac_upd: serde_json::Value = serde_json::from_str(
            tokio::time::timeout(Duration::from_secs(2), mac_ws.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .to_text()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(mac_upd["type"], "channel_updated");
        assert_eq!(mac_upd["channel"], channel);
        let latest_gen = mac_upd["generation"].as_u64().unwrap();
        assert!(latest_gen >= 1);

        // 7. Reconnecting iPad (third distinct vault_id!) with since=0 immediately gets changed catch-up
        let (mut ipad_ws, _) = connect(&ipad_token).await.unwrap();
        let catchup_sub = serde_json::json!({
            "type": "subscribe",
            "channels": [channel],
            "since": 0,
        })
        .to_string();
        ipad_ws.send(WsMsg::Text(catchup_sub.into())).await.unwrap();
        let ipad_reply: serde_json::Value =
            serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap())
                .unwrap();
        assert_eq!(ipad_reply["type"], "subscribed");
        assert_eq!(ipad_reply["changed"][0], channel);

        // 8. Long-poll /v1/relay/wait from iPad wakes immediately when iPhone updates the channel
        let wait_svc = service.clone();
        let wait_token = ipad_token.clone();
        let wait_channel = channel.clone();
        let wait_handle = tokio::spawn(async move {
            let req = Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/relay/wait")
                .header(header::AUTHORIZATION, format!("Bearer {wait_token}"))
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "channels": [wait_channel],
                        "since": latest_gen,
                        "timeout_ms": 5000,
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let res = handle(State(wait_svc), req).await;
            assert_eq!(res.status(), StatusCode::OK);
            let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        service.gateway.relay_bus.notify(&channel);
        let waited = tokio::time::timeout(Duration::from_secs(2), wait_handle)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(waited["changed"], true);
        assert_eq!(waited["channels"][0], channel);

        // 9. Drain channel_updated from step 8, then verify application-level ping/pong
        //    and >64 channel subscriptions up to MAX_WS_CHANNELS.
        let step8_notice: serde_json::Value =
            serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap())
                .unwrap();
        assert_eq!(step8_notice["type"], "channel_updated");

        ipad_ws
            .send(WsMsg::Text(r#"{"type":"ping"}"#.into()))
            .await
            .unwrap();
        let pong: serde_json::Value =
            serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap())
                .unwrap();
        assert_eq!(pong["type"], "pong");

        let mut many_channels: Vec<String> = (0..100)
            .map(|i| digest(format!("bulk-channel-{i}").as_bytes()))
            .collect();
        many_channels.push(channel.clone());
        ipad_ws
            .send(WsMsg::Text(
                serde_json::json!({
                    "type": "subscribe",
                    "channels": many_channels,
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
        let bulk_reply: serde_json::Value =
            serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap())
                .unwrap();
        assert_eq!(bulk_reply["type"], "subscribed");

        server.abort();
    }

    #[tokio::test]
    async fn native_manage_endpoints_roundtrip_and_block_self_revoke() {
        let (dir, service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();

        let (secret1, _) = store.create_pairing().unwrap();
        let token1 = "a".repeat(64);
        let vault1 = store
            .pair(PairRequest {
                invitation: secret1,
                token: token1.clone(),
                name: "Matt iPhone".into(),
            })
            .unwrap();
        let (secret2, _) = store.create_pairing().unwrap();
        let token2 = "b".repeat(64);
        let vault2 = store
            .pair(PairRequest {
                invitation: secret2,
                token: token2.clone(),
                name: "Old iPad".into(),
            })
            .unwrap();
        drop(store);

        let call = |method: axum::http::Method, path: &str, body: Vec<u8>| {
            let svc = service.clone();
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(header::AUTHORIZATION, format!("Bearer {token1}"))
                .body(Body::from(body))
                .unwrap();
            async move {
                let res = handle(State(svc), req).await;
                let status = res.status();
                let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
                (status, json)
            }
        };

        // 1. Overview returns current_vault, devices, config, events
        let (st, ov) = call(axum::http::Method::GET, "/v1/manage/overview", vec![]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(ov["current_vault"], vault1);
        assert_eq!(ov["devices"].as_array().unwrap().len(), 2);

        // 2. Hub rename works
        let (st, renamed) = call(
            axum::http::Method::POST,
            "/v1/hub-name",
            serde_json::to_vec(&serde_json::json!({"name": "Home Vulcan"})).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(renamed["hub_name"], "Home Vulcan");

        // 3. Pause and resume backups
        let (st, paused) = call(
            axum::http::Method::POST,
            "/v1/manage/backups-enabled",
            serde_json::to_vec(&serde_json::json!({"accepting_backups": false})).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(paused["accepting_backups"], false);

        // 4. Generate pairing code natively
        let (st, pair) = call(axum::http::Method::POST, "/v1/manage/pairing", vec![]).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            pair["code"]
                .as_str()
                .unwrap()
                .starts_with("homeberry-hub:v1|")
        );

        // 5. Rename another device
        let (st, _) = call(
            axum::http::Method::POST,
            &format!("/v1/manage/devices/{vault2}/rename"),
            serde_json::to_vec(&serde_json::json!({"name": "Kitchen iPad"})).unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 6. Self-revoke is rejected
        let (st, _) = call(
            axum::http::Method::POST,
            &format!("/v1/manage/devices/{vault1}/revoke"),
            vec![],
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // 7. Revoking another device succeeds
        let (st, _) = call(
            axum::http::Method::POST,
            &format!("/v1/manage/devices/{vault2}/revoke"),
            vec![],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn relay_body_etag_not_modified_and_repeat_download_circuit_breaker() {
        let (dir, service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();
        let (secret, _) = store.create_pairing().unwrap();
        let token = "c".repeat(64);
        let _vault = store
            .pair(PairRequest {
                invitation: secret,
                token: token.clone(),
                name: "Test Mac".into(),
            })
            .unwrap();
        drop(store);

        let capability = "1".repeat(64);
        let channel = digest(capability.as_bytes());
        let relay_path = format!("/v1/relay/{channel}");
        let body_path = format!("/v1/relay/{channel}/body");

        // Build valid PRSMRL01 envelope for sequence 1 (>= 44 bytes)
        let mut env1 = Vec::new();
        env1.extend_from_slice(b"PRSMRL01");
        env1.extend_from_slice(&1u64.to_be_bytes());
        env1.extend_from_slice(&[0xAB; 64]);
        let digest1 = digest(&env1);

        let put_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri(&relay_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .header("X-Prism-Relay-Sequence", "1")
            .body(Body::from(env1.clone()))
            .unwrap();
        let put_res = handle(State(service.clone()), put_req).await;
        assert_eq!(put_res.status(), StatusCode::OK);

        // If-None-Match matching current digest returns 304 Not Modified without consuming budget
        for _ in 0..6 {
            let req = Request::builder()
                .method(axum::http::Method::GET)
                .uri(&body_path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("X-Prism-Relay-Capability", &capability)
                .header(header::IF_NONE_MATCH, format!("\"{digest1}\""))
                .body(Body::empty())
                .unwrap();
            let res = handle(State(service.clone()), req).await;
            assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(
                res.headers()
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok()),
                Some(format!("\"{digest1}\"").as_str())
            );
            let bytes = to_bytes(res.into_body(), 1024).await.unwrap();
            assert!(bytes.is_empty());
        }

        // First 4 full downloads succeed with 200 + ETag
        for _ in 0..BODY_REPEAT_MAX_HITS {
            let req = Request::builder()
                .method(axum::http::Method::GET)
                .uri(&body_path)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("X-Prism-Relay-Capability", &capability)
                .body(Body::empty())
                .unwrap();
            let res = handle(State(service.clone()), req).await;
            assert_eq!(res.status(), StatusCode::OK);
            assert_eq!(
                res.headers()
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok()),
                Some(format!("\"{digest1}\"").as_str())
            );
            let bytes = to_bytes(res.into_body(), 1024).await.unwrap();
            assert_eq!(bytes.as_ref(), env1.as_slice());
        }

        // 5th consecutive download of the exact same digest trips the circuit breaker (429 + Retry-After)
        let blocked_req = Request::builder()
            .method(axum::http::Method::GET)
            .uri(&body_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .body(Body::empty())
            .unwrap();
        let blocked_res = handle(State(service.clone()), blocked_req).await;
        assert_eq!(blocked_res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(blocked_res.headers().contains_key(header::RETRY_AFTER));

        // Uploading a newer snapshot (sequence 2, new digest) immediately allows download again
        let mut env2 = Vec::new();
        env2.extend_from_slice(b"PRSMRL01");
        env2.extend_from_slice(&2u64.to_be_bytes());
        env2.extend_from_slice(&[0xCD; 64]);
        let put2 = Request::builder()
            .method(axum::http::Method::POST)
            .uri(&relay_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .header("X-Prism-Relay-Sequence", "2")
            .body(Body::from(env2.clone()))
            .unwrap();
        assert_eq!(
            handle(State(service.clone()), put2).await.status(),
            StatusCode::OK
        );

        let fresh_req = Request::builder()
            .method(axum::http::Method::GET)
            .uri(&body_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .body(Body::empty())
            .unwrap();
        let fresh_res = handle(State(service.clone()), fresh_req).await;
        assert_eq!(fresh_res.status(), StatusCode::OK);
        let bytes2 = to_bytes(fresh_res.into_body(), 1024).await.unwrap();
        assert_eq!(bytes2.as_ref(), env2.as_slice());
    }

    #[tokio::test]
    async fn hub_pause_blocks_sync_broadcasts_event_and_resumes_cleanly() {
        let (dir, service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();
        let (secret, _) = store.create_pairing().unwrap();
        let token = "d".repeat(64);
        let _vault = store
            .pair(PairRequest {
                invitation: secret,
                token: token.clone(),
                name: "Owner iPhone".into(),
            })
            .unwrap();
        drop(store);

        let mut bus_rx = service.gateway.relay_bus.subscribe();
        let capability = "2".repeat(64);
        let channel = digest(capability.as_bytes());
        let relay_path = format!("/v1/relay/{channel}");

        // Pause the Hub via POST /v1/manage/paused
        let pause_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/manage/paused")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(r#"{"paused":true}"#))
            .unwrap();
        let pause_res = handle(State(service.clone()), pause_req).await;
        assert_eq!(pause_res.status(), StatusCode::OK);
        let pause_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(pause_res.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(pause_body["paused"], true);

        // Connected subscribers receive HubPaused broadcast immediately
        let notice = bus_rx.try_recv().expect("expected HubPaused broadcast");
        assert!(matches!(
            notice.kind,
            RelayEventKind::HubPaused { paused: true }
        ));

        // GET /v1/backups remains readable and reports paused: true
        let backups_req = Request::builder()
            .method(axum::http::Method::GET)
            .uri("/v1/backups")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let backups_res = handle(State(service.clone()), backups_req).await;
        assert_eq!(backups_res.status(), StatusCode::OK);
        let backups_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(backups_res.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(backups_body["paused"], true);

        // POST /v1/manage/pairing remains allowed while paused so device-link handoffs
        // can transfer paused Hubs cleanly without leaking tokens or resuming sync.
        let pairing_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/manage/pairing")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from("{}"))
            .unwrap();
        let pairing_res = handle(State(service.clone()), pairing_req).await;
        assert_eq!(pairing_res.status(), StatusCode::OK);
        let pairing_body: serde_json::Value =
            serde_json::from_slice(&to_bytes(pairing_res.into_body(), 4096).await.unwrap())
                .unwrap();
        assert!(
            pairing_body["code"]
                .as_str()
                .is_some_and(|code| !code.is_empty()),
            "paused Hub should still mint single-use pairing handoff codes"
        );

        // Relay routes and stream upgrade return 503 with code=hub_paused
        let relay_req = Request::builder()
            .method(axum::http::Method::GET)
            .uri(&relay_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .body(Body::empty())
            .unwrap();
        let relay_res = handle(State(service.clone()), relay_req).await;
        assert_eq!(relay_res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let relay_err: serde_json::Value =
            serde_json::from_slice(&to_bytes(relay_res.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(relay_err["code"], "hub_paused");

        let stream_req = Request::builder()
            .method(axum::http::Method::GET)
            .uri("/v1/stream")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let stream_res = handle_stream_upgrade(service.clone(), stream_req).await;
        assert_eq!(stream_res.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Resume the Hub -> relay routes work again immediately
        let resume_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/manage/paused")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(r#"{"paused":false}"#))
            .unwrap();
        let resume_res = handle(State(service.clone()), resume_req).await;
        assert_eq!(resume_res.status(), StatusCode::OK);

        let relay_ok = Request::builder()
            .method(axum::http::Method::GET)
            .uri(&relay_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            handle(State(service.clone()), relay_ok).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn concurrent_write_bursts_idempotent_retries_stale_conflict_and_rate_limit() {
        let (dir, mut service) = test_service();
        service.slots = Arc::new(Semaphore::new(16));
        service.tenant_quota_bytes = Some(4096);
        let mut store = Store::open(dir.path()).unwrap();
        let (secret, _) = store.create_pairing().unwrap();
        let token = "e".repeat(64);
        let _vault = store
            .pair(PairRequest {
                invitation: secret,
                token: token.clone(),
                name: "Burst Phone".into(),
            })
            .unwrap();
        drop(store);

        // 1. Concurrent burst of 12 distinct relay channel writes against the same SQLite DB:
        //    no SQLITE_BUSY panics, no 422s, all commit cleanly.
        let mut tasks = Vec::new();
        for i in 0..12u8 {
            let svc = service.clone();
            let tok = token.clone();
            tasks.push(tokio::spawn(async move {
                let cap = format!("{i:064x}");
                let ch = digest(cap.as_bytes());
                let mut env = b"PRSMRL01".to_vec();
                env.extend_from_slice(&1u64.to_be_bytes());
                env.extend_from_slice(&[i.wrapping_add(1); 64]);
                let req = Request::builder()
                    .method(axum::http::Method::POST)
                    .uri(format!("/v1/relay/{ch}"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .header("X-Prism-Relay-Capability", &cap)
                    .header("X-Prism-Relay-Sequence", "1")
                    .body(Body::from(env))
                    .unwrap();
                handle(State(svc), req).await.status()
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), StatusCode::OK);
        }

        // 2. Idempotent relay retry does NOT emit a duplicate RelayEventBus notification,
        //    and out-of-order / conflicting sequence returns structured 409 Conflict with head.
        let cap0 = format!("{:064x}", 0u8);
        let ch0 = digest(cap0.as_bytes());
        let mut env1 = b"PRSMRL01".to_vec();
        env1.extend_from_slice(&1u64.to_be_bytes());
        env1.extend_from_slice(&[1u8; 64]);

        let mut bus_rx = service.gateway.relay_bus.subscribe();
        let retry_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri(format!("/v1/relay/{ch0}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &cap0)
            .header("X-Prism-Relay-Sequence", "1")
            .body(Body::from(env1.clone()))
            .unwrap();
        assert_eq!(
            handle(State(service.clone()), retry_req).await.status(),
            StatusCode::OK
        );
        assert!(
            bus_rx.try_recv().is_err(),
            "idempotent relay retry must not re-fire channel_updated"
        );

        let mut env2 = b"PRSMRL01".to_vec();
        env2.extend_from_slice(&2u64.to_be_bytes());
        env2.extend_from_slice(&[2u8; 64]);
        let advance_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri(format!("/v1/relay/{ch0}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &cap0)
            .header("X-Prism-Relay-Sequence", "2")
            .body(Body::from(env2))
            .unwrap();
        assert_eq!(
            handle(State(service.clone()), advance_req).await.status(),
            StatusCode::OK
        );
        assert!(bus_rx.try_recv().is_ok());

        // Out-of-order older sequence 1 -> 409 Conflict with current head (sequence: 2).
        let stale_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri(format!("/v1/relay/{ch0}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &cap0)
            .header("X-Prism-Relay-Sequence", "1")
            .body(Body::from(env1))
            .unwrap();
        let stale_res = handle(State(service.clone()), stale_req).await;
        assert_eq!(stale_res.status(), StatusCode::CONFLICT);
        let stale_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(stale_res.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(stale_json["code"], "stale_relay_sequence");
        assert_eq!(stale_json["head"]["sequence"], 2);

        // 3. Household storage quota rejection (507) rolls back atomically without data loss.
        let mut big_backup = b"PRISM\x01\x02".to_vec();
        big_backup.extend_from_slice(&[0x55; 3800]);
        let quota_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/backups")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(big_backup))
            .unwrap();
        let quota_res = handle(State(service.clone()), quota_req).await;
        assert_eq!(quota_res.status(), StatusCode::INSUFFICIENT_STORAGE);
        let quota_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(quota_res.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(quota_json["code"], "storage_quota_exceeded");
        assert_eq!(quota_json["limit_bytes"], 4096);

        // 4. Oversized payload without Content-Length returns 413 Payload Too Large.
        let oversized_body = vec![b'x'; 5000];
        let oversize_req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/hub-name")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(oversized_body))
            .unwrap();
        let oversize_res = handle(State(service.clone()), oversize_req).await;
        assert_eq!(oversize_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let oversize_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(oversize_res.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(oversize_json["code"], "payload_too_large");

        // 5. SQLITE_BUSY error maps cleanly to 503 Service Unavailable + Retry-After.
        let busy_resp = map_store_error(&StoreError::Busy);
        assert_eq!(busy_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(busy_resp.headers().contains_key(header::RETRY_AFTER));
        let busy_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(busy_resp.into_body(), 1024).await.unwrap()).unwrap();
        assert_eq!(busy_json["code"], "storage_busy");

        // 6. Per-device write rate limiter returns 429 Too Many Requests + Retry-After.
        service.gateway.rate_limiter = Arc::new(TenantRateLimiter::with_limits(2, 10));
        for attempt in 0..3 {
            let mut small = b"PRISM\x01\x02".to_vec();
            small.extend_from_slice(&[attempt; 40]);
            let req = Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/backups")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(small))
                .unwrap();
            let res = handle(State(service.clone()), req).await;
            if attempt < 2 {
                assert_eq!(res.status(), StatusCode::OK);
            } else {
                assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
                assert!(res.headers().contains_key(header::RETRY_AFTER));
                let body: serde_json::Value =
                    serde_json::from_slice(&to_bytes(res.into_body(), 1024).await.unwrap())
                        .unwrap();
                assert_eq!(body["code"], "rate_limited");
            }
        }
    }

    #[tokio::test]
    async fn websocket_stream_reaps_silent_zombie_socket_and_releases_slot() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (dir, service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();
        let (secret, _) = store.create_pairing().unwrap();
        let token = "1".repeat(64);
        let vault_id = store
            .pair(PairRequest {
                invitation: secret,
                token: token.clone(),
                name: "Zombie Phone".into(),
            })
            .unwrap();
        drop(store);

        let svc_for_route = service.clone();
        let vault_for_route = vault_id.clone();
        let app = Router::new().route(
            "/v1/stream",
            axum::routing::get(move |ws: WebSocketUpgrade| {
                let svc = svc_for_route.clone();
                let vid = vault_for_route.clone();
                async move {
                    let permit = svc.gateway.relay_bus.try_acquire_ws_slot().unwrap();
                    ws.on_upgrade(move |socket| {
                        handle_stream_socket_with_timeouts(
                            socket,
                            svc,
                            vid,
                            permit,
                            Duration::from_millis(40),
                            Duration::from_millis(140),
                            Duration::from_secs(1),
                        )
                    })
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Connect using a raw TCP stream after manual WebSocket upgrade so nothing auto-replies Pong.
        let req = format!("ws://{addr}/v1/stream")
            .into_client_request()
            .unwrap();
        let (ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        // Hold the socket open without polling/reading (so no Pong or frames are ever sent).
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            service.gateway.relay_bus.ws_slots.available_permits(),
            MAX_WS_CLIENTS - 1
        );

        // Wait past the 140ms idle deadline; the server must drop the zombie socket and release its slot.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while service.gateway.relay_bus.ws_slots.available_permits() != MAX_WS_CLIENTS {
            assert!(
                tokio::time::Instant::now() < deadline,
                "silent zombie WebSocket was not reaped after idle_timeout"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        drop(ws_stream);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn websocket_stream_access_checker_runs_on_blocking_pool_and_closes_on_denial() {
        use futures_util::StreamExt;
        use tokio_tungstenite::tungstenite::{Message as WsMsg, client::IntoClientRequest};

        let (dir, mut service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();
        let (secret, _) = store.create_pairing().unwrap();
        let token = "2".repeat(64);
        let vault_id = store
            .pair(PairRequest {
                invitation: secret,
                token: token.clone(),
                name: "Cloud Phone".into(),
            })
            .unwrap();
        drop(store);

        let worker_thread_id = std::thread::current().id();
        let checker_ran_off_worker = Arc::new(AtomicBool::new(false));
        let ran_flag = Arc::clone(&checker_ran_off_worker);
        let checker_started = Arc::new(tokio::sync::Notify::new());
        let started_notify = Arc::clone(&checker_started);
        service.access_checker = Some(Arc::new(move || {
            ran_flag.store(
                std::thread::current().id() != worker_thread_id,
                Ordering::SeqCst,
            );
            started_notify.notify_one();
            std::thread::sleep(Duration::from_millis(120));
            Err(AccessDeniedInfo {
                code: "subscription_grace_readonly",
                access_state: "grace_readonly",
                grace_until: Some(1_800_000_000),
                error: "Cloud Hub subscription expired.",
            })
        }));

        let svc_for_route = service.clone();
        let vault_for_route = vault_id.clone();
        let app = Router::new().route(
            "/v1/stream",
            axum::routing::get(move |ws: WebSocketUpgrade| {
                let svc = svc_for_route.clone();
                let vid = vault_for_route.clone();
                async move {
                    let permit = svc.gateway.relay_bus.try_acquire_ws_slot().unwrap();
                    ws.on_upgrade(move |socket| {
                        handle_stream_socket_with_timeouts(
                            socket,
                            svc,
                            vid,
                            permit,
                            Duration::from_millis(40),
                            Duration::from_secs(5),
                            Duration::from_secs(2),
                        )
                    })
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let req = format!("ws://{addr}/v1/stream")
            .into_client_request()
            .unwrap();
        let (mut ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();

        // Wait until access_checker starts its 120ms sleep, then verify the single Tokio worker
        // remains responsive (a 15ms async sleep finishes well before the 120ms blocking call).
        tokio::time::timeout(Duration::from_secs(2), checker_started.notified())
            .await
            .unwrap();
        let tick_start = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(
            tick_start.elapsed() < Duration::from_millis(90),
            "blocking access_checker stalled the Tokio async worker thread ({:?})",
            tick_start.elapsed()
        );
        assert!(
            checker_ran_off_worker.load(Ordering::SeqCst),
            "access_checker must execute on the blocking thread pool"
        );

        // Expect entitlement_changed frame followed by Close.
        let mut saw_entitlement = false;
        while let Ok(Some(Ok(frame))) =
            tokio::time::timeout(Duration::from_secs(2), ws_stream.next()).await
        {
            if let WsMsg::Text(text) = frame {
                let json: serde_json::Value = serde_json::from_str(&text).unwrap();
                if json["type"] == "entitlement_changed" {
                    assert_eq!(json["code"], "subscription_grace_readonly");
                    saw_entitlement = true;
                }
            } else if matches!(frame, WsMsg::Close(_)) {
                break;
            }
        }
        assert!(
            saw_entitlement,
            "expected entitlement_changed event before close"
        );
        server.abort();
    }

    #[test]
    fn relay_event_bus_evicts_oldest_generation_without_clearing_recent_channels() {
        let bus = RelayEventBus::default();
        for i in 0..(MAX_RECENT_CHANNELS + 50) {
            let ch = format!("{i:064x}");
            bus.notify(&ch);
        }
        // Oldest 50 channels were evicted; the newest MAX_RECENT_CHANNELS remain intact.
        let oldest = format!("{:064x}", 0usize);
        let evicted_edge = format!("{:064x}", 49usize);
        let kept_edge = format!("{:064x}", 50usize);
        let newest = format!("{:064x}", MAX_RECENT_CHANNELS + 49);
        assert!(bus.changed_since(&[oldest, evicted_edge], 0).is_empty());
        assert_eq!(
            bus.changed_since(&[kept_edge.clone(), newest.clone()], 0),
            vec![kept_edge, newest]
        );
    }

    #[tokio::test]
    async fn relay_wait_uses_dedicated_slots_and_does_not_starve_normal_http_requests() {
        let (dir, mut service) = test_service();
        let mut store = Store::open(dir.path()).unwrap();
        store.set_network_enabled(true).unwrap();
        let token = "b".repeat(64);
        let (invitation, _) = store.create_pairing().unwrap();
        let _vault = store
            .pair(PairRequest {
                invitation,
                name: "Phone".into(),
                token: token.clone(),
            })
            .unwrap();
        drop(store);

        // Tight normal-request concurrency limit (1 slot) to prove /v1/relay/wait does not consume it.
        service.slots = Arc::new(Semaphore::new(1));
        let channel = "a".repeat(64);

        // Hold 3 concurrent /v1/relay/wait long-polls in flight.
        let mut waiters = Vec::new();
        for _ in 0..3 {
            let svc = service.clone();
            let ch = channel.clone();
            let tok = token.clone();
            waiters.push(tokio::spawn(async move {
                let req = Request::builder()
                    .method(axum::http::Method::POST)
                    .uri("/v1/relay/wait")
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(axum::body::Body::from(
                        serde_json::json!({
                            "channels": [ch],
                            "since": 0,
                            "timeout_ms": 2_000
                        })
                        .to_string(),
                    ))
                    .unwrap();
                handle_inner(svc, req, false).await
            }));
        }

        // Wait until all 3 wait_slots are occupied.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while service.gateway.relay_bus.wait_slots.available_permits() != MAX_WAIT_CLIENTS - 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected 3 active wait permits"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Normal service.slots permit must still be 100% available!
        assert_eq!(service.slots.available_permits(), 1);

        let normal_req = Request::builder()
            .method(axum::http::Method::GET)
            .uri("/v1/backups")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let normal_resp = handle_inner(service.clone(), normal_req, false).await;
        assert_eq!(normal_resp.status(), StatusCode::OK);

        // Wake the waiters immediately by notifying the channel.
        service.gateway.relay_bus.notify(&channel);
        for waiter in waiters {
            let resp = waiter.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        assert_eq!(
            service.gateway.relay_bus.wait_slots.available_permits(),
            MAX_WAIT_CLIENTS
        );
    }
}
