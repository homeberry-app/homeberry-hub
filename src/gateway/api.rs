use axum::{
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{MAX_ARCHIVE, PairRequest, Result, Store, digest, lock_unpoisoned};
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::broadcast;

use super::{
    RateLimitClass, Service,
    admin::handle_lan_admin,
    coded_error, error, hub_paused_response, map_store_error,
    rate_limit::etag_matches,
    stream::{MAX_WS_CHANNELS, RelayEventKind, handle_stream_upgrade},
};

pub(crate) async fn handle_cloud_device_request(service: Service, request: Request) -> Response {
    handle_inner(service, request, false).await
}

pub(super) async fn handle(State(service): State<Service>, request: Request) -> Response {
    handle_inner(service, request, true).await
}

pub(super) async fn handle_inner(
    service: Service,
    request: Request,
    allow_lan_admin: bool,
) -> Response {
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
            let requested = lock_unpoisoned(&service.gateway.enrollments).request(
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
                    let _ = lock_unpoisoned(&service.gateway.enrollments).approve(
                        &digest(input.ticket.as_bytes()),
                        code,
                        expires,
                    );
                }
                if setup_reserved {
                    Ok(serde_json::json!({"state":"setup_in_progress"}))
                } else {
                    lock_unpoisoned(&service.gateway.enrollments).poll(&input.ticket)
                }
            } else {
                requested
            }
        } else {
            lock_unpoisoned(&service.gateway.enrollments).poll(&input.ticket)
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
    let svc = service.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Response> {
        let service = svc;
        let directory = &service.directory;
        let gateway = &service.gateway;
        let tenant_quota_bytes = service.tenant_quota_bytes;
        let mut store = match reusable_store {
            Some(store) => store,
            None => Store::open(directory)?,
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
            let direct_endpoint = crate::remote_access::resolve_direct_endpoint(directory);
            let configuration = match crate::remote_access::read(directory) {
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
                        gateway.relay_bus.notify(channel);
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
            let mut pending = lock_unpoisoned(&service.gateway.enrollments);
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
                        directory,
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
