use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{Result, Store};
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::broadcast;

use crate::gateway::{
    Service, coded_error, error, hub_paused_response,
    rate_limit::etag_matches,
    stream::{MAX_WS_CHANNELS, RelayEventKind},
};

pub(super) async fn handle_relay_wait(
    service: &Service,
    vault: Option<String>,
    hub_is_paused: bool,
    bytes: &[u8],
) -> Response {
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
    let input: WaitRequest = match serde_json::from_slice(bytes) {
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
                RelayEventKind::DeviceRevoked { vault_id: target } if target == wait_vault_id => {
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
    axum::Json(serde_json::json!({
        "changed": !matched.is_empty(),
        "generation": bus.current_generation(),
        "channels": matched,
    }))
    .into_response()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_relay_route(
    service: &Service,
    store: &mut Store,
    vault: &str,
    method: &axum::http::Method,
    path: &str,
    bytes: &[u8],
    if_none_match: Option<&str>,
    relay_capability: &str,
    relay_sequence: i64,
) -> Result<Response> {
    let gateway = &service.gateway;
    let tenant_quota_bytes = service.tenant_quota_bytes;
    let external_used_bytes = service.external_used_bytes;
    let parts: Vec<_> = path.trim_start_matches("/v1/relay/").split('/').collect();
    let channel = parts[0];
    if channel.len() != 64 || !channel.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(error(StatusCode::NOT_FOUND, "not found"));
    }
    match (method.as_str(), parts.as_slice()) {
        ("GET", [_]) => {
            Ok(axum::Json(store.relay_head(vault, channel, relay_capability)?).into_response())
        }
        ("POST", [_]) => {
            let (head, advanced) = store.relay_put_with_shared_quota(
                vault,
                channel,
                relay_capability,
                relay_sequence,
                bytes,
                tenant_quota_bytes,
                external_used_bytes,
            )?;
            if advanced {
                gateway.relay_bus.notify(channel);
            }
            Ok(axum::Json(head).into_response())
        }
        ("GET", [_, "body"]) => {
            let head = store.relay_head(vault, channel, relay_capability)?;
            if head.revoked || !head.available || head.id.is_empty() {
                return Ok(error(StatusCode::NOT_FOUND, "relay snapshot unavailable"));
            }
            let etag_value = format!("\"{}\"", head.id);
            if etag_matches(if_none_match, &head.id) {
                let mut resp = StatusCode::NOT_MODIFIED.into_response();
                if let Ok(val) = header::HeaderValue::from_str(&etag_value) {
                    resp.headers_mut().insert(header::ETAG, val);
                }
                return Ok(resp);
            }
            if let Err(retry_after) = gateway
                .body_guard
                .check_and_record(vault, channel, &head.id)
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
            match store.relay_body(vault, channel, relay_capability)? {
                Some(data) => {
                    let mut resp = ([(header::CONTENT_TYPE, "application/octet-stream")], data)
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
            let ack: Ack = serde_json::from_slice(bytes)?;
            store.relay_ack(vault, channel, relay_capability, ack.sequence, &ack.id)?;
            Ok(axum::Json(serde_json::json!({"ok":true})).into_response())
        }
        ("POST", [_, "revoke"]) => {
            store.relay_revoke(vault, channel, relay_capability)?;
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
            let input: PresenceHeartbeat = serde_json::from_slice(bytes)?;
            let peers = service
                .gateway
                .presence
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .heartbeat_bound(
                    channel,
                    relay_capability,
                    &input.sender,
                    input.ciphertext,
                    input.leaving,
                )?;
            Ok(axum::Json(serde_json::json!({"peers": peers})).into_response())
        }
        _ => Ok(error(StatusCode::NOT_FOUND, "not found")),
    }
}
