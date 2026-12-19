mod bus;

#[allow(unused_imports)]
pub use bus::{AccessChecker, AccessDeniedInfo, RelayEventBus};
#[allow(unused_imports)]
pub(super) use bus::{MAX_RECENT_CHANNELS, MAX_WAIT_CLIENTS, MAX_WS_CHANNELS, MAX_WS_CLIENTS};
#[allow(unused_imports)]
pub(crate) use bus::{RelayEventKind, RelayNotice};

use axum::{
    extract::{
        FromRequest, Request,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{StatusCode, header},
    response::Response,
};
use homeberry_hub::{Result, Store, digest};
use serde::Deserialize;
use std::{collections::HashSet, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, broadcast};

use super::{RateLimitClass, Service, error, hub_paused_response};

const MAX_WS_PAYLOAD_BYTES: usize = 64 * 1024;
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(65);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

fn valid_hex_channel(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) async fn handle_stream_upgrade(service: Service, request: Request) -> Response {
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

pub(super) async fn handle_stream_socket_with_timeouts(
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
                                if service
                                    .gateway
                                    .rate_limiter
                                    .check(&vault_id, RateLimitClass::Publish)
                                    .is_err()
                                {
                                    if !send_ws_with_timeout(
                                        &mut socket,
                                        Message::Text(
                                            serde_json::json!({
                                                "type": "error",
                                                "code": "rate_limited",
                                                "message": "publish rate limit exceeded"
                                            })
                                            .to_string()
                                            .into(),
                                        ),
                                        send_timeout,
                                    )
                                    .await
                                    {
                                        break;
                                    }
                                    continue;
                                }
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
