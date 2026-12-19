use axum::{
    body::{Body, Bytes, to_bytes},
    extract::Request,
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{PairRequest, Result, Store, digest, lock_unpoisoned};
use serde::Deserialize;
use std::time::Duration;

use crate::gateway::{Service, coded_error, error, hub_paused_response, rate_limit::etag_matches};

use super::relay::handle_relay_route;

pub(super) struct DeviceRouteContext {
    pub(super) service: Service,
    pub(super) reusable_store: Option<Store>,
    pub(super) vault: Option<String>,
    pub(super) method: Method,
    pub(super) path: String,
    pub(super) bytes: Bytes,
    pub(super) pairing: bool,
    pub(super) remote_access: bool,
    pub(super) is_relay: bool,
    pub(super) enrollment_admin: bool,
    pub(super) if_none_match: Option<String>,
    pub(super) relay_capability: String,
    pub(super) relay_sequence: i64,
}

pub(super) async fn handle_enrollment_public(
    service: &Service,
    path: &str,
    request: Request,
) -> Response {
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
    response
}

pub(super) fn handle_device_route(ctx: DeviceRouteContext) -> Result<Response> {
    let DeviceRouteContext {
        service,
        reusable_store,
        vault,
        method,
        path,
        bytes,
        pairing,
        remote_access,
        is_relay,
        enrollment_admin,
        if_none_match,
        relay_capability,
        relay_sequence,
    } = ctx;

    let directory = &service.directory;
    let gateway = &service.gateway;
    let tenant_quota_bytes = service.tenant_quota_bytes;
    let external_used_bytes = service.external_used_bytes;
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
            axum::Json(serde_json::json!({"vault":id,"name":store.config()?.name})).into_response(),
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
    let allowed_while_paused = (method == Method::POST
        && (path == "/v1/manage/paused" || path == "/v1/manage/pairing"))
        || (method == Method::GET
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
    if is_relay {
        return handle_relay_route(
            &service,
            &mut store,
            &vault,
            &method,
            &path,
            &bytes,
            if_none_match.as_deref(),
            &relay_capability,
            relay_sequence,
        );
    }
    if enrollment_admin {
        let mut pending = lock_unpoisoned(&service.gateway.enrollments);
        if path == "/v1/enroll/requests" {
            return Ok(axum::Json(serde_json::json!({"requests":pending.list()})).into_response());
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
            "receipt": store.put_with_shared_quota(&vault, &bytes, tenant_quota_bytes, external_used_bytes)?,
            "durability": "hub-storage",
        }))
        .into_response()),
        ("GET", "/v1/backups") => Ok(axum::Json(serde_json::json!({
            "snapshots": store.list(&vault)?,
            "hub_name": store.config()?.name,
            "paused": paused,
        }))
        .into_response()),
        ("GET", "/v1/manage/overview") => {
            let mut status = store.admin_status()?;
            status["current_vault"] = serde_json::Value::String(vault.clone());
            status["remote_access"] =
                serde_json::to_value(crate::remote_access::status_with_relay(
                    directory,
                    Some(gateway.relay_connector.status()),
                ))?;
            let recent: Vec<_> = gateway.events.recent().into_iter().take(40).collect();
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
}
