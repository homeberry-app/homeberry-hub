mod relay;
mod routes;

use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header},
    response::Response,
};
use homeberry_hub::{MAX_ARCHIVE, Result, Store};
use std::time::Duration;

use super::{
    RateLimitClass, Service, admin::handle_lan_admin, coded_error, error, map_store_error,
    stream::handle_stream_upgrade,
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
        return routes::handle_enrollment_public(&service, &path, request).await;
    }
    let is_relay = path.starts_with("/v1/relay/");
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
    let ai_status_route =
        method == axum::http::Method::GET && (path == "/v1/ai/status" || path == "/v1/manage/ai");
    let ai_manage_route = method == axum::http::Method::POST
        && (path == "/v1/manage/ai"
            || path == "/v1/manage/ai/test"
            || path == "/v1/manage/ai/models");
    let ai_chat_route = method == axum::http::Method::POST && path == "/v1/ai/chat";
    if !pairing
        && !remote_access
        && !is_relay
        && !enrollment_admin
        && !manage_route
        && !hub_name_route
        && !ai_status_route
        && !ai_manage_route
        && !ai_chat_route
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
            // Drop the SQLite handle immediately for long-polling /v1/relay/wait or streaming /v1/ai/*
            // so waiting/streaming requests hold zero open database connections.
            let reusable_store =
                if is_relay_wait || ai_status_route || ai_manage_route || ai_chat_route {
                    None
                } else {
                    Some(store)
                };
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
    let limit = if is_relay {
        homeberry_hub::MAX_RELAY_BYTES
    } else if ai_chat_route {
        crate::ai_addon::MAX_AI_CHAT_BYTES
    } else if remote_access
        || pairing
        || enrollment_admin
        || manage_route
        || hub_name_route
        || ai_status_route
        || ai_manage_route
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
    } else if method == axum::http::Method::GET && path.starts_with("/v1/backups/") {
        let bucket_key = vault.as_deref().unwrap_or("anonymous");
        if let Err(retry_after) = service
            .gateway
            .rate_limiter
            .check(bucket_key, RateLimitClass::Read)
        {
            service.gateway.events.record(
                "warn",
                category,
                format!("GET {category} -> 429 (rate limited for {retry_after}s)"),
            );
            let mut resp = coded_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Too many backup download requests; retry shortly.",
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
    if is_relay_wait {
        return relay::handle_relay_wait(&service, vault, hub_is_paused, &bytes).await;
    }
    if ai_status_route {
        let status = crate::ai_addon::public_status(&service.directory);
        let mut resp =
            axum::response::IntoResponse::into_response((StatusCode::OK, axum::Json(status)));
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        return resp;
    }
    if ai_manage_route {
        if path == "/v1/manage/ai/test" {
            let result = crate::ai_addon::test_connection(&service.directory).await;
            let mut resp =
                axum::response::IntoResponse::into_response((StatusCode::OK, axum::Json(result)));
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            return resp;
        }
        if path == "/v1/manage/ai/models" {
            let req = if bytes.is_empty() {
                crate::ai_models::AiModelsRequest::default()
            } else {
                serde_json::from_slice::<crate::ai_models::AiModelsRequest>(&bytes)
                    .unwrap_or_default()
            };
            let result = crate::ai_models::fetch_available_models(&service.directory, req).await;
            let mut resp =
                axum::response::IntoResponse::into_response((StatusCode::OK, axum::Json(result)));
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                header::HeaderValue::from_static("no-store"),
            );
            return resp;
        }
        let Ok(update) = serde_json::from_slice::<crate::ai_addon::AiAddonUpdate>(&bytes) else {
            return coded_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid AI config",
            );
        };
        return match crate::ai_addon::save_update(&service.directory, update) {
            Ok(status) => {
                service.gateway.events.record(
                    "info",
                    "ai",
                    format!(
                        "Hub AI Add-on updated ({}, enabled={})",
                        status.provider_label, status.enabled
                    ),
                );
                let mut resp = axum::response::IntoResponse::into_response((
                    StatusCode::OK,
                    axum::Json(status),
                ));
                resp.headers_mut().insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("no-store"),
                );
                resp
            }
            Err(err) => coded_error(StatusCode::BAD_REQUEST, "invalid_request", &err.to_string()),
        };
    }
    if ai_chat_route {
        return crate::ai_addon::handle_stream_chat(service.directory.clone(), bytes).await;
    }
    let ctx = routes::DeviceRouteContext {
        service: service.clone(),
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
    };
    let result = tokio::task::spawn_blocking(move || routes::handle_device_route(ctx)).await;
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
