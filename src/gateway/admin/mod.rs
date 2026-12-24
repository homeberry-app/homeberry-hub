mod routes;

use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{Result, Store, admin_auth, web_assets};
use serde::Deserialize;
use std::{sync::atomic::Ordering, time::Duration};

use super::{Service, error};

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

pub(super) fn admin_response(
    status: StatusCode,
    body: impl Into<Body>,
    content_type: &'static str,
    set_cookie: Option<String>,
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

pub(super) fn admin_json(
    status: StatusCode,
    body: serde_json::Value,
    set_cookie: Option<String>,
) -> Response {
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

pub(super) async fn handle_lan_admin(service: Service, request: Request) -> Response {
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
        if path == "/api/mode" {
            return admin_json(StatusCode::OK, serde_json::json!({"mode": "local"}), None);
        }
        if let Some(asset) = web_assets::lookup(&path) {
            let body: &'static [u8] = if method == axum::http::Method::HEAD {
                &[]
            } else {
                asset.bytes
            };
            let mut resp = admin_response(StatusCode::OK, body, asset.content_type, None);
            if asset.is_service_worker {
                resp.headers_mut().insert(
                    header::HeaderName::from_static("service-worker-allowed"),
                    header::HeaderValue::from_static("/"),
                );
            }
            return resp;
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
        if method == axum::http::Method::POST && path == "/admin/ai/test" {
            let result = crate::ai_addon::test_connection(&service.directory).await;
            return admin_json(
                StatusCode::OK,
                serde_json::to_value(result).unwrap_or_default(),
                None,
            );
        }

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

    // Async network-backed admin routes execute directly on the active Tokio runtime
    // instead of building a nested runtime inside `spawn_blocking`.
    if method == axum::http::Method::GET && path == "/admin/update/check" {
        return match crate::updater::check_for_update_async(None).await {
            Ok(info) => match serde_json::to_value(info) {
                Ok(val) => admin_json(StatusCode::OK, val, None),
                Err(_) => admin_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    serde_json::json!({"error": "admin request failed"}),
                    None,
                ),
            },
            Err(err) => admin_json(
                StatusCode::BAD_GATEWAY,
                serde_json::json!({"error": err.to_string()}),
                None,
            ),
        };
    }
    if method == axum::http::Method::POST && path == "/admin/update/apply" {
        return match crate::updater::apply_update_async(None, false).await {
            Ok(applied) => {
                service.gateway.events.record(
                    "info",
                    "update",
                    format!("Updated Hub to v{}; restarting service", applied.version),
                );
                let response = match serde_json::to_value(applied) {
                    Ok(val) => admin_json(StatusCode::OK, val, None),
                    Err(_) => admin_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({"error": "admin request failed"}),
                        None,
                    ),
                };
                crate::updater::schedule_process_restart();
                response
            }
            Err(err) => admin_json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error": err.to_string()}),
                None,
            ),
        };
    }
    if method == axum::http::Method::POST && path == "/admin/remote-access/relay/enable" {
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
                    return admin_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({"error": "invalid relay enable payload"}),
                        None,
                    );
                }
            }
        };
        match service
            .gateway
            .relay_connector
            .enable(
                payload.api_url.as_deref(),
                payload.enrollment_token.as_deref(),
            )
            .await
        {
            Ok(cfg) => {
                service.gateway.events.record(
                    "info",
                    "relay",
                    format!("Away-from-home relay enabled ({})", cfg.endpoint),
                );
                return load_status_response(&service).await;
            }
            Err(err) => {
                return admin_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": err.to_string()}),
                    None,
                );
            }
        }
    }
    if method == axum::http::Method::POST && path == "/admin/remote-access/relay/disable" {
        return match service.gateway.relay_connector.disable().await {
            Ok(()) => {
                service
                    .gateway
                    .events
                    .record("info", "relay", "Away-from-home relay disabled");
                load_status_response(&service).await
            }
            Err(err) => admin_json(
                StatusCode::BAD_REQUEST,
                serde_json::json!({"error": err.to_string()}),
                None,
            ),
        };
    }

    if method == axum::http::Method::POST && path == "/admin/ai/test" {
        let result = crate::ai_addon::test_connection(&service.directory).await;
        return admin_json(
            StatusCode::OK,
            serde_json::to_value(result).unwrap_or_default(),
            None,
        );
    }

    if method == axum::http::Method::POST && path == "/admin/ai/models" {
        let req = if body.is_empty() {
            crate::ai_models::AiModelsRequest::default()
        } else {
            serde_json::from_slice::<crate::ai_models::AiModelsRequest>(&body).unwrap_or_default()
        };
        let result = crate::ai_models::fetch_available_models(&service.directory, req).await;
        return admin_json(
            StatusCode::OK,
            serde_json::to_value(result).unwrap_or_default(),
            None,
        );
    }

    let directory = service.directory.clone();
    let gateway = service.gateway.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        routes::dispatch_blocking_admin(&directory, &gateway, &method, &path, &body)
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

async fn load_status_response(service: &Service) -> Response {
    let directory = service.directory.clone();
    let gateway = service.gateway.clone();
    let outcome = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut store = Store::open(&directory)?;
        let mut s = store.admin_status()?;
        s["secure_listener"] = gateway.alive.load(Ordering::SeqCst).into();
        s["lan_session"] = true.into();
        s["remote_access"] = serde_json::to_value(crate::remote_access::status_with_relay(
            &directory,
            Some(gateway.relay_connector.status()),
        ))?;
        s["ai_addon"] = serde_json::to_value(crate::ai_addon::public_status(&directory))?;
        Ok(s)
    })
    .await;
    match outcome {
        Ok(Ok(val)) => admin_json(StatusCode::OK, val, None),
        _ => admin_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({"error": "admin request failed"}),
            None,
        ),
    }
}
