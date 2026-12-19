use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{HubConfig, Result, Store, admin_auth, digest, lock_unpoisoned, web_assets};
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
                *lock_unpoisoned(&gateway.enrollments) = crate::enrollment::Enrollments::default();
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
