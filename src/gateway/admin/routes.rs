use axum::{http::StatusCode, response::Response};
use homeberry_hub::{HubConfig, Result, Store, digest, lock_unpoisoned};
use serde::Deserialize;
use std::{path::Path, sync::atomic::Ordering};

use crate::gateway::Gateway;

use super::{admin_json, admin_response, clear_cookie_header, session_cookie_header};

pub(super) fn dispatch_blocking_admin(
    directory: &Path,
    gateway: &Gateway,
    method: &axum::http::Method,
    path: &str,
    body: &[u8],
) -> Result<Response> {
    let mut store = Store::open(directory)?;
    let status_json = |store: &mut Store| -> Result<serde_json::Value> {
        let mut s = store.admin_status()?;
        s["secure_listener"] = gateway.alive.load(Ordering::SeqCst).into();
        s["lan_session"] = true.into();
        s["remote_access"] = serde_json::to_value(crate::remote_access::status_with_relay(
            directory,
            Some(gateway.relay_connector.status()),
        ))?;
        s["ai_addon"] = serde_json::to_value(crate::ai_addon::public_status(directory))?;
        Ok(s)
    };
    match (method.as_str(), path) {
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
            let parsed = serde_json::from_slice::<serde_json::Value>(body);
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
            let Ok(config) = serde_json::from_slice::<HubConfig>(body) else {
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
            let Ok(payload) = serde_json::from_slice::<RemoteAccessPayload>(body) else {
                return Ok(admin_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "invalid remote access payload"}),
                    None,
                ));
            };
            match crate::remote_access::write_custom_direct_endpoint(
                directory,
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
        ("POST", "/admin/ai") => {
            let Ok(update) = serde_json::from_slice::<crate::ai_addon::AiAddonUpdate>(body) else {
                return Ok(admin_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({"error": "invalid AI add-on payload"}),
                    None,
                ));
            };
            match crate::ai_addon::save_update(directory, update) {
                Ok(ai_status) => {
                    gateway.events.record(
                        "info",
                        "ai",
                        format!(
                            "Hub AI Add-on updated by admin ({}, enabled={})",
                            ai_status.provider_label, ai_status.enabled
                        ),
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
        ("POST", "/admin/ai/reset-usage") => {
            let _ = crate::ai_addon::reset_usage(directory);
            Ok(admin_json(StatusCode::OK, status_json(&mut store)?, None))
        }
        ("POST", "/admin/password") => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PasswordPayload {
                password: Option<String>,
            }
            let Ok(payload) = serde_json::from_slice::<PasswordPayload>(body) else {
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
}
