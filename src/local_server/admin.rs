use crate::{enrollment, events, gateway, remote_access, updater};
use homeberry_hub::{HubConfig, Result, Store, lock_unpoisoned};
use std::path::Path;
use tiny_http::{Method, Request};

use super::{admin_status, json, reply};

pub(super) fn handle_admin(
    mut request: Request,
    store: &mut Store,
    directory: &Path,
    gateway: Option<&gateway::Gateway>,
    events: &events::EventLog,
) -> Result<()> {
    match (request.method(), request.url()) {
        (&Method::Get, "/admin/status") => {
            json(request, 200, admin_status(store, directory, gateway)?)
        }
        (&Method::Get, "/admin/logs") => {
            json(request, 200, serde_json::json!({"events": events.recent()}))
        }
        (&Method::Get, "/admin/update/check") => match updater::check_for_update(None) {
            Ok(info) => json(request, 200, serde_json::to_value(info)?),
            Err(error) => json(
                request,
                502,
                serde_json::json!({"error": error.to_string()}),
            ),
        },
        (&Method::Post, "/admin/update/apply") => match updater::apply_update(None, false) {
            Ok(applied) => {
                events.record(
                    "info",
                    "update",
                    format!("Updated Hub to v{}; restarting service", applied.version),
                );
                json(request, 200, serde_json::to_value(applied)?);
                updater::schedule_process_restart();
            }
            Err(error) => json(
                request,
                400,
                serde_json::json!({"error": error.to_string()}),
            ),
        },
        (&Method::Get, path) if path.starts_with("/admin/backups/") => {
            let parts: Vec<_> = path[15..].split('/').collect();
            if !(1..=2).contains(&parts.len())
                || parts
                    .iter()
                    .any(|p| p.len() != 64 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                json(request, 404, serde_json::json!({"error":"not found"}));
            } else if parts.len() == 1 {
                let snapshots = store.recovery_list(parts[0])?;
                json(request, 200, serde_json::json!({"snapshots":snapshots}));
            } else if let Some(bytes) = store.recovery_get(parts[0], parts[1])? {
                reply(request, 200, bytes, "application/octet-stream");
            } else {
                json(request, 404, serde_json::json!({"error":"not found"}));
            }
        }
        (&Method::Get, path) if path.starts_with("/admin/pairing/") => {
            let id = &path[15..];
            if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                json(request, 404, serde_json::json!({"error":"not found"}));
            } else {
                let state = store.pairing_status(id)?;
                json(request, 200, serde_json::json!({"state":state}));
            }
        }
        (&Method::Post, "/admin/pairing") => {
            if let Some(gateway) =
                gateway.filter(|g| g.alive.load(std::sync::atomic::Ordering::SeqCst))
            {
                let (secret, expires) = store.create_pairing()?;
                let code = format!(
                    "homeberry-hub:v1|{}|{}|{}|{}",
                    gateway.endpoint, gateway.fingerprint, secret, expires
                );
                let qr = qrcode::QrCode::new(code.as_bytes())?
                    .render::<qrcode::render::svg::Color>()
                    .min_dimensions(300, 300)
                    .build();
                json(
                    request,
                    200,
                    serde_json::json!({"code":code,"qr":qr,"expires":expires,"id":homeberry_hub::digest(secret.as_bytes())}),
                );
            } else {
                json(
                    request,
                    409,
                    serde_json::json!({"error":"Secure listener is unavailable. Restart the Hub using the current installer."}),
                );
            }
        }
        (&Method::Post, "/admin/network/disable") => {
            store.set_network_enabled(false)?;
            if let Some(g) = gateway {
                *lock_unpoisoned(&g.enrollments) = enrollment::Enrollments::default();
            }
            events.record("warn", "admin", "Local connections disabled by admin");
            json(request, 200, admin_status(store, directory, gateway)?);
        }
        (&Method::Post, path) if path.starts_with("/admin/revoke/") => {
            store.revoke(&path[14..])?;
            events.record("warn", "admin", "Device access revoked by admin");
            json(request, 200, admin_status(store, directory, gateway)?);
        }
        (&Method::Post, path) if path.starts_with("/admin/theme/") => {
            store.set_theme_device(&path[13..])?;
            json(request, 200, admin_status(store, directory, gateway)?);
        }
        (&Method::Post, path)
            if path.starts_with("/admin/devices/") && path.ends_with("/rename") =>
        {
            let id = path[15..path.len() - 7].to_owned();
            if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                json(request, 404, serde_json::json!({"error":"not found"}));
                return Ok(());
            }
            if !request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Content-Type") && h.value.as_str() == "application/json")
                || !request.body_length().is_some_and(|n| n <= 512)
            {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"bounded JSON payload required"}),
                );
                return Ok(());
            }
            use std::io::Read;
            let mut bytes = Vec::new();
            request.as_reader().take(513).read_to_end(&mut bytes)?;
            let parsed = serde_json::from_slice::<serde_json::Value>(&bytes);
            let name = parsed
                .as_ref()
                .ok()
                .and_then(|v| v.get("name"))
                .and_then(|v| v.as_str());
            match name {
                Some(n) if store.rename_device(&id, n).is_ok() => {
                    events.record("info", "admin", "Device renamed by admin");
                    json(request, 200, admin_status(store, directory, gateway)?);
                }
                _ => json(
                    request,
                    400,
                    serde_json::json!({"error":"Use a device name between 1 and 60 characters."}),
                ),
            }
        }
        (&Method::Post, "/admin/config") => {
            if !request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Content-Type") && h.value.as_str() == "application/json")
                || !request.body_length().is_some_and(|n| n <= 2048)
            {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"bounded JSON configuration required"}),
                );
                return Ok(());
            }
            use std::io::Read;
            let mut bytes = Vec::new();
            request.as_reader().take(2049).read_to_end(&mut bytes)?;
            let config = serde_json::from_slice::<HubConfig>(&bytes);
            if bytes.len() > 2048 || config.as_ref().is_err() {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"invalid configuration"}),
                );
            } else if store.configure(config?).is_err() {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"Use a Hub name between 1 and 60 characters."}),
                );
            } else {
                json(request, 200, admin_status(store, directory, gateway)?);
            }
        }
        (&Method::Post, "/admin/remote-access") => {
            if !request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Content-Type") && h.value.as_str() == "application/json")
                || !request.body_length().is_some_and(|n| n <= 2048)
            {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"bounded JSON payload required"}),
                );
                return Ok(());
            }
            use std::io::Read;
            let mut bytes = Vec::new();
            request.as_reader().take(2049).read_to_end(&mut bytes)?;
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct RemoteAccessPayload {
                endpoint: Option<String>,
            }
            match serde_json::from_slice::<RemoteAccessPayload>(&bytes) {
                Ok(payload) => match remote_access::write_custom_direct_endpoint(
                    directory,
                    payload.endpoint.as_deref(),
                ) {
                    Ok(saved) => {
                        events.record(
                            "info",
                            "admin",
                            if saved.is_some() {
                                "Custom remote access address updated"
                            } else {
                                "Remote access reset to automatic detection"
                            },
                        );
                        json(request, 200, admin_status(store, directory, gateway)?);
                    }
                    Err(err) => json(request, 400, serde_json::json!({"error": err.to_string()})),
                },
                Err(_) => json(
                    request,
                    400,
                    serde_json::json!({"error":"invalid remote access payload"}),
                ),
            }
        }
        (&Method::Post, "/admin/remote-access/relay/enable") => {
            let Some(g) = gateway else {
                json(
                    request,
                    503,
                    serde_json::json!({"error":"secure LAN gateway must be active before enabling remote relay"}),
                );
                return Ok(());
            };
            use std::io::Read;
            let mut bytes = Vec::new();
            request.as_reader().take(2049).read_to_end(&mut bytes)?;
            #[derive(serde::Deserialize, Default)]
            #[serde(deny_unknown_fields)]
            struct RelayEnablePayload {
                #[serde(default)]
                api_url: Option<String>,
                #[serde(default)]
                enrollment_token: Option<String>,
            }
            let payload = if bytes.is_empty() {
                Ok(RelayEnablePayload::default())
            } else {
                serde_json::from_slice::<RelayEnablePayload>(&bytes)
            };
            match payload {
                Ok(payload) => match g.relay_connector.enable_blocking(
                    payload.api_url.as_deref(),
                    payload.enrollment_token.as_deref(),
                ) {
                    Ok(cfg) => {
                        events.record(
                            "info",
                            "relay",
                            format!("Away-from-home relay enabled ({})", cfg.endpoint),
                        );
                        json(request, 200, admin_status(store, directory, gateway)?);
                    }
                    Err(err) => json(request, 400, serde_json::json!({"error": err.to_string()})),
                },
                Err(_) => json(
                    request,
                    400,
                    serde_json::json!({"error":"invalid relay enable payload"}),
                ),
            }
        }
        (&Method::Post, "/admin/remote-access/relay/disable") => {
            let Some(g) = gateway else {
                json(
                    request,
                    503,
                    serde_json::json!({"error":"secure LAN gateway unavailable"}),
                );
                return Ok(());
            };
            match g.relay_connector.disable_blocking() {
                Ok(()) => {
                    events.record("info", "relay", "Away-from-home relay disabled");
                    json(request, 200, admin_status(store, directory, gateway)?);
                }
                Err(err) => json(request, 400, serde_json::json!({"error": err.to_string()})),
            }
        }
        (&Method::Post, "/admin/ai") => {
            if !request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Content-Type") && h.value.as_str() == "application/json")
                || !request.body_length().is_some_and(|n| n <= 4096)
            {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"bounded JSON payload required"}),
                );
                return Ok(());
            }
            use std::io::Read;
            let mut bytes = Vec::new();
            request.as_reader().take(4097).read_to_end(&mut bytes)?;
            match serde_json::from_slice::<crate::ai_addon::AiAddonUpdate>(&bytes) {
                Ok(update) => match crate::ai_addon::save_update(directory, update) {
                    Ok(ai_status) => {
                        events.record(
                            "info",
                            "ai",
                            format!(
                                "Hub AI Add-on updated ({}, enabled={})",
                                ai_status.provider_label, ai_status.enabled
                            ),
                        );
                        json(request, 200, admin_status(store, directory, gateway)?);
                    }
                    Err(err) => json(request, 400, serde_json::json!({"error": err.to_string()})),
                },
                Err(_) => json(
                    request,
                    400,
                    serde_json::json!({"error":"invalid AI add-on payload"}),
                ),
            }
        }
        (&Method::Post, "/admin/ai/test") => {
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(crate::ai_addon::test_connection(directory)),
                Err(err) => crate::ai_addon::AiTestResult {
                    ok: false,
                    provider: crate::ai_addon::AiProvider::Gemini,
                    model: String::new(),
                    latency_ms: 0,
                    message: err.to_string(),
                },
            };
            json(request, 200, serde_json::to_value(result)?);
        }
        (&Method::Post, "/admin/ai/models") => {
            use std::io::Read;
            let mut bytes = Vec::new();
            let _ = request.as_reader().take(4096).read_to_end(&mut bytes);
            let req = if bytes.is_empty() {
                crate::ai_models::AiModelsRequest::default()
            } else {
                serde_json::from_slice::<crate::ai_models::AiModelsRequest>(&bytes)
                    .unwrap_or_default()
            };
            let result = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt.block_on(crate::ai_models::fetch_available_models(directory, req)),
                Err(err) => crate::ai_models::AiModelsResponse {
                    provider: req.provider.unwrap_or(crate::ai_addon::AiProvider::Gemini),
                    live: false,
                    models: crate::ai_models::fallback_models(
                        req.provider.unwrap_or(crate::ai_addon::AiProvider::Gemini),
                    ),
                    recommended_model: req
                        .provider
                        .unwrap_or(crate::ai_addon::AiProvider::Gemini)
                        .default_model()
                        .to_owned(),
                    note: Some(err.to_string()),
                },
            };
            json(request, 200, serde_json::to_value(result)?);
        }
        (&Method::Post, "/admin/ai/reset-usage") => {
            let _ = crate::ai_addon::reset_usage(directory);
            json(request, 200, admin_status(store, directory, gateway)?);
        }
        (&Method::Post, "/admin/password") => {
            if !request
                .headers()
                .iter()
                .any(|h| h.field.equiv("Content-Type") && h.value.as_str() == "application/json")
                || !request.body_length().is_some_and(|n| n <= 512)
            {
                json(
                    request,
                    400,
                    serde_json::json!({"error":"bounded JSON payload required"}),
                );
                return Ok(());
            }
            use std::io::Read;
            let mut bytes = Vec::new();
            request.as_reader().take(513).read_to_end(&mut bytes)?;
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct PasswordPayload {
                password: Option<String>,
            }
            let parsed = serde_json::from_slice::<PasswordPayload>(&bytes);
            match parsed {
                Ok(payload) => {
                    let disabling = payload.password.as_deref().unwrap_or("").is_empty();
                    match store.set_admin_password(payload.password.as_deref()) {
                        Ok(()) => {
                            if let Some(g) = gateway {
                                g.sessions.revoke_all();
                            }
                            events.record(
                                if disabling { "warn" } else { "info" },
                                "admin",
                                if disabling {
                                    "LAN admin access disabled by admin"
                                } else {
                                    "LAN admin password updated by admin"
                                },
                            );
                            json(request, 200, admin_status(store, directory, gateway)?);
                        }
                        Err(err) => {
                            json(request, 400, serde_json::json!({"error": err.to_string()}))
                        }
                    }
                }
                Err(_) => json(
                    request,
                    400,
                    serde_json::json!({"error":"invalid password payload"}),
                ),
            }
        }
        _ => json(request, 404, serde_json::json!({"error":"not found"})),
    }
    Ok(())
}
