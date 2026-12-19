mod actions;

pub(super) use actions::{
    handle_cloud_approve_enroll, handle_cloud_export_vault, handle_cloud_hub_logs,
    handle_cloud_hub_pairing, handle_cloud_reject_enroll, handle_cloud_rename_device,
    handle_cloud_revoke_device,
};

use crate::cloud_control::{
    AccountEntitlement, CloudHubRecord, ControlStore, EntitlementStatus, HubRole,
    MAX_HUBS_PER_ACCOUNT, TenantWriteAccess, resolve_shared_quota_bytes,
};
use axum::{
    Json,
    body::to_bytes,
    extract::{Path as AxumPath, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{
    HubConfig, Result, Store, lock_unpoisoned, now_seconds, private_directory, random_secret,
};
use serde::Deserialize;

use super::config::{derive_tenant_id, is_valid_tenant_id};
use super::{
    CloudState, access_denied_response, cloud_err, delete_account_json, rate_limited_response,
    require_session,
};

pub(super) fn summarize_account_hubs(
    state: &CloudState,
    control: &mut ControlStore,
    account_id: &str,
) -> Result<Vec<serde_json::Value>> {
    let hubs = control.list_hubs_for_account(account_id)?;
    let mut out = Vec::with_capacity(hubs.len());
    for hub in hubs {
        let dir = state.tenant_dir(&hub.tenant_id);
        let (device_count, snapshots, bytes, relay_bytes, last_backup, accepting_backups) =
            if dir.is_dir() {
                if let Ok(mut store) = Store::open(&dir)
                    && let Ok(st) = store.admin_status()
                {
                    let devices = st["active_vaults"].as_i64().unwrap_or(0);
                    let snaps = st["snapshots"].as_i64().unwrap_or(0);
                    let b = st["bytes"].as_i64().unwrap_or(0);
                    let rb = st["relay_bytes"].as_i64().unwrap_or(0);
                    let lb = st["last_backup"].as_str().map(ToOwned::to_owned);
                    let acc = st["config"]["accepting_backups"].as_bool().unwrap_or(true);
                    (devices, snaps, b, rb, lb, acc)
                } else {
                    (0, 0, 0, 0, None, true)
                }
            } else {
                (0, 0, 0, 0, None, true)
            };
        let endpoint = format!("{}/t/{}", state.config.public_url, hub.tenant_id);
        let write_access = control.tenant_write_access_with_leeway(
            &hub.tenant_id,
            now_seconds(),
            state.config.webhook_expiry_leeway_secs,
        )?;
        let access_state = write_access.access_state_str();
        let grace_until = write_access.grace_until();
        out.push(serde_json::json!({
            "tenant_id": hub.tenant_id,
            "name": hub.name,
            "role": hub.role,
            "endpoint": endpoint,
            "quota_bytes": hub.quota_bytes,
            "created_at": hub.created_at,
            "device_count": device_count,
            "snapshots": snapshots,
            "bytes": bytes,
            "relay_bytes": relay_bytes,
            "total_bytes": bytes.saturating_add(relay_bytes),
            "last_backup": last_backup,
            "accepting_backups": accepting_backups,
            "access_state": access_state,
            "grace_until": grace_until,
        }));
    }
    Ok(out)
}

pub(super) async fn handle_cloud_me(State(state): State<CloudState>, request: Request) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let state_clone = state.clone();
    let account_id = session.account_id.clone();
    let csrf = session.csrf_token.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut control = state_clone.open_control()?;
        let account = control
            .get_account(&account_id)?
            .ok_or("account not found")?;
        let entitlement = control.evaluate_entitlement_with_leeway(
            &account_id,
            now_seconds(),
            state_clone.config.webhook_expiry_leeway_secs,
        )?;
        let hubs = summarize_account_hubs(&state_clone, &mut control, &account_id)?;
        let owned_count = control.count_owned_hubs(&account_id)?;
        let total_bytes: i64 = hubs
            .iter()
            .filter(|h| h["role"] == "owner")
            .map(|h| {
                h["bytes"]
                    .as_i64()
                    .unwrap_or(0)
                    .saturating_add(h["relay_bytes"].as_i64().unwrap_or(0))
            })
            .sum();
        let shared_quota_bytes = resolve_shared_quota_bytes(
            hubs.iter()
                .filter(|h| h["role"] == "owner")
                .filter_map(|h| h["quota_bytes"].as_i64()),
            state_clone.config.default_quota_bytes,
        );
        Ok(serde_json::json!({
            "ok": true,
            "csrf_token": csrf,
            "account": account,
            "entitlement": entitlement,
            "owned_hub_count": owned_count,
            "max_hubs_per_account": MAX_HUBS_PER_ACCOUNT,
            "shared_bytes_used": total_bytes,
            "shared_quota_bytes": shared_quota_bytes,
            "invite_enabled": !state_clone.config.invite_codes.is_empty(),
            "hubs": hubs,
        }))
    })
    .await;

    match result {
        Ok(Ok(val)) => Json(val).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not load account"),
    }
}

pub(super) async fn handle_cloud_delete_me(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let state_clone = state.clone();
    let account_id = session.account_id.clone();
    let result =
        tokio::task::spawn_blocking(move || state_clone.delete_account_blocking(&account_id)).await;

    match result {
        Ok(Ok(record)) => {
            let mut resp = (StatusCode::OK, Json(delete_account_json(&record))).into_response();
            if let Ok(val) = header::HeaderValue::from_str(&state.clear_session_cookie()) {
                resp.headers_mut().insert(header::SET_COOKIE, val);
            }
            resp
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not delete account",
        ),
    }
}

#[derive(Deserialize)]
struct RedeemInvitePayload {
    invite_code: String,
}

pub(super) async fn handle_cloud_redeem_invite(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(retry_after) = lock_unpoisoned(&state.invite_limiter).check() {
        return rate_limited_response(retry_after, "too many invite attempts; retry shortly");
    }
    if let Err(retry_after) =
        lock_unpoisoned(&state.invite_account_limiter).check(&session.account_id)
    {
        return rate_limited_response(
            retry_after,
            "too many invite attempts for this account; retry shortly",
        );
    }
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<RedeemInvitePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invite_code required");
    };
    if !state.is_valid_invite_code(&payload.invite_code) {
        return cloud_err(StatusCode::UNAUTHORIZED, "invalid invite code");
    }
    let state_clone = state.clone();
    let account_id = session.account_id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<AccountEntitlement> {
        let mut control = state_clone.open_control()?;
        control.set_entitlement(&account_id, EntitlementStatus::Active, "invite", None, None)?;
        control.evaluate_entitlement_with_leeway(
            &account_id,
            now_seconds(),
            state_clone.config.webhook_expiry_leeway_secs,
        )
    })
    .await;
    match res {
        Ok(Ok(entitlement)) => {
            state
                .invalidate_account_tenants(session.account_id.clone())
                .await;
            Json(serde_json::json!({ "ok": true, "entitlement": entitlement })).into_response()
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not activate invite",
        ),
    }
}

#[derive(Deserialize)]
struct CreateCloudHubPayload {
    #[serde(default)]
    name: Option<String>,
}

pub(super) async fn handle_cloud_create_hub(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let Ok(body) = to_bytes(request.into_body(), 4096).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let payload: CreateCloudHubPayload = if body.is_empty() {
        CreateCloudHubPayload { name: None }
    } else {
        match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => return cloud_err(StatusCode::BAD_REQUEST, "invalid payload"),
        }
    };

    let state_clone = state.clone();
    let account_id = session.account_id;
    let leeway = state.config.webhook_expiry_leeway_secs;
    let outcome = tokio::task::spawn_blocking(move || -> Result<CloudHubRecord> {
        let _guard = state_clone
            .bootstrap_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut control = state_clone.open_control()?;
        let ent = control.evaluate_entitlement_with_leeway(&account_id, now_seconds(), leeway)?;
        if !ent.status.allows_full_access() {
            return Err("Active Homeberry Cloud Hub subscription required to create a Hub.".into());
        }
        if control.count_owned_hubs(&account_id)? >= MAX_HUBS_PER_ACCOUNT {
            return Err(format!(
                "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
            )
            .into());
        }
        if state_clone.count_existing_tenants() >= state_clone.config.max_tenants {
            return Err("cloud hub tenant capacity reached".into());
        }
        let seed = random_secret()?;
        let tid = derive_tenant_id(&state_clone.config.tenant_secret, "web-hub", &seed);
        let name = payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Homeberry Cloud Hub")
            .to_owned();
        let dir = state_clone.tenant_dir(&tid);
        private_directory(&dir)?;
        let mut store = Store::open(&dir)?;
        store.set_network_enabled(true)?;
        let _ = store.configure(HubConfig {
            name: name.clone(),
            accepting_backups: true,
        });
        control.register_hub_with_metadata_and_quota(
            &tid,
            &name,
            Some(&account_id),
            None,
            Some(&ent.source),
            None,
            state_clone.config.default_quota_bytes,
        )
    })
    .await;

    match outcome {
        Ok(Ok(record)) => {
            let _ = state.get_or_load_tenant_service(&record.tenant_id);
            let endpoint = format!("{}/t/{}", state.config.public_url, record.tenant_id);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "hub": {
                        "tenant_id": record.tenant_id,
                        "name": record.name,
                        "role": record.role,
                        "endpoint": endpoint,
                        "quota_bytes": record.quota_bytes,
                        "created_at": record.created_at,
                    }
                })),
            )
                .into_response()
        }
        Ok(Err(err)) => {
            let msg = err.to_string();
            let status = if msg.contains("subscription") {
                StatusCode::PAYMENT_REQUIRED
            } else if msg.contains("limit reached") {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            };
            cloud_err(status, msg)
        }
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not create hub"),
    }
}

pub(super) async fn require_hub_role(
    state: &CloudState,
    account_id: &str,
    tenant_id: &str,
    owner_only: bool,
) -> std::result::Result<HubRole, Box<Response>> {
    if !is_valid_tenant_id(tenant_id) {
        return Err(Box::new(cloud_err(StatusCode::NOT_FOUND, "hub not found")));
    }
    let state_clone = state.clone();
    let aid = account_id.to_owned();
    let tid = tenant_id.to_owned();
    let role = tokio::task::spawn_blocking(move || -> Result<Option<HubRole>> {
        let mut control = state_clone.open_control()?;
        control.role_for_hub(&aid, &tid)
    })
    .await
    .map_err(|_| {
        Box::new(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "role check failed",
        ))
    })?
    .map_err(|_| {
        Box::new(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "role check failed",
        ))
    })?;

    let Some(role) = role else {
        return Err(Box::new(cloud_err(
            StatusCode::FORBIDDEN,
            "access denied to this Hub",
        )));
    };
    if owner_only && role != HubRole::Owner {
        return Err(Box::new(cloud_err(
            StatusCode::FORBIDDEN,
            "Only the Hub Owner can perform this action.",
        )));
    }
    if !owner_only && !role.can_manage_dashboard() {
        return Err(Box::new(cloud_err(
            StatusCode::FORBIDDEN,
            "Dashboard management requires Hub Owner or Co-Admin role.",
        )));
    }
    Ok(role)
}

pub(super) async fn handle_cloud_hub_status(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let role = match require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        Ok(r) => r,
        Err(resp) => return *resp,
    };
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub storage not found");
    };
    let pending_approvals = lock_unpoisoned(&service.gateway.enrollments).list();
    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    let dir = service.directory.clone();
    let state_clone = state.clone();
    let tid = tenant_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut store = Store::open(&dir)?;
        let mut status = store.admin_status()?;
        let mut control = state_clone.open_control()?;
        let write_access = control.tenant_write_access_with_leeway(
            &tid,
            now_seconds(),
            state_clone.config.webhook_expiry_leeway_secs,
        )?;
        let members = control.list_members(&tid)?;
        let access_state = write_access.access_state_str();
        let grace_until = write_access.grace_until();
        if let Some(obj) = status.as_object_mut() {
            obj.insert("tenant_id".into(), serde_json::json!(tid));
            obj.insert("endpoint".into(), serde_json::json!(endpoint));
            obj.insert("role".into(), serde_json::json!(role));
            obj.insert("access_state".into(), serde_json::json!(access_state));
            obj.insert("grace_until".into(), serde_json::json!(grace_until));
            obj.insert("pending_approvals".into(), pending_approvals);
            obj.insert("members".into(), serde_json::json!(members));
            obj.insert("mode".into(), serde_json::json!("cloud"));
        }
        Ok(status)
    })
    .await;

    match result {
        Ok(Ok(val)) => Json(val).into_response(),
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not read hub status",
        ),
    }
}

#[derive(Deserialize)]
struct UpdateHubPayload {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    accepting_backups: Option<bool>,
    #[serde(default)]
    paused: Option<bool>,
}

pub(super) async fn handle_cloud_update_hub(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let Ok(body) = to_bytes(request.into_body(), 4096).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<UpdateHubPayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid update payload");
    };
    let dir = service.directory.clone();
    let state_clone = state.clone();
    let tid = tenant_id.clone();

    let res = tokio::task::spawn_blocking(move || -> Result<(HubConfig, bool)> {
        let mut store = Store::open(&dir)?;
        let mut cfg = store.config()?;
        if let Some(ref name) = payload.name {
            let mut control = state_clone.open_control()?;
            cfg.name = control.rename_hub(&tid, name)?;
        }
        if let Some(acc) = payload.accepting_backups {
            cfg.accepting_backups = acc;
        }
        store.configure(HubConfig {
            name: cfg.name.clone(),
            accepting_backups: cfg.accepting_backups,
        })?;
        let paused = if let Some(p) = payload.paused {
            store.set_paused(p)?
        } else {
            store.is_paused()?
        };
        Ok((cfg, paused))
    })
    .await;

    match res {
        Ok(Ok((cfg, paused))) => {
            if let Some(p) = payload.paused {
                service.gateway.relay_bus.notify_paused(p);
            }
            service.gateway.events.record(
                "info",
                "config",
                format!("Updated Hub settings ({})", cfg.name),
            );
            Json(serde_json::json!({ "ok": true, "config": cfg, "paused": paused })).into_response()
        }
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "update failed"),
    }
}

pub(super) async fn handle_cloud_delete_hub(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return *resp;
    }
    state.remove_tenant_runtime(&tenant_id);
    let state_clone = state.clone();
    let tid = tenant_id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<()> {
        {
            let mut control = state_clone.open_control()?;
            control.delete_hub(&tid)?;
        }
        state_clone.purge_tenant_runtime_and_dir(&tid)
    })
    .await;
    match res {
        Ok(Ok(())) => Json(serde_json::json!({ "ok": true, "deleted": tenant_id })).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not delete hub"),
    }
}
