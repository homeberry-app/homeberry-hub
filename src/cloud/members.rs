use crate::cloud_control::{HubRole, TenantWriteAccess};
use axum::{
    Json,
    body::to_bytes,
    extract::{Path as AxumPath, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use homeberry_hub::{Result, Store};
use serde::Deserialize;

use super::hubs::require_hub_role;
use super::{CloudState, access_denied_response, cloud_coded_err, cloud_err, require_session};

pub(super) async fn handle_cloud_list_members(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let state_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.list_members(&tenant_id)
    })
    .await;
    match res {
        Ok(Ok(members)) => {
            Json(serde_json::json!({ "ok": true, "members": members })).into_response()
        }
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "could not list members"),
    }
}

#[derive(Deserialize)]
struct InviteMemberPayload {
    role: HubRole,
    #[serde(default)]
    label: Option<String>,
}

pub(super) async fn handle_cloud_invite_member(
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
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let Ok(body) = to_bytes(request.into_body(), 4096).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<InviteMemberPayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid invite payload");
    };
    let state_clone = state.clone();
    let created_by = session.account_id;
    let tid = tenant_id.clone();
    let label = payload.label.unwrap_or_else(|| "Family Member".into());
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.create_member_invite(&tid, payload.role, &label, &created_by)
    })
    .await;

    match res {
        Ok(Ok(invite)) => {
            let invite_url = format!("{}/?invite={}", state.config.public_url, invite.code);
            if let Some(service) = state.get_or_load_tenant_service(&tenant_id) {
                service
                    .gateway
                    .events
                    .record("info", "members", "Created household member invite");
            }
            Json(serde_json::json!({
                "ok": true,
                "invite": invite,
                "invite_url": invite_url,
            }))
            .into_response()
        }
        Ok(Err(err)) => {
            let msg = err.to_string();
            if msg.contains("limit reached") {
                cloud_coded_err(StatusCode::CONFLICT, "member_limit_reached", msg)
            } else {
                cloud_err(StatusCode::BAD_REQUEST, msg)
            }
        }
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "invite creation failed"),
    }
}

#[derive(Deserialize)]
struct UpdateMemberRolePayload {
    role: HubRole,
}

pub(super) async fn handle_cloud_update_member_role(
    State(state): State<CloudState>,
    AxumPath((tenant_id, target_account_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return *resp;
    }
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<UpdateMemberRolePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid role payload");
    };
    let state_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.set_member_role(&tenant_id, &target_account_id, payload.role)
    })
    .await;
    match res {
        Ok(Ok(updated)) => {
            Json(serde_json::json!({ "ok": true, "updated": updated })).into_response()
        }
        Ok(Err(err)) => {
            let msg = err.to_string();
            if msg.contains("limit reached") {
                cloud_coded_err(StatusCode::CONFLICT, "member_limit_reached", msg)
            } else {
                cloud_err(StatusCode::BAD_REQUEST, msg)
            }
        }
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "role update failed"),
    }
}

pub(super) async fn handle_cloud_remove_member(
    State(state): State<CloudState>,
    AxumPath((tenant_id, target_account_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, true).await {
        return *resp;
    }
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let state_clone = state.clone();
    let tid = tenant_id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(bool, Vec<String>)> {
        let mut control = state_clone.open_control()?;
        let (removed, linked_vaults) =
            control.remove_member_and_list_devices(&tid, &target_account_id)?;
        if removed && !linked_vaults.is_empty() {
            let dir = state_clone.tenant_dir(&tid);
            if dir.is_dir()
                && let Ok(mut store) = Store::open(&dir)
            {
                for vid in &linked_vaults {
                    let _ = store.revoke(vid);
                }
            }
        }
        Ok((removed, linked_vaults))
    })
    .await;
    match res {
        Ok(Ok((removed, revoked_vaults))) => {
            if removed && let Some(service) = state.get_or_load_tenant_service(&tenant_id) {
                for vid in &revoked_vaults {
                    service.gateway.relay_bus.notify_device_revoked(vid);
                }
                if !revoked_vaults.is_empty() {
                    service.gateway.events.record(
                        "warn",
                        "members",
                        format!(
                            "Removed household member and revoked {} linked device(s)",
                            revoked_vaults.len()
                        ),
                    );
                }
            }
            Json(serde_json::json!({
                "ok": true,
                "removed": removed,
                "revoked_devices": revoked_vaults.len(),
            }))
            .into_response()
        }
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "member removal failed"),
    }
}

#[derive(Deserialize)]
struct AcceptInvitePayload {
    code: String,
}

pub(super) async fn handle_cloud_accept_invite(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<AcceptInvitePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "code required");
    };
    let state_clone = state.clone();
    let account_id = session.account_id;
    let leeway = state.config.webhook_expiry_leeway_secs;
    let res = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.accept_member_invite_with_leeway(&payload.code, &account_id, leeway)
    })
    .await;
    match res {
        Ok(Ok((tenant_id, role))) => Json(serde_json::json!({
            "ok": true,
            "tenant_id": tenant_id,
            "role": role,
        }))
        .into_response(),
        Ok(Err(err)) => {
            let msg = err.to_string();
            if msg.starts_with("subscription_revoked:") {
                cloud_coded_err(
                    StatusCode::PAYMENT_REQUIRED,
                    "subscription_revoked",
                    msg.trim_start_matches("subscription_revoked:").trim(),
                )
            } else if msg.starts_with("subscription_grace_readonly:") {
                cloud_coded_err(
                    StatusCode::PAYMENT_REQUIRED,
                    "subscription_grace_readonly",
                    msg.trim_start_matches("subscription_grace_readonly:")
                        .trim(),
                )
            } else if msg.starts_with("subscription_expired:") {
                cloud_coded_err(
                    StatusCode::PAYMENT_REQUIRED,
                    "subscription_expired",
                    msg.trim_start_matches("subscription_expired:").trim(),
                )
            } else if msg.contains("limit reached") {
                cloud_coded_err(StatusCode::CONFLICT, "member_limit_reached", msg)
            } else {
                cloud_coded_err(StatusCode::BAD_REQUEST, "invalid_invite", msg)
            }
        }
        Err(_) => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invite acceptance failed",
        ),
    }
}
