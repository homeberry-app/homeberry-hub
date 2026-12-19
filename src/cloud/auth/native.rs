use crate::cloud_control::{
    AccountEntitlement, CloudAccount, CloudHubRecord, EntitlementStatus, HubRole,
    MAX_HUBS_PER_ACCOUNT,
};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use homeberry_hub::{
    HubConfig, PairRequest, Result, Store, digest, lock_unpoisoned, now_seconds, private_directory,
    random_secret,
};
use serde::Deserialize;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cloud::apple_jws::{
    transaction_to_subscription_event, verify_storekit2_jws_active_with_env,
};
use crate::cloud::config::{derive_tenant_id, is_valid_tenant_id};
use crate::cloud::hubs::summarize_account_hubs;
use crate::cloud::{
    CloudState, cloud_coded_err, cloud_err, delete_account_json, rate_limited_response,
};

#[derive(Deserialize)]
pub(in crate::cloud) struct AppleNativeAuthRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    signed_transaction_jws: Option<String>,
    #[serde(default)]
    invite_code: Option<String>,
    #[serde(default)]
    link_tenant_id: Option<String>,
    #[serde(default)]
    link_device_token: Option<String>,
    #[serde(default)]
    link_hub_name: Option<String>,
}

/// Native iOS/iPadOS/macOS Sign in with Apple account sync:
/// verifies Apple ID token, optionally records StoreKit 2 / invite entitlement,
/// optionally links an existing device-authed Cloud Hub to this Apple Account,
/// and returns the account's Hubs and entitlement status.
pub(in crate::cloud) async fn handle_apple_native_auth(
    State(state): State<CloudState>,
    Json(req): Json<AppleNativeAuthRequest>,
) -> Response {
    if let Err(retry_after) = lock_unpoisoned(&state.auth_limiter).check() {
        return rate_limited_response(
            retry_after,
            "too many authentication requests; retry shortly",
        );
    }
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let verified_tx = if let Some(jws) = req
        .signed_transaction_jws
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        match verify_storekit2_jws_active_with_env(
            jws,
            &state.root_ca_der,
            &state.config.allowed_bundle_ids,
            &state.config.allowed_product_ids,
            &state.config.allowed_storekit_environments,
            now_secs,
        ) {
            Ok(tx) => Some(tx),
            Err(_) => {
                return cloud_coded_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid_storekit_receipt",
                    "Apple StoreKit 2 receipt verification failed",
                );
            }
        }
    } else {
        None
    };

    let invite_valid = req
        .invite_code
        .as_deref()
        .is_some_and(|c| state.is_valid_invite_code(c));
    let is_admin = state.is_admin_subject(&identity.subject);
    let state_clone = state.clone();
    let leeway = state.config.webhook_expiry_leeway_secs;

    let result = tokio::task::spawn_blocking(
        move || -> Result<(CloudAccount, AccountEntitlement, Vec<serde_json::Value>, Vec<String>)> {
            let mut control = state_clone.open_control()?;
            let now = now_seconds();
            let mut affected_tenants: Vec<String> = Vec::new();
            let account = control.upsert_oauth_account(
                &identity.provider,
                &identity.subject,
                req.display_name.as_deref(),
                identity.email_hint.as_deref(),
            )?;

            if is_admin {
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "admin_allowlist",
                    None,
                    None,
                )?;
            } else if let Some(ref tx) = verified_tx {
                let event = transaction_to_subscription_event(tx, now_secs);
                let tx_hash = event.tx_hash.clone();
                let outcome = control.apply_subscription_event(event, now, leeway)?;
                affected_tenants.extend(outcome.affected_tenants);
                let _ = control.bind_account_to_subscription(&account.id, &tx_hash, now, leeway)?;
            } else if invite_valid {
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "invite",
                    None,
                    None,
                )?;
            }

            if let (Some(tid), Some(dev_tok)) = (
                req.link_tenant_id.as_deref().filter(|s| is_valid_tenant_id(s)),
                req.link_device_token.as_deref().filter(|s| !s.is_empty()),
            ) {
                let dir = state_clone.tenant_dir(tid);
                if dir.is_dir() {
                    let mut store = Store::open(&dir)?;
                    if let Some(vault_id) = store.authorize(dev_tok)? {
                        let name = req
                            .link_hub_name
                            .clone()
                            .or_else(|| store.config().ok().map(|c| c.name))
                            .unwrap_or_else(|| "Homeberry Cloud Hub".into());
                        let verified_tx_hash = verified_tx
                            .as_ref()
                            .map(|t| digest(t.original_transaction_id.as_bytes()));
                        if let Ok(linked) = control.register_hub_with_metadata_and_quota(
                            tid,
                            &name,
                            Some(&account.id),
                            verified_tx_hash.as_deref(),
                            None,
                            Some(&vault_id),
                            state_clone.config.default_quota_bytes,
                        ) {
                            affected_tenants.push(tid.to_owned());
                            // Only inherit the hub's real underlying entitlement when this account
                            // actually owns the hub; never fabricate an unlimited entitlement!
                            if linked.role == HubRole::Owner
                                && control
                                    .evaluate_entitlement_with_leeway(&account.id, now, leeway)?
                                    .status
                                    == EntitlementStatus::None
                                && let Ok(Some((hub_tx_hash, hub_source))) =
                                    control.hub_entitlement_link(tid)
                            {
                                if let Some(tx_hash) = hub_tx_hash {
                                    let _ = control.bind_account_to_subscription(
                                        &account.id,
                                        &tx_hash,
                                        now,
                                        leeway,
                                    );
                                } else if hub_source.as_deref() == Some("invite") {
                                    let _ = control.set_entitlement(
                                        &account.id,
                                        EntitlementStatus::Active,
                                        "invite",
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
                    }
                }
            }

            let entitlement = control.evaluate_entitlement_with_leeway(&account.id, now, leeway)?;
            let hubs = summarize_account_hubs(&state_clone, &mut control, &account.id)?;
            Ok((account, entitlement, hubs, affected_tenants))
        },
    )
    .await;

    match result {
        Ok(Ok((account, entitlement, hubs, affected))) => {
            if !affected.is_empty() {
                state.notify_tenants_of_policy_change(affected).await;
            }
            Json(serde_json::json!({
                "ok": true,
                "account": account,
                "entitlement": entitlement,
                "max_hubs_per_account": MAX_HUBS_PER_ACCOUNT,
                "hubs": hubs,
            }))
            .into_response()
        }
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "account sync failed"),
    }
}

#[derive(Deserialize)]
pub(in crate::cloud) struct DiscoverRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
}

/// Same-Apple-Account Cloud Hub auto-discovery for secondary iPhone/iPad/Mac devices.
/// Returns metadata & endpoints only — NEVER returns device bearer tokens.
pub(in crate::cloud) async fn handle_cloud_discover(
    State(state): State<CloudState>,
    Json(req): Json<DiscoverRequest>,
) -> Response {
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };
    let state_clone = state.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Vec<serde_json::Value>> {
        let mut control = state_clone.open_control()?;
        let account = control.upsert_oauth_account(
            &identity.provider,
            &identity.subject,
            None,
            identity.email_hint.as_deref(),
        )?;
        summarize_account_hubs(&state_clone, &mut control, &account.id)
    })
    .await;

    match result {
        Ok(Ok(hubs)) => Json(serde_json::json!({ "ok": true, "hubs": hubs })).into_response(),
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "discovery failed"),
    }
}

#[derive(Deserialize)]
pub(in crate::cloud) struct DeleteAccountRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
}

/// Native iOS/iPadOS/macOS Sign in with Apple account deletion (idempotent when absent).
pub(in crate::cloud) async fn handle_native_delete_account(
    State(state): State<CloudState>,
    Json(req): Json<DeleteAccountRequest>,
) -> Response {
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };
    let state_clone = state.clone();
    let result = tokio::task::spawn_blocking(move || {
        state_clone.delete_oauth_account_blocking(&identity.provider, &identity.subject)
    })
    .await;

    match result {
        Ok(Ok(record)) => Json(delete_account_json(&record)).into_response(),
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not delete account",
        ),
    }
}

#[derive(Deserialize)]
pub(in crate::cloud) struct NativeCreateHubRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    hub_name: Option<String>,
    #[serde(default)]
    device_name: Option<String>,
    #[serde(default)]
    signed_transaction_jws: Option<String>,
    #[serde(default)]
    invite_code: Option<String>,
}

/// In-app creation of an additional Cloud Hub (up to `MAX_HUBS_PER_ACCOUNT = 3`).
pub(in crate::cloud) async fn handle_native_create_hub(
    State(state): State<CloudState>,
    Json(req): Json<NativeCreateHubRequest>,
) -> Response {
    if let Err(retry_after) = lock_unpoisoned(&state.hub_create_limiter).check() {
        return rate_limited_response(retry_after, "too many hub creation requests; retry shortly");
    }
    let Ok(identity) = state
        .apple_oauth
        .verify_id_token(&req.identity_token, req.nonce.as_deref())
        .await
    else {
        return cloud_err(
            StatusCode::UNAUTHORIZED,
            "Sign in with Apple verification failed",
        );
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let verified_tx = if let Some(jws) = req
        .signed_transaction_jws
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        verify_storekit2_jws_active_with_env(
            jws,
            &state.root_ca_der,
            &state.config.allowed_bundle_ids,
            &state.config.allowed_product_ids,
            &state.config.allowed_storekit_environments,
            now_secs,
        )
        .ok()
    } else {
        None
    };
    let invite_valid = req
        .invite_code
        .as_deref()
        .is_some_and(|c| state.is_valid_invite_code(c));
    let is_admin = state.is_admin_subject(&identity.subject);
    let state_clone = state.clone();
    let leeway = state.config.webhook_expiry_leeway_secs;

    let result =
        tokio::task::spawn_blocking(move || -> Result<(CloudHubRecord, String, Vec<String>)> {
            let _guard = lock_unpoisoned(&state_clone.bootstrap_lock);
            let mut control = state_clone.open_control()?;
            let now = now_seconds();
            let mut affected_tenants: Vec<String> = Vec::new();
            let account = control.upsert_oauth_account(
                &identity.provider,
                &identity.subject,
                None,
                identity.email_hint.as_deref(),
            )?;
            let mut tx_hash_opt: Option<String> = None;
            if is_admin {
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "admin_allowlist",
                    None,
                    None,
                )?;
            } else if let Some(ref tx) = verified_tx {
                let event = transaction_to_subscription_event(tx, now_secs);
                let tx_hash = event.tx_hash.clone();
                let outcome = control.apply_subscription_event(event, now, leeway)?;
                affected_tenants.extend(outcome.affected_tenants);
                let _ = control.bind_account_to_subscription(&account.id, &tx_hash, now, leeway)?;
                tx_hash_opt = Some(tx_hash);
            } else if invite_valid {
                control.set_entitlement(
                    &account.id,
                    EntitlementStatus::Active,
                    "invite",
                    None,
                    None,
                )?;
            }

            let entitlement = control.evaluate_entitlement_with_leeway(&account.id, now, leeway)?;
            if !entitlement.status.allows_full_access() {
                return Err("Active Homeberry Cloud Hub subscription required.".into());
            }
            if control.count_owned_hubs(&account.id)? >= MAX_HUBS_PER_ACCOUNT {
                return Err(format!(
                    "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
                )
                .into());
            }
            if state_clone.count_existing_tenants() >= state_clone.config.max_tenants {
                return Err("cloud hub tenant capacity reached".into());
            }
            let seed = random_secret()?;
            let tid = derive_tenant_id(&state_clone.config.tenant_secret, "account-hub", &seed);
            let hub_name = req
                .hub_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Homeberry Cloud Hub")
                .to_owned();
            let device_name = req
                .device_name
                .as_deref()
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty() && s.chars().count() <= 60 && !s.chars().any(char::is_control)
                })
                .unwrap_or("Primary Device")
                .to_owned();

            let dir = state_clone.tenant_dir(&tid);
            private_directory(&dir)?;
            let mut store = Store::open(&dir)?;
            store.set_network_enabled(true)?;
            let _ = store.configure(HubConfig {
                name: hub_name.clone(),
                accepting_backups: true,
            });
            let (invitation, _) = store.create_pairing()?;
            let token = random_secret()?;
            let vault_id = store.pair(PairRequest {
                invitation,
                token: token.clone(),
                name: device_name,
            })?;
            let record = control.register_hub_with_metadata_and_quota(
                &tid,
                &hub_name,
                Some(&account.id),
                tx_hash_opt.as_deref(),
                Some(&entitlement.source),
                Some(&vault_id),
                state_clone.config.default_quota_bytes,
            )?;
            Ok((record, token, affected_tenants))
        })
        .await;

    match result {
        Ok(Ok((record, token, affected_tenants))) => {
            if !affected_tenants.is_empty() {
                state
                    .notify_tenants_of_policy_change(affected_tenants)
                    .await;
            }
            let _ = state.get_or_load_tenant_service(&record.tenant_id);
            let endpoint = format!("{}/t/{}", state.config.public_url, record.tenant_id);
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "tenant_id": record.tenant_id,
                    "name": record.name,
                    "endpoint": endpoint,
                    "token": token,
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
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "hub creation failed"),
    }
}
