use crate::cloud_control::{
    AccountEntitlement, CloudAccount, CloudHubRecord, EntitlementStatus, HubRole,
    MAX_HUBS_PER_ACCOUNT, TenantWriteAccess,
};
use crate::cloud_oauth::{OAuthProvider, VerifiedOAuthIdentity, pkce_s256};
use axum::{
    Json,
    body::to_bytes,
    extract::{Path as AxumPath, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{
    HubConfig, PairRequest, Result, Store, digest, lock_unpoisoned, now_seconds, private_directory,
    random_secret,
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::apple_jws::{transaction_to_subscription_event, verify_storekit2_jws_active_with_env};
use super::config::{derive_tenant_id, is_valid_tenant_id};
use super::hubs::summarize_account_hubs;
use super::{
    CloudState, access_denied_response, cloud_coded_err, cloud_err, delete_account_json,
    extract_cloud_session_cookie, format_cloud_pairing_code, render_qr_svg,
};

pub(super) async fn handle_apple_oauth_start(State(state): State<CloudState>) -> Response {
    if !state.apple_oauth.is_web_configured() {
        return cloud_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign in with Apple web OAuth is not configured on this server yet. Set APPLE_OAUTH_TEAM_ID, APPLE_OAUTH_KEY_ID, APPLE_OAUTH_CLIENT_ID, and APPLE_OAUTH_PRIVATE_KEY.",
        );
    }
    let state_clone = state.clone();
    let created = tokio::task::spawn_blocking(move || -> Result<(String, String, String)> {
        let mut control = state_clone.open_control()?;
        control.create_oauth_state("apple")
    })
    .await;
    let Ok(Ok((oauth_state, nonce, pkce_verifier))) = created else {
        return cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not initialize OAuth state",
        );
    };
    let challenge = pkce_s256(&pkce_verifier);
    let Ok(url) = state
        .apple_oauth
        .build_authorize_url(&oauth_state, &nonce, &challenge)
    else {
        return cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not build Apple sign-in URL",
        );
    };
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = header::HeaderValue::from_str(&url) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    resp
}

#[derive(Deserialize)]
struct AppleCallbackForm {
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    id_token: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct AppleUserPayload {
    #[serde(default)]
    name: Option<AppleUserName>,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct AppleUserName {
    #[serde(default, rename = "firstName")]
    first_name: Option<String>,
    #[serde(default, rename = "lastName")]
    last_name: Option<String>,
}

pub(super) async fn handle_apple_oauth_callback(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let Ok(body) = tokio::time::timeout(
        Duration::from_secs(5),
        to_bytes(request.into_body(), 16 * 1024),
    )
    .await
    .unwrap_or(Err(axum::Error::new("timeout"))) else {
        return redirect_with_error("callback_timeout");
    };
    let Ok(form) = serde_urlencoded::from_bytes::<AppleCallbackForm>(&body) else {
        return redirect_with_error("invalid_callback");
    };
    if form.error.is_some() {
        return redirect_with_error("apple_signin_cancelled");
    }
    let Some(oauth_state) = form.state.filter(|s| !s.is_empty()) else {
        return redirect_with_error("missing_state");
    };
    let state_clone = state.clone();
    let consumed = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.consume_oauth_state(&oauth_state)
    })
    .await;
    let Ok(Ok(Some(state_rec))) = consumed else {
        return redirect_with_error("expired_state");
    };

    let identity_result = if let Some(id_token) = form.id_token.filter(|s| !s.is_empty()) {
        state
            .apple_oauth
            .verify_id_token(&id_token, Some(&state_rec.nonce))
            .await
    } else if let Some(code) = form.code.filter(|s| !s.is_empty()) {
        state
            .apple_oauth
            .exchange_code(&code, &state_rec.nonce)
            .await
    } else {
        Err("missing id_token or code".into())
    };

    let Ok(identity) = identity_result else {
        return redirect_with_error("apple_verification_failed");
    };

    let parsed_user = form
        .user
        .as_deref()
        .and_then(|raw| serde_json::from_str::<AppleUserPayload>(raw).ok());
    let display_name = parsed_user.as_ref().and_then(|u| {
        u.name.as_ref().map(|n| {
            [
                n.first_name.as_deref().unwrap_or(""),
                n.last_name.as_deref().unwrap_or(""),
            ]
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect::<Vec<_>>()
            .join(" ")
        })
    });
    let email_hint = identity
        .email_hint
        .clone()
        .or_else(|| parsed_user.and_then(|u| u.email));

    let state_clone = state.clone();
    let is_admin = state.is_admin_subject(&identity.subject);
    let session_result = tokio::task::spawn_blocking(move || -> Result<String> {
        let mut control = state_clone.open_control()?;
        let account = control.upsert_oauth_account(
            &identity.provider,
            &identity.subject,
            display_name.as_deref(),
            email_hint.as_deref(),
        )?;
        if is_admin {
            control.set_entitlement(
                &account.id,
                EntitlementStatus::Active,
                "admin_allowlist",
                None,
                None,
            )?;
        }
        let (token, _) = control.create_session(&account.id)?;
        Ok(token)
    })
    .await;

    let Ok(Ok(token)) = session_result else {
        return redirect_with_error("session_create_failed");
    };

    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut()
        .insert(header::LOCATION, header::HeaderValue::from_static("/"));
    if let Ok(val) = header::HeaderValue::from_str(&state.session_cookie(&token)) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

fn redirect_with_error(code: &str) -> Response {
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(val) = header::HeaderValue::from_str(&format!("/?auth_error={code}")) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp
}

pub(super) async fn handle_cloud_logout(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    let token = extract_cloud_session_cookie(request.headers());
    if let Some(tok) = token {
        let state_clone = state.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut control) = state_clone.open_control() {
                let _ = control.delete_session(&tok);
            }
        })
        .await;
    }
    let mut resp = (StatusCode::OK, Json(serde_json::json!({"ok": true}))).into_response();
    if let Ok(val) = header::HeaderValue::from_str(&state.clear_session_cookie()) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub(super) enum ProvisionRequest {
    AppleStorekit2 {
        signed_transaction_jws: String,
        #[serde(default)]
        device_name: Option<String>,
        #[serde(default)]
        hub_name: Option<String>,
        #[serde(default)]
        apple_identity_token: Option<String>,
        #[serde(default)]
        apple_nonce: Option<String>,
    },
    Invite {
        invite_code: String,
        household_seed: String,
        #[serde(default)]
        device_name: Option<String>,
        #[serde(default)]
        hub_name: Option<String>,
        #[serde(default)]
        apple_identity_token: Option<String>,
        #[serde(default)]
        apple_nonce: Option<String>,
    },
}

#[derive(Serialize)]
struct ProvisionResponse {
    ok: bool,
    status: &'static str,
    tenant_id: String,
    endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    is_owner_bootstrap: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    linked_account_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'static str>,
}

pub(super) async fn handle_provision(
    State(state): State<CloudState>,
    Json(req): Json<ProvisionRequest>,
) -> Response {
    if !lock_unpoisoned(&state.provision_limiter).allow() {
        return cloud_coded_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many provisioning requests; try again shortly",
        );
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (
        tenant_id,
        raw_device_name,
        raw_hub_name,
        apple_id_token,
        apple_nonce,
        entitlement_source,
        entitlement_tx_hash,
        subscription_event,
    ) = match req {
        ProvisionRequest::AppleStorekit2 {
            signed_transaction_jws,
            device_name,
            hub_name,
            apple_identity_token,
            apple_nonce,
        } => {
            let Ok(tx) = verify_storekit2_jws_active_with_env(
                &signed_transaction_jws,
                &state.root_ca_der,
                &state.config.allowed_bundle_ids,
                &state.config.allowed_product_ids,
                &state.config.allowed_storekit_environments,
                now_secs,
            ) else {
                return cloud_coded_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid_storekit_receipt",
                    "Apple StoreKit 2 receipt verification failed",
                );
            };
            let id = derive_tenant_id(
                &state.config.tenant_secret,
                "apple",
                &tx.original_transaction_id,
            );
            let tx_hash = digest(tx.original_transaction_id.as_bytes());
            let event = transaction_to_subscription_event(&tx, now_secs);
            (
                id,
                device_name,
                hub_name,
                apple_identity_token,
                apple_nonce,
                "apple_storekit2",
                Some(tx_hash),
                Some(event),
            )
        }
        ProvisionRequest::Invite {
            invite_code,
            household_seed,
            device_name,
            hub_name,
            apple_identity_token,
            apple_nonce,
        } => {
            if state.config.invite_codes.is_empty() {
                return cloud_err(
                    StatusCode::FORBIDDEN,
                    "invite provisioning is not enabled on this Cloud Hub",
                );
            }
            if !state.is_valid_invite_code(&invite_code) {
                return cloud_err(StatusCode::UNAUTHORIZED, "invalid invite code");
            }
            if !is_valid_tenant_id(&household_seed) {
                return cloud_err(
                    StatusCode::BAD_REQUEST,
                    "household_seed must be 64 lowercase hex characters",
                );
            }
            let subject = format!("{}:{}", invite_code.trim(), household_seed);
            let id = derive_tenant_id(&state.config.tenant_secret, "invite", &subject);
            (
                id,
                device_name,
                hub_name,
                apple_identity_token,
                apple_nonce,
                "invite",
                None,
                None,
            )
        }
    };

    // Optional native Sign in with Apple linking during initial provision.
    let verified_apple: Option<VerifiedOAuthIdentity> =
        if let Some(tok) = apple_id_token.as_deref().filter(|s| !s.trim().is_empty()) {
            match state
                .apple_oauth
                .verify_id_token(tok, apple_nonce.as_deref())
                .await
            {
                Ok(id) => Some(id),
                Err(_) => {
                    return cloud_err(
                        StatusCode::UNAUTHORIZED,
                        "Sign in with Apple identity token verification failed",
                    );
                }
            }
        } else {
            None
        };

    let device_name = raw_device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 60 && !s.chars().any(char::is_control))
        .unwrap_or("Primary Device")
        .to_owned();
    let hub_name = raw_hub_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 48 && !s.chars().any(char::is_control))
        .unwrap_or("Homeberry Cloud Hub")
        .to_owned();

    let state_clone = state.clone();
    let tid = tenant_id.clone();
    let leeway = state.config.webhook_expiry_leeway_secs;
    let outcome =
        tokio::task::spawn_blocking(move || -> Result<(Option<String>, Option<String>)> {
            let _guard = lock_unpoisoned(&state_clone.bootstrap_lock);
            let dir = state_clone.tenant_dir(&tid);
            let is_new_dir = !dir.exists();
            if is_new_dir && state_clone.count_existing_tenants() >= state_clone.config.max_tenants
            {
                return Err("cloud hub tenant capacity reached".into());
            }
            private_directory(&dir)?;
            let mut store = Store::open(&dir)?;
            store.set_network_enabled(true)?;
            if is_new_dir {
                let _ = store.configure(HubConfig {
                    name: hub_name.clone(),
                    accepting_backups: true,
                });
            }
            let (paired_token, owner_vault_id) = if store.has_paired_devices()? {
                (None, None)
            } else {
                let (invitation, _) = store.create_pairing()?;
                let token = random_secret()?;
                let vault_id = store.pair(PairRequest {
                    invitation,
                    token: token.clone(),
                    name: device_name,
                })?;
                (Some(token), Some(vault_id))
            };

            let mut control = state_clone.open_control()?;
            let now = now_seconds();
            // Always persist verified StoreKit subscription state (even for unlinked tenants)
            // so expiry, billing grace, and ASSN v2 revocations are strictly enforced.
            if let Some(sub_event) = subscription_event {
                let _ = control.apply_subscription_event(sub_event, now, leeway)?;
            }
            let mut linked_account_id: Option<String> = None;
            if let Some(ref apple) = verified_apple {
                let account = control.upsert_oauth_account(
                    &apple.provider,
                    &apple.subject,
                    None,
                    apple.email_hint.as_deref(),
                )?;
                if state_clone.is_admin_subject(&apple.subject) {
                    control.set_entitlement(
                        &account.id,
                        EntitlementStatus::Active,
                        "admin_allowlist",
                        entitlement_tx_hash.as_deref(),
                        None,
                    )?;
                } else if let Some(ref tx_hash) = entitlement_tx_hash {
                    let _ =
                        control.bind_account_to_subscription(&account.id, tx_hash, now, leeway)?;
                } else {
                    control.set_entitlement(
                        &account.id,
                        EntitlementStatus::Active,
                        entitlement_source,
                        None,
                        None,
                    )?;
                }
                linked_account_id = Some(account.id);
            }
            control.register_hub_with_metadata_and_quota(
                &tid,
                &hub_name,
                linked_account_id.as_deref(),
                entitlement_tx_hash.as_deref(),
                Some(entitlement_source),
                owner_vault_id.as_deref(),
                state_clone.config.default_quota_bytes,
            )?;
            Ok((paired_token, linked_account_id))
        })
        .await;

    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    match outcome {
        Ok(Ok((Some(token), linked_account_id))) => {
            state.policy_cache.invalidate_tenant(&tenant_id);
            let _ = state.get_or_load_tenant_service(&tenant_id);
            (
                StatusCode::CREATED,
                Json(ProvisionResponse {
                    ok: true,
                    status: "provisioned",
                    tenant_id,
                    endpoint,
                    token: Some(token),
                    is_owner_bootstrap: true,
                    linked_account_id,
                    message: None,
                }),
            )
                .into_response()
        }
        Ok(Ok((None, linked_account_id))) => {
            state.policy_cache.invalidate_tenant(&tenant_id);
            (
                StatusCode::OK,
                Json(ProvisionResponse {
                    ok: true,
                    status: "existing_household",
                    tenant_id,
                    endpoint,
                    token: None,
                    is_owner_bootstrap: false,
                    linked_account_id,
                    message: Some(
                        "This Cloud Hub is already active. Link this device via QR code or approve it from an existing device.",
                    ),
                }),
            )
                .into_response()
        }
        Ok(Err(err)) if err.to_string().contains("capacity") => cloud_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "cloud hub tenant capacity reached",
        ),
        Ok(Err(err)) if err.to_string().contains("Account limit reached") => {
            cloud_err(StatusCode::CONFLICT, err.to_string())
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not provision cloud hub tenant",
        ),
    }
}

#[derive(Deserialize)]
pub(super) struct AppleNativeAuthRequest {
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
pub(super) async fn handle_apple_native_auth(
    State(state): State<CloudState>,
    Json(req): Json<AppleNativeAuthRequest>,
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
pub(super) struct DiscoverRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
}

/// Same-Apple-Account Cloud Hub auto-discovery for secondary iPhone/iPad/Mac devices.
/// Returns metadata & endpoints only — NEVER returns device bearer tokens.
pub(super) async fn handle_cloud_discover(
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
pub(super) struct DeleteAccountRequest {
    identity_token: String,
    #[serde(default)]
    nonce: Option<String>,
}

/// Native iOS/iPadOS/macOS Sign in with Apple account deletion (idempotent when absent).
pub(super) async fn handle_native_delete_account(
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
pub(super) struct NativeCreateHubRequest {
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
pub(super) async fn handle_native_create_hub(
    State(state): State<CloudState>,
    Json(req): Json<NativeCreateHubRequest>,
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

    let result = tokio::task::spawn_blocking(move || -> Result<(CloudHubRecord, String)> {
        let _guard = lock_unpoisoned(&state_clone.bootstrap_lock);
        let mut control = state_clone.open_control()?;
        let now = now_seconds();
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
            let _ = control.apply_subscription_event(event, now, leeway)?;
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
        Ok((record, token))
    })
    .await;

    match result {
        Ok(Ok((record, token))) => {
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

/// Device-Bearer-authenticated endpoint so an already-paired iPhone/iPad/Mac can mint
/// a 5-minute `homeberry-cloud:v1|...` pairing code + QR SVG directly in-app!
pub(super) async fn handle_device_create_pairing_code(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    if !is_valid_tenant_id(&tenant_id) {
        return cloud_err(StatusCode::NOT_FOUND, "tenant not found");
    }
    let Some(token) = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned)
    else {
        return cloud_err(StatusCode::UNAUTHORIZED, "device bearer token required");
    };
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "tenant not found");
    };
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let dir = service.directory.clone();
    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    let outcome = tokio::task::spawn_blocking(move || -> Result<Option<(String, i64)>> {
        let mut store = Store::open(&dir)?;
        if store.authorize(&token)?.is_none() {
            return Ok(None);
        }
        Ok(Some(store.create_discovery_pairing()?))
    })
    .await;

    match outcome {
        Ok(Ok(Some((secret, expires)))) => {
            let pairing_code = format_cloud_pairing_code(&endpoint, &secret, expires);
            let qr_svg = render_qr_svg(&pairing_code).unwrap_or_default();
            service.gateway.events.record(
                "info",
                "pair",
                "Device generated Cloud Hub pairing code",
            );
            Json(serde_json::json!({
                "ok": true,
                "pairing_code": pairing_code,
                "qr_svg": qr_svg,
                "endpoint": endpoint,
                "expires": expires,
            }))
            .into_response()
        }
        Ok(Ok(None)) => cloud_err(StatusCode::UNAUTHORIZED, "invalid or revoked device token"),
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create pairing code",
        ),
    }
}
