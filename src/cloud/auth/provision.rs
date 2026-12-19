use crate::cloud_control::{EntitlementStatus, TenantWriteAccess};
use crate::cloud_oauth::VerifiedOAuthIdentity;
use axum::{
    Json,
    extract::{Path as AxumPath, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{
    HubConfig, PairRequest, Result, Store, digest, lock_unpoisoned, now_seconds, private_directory,
    random_secret,
};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cloud::apple_jws::{
    transaction_to_subscription_event, verify_storekit2_jws_active_with_env,
};
use crate::cloud::config::{derive_tenant_id, is_valid_tenant_id};
use crate::cloud::{
    CloudState, access_denied_response, cloud_coded_err, cloud_err, format_cloud_pairing_code,
    rate_limited_response, render_qr_svg,
};

struct ProvisionOutcome {
    paired_token: Option<String>,
    linked_account_id: Option<String>,
    affected_tenants: Vec<String>,
}

enum ProvisionError {
    Revoked { revoked_at: Option<i64> },
    CapacityReached,
    AccountLimitReached(String),
    Other(#[allow(dead_code)] String),
}

impl From<Box<dyn std::error::Error + Send + Sync>> for ProvisionError {
    fn from(err: Box<dyn std::error::Error + Send + Sync>) -> Self {
        let msg = err.to_string();
        if msg.contains("Account limit reached") {
            Self::AccountLimitReached(msg)
        } else if msg.contains("capacity") {
            Self::CapacityReached
        } else {
            Self::Other(msg)
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub(in crate::cloud) enum ProvisionRequest {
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

pub(in crate::cloud) async fn handle_provision(
    State(state): State<CloudState>,
    Json(req): Json<ProvisionRequest>,
) -> Response {
    if let Err(retry_after) = lock_unpoisoned(&state.provision_limiter).check() {
        return rate_limited_response(
            retry_after,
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
    let outcome = tokio::task::spawn_blocking(
        move || -> std::result::Result<ProvisionOutcome, ProvisionError> {
            let _guard = lock_unpoisoned(&state_clone.bootstrap_lock);
            let mut control = state_clone.open_control()?;
            let now = now_seconds();
            let mut affected_tenants: Vec<String> = Vec::new();

            // Always evaluate verified StoreKit subscription state (even for unlinked tenants)
            // BEFORE creating any tenant directory/SQLite DB on disk so revoked subscriptions
            // return 402 without leaving orphan tenant directories behind.
            if let Some(sub_event) = subscription_event {
                let apply_outcome = control.apply_subscription_event(sub_event, now, leeway)?;
                affected_tenants.extend(apply_outcome.affected_tenants);
                if apply_outcome.entitlement.status == EntitlementStatus::Revoked {
                    return Err(ProvisionError::Revoked {
                        revoked_at: apply_outcome.entitlement.revoked_at,
                    });
                }
            }
            if let Some(ref apple) = verified_apple
                && !state_clone.is_admin_subject(&apple.subject)
                && let Some(existing_account_id) =
                    control.find_account_id_by_oauth(&apple.provider, &apple.subject)?
            {
                let ent =
                    control.evaluate_entitlement_with_leeway(&existing_account_id, now, leeway)?;
                if ent.status == EntitlementStatus::Revoked {
                    return Err(ProvisionError::Revoked {
                        revoked_at: ent.revoked_at,
                    });
                }
            }

            let dir = state_clone.tenant_dir(&tid);
            let is_new_dir = !dir.exists();
            if is_new_dir && state_clone.count_existing_tenants() >= state_clone.config.max_tenants
            {
                return Err(ProvisionError::CapacityReached);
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
            Ok(ProvisionOutcome {
                paired_token,
                linked_account_id,
                affected_tenants,
            })
        },
    )
    .await;

    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    match outcome {
        Ok(Ok(ProvisionOutcome {
            paired_token: Some(token),
            linked_account_id,
            affected_tenants,
        })) => {
            if !affected_tenants.is_empty() {
                state
                    .notify_tenants_of_policy_change(affected_tenants)
                    .await;
            }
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
        Ok(Ok(ProvisionOutcome {
            paired_token: None,
            linked_account_id,
            affected_tenants,
        })) => {
            if !affected_tenants.is_empty() {
                state
                    .notify_tenants_of_policy_change(affected_tenants)
                    .await;
            }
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
        Ok(Err(ProvisionError::Revoked { revoked_at })) => {
            access_denied_response(&TenantWriteAccess::Revoked { revoked_at })
        }
        Ok(Err(ProvisionError::CapacityReached)) => cloud_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "cloud hub tenant capacity reached",
        ),
        Ok(Err(ProvisionError::AccountLimitReached(msg))) => cloud_err(StatusCode::CONFLICT, msg),
        Ok(Err(ProvisionError::Other(_))) | Err(_) => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not provision cloud hub tenant",
        ),
    }
}

/// Device-Bearer-authenticated endpoint so an already-paired iPhone/iPad/Mac can mint
/// a 5-minute `homeberry-cloud:v1|...` pairing code + QR SVG directly in-app!
pub(in crate::cloud) async fn handle_device_create_pairing_code(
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
