use crate::cloud_control::SubscriptionApplyStatus;
use axum::{
    Json,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{lock_unpoisoned, now_seconds};
use serde::Deserialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::apple_jws::{
    VerifiedAppleNotification, transaction_to_subscription_event,
    verify_apple_notification_v2_with_root, verify_storekit2_jws_signed,
};
use super::{CloudState, cloud_coded_err};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppleNotificationWebhookRequest {
    signed_payload: String,
}

/// App Store Server Notifications V2 webhook (`POST /v1/cloud/webhooks/apple`).
/// Cryptographically verifies the outer `signedPayload` JWS and nested `signedTransactionInfo` /
/// `signedRenewalInfo` against the pinned Apple Root CA - G3, enforces `notificationUUID`
/// deduplication + monotonic `signedDate` ordering, updates subscription & owner account state,
/// invalidates entitlement caches, and disconnects active household WebSockets on downgrade.
pub(super) async fn handle_apple_server_notification_v2(
    State(state): State<CloudState>,
    request: Request,
) -> Response {
    if !lock_unpoisoned(&state.webhook_limiter).allow() {
        let mut resp = cloud_coded_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many webhook requests; retry shortly",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
        return resp;
    }
    let Ok(body) = tokio::time::timeout(
        Duration::from_secs(5),
        to_bytes(request.into_body(), 128 * 1024),
    )
    .await
    .unwrap_or(Err(axum::Error::new("timeout"))) else {
        return cloud_coded_err(
            StatusCode::BAD_REQUEST,
            "invalid_webhook_body",
            "bounded webhook payload required",
        );
    };
    let Ok(payload) = serde_json::from_slice::<AppleNotificationWebhookRequest>(&body) else {
        return cloud_coded_err(
            StatusCode::BAD_REQUEST,
            "invalid_webhook_json",
            "expected signedPayload JSON object",
        );
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let verified = match verify_apple_notification_v2_with_root(
        &payload.signed_payload,
        &state.root_ca_der,
        &state.config.allowed_bundle_ids,
        &state.config.allowed_product_ids,
        &state.config.allowed_storekit_environments,
        now_secs,
    ) {
        Ok(v) => v,
        Err(_) => {
            return cloud_coded_err(
                StatusCode::UNAUTHORIZED,
                "invalid_apple_signature",
                "Apple notification JWS verification failed",
            );
        }
    };

    match verified {
        VerifiedAppleNotification::Test { notification_uuid } => {
            eprintln!(
                "billing_webhook event=TEST uuid_prefix={} outcome=ok",
                &notification_uuid[..notification_uuid.len().min(8)]
            );
            Json(serde_json::json!({
                "ok": true,
                "outcome": "test_acknowledged",
            }))
            .into_response()
        }
        VerifiedAppleNotification::IgnoredNonCloudProduct { notification_uuid } => {
            eprintln!(
                "billing_webhook event=non_cloud_product uuid_prefix={} outcome=ignored",
                &notification_uuid[..notification_uuid.len().min(8)]
            );
            Json(serde_json::json!({
                "ok": true,
                "outcome": "ignored_non_cloud_product",
            }))
            .into_response()
        }
        VerifiedAppleNotification::Subscription(event) => {
            let event = *event;
            let ntype = event.notification_type.clone();
            let subtype = event.subtype.clone();
            let uuid_prefix = event
                .notification_uuid
                .as_deref()
                .map(|u| u[..u.len().min(8)].to_owned())
                .unwrap_or_default();
            let state_clone = state.clone();
            let leeway = state.config.webhook_expiry_leeway_secs;
            let applied = tokio::task::spawn_blocking(move || {
                let mut control = state_clone.open_control()?;
                control.apply_subscription_event(event, now_seconds(), leeway)
            })
            .await;
            match applied {
                Ok(Ok(outcome)) => {
                    let outcome_str = match outcome.status {
                        SubscriptionApplyStatus::Applied => "applied",
                        SubscriptionApplyStatus::DuplicateNotification => "duplicate",
                        SubscriptionApplyStatus::IgnoredOutOfOrder => "ignored_out_of_order",
                    };
                    if outcome.status == SubscriptionApplyStatus::Applied {
                        state
                            .notify_tenants_of_policy_change(outcome.affected_tenants.clone())
                            .await;
                    }
                    eprintln!(
                        "billing_webhook event={ntype} subtype={} uuid_prefix={uuid_prefix} outcome={outcome_str} status={} affected_tenants={}",
                        subtype.as_deref().unwrap_or("none"),
                        outcome.entitlement.status.as_str(),
                        outcome.affected_tenants.len()
                    );
                    Json(serde_json::json!({
                        "ok": true,
                        "outcome": outcome_str,
                        "entitlement_status": outcome.entitlement.status,
                        "affected_tenants": outcome.affected_tenants.len(),
                    }))
                    .into_response()
                }
                _ => {
                    let mut resp = cloud_coded_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "control_store_busy",
                        "temporary storage failure processing notification; retry",
                    );
                    resp.headers_mut()
                        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
                    resp
                }
            }
        }
    }
}

#[derive(Deserialize)]
pub(super) struct EntitlementRefreshRequest {
    signed_transaction_jws: String,
}

/// Allows an app holding a fresh Apple-signed StoreKit 2 JWS (e.g. immediately after
/// subscription renewal or billing recovery) to refresh server-side entitlement state without
/// waiting for an asynchronous App Store Server Notification delivery.
pub(super) async fn handle_entitlement_refresh(
    State(state): State<CloudState>,
    Json(req): Json<EntitlementRefreshRequest>,
) -> Response {
    if !lock_unpoisoned(&state.provision_limiter).allow() {
        return cloud_coded_err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many entitlement refresh requests; retry shortly",
        );
    }
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let Ok(tx) = verify_storekit2_jws_signed(
        &req.signed_transaction_jws,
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
    let event = transaction_to_subscription_event(&tx, now_secs);
    let state_clone = state.clone();
    let leeway = state.config.webhook_expiry_leeway_secs;
    let applied = tokio::task::spawn_blocking(move || {
        let mut control = state_clone.open_control()?;
        control.apply_subscription_event(event, now_seconds(), leeway)
    })
    .await;
    match applied {
        Ok(Ok(outcome)) => {
            if outcome.status == SubscriptionApplyStatus::Applied {
                state
                    .notify_tenants_of_policy_change(outcome.affected_tenants.clone())
                    .await;
            }
            Json(serde_json::json!({
                "ok": true,
                "outcome": match outcome.status {
                    SubscriptionApplyStatus::Applied => "applied",
                    SubscriptionApplyStatus::DuplicateNotification => "duplicate",
                    SubscriptionApplyStatus::IgnoredOutOfOrder => "ignored_out_of_order",
                },
                "entitlement": outcome.entitlement,
                "affected_tenants": outcome.affected_tenants.len(),
            }))
            .into_response()
        }
        _ => cloud_coded_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "control_store_busy",
            "could not refresh entitlement; retry shortly",
        ),
    }
}
