use diesel::{
    OptionalExtension, RunQueryDsl,
    sql_types::{BigInt, Integer, Nullable, Text},
};
use homeberry_hub::{Result, with_busy_retry};

use crate::cloud_control::ControlStore;
use crate::cloud_control::models::{
    GRACE_PERIOD_SECONDS, SubscriptionApplyOutcome, SubscriptionApplyStatus, SubscriptionEvent,
};
use crate::cloud_control::rows::{ScalarText, SubscriptionRow};

use super::{compute_entitlement, evaluate_subscription_tx};

fn max_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

struct NextSubscriptionState {
    status: &'static str,
    expires_at: Option<i64>,
    billing_grace_until: Option<i64>,
    grace_until: Option<i64>,
    revoked_at: Option<i64>,
    revocation_reason: Option<i32>,
    auto_renew_enabled: bool,
    in_billing_retry: bool,
    outcome_label: &'static str,
}

fn compute_next_subscription_state(
    event: &SubscriptionEvent,
    existing: Option<&SubscriptionRow>,
    now: i64,
) -> NextSubscriptionState {
    let ntype = event.notification_type.as_str();
    let subtype = event.subtype.as_deref();
    let prev_expires = existing.and_then(|r| r.expires_at);
    let prev_grace = existing.and_then(|r| r.grace_until);
    let prev_billing_grace = existing.and_then(|r| r.billing_grace_until);
    let prev_revoked = existing.and_then(|r| r.revoked_at);
    let prev_rev_reason = existing.and_then(|r| r.revocation_reason);
    let prev_auto_renew = existing.map(|r| r.auto_renew_enabled != 0).unwrap_or(true);
    let prev_retry = existing.map(|r| r.in_billing_retry != 0).unwrap_or(false);
    let prev_status = existing.map(|r| r.status.as_str()).unwrap_or("active");

    if ntype == "REFUND_REVERSED" {
        let exp = max_opt(event.expires_at, prev_expires);
        NextSubscriptionState {
            status: "active",
            expires_at: exp,
            billing_grace_until: None,
            grace_until: exp.map(|e| e + GRACE_PERIOD_SECONDS),
            revoked_at: None,
            revocation_reason: None,
            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
            in_billing_retry: false,
            outcome_label: "applied_refund_reversed",
        }
    } else if matches!(ntype, "REFUND" | "REVOKE") || event.revoked_at.is_some() {
        NextSubscriptionState {
            status: "revoked",
            expires_at: event.expires_at.or(prev_expires),
            billing_grace_until: None,
            grace_until: None,
            revoked_at: event.revoked_at.or(Some(now)),
            revocation_reason: event.revocation_reason.or(prev_rev_reason),
            auto_renew_enabled: false,
            in_billing_retry: false,
            outcome_label: "applied_revoked",
        }
    } else if matches!(
        ntype,
        "SUBSCRIBED"
            | "DID_RENEW"
            | "OFFER_REDEEMED"
            | "RENEWAL_EXTENDED"
            | "RENEWAL_EXTENSION"
            | "STOREKIT2_JWS"
    ) {
        let exp = max_opt(event.expires_at, prev_expires);
        NextSubscriptionState {
            status: "active",
            expires_at: exp,
            billing_grace_until: None,
            grace_until: exp.map(|e| e + GRACE_PERIOD_SECONDS),
            revoked_at: None,
            revocation_reason: None,
            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
            in_billing_retry: false,
            outcome_label: "applied_active",
        }
    } else if ntype == "DID_FAIL_TO_RENEW" {
        let exp = event.expires_at.or(prev_expires);
        let bg = event.billing_grace_until.or(prev_billing_grace);
        let has_billing_grace = subtype == Some("GRACE_PERIOD") || bg.is_some_and(|g| g > now);
        if has_billing_grace {
            let anchor = bg.or(exp).unwrap_or(now);
            NextSubscriptionState {
                status: "billing_grace",
                expires_at: exp,
                billing_grace_until: bg.or(Some(anchor)),
                grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
                revoked_at: None,
                revocation_reason: None,
                auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
                in_billing_retry: true,
                outcome_label: "applied_billing_grace",
            }
        } else {
            let anchor = exp.unwrap_or(now);
            NextSubscriptionState {
                status: "grace_readonly",
                expires_at: exp,
                billing_grace_until: None,
                grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
                revoked_at: None,
                revocation_reason: None,
                auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
                in_billing_retry: event.in_billing_retry.unwrap_or(true),
                outcome_label: "applied_billing_retry",
            }
        }
    } else if ntype == "GRACE_PERIOD_EXPIRED" {
        let exp = event.expires_at.or(prev_expires);
        let anchor = prev_billing_grace.or(exp).unwrap_or(now);
        NextSubscriptionState {
            status: "grace_readonly",
            expires_at: exp,
            billing_grace_until: None,
            grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
            revoked_at: None,
            revocation_reason: None,
            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(prev_auto_renew),
            in_billing_retry: event.in_billing_retry.unwrap_or(true),
            outcome_label: "applied_grace_period_expired",
        }
    } else if ntype == "EXPIRED" {
        let exp = event.expires_at.or(prev_expires);
        let anchor = exp.unwrap_or(now);
        NextSubscriptionState {
            status: "grace_readonly",
            expires_at: exp,
            billing_grace_until: None,
            grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
            revoked_at: None,
            revocation_reason: None,
            auto_renew_enabled: false,
            in_billing_retry: event
                .in_billing_retry
                .unwrap_or(subtype == Some("BILLING_RETRY")),
            outcome_label: "applied_expired",
        }
    } else if ntype == "DID_CHANGE_RENEWAL_STATUS" {
        let exp = max_opt(event.expires_at, prev_expires);
        let auto_renew = match subtype {
            Some("AUTO_RENEW_ENABLED") => true,
            Some("AUTO_RENEW_DISABLED") => false,
            _ => event.auto_renew_enabled.unwrap_or(prev_auto_renew),
        };
        let st = match prev_status {
            "revoked" => "revoked",
            "billing_grace" => "billing_grace",
            "grace_readonly" => "grace_readonly",
            "expired" => "expired",
            _ => "active",
        };
        NextSubscriptionState {
            status: st,
            expires_at: exp,
            billing_grace_until: prev_billing_grace,
            grace_until: prev_grace.or_else(|| exp.map(|e| e + GRACE_PERIOD_SECONDS)),
            revoked_at: prev_revoked,
            revocation_reason: prev_rev_reason,
            auto_renew_enabled: auto_renew,
            in_billing_retry: prev_retry,
            outcome_label: "applied_renewal_status",
        }
    } else {
        let exp = max_opt(event.expires_at, prev_expires);
        let st = match prev_status {
            "revoked" => "revoked",
            "billing_grace" => "billing_grace",
            "grace_readonly" => "grace_readonly",
            "expired" => "expired",
            _ => "active",
        };
        NextSubscriptionState {
            status: st,
            expires_at: exp,
            billing_grace_until: prev_billing_grace,
            grace_until: prev_grace.or_else(|| exp.map(|e| e + GRACE_PERIOD_SECONDS)),
            revoked_at: prev_revoked,
            revocation_reason: prev_rev_reason,
            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(prev_auto_renew),
            in_billing_retry: event.in_billing_retry.unwrap_or(prev_retry),
            outcome_label: "recorded_noop",
        }
    }
}

impl ControlStore {
    /// Atomically applies a verified StoreKit 2 JWS or App Store Server Notification V2 event,
    /// enforcing `notificationUUID` deduplication and monotonic signed-timestamp ordering so
    /// out-of-order webhooks never regress newer subscription state.
    pub fn apply_subscription_event(
        &mut self,
        event: SubscriptionEvent,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<SubscriptionApplyOutcome> {
        let incoming_ms = event
            .event_signed_ms
            .max(event.tx_signed_ms)
            .max(event.renewal_signed_ms);
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    if let Some(ref uuid) = event.notification_uuid {
                        let dup: Option<ScalarText> = diesel::sql_query(
                            "SELECT outcome AS value FROM apple_notifications WHERE notification_uuid = ?",
                        )
                        .bind::<Text, _>(uuid)
                        .get_result(tx)
                        .optional()?;
                        if dup.is_some() {
                            let current = evaluate_subscription_tx(
                                tx,
                                &event.tx_hash,
                                now,
                                webhook_leeway_secs,
                            )?;
                            return Ok(SubscriptionApplyOutcome {
                                status: SubscriptionApplyStatus::DuplicateNotification,
                                entitlement: current,
                                affected_tenants: Vec::new(),
                            });
                        }
                    }

                    let existing: Option<SubscriptionRow> = diesel::sql_query(
                        "SELECT status, source, product_id, environment, ownership_type,
                                expires_at, billing_grace_until, grace_until, revoked_at,
                                revocation_reason, auto_renew_enabled, in_billing_retry,
                                last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms
                         FROM subscription_entitlements
                         WHERE tx_hash = ?",
                    )
                    .bind::<Text, _>(&event.tx_hash)
                    .get_result(tx)
                    .optional()?;

                    let ntype = event.notification_type.as_str();
                    let subtype = event.subtype.as_deref();

                    if let Some(ref cur) = existing
                        && cur.last_event_signed_ms > 0
                        && incoming_ms > 0
                    {
                        let is_strictly_older = incoming_ms < cur.last_event_signed_ms;
                        let is_stale_tie = incoming_ms == cur.last_event_signed_ms
                            && ((cur.status == "revoked"
                                && !matches!(ntype, "REFUND_REVERSED" | "REFUND" | "REVOKE"))
                                || (matches!(ntype, "EXPIRED" | "DID_FAIL_TO_RENEW")
                                    && cur.status == "active"
                                    && cur.expires_at.is_some_and(|ce| {
                                        event.expires_at.is_some_and(|ee| ee < ce)
                                    })));
                        if is_strictly_older || is_stale_tie {
                            if let Some(ref uuid) = event.notification_uuid {
                                diesel::sql_query(
                                    "INSERT OR IGNORE INTO apple_notifications
                                        (notification_uuid, tx_hash, notification_type, subtype, signed_date_ms, outcome, received_at)
                                     VALUES (?, ?, ?, ?, ?, 'ignored_out_of_order', ?)",
                                )
                                .bind::<Text, _>(uuid)
                                .bind::<Nullable<Text>, _>(Some(event.tx_hash.as_str()))
                                .bind::<Text, _>(ntype)
                                .bind::<Nullable<Text>, _>(subtype)
                                .bind::<BigInt, _>(incoming_ms)
                                .bind::<BigInt, _>(now)
                                .execute(tx)?;
                            }
                            let current = compute_entitlement(
                                &cur.status,
                                cur.source.clone(),
                                cur.expires_at,
                                cur.grace_until,
                                cur.billing_grace_until,
                                cur.revoked_at,
                                cur.in_billing_retry != 0,
                                cur.auto_renew_enabled != 0,
                                cur.ownership_type.clone(),
                                now,
                                webhook_leeway_secs,
                            );
                            return Ok(SubscriptionApplyOutcome {
                                status: SubscriptionApplyStatus::IgnoredOutOfOrder,
                                entitlement: current,
                                affected_tenants: Vec::new(),
                            });
                        }
                    }

                    let next_product = event
                        .product_id
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|r| r.product_id.clone()));
                    let next_env = event
                        .environment
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|r| r.environment.clone()));
                    let next_ownership = event
                        .ownership_type
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|r| r.ownership_type.clone()));

                    let NextSubscriptionState {
                        status: next_status,
                        expires_at: next_expires,
                        billing_grace_until: next_billing_grace,
                        grace_until: next_grace,
                        revoked_at: next_revoked,
                        revocation_reason: next_rev_reason,
                        auto_renew_enabled: next_auto_renew,
                        in_billing_retry: next_in_retry,
                        outcome_label,
                    } = compute_next_subscription_state(&event, existing.as_ref(), now);

                    let next_tx_signed = existing
                        .as_ref()
                        .map(|r| r.last_tx_signed_ms)
                        .unwrap_or(0)
                        .max(event.tx_signed_ms);
                    let next_renewal_signed = existing
                        .as_ref()
                        .map(|r| r.last_renewal_signed_ms)
                        .unwrap_or(0)
                        .max(event.renewal_signed_ms);
                    let next_event_signed = existing
                        .as_ref()
                        .map(|r| r.last_event_signed_ms)
                        .unwrap_or(0)
                        .max(incoming_ms);

                    diesel::sql_query(
                        "INSERT INTO subscription_entitlements
                            (tx_hash, status, source, product_id, environment, ownership_type,
                             expires_at, billing_grace_until, grace_until, revoked_at,
                             revocation_reason, auto_renew_enabled, in_billing_retry,
                             last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms,
                             last_notification_type, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(tx_hash) DO UPDATE SET
                            status = excluded.status,
                            source = excluded.source,
                            product_id = COALESCE(excluded.product_id, subscription_entitlements.product_id),
                            environment = COALESCE(excluded.environment, subscription_entitlements.environment),
                            ownership_type = COALESCE(excluded.ownership_type, subscription_entitlements.ownership_type),
                            expires_at = excluded.expires_at,
                            billing_grace_until = excluded.billing_grace_until,
                            grace_until = excluded.grace_until,
                            revoked_at = excluded.revoked_at,
                            revocation_reason = excluded.revocation_reason,
                            auto_renew_enabled = excluded.auto_renew_enabled,
                            in_billing_retry = excluded.in_billing_retry,
                            last_tx_signed_ms = excluded.last_tx_signed_ms,
                            last_renewal_signed_ms = excluded.last_renewal_signed_ms,
                            last_event_signed_ms = excluded.last_event_signed_ms,
                            last_notification_type = excluded.last_notification_type,
                            updated_at = excluded.updated_at",
                    )
                    .bind::<Text, _>(&event.tx_hash)
                    .bind::<Text, _>(next_status)
                    .bind::<Text, _>(&event.source)
                    .bind::<Nullable<Text>, _>(next_product.as_deref())
                    .bind::<Nullable<Text>, _>(next_env.as_deref())
                    .bind::<Nullable<Text>, _>(next_ownership.as_deref())
                    .bind::<Nullable<BigInt>, _>(next_expires)
                    .bind::<Nullable<BigInt>, _>(next_billing_grace)
                    .bind::<Nullable<BigInt>, _>(next_grace)
                    .bind::<Nullable<BigInt>, _>(next_revoked)
                    .bind::<Nullable<Integer>, _>(next_rev_reason)
                    .bind::<Integer, _>(i32::from(next_auto_renew))
                    .bind::<Integer, _>(i32::from(next_in_retry))
                    .bind::<BigInt, _>(next_tx_signed)
                    .bind::<BigInt, _>(next_renewal_signed)
                    .bind::<BigInt, _>(next_event_signed)
                    .bind::<Nullable<Text>, _>(Some(ntype))
                    .bind::<BigInt, _>(now)
                    .execute(tx)?;

                    // Propagate subscription status changes to any linked accounts (excluding admin allowlist).
                    diesel::sql_query(
                        "UPDATE account_entitlements
                         SET status = ?,
                             expires_at = ?,
                             grace_until = ?,
                             billing_grace_until = ?,
                             revoked_at = ?,
                             in_billing_retry = ?,
                             auto_renew_enabled = ?,
                             last_event_signed_ms = ?,
                             ownership_type = COALESCE(?, ownership_type),
                             updated_at = ?
                         WHERE original_transaction_id_hash = ?
                           AND source != 'admin_allowlist'",
                    )
                    .bind::<Text, _>(next_status)
                    .bind::<Nullable<BigInt>, _>(next_expires)
                    .bind::<Nullable<BigInt>, _>(next_grace)
                    .bind::<Nullable<BigInt>, _>(next_billing_grace)
                    .bind::<Nullable<BigInt>, _>(next_revoked)
                    .bind::<Integer, _>(i32::from(next_in_retry))
                    .bind::<Integer, _>(i32::from(next_auto_renew))
                    .bind::<BigInt, _>(next_event_signed)
                    .bind::<Nullable<Text>, _>(next_ownership.as_deref())
                    .bind::<BigInt, _>(now)
                    .bind::<Text, _>(&event.tx_hash)
                    .execute(tx)?;

                    if let Some(ref uuid) = event.notification_uuid {
                        diesel::sql_query(
                            "INSERT OR IGNORE INTO apple_notifications
                                (notification_uuid, tx_hash, notification_type, subtype, signed_date_ms, outcome, received_at)
                             VALUES (?, ?, ?, ?, ?, ?, ?)",
                        )
                        .bind::<Text, _>(uuid)
                        .bind::<Nullable<Text>, _>(Some(event.tx_hash.as_str()))
                        .bind::<Text, _>(ntype)
                        .bind::<Nullable<Text>, _>(subtype)
                        .bind::<BigInt, _>(incoming_ms)
                        .bind::<Text, _>(outcome_label)
                        .bind::<BigInt, _>(now)
                        .execute(tx)?;
                    }

                    let affected: Vec<ScalarText> = diesel::sql_query(
                        "SELECT DISTINCT h.tenant_id AS value
                         FROM hubs h
                         LEFT JOIN account_entitlements ae ON ae.account_id = h.owner_account_id
                         WHERE h.storekit_tx_hash = ? OR ae.original_transaction_id_hash = ?",
                    )
                    .bind::<Text, _>(&event.tx_hash)
                    .bind::<Text, _>(&event.tx_hash)
                    .load(tx)?;

                    let entitlement = compute_entitlement(
                        next_status,
                        event.source.clone(),
                        next_expires,
                        next_grace,
                        next_billing_grace,
                        next_revoked,
                        next_in_retry,
                        next_auto_renew,
                        next_ownership,
                        now,
                        webhook_leeway_secs,
                    );

                    Ok(SubscriptionApplyOutcome {
                        status: SubscriptionApplyStatus::Applied,
                        entitlement,
                        affected_tenants: affected.into_iter().map(|r| r.value).collect(),
                    })
                })
        })
    }
}
