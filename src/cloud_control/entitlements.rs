use diesel::{
    OptionalExtension, RunQueryDsl, SqliteConnection,
    sql_types::{BigInt, Integer, Nullable, Text},
};
use homeberry_hub::{Result, now_seconds, with_busy_retry};

use super::ControlStore;
use super::models::{
    AccountEntitlement, DEFAULT_WEBHOOK_LEEWAY_SECONDS, EntitlementStatus, GRACE_PERIOD_SECONDS,
    SubscriptionApplyOutcome, SubscriptionApplyStatus, SubscriptionEvent, TenantPolicySnapshot,
    TenantWriteAccess,
};
use super::rows::{EntitlementRow, HubAccessRow, ScalarOptText, ScalarText, SubscriptionRow};

fn max_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entitlement(
    status_raw: &str,
    source: String,
    expires_at: Option<i64>,
    grace_until: Option<i64>,
    billing_grace_until: Option<i64>,
    revoked_at: Option<i64>,
    in_billing_retry: bool,
    auto_renew_enabled: bool,
    ownership_type: Option<String>,
    now: i64,
    webhook_leeway_secs: i64,
) -> AccountEntitlement {
    let leeway = webhook_leeway_secs.max(0);
    if status_raw == "revoked" || revoked_at.is_some() {
        return AccountEntitlement {
            status: EntitlementStatus::Revoked,
            source,
            expires_at,
            grace_until: None,
            billing_grace_until: None,
            revoked_at: revoked_at.or(Some(now)),
            in_billing_grace: false,
            in_billing_retry: false,
            auto_renew_enabled: false,
            ownership_type,
        };
    }

    let computed = match status_raw {
        "billing_grace" => {
            if let Some(bg) = billing_grace_until
                && now <= bg
            {
                EntitlementStatus::BillingGrace
            } else {
                let anchor = billing_grace_until.or(expires_at).unwrap_or(now);
                let grace = grace_until.unwrap_or(anchor + GRACE_PERIOD_SECONDS);
                if now <= grace {
                    EntitlementStatus::GraceReadonly
                } else {
                    EntitlementStatus::Expired
                }
            }
        }
        "active" => {
            if let Some(exp) = expires_at {
                if now <= exp.saturating_add(leeway) {
                    EntitlementStatus::Active
                } else if let Some(bg) = billing_grace_until
                    && now <= bg
                {
                    EntitlementStatus::BillingGrace
                } else {
                    let anchor = billing_grace_until.map(|b| b.max(exp)).unwrap_or(exp);
                    let grace = grace_until.unwrap_or(anchor + GRACE_PERIOD_SECONDS);
                    if now <= grace {
                        EntitlementStatus::GraceReadonly
                    } else {
                        EntitlementStatus::Expired
                    }
                }
            } else {
                EntitlementStatus::Active
            }
        }
        "grace_readonly" => {
            if let Some(grace) = grace_until {
                if now > grace {
                    EntitlementStatus::Expired
                } else {
                    EntitlementStatus::GraceReadonly
                }
            } else if let Some(exp) = expires_at {
                if now > exp + GRACE_PERIOD_SECONDS {
                    EntitlementStatus::Expired
                } else {
                    EntitlementStatus::GraceReadonly
                }
            } else {
                EntitlementStatus::GraceReadonly
            }
        }
        "expired" => EntitlementStatus::Expired,
        _ => EntitlementStatus::None,
    };

    let effective_grace_until = match computed {
        EntitlementStatus::GraceReadonly => grace_until.or_else(|| {
            billing_grace_until
                .or(expires_at)
                .map(|e| e + GRACE_PERIOD_SECONDS)
        }),
        EntitlementStatus::Active | EntitlementStatus::BillingGrace => grace_until.or_else(|| {
            billing_grace_until
                .or(expires_at)
                .map(|e| e + GRACE_PERIOD_SECONDS)
        }),
        _ => grace_until,
    };

    AccountEntitlement {
        in_billing_grace: computed == EntitlementStatus::BillingGrace,
        in_billing_retry: in_billing_retry
            && matches!(
                computed,
                EntitlementStatus::BillingGrace | EntitlementStatus::GraceReadonly
            ),
        status: computed,
        source,
        expires_at,
        grace_until: effective_grace_until,
        billing_grace_until: if computed == EntitlementStatus::BillingGrace {
            billing_grace_until
        } else {
            None
        },
        revoked_at: None,
        auto_renew_enabled,
        ownership_type,
    }
}

fn entitlement_to_write_access(ent: &AccountEntitlement, now: i64) -> TenantWriteAccess {
    match ent.status {
        EntitlementStatus::Active | EntitlementStatus::BillingGrace => TenantWriteAccess::Allowed {
            expires_at: ent.expires_at,
            billing_grace_until: ent.billing_grace_until,
            in_billing_grace: ent.in_billing_grace,
            in_billing_retry: ent.in_billing_retry,
        },
        EntitlementStatus::GraceReadonly => TenantWriteAccess::GraceReadonly {
            grace_until: ent.grace_until.unwrap_or(now + GRACE_PERIOD_SECONDS),
            in_billing_retry: ent.in_billing_retry,
        },
        EntitlementStatus::Revoked => TenantWriteAccess::Revoked {
            revoked_at: ent.revoked_at,
        },
        EntitlementStatus::Expired | EntitlementStatus::None => TenantWriteAccess::Expired,
    }
}

impl ControlStore {
    pub fn set_entitlement(
        &mut self,
        account_id: &str,
        status: EntitlementStatus,
        source: &str,
        tx_hash: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let now = now_seconds();
        let status_str = status.as_str();
        let grace_until = match status {
            EntitlementStatus::GraceReadonly => Some(now + GRACE_PERIOD_SECONDS),
            EntitlementStatus::Active | EntitlementStatus::BillingGrace => {
                expires_at.map(|e| e + GRACE_PERIOD_SECONDS)
            }
            _ => None,
        };
        let revoked_at = if status == EntitlementStatus::Revoked {
            Some(now)
        } else {
            None
        };
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::sql_query(
                        "INSERT INTO account_entitlements
                            (account_id, status, source, original_transaction_id_hash, expires_at, grace_until, updated_at, billing_grace_until, revoked_at, in_billing_retry, auto_renew_enabled)
                         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, 1)
                         ON CONFLICT(account_id) DO UPDATE SET
                            status = excluded.status,
                            source = excluded.source,
                            original_transaction_id_hash = COALESCE(excluded.original_transaction_id_hash, account_entitlements.original_transaction_id_hash),
                            expires_at = excluded.expires_at,
                            grace_until = excluded.grace_until,
                            revoked_at = excluded.revoked_at,
                            billing_grace_until = NULL,
                            in_billing_retry = 0,
                            updated_at = excluded.updated_at",
                    )
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(status_str)
                    .bind::<Text, _>(source)
                    .bind::<Nullable<Text>, _>(tx_hash)
                    .bind::<Nullable<BigInt>, _>(expires_at)
                    .bind::<Nullable<BigInt>, _>(grace_until)
                    .bind::<BigInt, _>(now)
                    .bind::<Nullable<BigInt>, _>(revoked_at)
                    .execute(tx)?;
                    Ok(())
                })
        })
    }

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

                    let prev_expires = existing.as_ref().and_then(|r| r.expires_at);
                    let prev_grace = existing.as_ref().and_then(|r| r.grace_until);
                    let prev_billing_grace = existing.as_ref().and_then(|r| r.billing_grace_until);
                    let prev_revoked = existing.as_ref().and_then(|r| r.revoked_at);
                    let prev_rev_reason = existing.as_ref().and_then(|r| r.revocation_reason);
                    let prev_auto_renew = existing
                        .as_ref()
                        .map(|r| r.auto_renew_enabled != 0)
                        .unwrap_or(true);
                    let prev_retry = existing
                        .as_ref()
                        .map(|r| r.in_billing_retry != 0)
                        .unwrap_or(false);
                    let prev_status = existing
                        .as_ref()
                        .map(|r| r.status.as_str())
                        .unwrap_or("active");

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

                    let next = if ntype == "REFUND_REVERSED" {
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
                        let has_billing_grace =
                            subtype == Some("GRACE_PERIOD") || bg.is_some_and(|g| g > now);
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
                            grace_until: prev_grace
                                .or_else(|| exp.map(|e| e + GRACE_PERIOD_SECONDS)),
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
                            grace_until: prev_grace
                                .or_else(|| exp.map(|e| e + GRACE_PERIOD_SECONDS)),
                            revoked_at: prev_revoked,
                            revocation_reason: prev_rev_reason,
                            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(prev_auto_renew),
                            in_billing_retry: event.in_billing_retry.unwrap_or(prev_retry),
                            outcome_label: "recorded_noop",
                        }
                    };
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
                    } = next;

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

    /// Associates an Apple account's entitlement with a verified StoreKit subscription record.
    pub fn bind_account_to_subscription(
        &mut self,
        account_id: &str,
        tx_hash: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<AccountEntitlement> {
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let sub: Option<SubscriptionRow> = diesel::sql_query(
                        "SELECT status, source, product_id, environment, ownership_type,
                                expires_at, billing_grace_until, grace_until, revoked_at,
                                revocation_reason, auto_renew_enabled, in_billing_retry,
                                last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms
                         FROM subscription_entitlements
                         WHERE tx_hash = ?",
                    )
                    .bind::<Text, _>(tx_hash)
                    .get_result(tx)
                    .optional()?;
                    let Some(s) = sub else {
                        return Err("subscription record not found".into());
                    };
                    diesel::sql_query(
                        "INSERT INTO account_entitlements
                            (account_id, status, source, original_transaction_id_hash, expires_at,
                             grace_until, updated_at, billing_grace_until, revoked_at,
                             in_billing_retry, auto_renew_enabled, last_event_signed_ms, ownership_type)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(account_id) DO UPDATE SET
                            status = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.status ELSE excluded.status END,
                            source = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.source ELSE excluded.source END,
                            original_transaction_id_hash = excluded.original_transaction_id_hash,
                            expires_at = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.expires_at ELSE excluded.expires_at END,
                            grace_until = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.grace_until ELSE excluded.grace_until END,
                            billing_grace_until = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.billing_grace_until ELSE excluded.billing_grace_until END,
                            revoked_at = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.revoked_at ELSE excluded.revoked_at END,
                            in_billing_retry = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.in_billing_retry ELSE excluded.in_billing_retry END,
                            auto_renew_enabled = excluded.auto_renew_enabled,
                            last_event_signed_ms = excluded.last_event_signed_ms,
                            ownership_type = COALESCE(excluded.ownership_type, account_entitlements.ownership_type),
                            updated_at = excluded.updated_at",
                    )
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(&s.status)
                    .bind::<Text, _>(&s.source)
                    .bind::<Nullable<Text>, _>(Some(tx_hash))
                    .bind::<Nullable<BigInt>, _>(s.expires_at)
                    .bind::<Nullable<BigInt>, _>(s.grace_until)
                    .bind::<BigInt, _>(now)
                    .bind::<Nullable<BigInt>, _>(s.billing_grace_until)
                    .bind::<Nullable<BigInt>, _>(s.revoked_at)
                    .bind::<Integer, _>(s.in_billing_retry)
                    .bind::<Integer, _>(s.auto_renew_enabled)
                    .bind::<BigInt, _>(s.last_event_signed_ms)
                    .bind::<Nullable<Text>, _>(s.ownership_type.as_deref())
                    .execute(tx)?;
                    evaluate_account_entitlement_tx(tx, account_id, now, webhook_leeway_secs)
                })
        })
    }

    pub fn evaluate_entitlement(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<AccountEntitlement> {
        self.evaluate_entitlement_with_leeway(account_id, now, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
    }

    pub fn evaluate_entitlement_with_leeway(
        &mut self,
        account_id: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<AccountEntitlement> {
        evaluate_account_entitlement_tx(&mut self.conn, account_id, now, webhook_leeway_secs)
    }

    pub fn tenant_has_owner(&mut self, tenant_id: &str) -> Result<bool> {
        let owner: Option<ScalarOptText> =
            diesel::sql_query("SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?")
                .bind::<Text, _>(tenant_id)
                .get_result(&mut self.conn)
                .optional()?;
        Ok(matches!(owner, Some(ScalarOptText { value: Some(_) })))
    }

    #[allow(dead_code)]
    pub fn tenant_write_access(&mut self, tenant_id: &str, now: i64) -> Result<TenantWriteAccess> {
        self.tenant_write_access_with_leeway(tenant_id, now, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
    }

    pub fn tenant_write_access_with_leeway(
        &mut self,
        tenant_id: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<TenantWriteAccess> {
        Ok(self
            .tenant_policy(tenant_id, now, webhook_leeway_secs)?
            .map(|p| p.access)
            .unwrap_or(TenantWriteAccess::Expired))
    }

    /// Evaluates the authoritative tenant access policy + storage quota for `tenant_id`.
    /// Covers linked owner accounts, unlinked StoreKit-provisioned tenants, and invite hubs,
    /// failing closed when no active entitlement exists.
    pub fn tenant_policy(
        &mut self,
        tenant_id: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<Option<TenantPolicySnapshot>> {
        tenant_policy_tx(&mut self.conn, tenant_id, now, webhook_leeway_secs)
    }
}

fn evaluate_subscription_tx(
    tx: &mut SqliteConnection,
    tx_hash: &str,
    now: i64,
    webhook_leeway_secs: i64,
) -> Result<AccountEntitlement> {
    let sub: Option<SubscriptionRow> = diesel::sql_query(
        "SELECT status, source, product_id, environment, ownership_type,
                expires_at, billing_grace_until, grace_until, revoked_at,
                revocation_reason, auto_renew_enabled, in_billing_retry,
                last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms
         FROM subscription_entitlements
         WHERE tx_hash = ?",
    )
    .bind::<Text, _>(tx_hash)
    .get_result(tx)
    .optional()?;
    let Some(s) = sub else {
        return Ok(AccountEntitlement {
            status: EntitlementStatus::None,
            source: "none".into(),
            expires_at: None,
            grace_until: None,
            billing_grace_until: None,
            revoked_at: None,
            in_billing_grace: false,
            in_billing_retry: false,
            auto_renew_enabled: false,
            ownership_type: None,
        });
    };
    Ok(compute_entitlement(
        &s.status,
        s.source,
        s.expires_at,
        s.grace_until,
        s.billing_grace_until,
        s.revoked_at,
        s.in_billing_retry != 0,
        s.auto_renew_enabled != 0,
        s.ownership_type,
        now,
        webhook_leeway_secs,
    ))
}

pub(super) fn evaluate_account_entitlement_tx(
    tx: &mut SqliteConnection,
    account_id: &str,
    now: i64,
    webhook_leeway_secs: i64,
) -> Result<AccountEntitlement> {
    let row: Option<EntitlementRow> = diesel::sql_query(
        "SELECT status, source, original_transaction_id_hash, expires_at, grace_until,
                billing_grace_until, revoked_at, in_billing_retry, auto_renew_enabled, ownership_type
         FROM account_entitlements
         WHERE account_id = ?",
    )
    .bind::<Text, _>(account_id)
    .get_result(tx)
    .optional()?;
    let Some(r) = row else {
        return Ok(AccountEntitlement {
            status: EntitlementStatus::None,
            source: "none".into(),
            expires_at: None,
            grace_until: None,
            billing_grace_until: None,
            revoked_at: None,
            in_billing_grace: false,
            in_billing_retry: false,
            auto_renew_enabled: false,
            ownership_type: None,
        });
    };
    if r.source != "admin_allowlist"
        && let Some(ref tx_hash) = r.original_transaction_id_hash
    {
        let sub_ent = evaluate_subscription_tx(tx, tx_hash, now, webhook_leeway_secs)?;
        if sub_ent.status != EntitlementStatus::None {
            return Ok(sub_ent);
        }
    }
    Ok(compute_entitlement(
        &r.status,
        r.source,
        r.expires_at,
        r.grace_until,
        r.billing_grace_until,
        r.revoked_at,
        r.in_billing_retry != 0,
        r.auto_renew_enabled != 0,
        r.ownership_type,
        now,
        webhook_leeway_secs,
    ))
}

pub(super) fn tenant_policy_tx(
    tx: &mut SqliteConnection,
    tenant_id: &str,
    now: i64,
    webhook_leeway_secs: i64,
) -> Result<Option<TenantPolicySnapshot>> {
    let hub: Option<HubAccessRow> = diesel::sql_query(
        "SELECT owner_account_id, storekit_tx_hash, entitlement_source, quota_bytes
         FROM hubs
         WHERE tenant_id = ?",
    )
    .bind::<Text, _>(tenant_id)
    .get_result(tx)
    .optional()?;
    let Some(hub) = hub else {
        return Ok(None);
    };

    let owner_ent = if let Some(ref owner_id) = hub.owner_account_id {
        Some(evaluate_account_entitlement_tx(
            tx,
            owner_id,
            now,
            webhook_leeway_secs,
        )?)
    } else {
        None
    };

    let sub_ent = if let Some(ref tx_hash) = hub.storekit_tx_hash {
        let ent = evaluate_subscription_tx(tx, tx_hash, now, webhook_leeway_secs)?;
        if ent.status != EntitlementStatus::None {
            Some(ent)
        } else {
            None
        }
    } else {
        None
    };

    let access = match (owner_ent, sub_ent) {
        // Owner has an active entitlement (admin, invite, or active subscription).
        (Some(ref o), _) if o.status.allows_full_access() => entitlement_to_write_access(o, now),
        // Hub's own StoreKit subscription is active (covers unlinked StoreKit hubs or renewed tx).
        (_, Some(ref s)) if s.status.allows_full_access() => entitlement_to_write_access(s, now),
        // Prefer the Hub's concrete StoreKit subscription state when present (e.g., Revoked/Grace/Expired).
        (_, Some(ref s)) => entitlement_to_write_access(s, now),
        // Otherwise use the owner account's entitlement state if it has one.
        (Some(ref o), None) if o.status != EntitlementStatus::None => {
            entitlement_to_write_access(o, now)
        }
        // Beta invite-provisioned Hub without a StoreKit transaction remains allowed.
        (_, None)
            if matches!(
                hub.entitlement_source.as_deref(),
                Some("invite" | "admin_allowlist")
            ) =>
        {
            TenantWriteAccess::Allowed {
                expires_at: None,
                billing_grace_until: None,
                in_billing_grace: false,
                in_billing_retry: false,
            }
        }
        // Fail closed when no valid entitlement exists!
        _ => TenantWriteAccess::Expired,
    };

    Ok(Some(TenantPolicySnapshot {
        access,
        quota_bytes: hub.quota_bytes,
    }))
}
