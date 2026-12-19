#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;
use homeberry_hub::now_seconds;

use tempfile::tempdir;

#[test]
fn enforces_three_hub_cap_roles_and_thirty_day_grace_period() {
    let dir = tempdir().unwrap();
    let mut store = ControlStore::open(&dir.path().join("control.sqlite")).unwrap();

    let owner = store
        .upsert_oauth_account(
            "apple",
            "apple-sub-owner",
            Some("Matt"),
            Some("m@example.com"),
        )
        .unwrap();
    let spouse = store
        .upsert_oauth_account("apple", "apple-sub-spouse", Some("Kelsie"), None)
        .unwrap();

    let now = now_seconds();
    store
        .set_entitlement(
            &owner.id,
            EntitlementStatus::Active,
            "apple_storekit2",
            None,
            Some(now + 3600),
        )
        .unwrap();

    // Can create up to 3 Hubs; 4th is rejected.
    for i in 1..=3 {
        let tid = digest(format!("tenant-{i}").as_bytes());
        store
            .register_or_link_hub(&tid, &format!("Hub {i}"), Some(&owner.id), None)
            .unwrap();
    }
    let tid4 = digest(b"tenant-4");
    assert!(
        store
            .register_or_link_hub(&tid4, "Hub 4", Some(&owner.id), None)
            .is_err()
    );

    let tid1 = digest(b"tenant-1");
    let invite = store
        .create_member_invite(&tid1, HubRole::CoAdmin, "Kelsie", &owner.id)
        .unwrap();
    let (joined_tid, joined_role) = store
        .accept_member_invite(&invite.code, &spouse.id)
        .unwrap();
    assert_eq!(joined_tid, tid1);
    assert_eq!(joined_role, HubRole::CoAdmin);
    // Invite is single-use.
    assert!(
        store
            .accept_member_invite(&invite.code, &spouse.id)
            .is_err()
    );

    // Linking an already-owned Hub by another member NEVER escalates them to Owner.
    let non_owner_link = store
        .register_or_link_hub(&tid1, "Hijack", Some(&spouse.id), None)
        .unwrap();
    assert_eq!(non_owner_link.role, HubRole::CoAdmin);
    assert_eq!(
        store.role_for_hub(&spouse.id, &tid1).unwrap(),
        Some(HubRole::CoAdmin)
    );

    // Grace period transitions cleanly after subscription expiry (and respects webhook leeway).
    assert!(
        store
            .tenant_write_access(&tid1, now + 100)
            .unwrap()
            .is_allowed()
    );
    // Within 5-minute webhook delay leeway past expires_at -> still Allowed (no false lockout).
    assert!(
        store
            .tenant_write_access(&tid1, now + 3600 + 120)
            .unwrap()
            .is_allowed()
    );
    // Past leeway -> 30-day GraceReadonly.
    assert!(matches!(
        store.tenant_write_access(&tid1, now + 7200).unwrap(),
        TenantWriteAccess::GraceReadonly { .. }
    ));
    // Past 30-day grace -> Expired.
    assert_eq!(
        store
            .tenant_write_access(&tid1, now + 3600 + GRACE_PERIOD_SECONDS + 10)
            .unwrap(),
        TenantWriteAccess::Expired
    );
}

#[test]
fn out_of_order_subscription_events_never_regress_newer_state() {
    let dir = tempdir().unwrap();
    let mut store = ControlStore::open(&dir.path().join("control.sqlite")).unwrap();
    let now = now_seconds();
    let tx_hash = digest(b"orig-tx-ooo");

    // 1. Newer renewal arrives first (signed at t = 2000, expires in +30d).
    let renew = store
        .apply_subscription_event(
            SubscriptionEvent {
                tx_hash: tx_hash.clone(),
                notification_uuid: Some("uuid-renew-2".into()),
                notification_type: "DID_RENEW".into(),
                subtype: None,
                source: "apple_storekit2".into(),
                product_id: Some("net.prismworkspace.Prism.cloud_hub.monthly".into()),
                environment: Some("Production".into()),
                ownership_type: Some("PURCHASED".into()),
                expires_at: Some(now + 30 * 86400),
                billing_grace_until: None,
                revoked_at: None,
                revocation_reason: None,
                auto_renew_enabled: Some(true),
                in_billing_retry: Some(false),
                tx_signed_ms: 2_000_000,
                renewal_signed_ms: 2_000_000,
                event_signed_ms: 2_000_000,
            },
            now,
            DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        )
        .unwrap();
    assert_eq!(renew.status, SubscriptionApplyStatus::Applied);
    assert_eq!(renew.entitlement.status, EntitlementStatus::Active);

    // 2. Duplicate notificationUUID is idempotently deduplicated.
    let dup = store
        .apply_subscription_event(
            SubscriptionEvent {
                tx_hash: tx_hash.clone(),
                notification_uuid: Some("uuid-renew-2".into()),
                notification_type: "DID_RENEW".into(),
                subtype: None,
                source: "apple_storekit2".into(),
                product_id: None,
                environment: None,
                ownership_type: None,
                expires_at: Some(now + 30 * 86400),
                billing_grace_until: None,
                revoked_at: None,
                revocation_reason: None,
                auto_renew_enabled: Some(true),
                in_billing_retry: Some(false),
                tx_signed_ms: 2_000_000,
                renewal_signed_ms: 2_000_000,
                event_signed_ms: 2_000_000,
            },
            now,
            DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        )
        .unwrap();
    assert_eq!(dup.status, SubscriptionApplyStatus::DuplicateNotification);

    // 3. Delayed older EXPIRED webhook (signed at t = 1000) MUST be ignored!
    let stale_expired = store
        .apply_subscription_event(
            SubscriptionEvent {
                tx_hash: tx_hash.clone(),
                notification_uuid: Some("uuid-expired-1".into()),
                notification_type: "EXPIRED".into(),
                subtype: Some("VOLUNTARY".into()),
                source: "apple_storekit2".into(),
                product_id: None,
                environment: None,
                ownership_type: None,
                expires_at: Some(now - 600),
                billing_grace_until: None,
                revoked_at: None,
                revocation_reason: None,
                auto_renew_enabled: Some(false),
                in_billing_retry: Some(false),
                tx_signed_ms: 1_000_000,
                renewal_signed_ms: 1_000_000,
                event_signed_ms: 1_000_000,
            },
            now,
            DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        )
        .unwrap();
    assert_eq!(
        stale_expired.status,
        SubscriptionApplyStatus::IgnoredOutOfOrder
    );
    assert_eq!(stale_expired.entitlement.status, EntitlementStatus::Active);

    // 4. Newer REFUND event (signed at t = 3000) immediately revokes access!
    let refunded = store
        .apply_subscription_event(
            SubscriptionEvent {
                tx_hash: tx_hash.clone(),
                notification_uuid: Some("uuid-refund-3".into()),
                notification_type: "REFUND".into(),
                subtype: None,
                source: "apple_storekit2".into(),
                product_id: None,
                environment: None,
                ownership_type: None,
                expires_at: Some(now + 30 * 86400),
                billing_grace_until: None,
                revoked_at: Some(now),
                revocation_reason: Some(0),
                auto_renew_enabled: Some(false),
                in_billing_retry: Some(false),
                tx_signed_ms: 3_000_000,
                renewal_signed_ms: 3_000_000,
                event_signed_ms: 3_000_000,
            },
            now,
            DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        )
        .unwrap();
    assert_eq!(refunded.status, SubscriptionApplyStatus::Applied);
    assert_eq!(refunded.entitlement.status, EntitlementStatus::Revoked);

    // 5. Delayed older DID_RENEW (signed at t = 2500) cannot un-revoke!
    let stale_renew = store
        .apply_subscription_event(
            SubscriptionEvent {
                tx_hash,
                notification_uuid: Some("uuid-renew-2b".into()),
                notification_type: "DID_RENEW".into(),
                subtype: None,
                source: "apple_storekit2".into(),
                product_id: None,
                environment: None,
                ownership_type: None,
                expires_at: Some(now + 60 * 86400),
                billing_grace_until: None,
                revoked_at: None,
                revocation_reason: None,
                auto_renew_enabled: Some(true),
                in_billing_retry: Some(false),
                tx_signed_ms: 2_500_000,
                renewal_signed_ms: 2_500_000,
                event_signed_ms: 2_500_000,
            },
            now,
            DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        )
        .unwrap();
    assert_eq!(
        stale_renew.status,
        SubscriptionApplyStatus::IgnoredOutOfOrder
    );
    assert_eq!(stale_renew.entitlement.status, EntitlementStatus::Revoked);
}

#[test]
fn upgrades_legacy_unversioned_control_db_in_place_without_data_loss() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("legacy-control.sqlite");
    {
        let mut conn = SqliteConnection::establish(db_path.to_str().unwrap()).unwrap();
        conn.batch_execute(
            "CREATE TABLE accounts (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, email_hint TEXT, created_at INTEGER NOT NULL);
             CREATE TABLE oauth_identities (provider TEXT NOT NULL, subject_hash TEXT NOT NULL, account_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (provider, subject_hash));
             CREATE TABLE account_entitlements (account_id TEXT PRIMARY KEY, status TEXT NOT NULL, source TEXT NOT NULL, original_transaction_id_hash TEXT, expires_at INTEGER, grace_until INTEGER, updated_at INTEGER NOT NULL);
             CREATE TABLE hubs (tenant_id TEXT PRIMARY KEY, owner_account_id TEXT, name TEXT NOT NULL, quota_bytes INTEGER NOT NULL, created_at INTEGER NOT NULL, storekit_tx_hash TEXT);
             CREATE TABLE hub_memberships (tenant_id TEXT NOT NULL, account_id TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (tenant_id, account_id));
             CREATE TABLE member_invites (code_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, role TEXT NOT NULL, label TEXT NOT NULL, created_by TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
             CREATE TABLE cloud_sessions (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, csrf_token TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
             CREATE TABLE oauth_states (state TEXT PRIMARY KEY, provider TEXT NOT NULL, nonce TEXT NOT NULL, pkce_verifier TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
             INSERT INTO accounts VALUES ('acc-1', 'Legacy User', NULL, 100);
             INSERT INTO account_entitlements VALUES ('acc-1', 'active', 'invite', NULL, NULL, NULL, 100);
             INSERT INTO hubs VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'acc-1', 'Legacy Hub', 5368709120, 100, NULL);
             INSERT INTO hub_memberships VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'acc-1', 'owner', 100);",
        )
        .unwrap();
    }
    let mut store = ControlStore::open(&db_path).unwrap();
    let policy = store
        .tenant_policy(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            now_seconds(),
            DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        )
        .unwrap()
        .unwrap();
    assert!(policy.access.is_allowed());
    assert_eq!(policy.quota_bytes, DEFAULT_HUB_QUOTA_BYTES);
    assert_eq!(store.list_hubs_for_account("acc-1").unwrap().len(), 1);
}

#[test]
fn delete_account_removes_owned_hubs_and_other_memberships_atomically() {
    let dir = tempdir().unwrap();
    let mut store = ControlStore::open(&dir.path().join("control.sqlite")).unwrap();
    let alice = store
        .upsert_oauth_account("apple", "apple-sub-alice", Some("Alice"), None)
        .unwrap();
    let bob = store
        .upsert_oauth_account("apple", "apple-sub-bob", Some("Bob"), None)
        .unwrap();

    store
        .set_entitlement(&alice.id, EntitlementStatus::Active, "invite", None, None)
        .unwrap();
    store
        .set_entitlement(&bob.id, EntitlementStatus::Active, "invite", None, None)
        .unwrap();

    let alice_hub = "1".repeat(64);
    let bob_hub = "2".repeat(64);
    let custom_quota = 256 * 1024 * 1024;
    let created_alice = store
        .register_hub_with_metadata_and_quota(
            &alice_hub,
            "Alice Hub",
            Some(&alice.id),
            None,
            Some("invite"),
            Some("vault-alice-1"),
            custom_quota,
        )
        .unwrap();
    assert_eq!(created_alice.quota_bytes, custom_quota);

    store
        .register_hub_with_metadata(
            &bob_hub,
            "Bob Hub",
            Some(&bob.id),
            None,
            Some("invite"),
            Some("vault-bob-1"),
        )
        .unwrap();

    // Bob is a member of Alice's hub; Alice is a co-admin of Bob's hub with a linked device.
    let inv_bob = store
        .create_member_invite(&alice_hub, HubRole::Member, "Bob", &alice.id)
        .unwrap();
    store.accept_member_invite(&inv_bob.code, &bob.id).unwrap();

    let inv_alice = store
        .create_member_invite(&bob_hub, HubRole::CoAdmin, "Alice", &bob.id)
        .unwrap();
    store
        .accept_member_invite(&inv_alice.code, &alice.id)
        .unwrap();
    store
        .link_device_to_account(&bob_hub, "vault-alice-on-bob", &alice.id)
        .unwrap();
    let pending_by_alice = store
        .create_member_invite(&bob_hub, HubRole::Member, "Guest", &alice.id)
        .unwrap();

    let (alice_tok, _) = store.create_session(&alice.id).unwrap();
    assert_eq!(
        store
            .find_account_id_by_oauth("apple", "apple-sub-alice")
            .unwrap()
            .as_deref(),
        Some(alice.id.as_str())
    );

    let deleted = store.delete_account(&alice.id).unwrap();
    assert!(deleted.deleted_account);
    assert_eq!(deleted.deleted_tenant_ids, vec![alice_hub.clone()]);
    assert_eq!(deleted.removed_memberships, 1);
    assert_eq!(
        deleted.revoked_member_devices,
        vec![(bob_hub.clone(), "vault-alice-on-bob".to_owned())]
    );

    // Alice, her OAuth mapping, session, and owned hub are all gone.
    assert!(store.get_account(&alice.id).unwrap().is_none());
    assert!(
        store
            .find_account_id_by_oauth("apple", "apple-sub-alice")
            .unwrap()
            .is_none()
    );
    assert!(store.validate_session(&alice_tok).unwrap().is_none());
    assert!(store.list_hubs_for_account(&alice.id).unwrap().is_empty());

    // Bob and Bob's hub remain intact, without Alice or her unredeemed invite.
    assert!(store.get_account(&bob.id).unwrap().is_some());
    let bob_hubs = store.list_hubs_for_account(&bob.id).unwrap();
    assert_eq!(bob_hubs.len(), 1);
    assert_eq!(bob_hubs[0].tenant_id, bob_hub);
    assert_eq!(store.list_members(&bob_hub).unwrap().len(), 1);
    assert!(
        store
            .accept_member_invite(&pending_by_alice.code, &bob.id)
            .is_err()
    );

    // Second deletion is cleanly idempotent.
    let again = store.delete_account(&alice.id).unwrap();
    assert_eq!(again, DeletedAccountRecord::default());
}
