#![allow(clippy::unwrap_used, clippy::panic)]

use super::apple_jws::{
    verify_apple_notification_v2_with_root, verify_storekit2_jws_active_with_env,
    verify_storekit2_jws_signed,
};
use super::*;
use crate::cloud_control::{
    ControlStore, DEFAULT_HUB_QUOTA_BYTES, DEFAULT_WEBHOOK_LEEWAY_SECONDS, EntitlementStatus,
    MAX_MEMBERS_PER_HUB, MAX_PENDING_INVITES_PER_HUB,
};
use crate::cloud_oauth::{AppleOAuthConfig, JwkKey, JwkSet};
use axum::body::{Body, to_bytes};
use axum::http::{StatusCode, header};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL},
};
use diesel::{Connection, RunQueryDsl, SqliteConnection, connection::SimpleConnection};
use flate2::read::GzDecoder;
use futures_util::{SinkExt, StreamExt};
use homeberry_hub::{Store, digest, now_seconds};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tower_service::Service as _;

// Throwaway RSA-2048 PKCS#8 DER private key used strictly for unit-test RS256 ID token signing.
const TEST_RSA_PKCS8_B64: &str = "MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC73tnBDqwppsn7xTYkhL/on3jjb310+il9GNdihllxf5WfbCZwt9tEtVWeGT+cpgHUIqAE5OloV6ADhNHNIRLBoCu9feWTEwQvP6Tb7HAyHIKiIlyK0hU8agNzOLBz35Zm0DDKCrOKZodIGzMqftr1wMXBX17s6QY5FMxxakZRxHFb09mE5VY/Ob68MSmlSe03NCiN228HjS5R22oht7pJjpswjfpB+9HhiPKDvejCw4e/o/WO47lYLn5qHbv3sGWlhmlQcUfIfuL+KF3/1R5cxVpmgCTYM83ubbQ6mEXYib+uuIp4T6poeBIWoiXLo8wNlEhA+h91GUmOj2kxkSf9AgMBAAECggEAH74xYjyJq9b12U+yzHxOla4+RYVst/Ndx7iHCetj2PjC7ece3pw+FO+jqf0foabt96srCPCpnFrz2yxZq5RrQCKBSXjobY+AvT/+abdbJKhrDRyLsNv6wRSzhQgezlFIrxH9sGGbAOc+c9k+ra817WCXOUtVNWfRCJuCSKZ5f66L6f/wkqyo8AJyrkcwaqQeF7OzSuFNveGUXwO3wBJjGvVd4zMAUuI6ip2MENorPMYhSk0i/rk8VsevNf8+eLlmbDlm5OSTdEiQyeV+b2ShpnJvbIm4qNS63wXS3PutpFEzg+KHgTl9LS5Me+qfMhUI+9oOyrBHl8bDwgRY37DJqQKBgQD6d/xMM3kRzk2GsQ4HU/cAlkArxvb9Z/ouyD/zU5JsE88oTCiykzLHjeFXBD4syiNX06zlmjxlnmMbilajKpct7LkUA7uzYNaWaHOJplD0iWXVOU8hAvIu6d+NlAyVIHwj5PORciw2xu6TBB5FBGTKJUbbw0krRPZgAZ32JAI+NQKBgQDABPgDz4rCKDeBsF1HcFTJKDnP4N6vOBNZCim4J8StLf9332wAUtLJYNAi31OfHsrINOsHJpFIJ4ns9Vk8t4gafbhm9htndCWZ7HtgoB6VkaT7yzdtBbLRTRMKVCkzkMiksVN5QgoUw9QetszuR94tv8BKueEakFwqSEuZDDybqQKBgAumGO3SVwck+SYShfyBQzObyVA/6KzQcSpL1e2TLXQpV7EgGaR0hCAT0S8i22Fp5UroZVooWja/rwxQ2sar7GwOXm033zrwfgpwwS7dtVYqLbpE+BEo+eqEpgkHoa4t3JguxcU18ih6CA5+WooLMkTUhv8hjf2dL3g3mwkfk5shAoGAaefTqrZjP6bSxnKxX99yw+etyxupdlalRSy3ydwVO7bs+f5+IMeNfogpA7LM+iwPh9C3+B+rbXJxPgIsD7LiHEpO1GrUvoBu5LBrc+WcOL41krKIhVbpQ0sRP1cfylMGdt9evLhRuxYu/imwaZO11OG3ev9+Shpo2uE44NbA7tECgYAZ+YNJZKnNx7rF2f54YhyP1pYLD4PgH+6ydetKxvnPwiCnh4aNGcJ6jjnc+eZfEKcuuQMnEq4Aq9q/ZFEtddVCQbtRKltESpkadtQ4k6TM12JYSdd1LX5XKrbuLjS+si9T1bRsjZWTZE0p2tjVnPOO6KKU/WJIpQgQIpL6DjKaWg==";
const TEST_RSA_MODULUS_B64URL: &str = "u97ZwQ6sKabJ-8U2JIS_6J944299dPopfRjXYoZZcX-Vn2wmcLfbRLVVnhk_nKYB1CKgBOTpaFegA4TRzSESwaArvX3lkxMELz-k2-xwMhyCoiJcitIVPGoDcziwc9-WZtAwygqzimaHSBszKn7a9cDFwV9e7OkGORTMcWpGUcRxW9PZhOVWPzm-vDEppUntNzQojdtvB40uUdtqIbe6SY6bMI36QfvR4Yjyg73owsOHv6P1juO5WC5-ah2797BlpYZpUHFHyH7i_ihd_9UeXMVaZoAk2DPN7m20OphF2Im_rriKeE-qaHgSFqIly6PMDZRIQPofdRlJjo9pMZEn_Q";
const TEST_RSA_EXPONENT_B64URL: &str = "AQAB";

fn test_config(dir: &Path) -> CloudConfig {
    CloudConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "https://cloud.homeberry.app".to_owned(),
        data_dir: dir.to_path_buf(),
        tenant_secret: b"unit-test-cloud-secret-at-least-32-bytes".to_vec(),
        allowed_bundle_ids: vec!["net.prismworkspace.Prism".to_owned()],
        allowed_product_ids: vec![
            "net.prismworkspace.Prism.cloud_hub.monthly".to_owned(),
            "net.prismworkspace.Prism.cloud_hub.yearly".to_owned(),
        ],
        allowed_storekit_environments: vec!["Production".to_owned(), "Sandbox".to_owned()],
        webhook_expiry_leeway_secs: DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        invite_codes: vec!["beta-family-invite".to_owned()],
        admin_subs: vec!["owner-admin-sub".to_owned()],
        max_tenants: 32,
        default_quota_bytes: DEFAULT_HUB_QUOTA_BYTES,
        apple_oauth: AppleOAuthConfig {
            team_id: None,
            key_id: None,
            client_id: None,
            private_key_pem: None,
            redirect_uri: "https://cloud.homeberry.app/auth/apple/callback".into(),
            allowed_audiences: vec!["net.prismworkspace.Prism".into()],
        },
    }
}

fn make_test_pki() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut root_params = CertificateParams::new(Vec::new()).unwrap();
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::from_params(&root_params, &root_key);

    let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut inter_params = CertificateParams::new(Vec::new()).unwrap();
    inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
    let inter_issuer = Issuer::from_params(&inter_params, &inter_key);

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_params = CertificateParams::new(vec!["storekit.test".to_owned()]).unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();

    (
        root_cert.der().to_vec(),
        inter_cert.der().to_vec(),
        leaf_cert.der().to_vec(),
        leaf_key.serialize_der(),
    )
}

fn sign_test_jws(
    payload: &serde_json::Value,
    leaf_der: &[u8],
    inter_der: &[u8],
    leaf_key_pkcs8: &[u8],
) -> String {
    let header = serde_json::json!({
        "alg": "ES256",
        "x5c": [BASE64.encode(leaf_der), BASE64.encode(inter_der)]
    });
    let h_b64 = BASE64URL.encode(serde_json::to_vec(&header).unwrap());
    let p_b64 = BASE64URL.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{h_b64}.{p_b64}");

    let rng = ring::rand::SystemRandom::new();
    let kp = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        leaf_key_pkcs8,
        &rng,
    )
    .unwrap();
    let sig = kp.sign(&rng, signing_input.as_bytes()).unwrap();
    let s_b64 = BASE64URL.encode(sig.as_ref());
    format!("{signing_input}.{s_b64}")
}

#[allow(clippy::too_many_arguments)]
fn sign_assn_v2_notification(
    notification_type: &str,
    subtype: Option<&str>,
    notification_uuid: &str,
    signed_date_ms: i64,
    tx_payload: Option<&serde_json::Value>,
    renewal_payload: Option<&serde_json::Value>,
    leaf_der: &[u8],
    inter_der: &[u8],
    leaf_key_pkcs8: &[u8],
) -> String {
    let mut data = serde_json::json!({
        "bundleId": "net.prismworkspace.Prism",
        "environment": "Production"
    });
    if let Some(tx) = tx_payload {
        let tx_jws = sign_test_jws(tx, leaf_der, inter_der, leaf_key_pkcs8);
        data["signedTransactionInfo"] = serde_json::Value::String(tx_jws);
    }
    if let Some(ren) = renewal_payload {
        let ren_jws = sign_test_jws(ren, leaf_der, inter_der, leaf_key_pkcs8);
        data["signedRenewalInfo"] = serde_json::Value::String(ren_jws);
    }
    let mut outer = serde_json::json!({
        "notificationType": notification_type,
        "notificationUUID": notification_uuid,
        "signedDate": signed_date_ms,
        "data": data,
    });
    if let Some(sub) = subtype {
        outer["subtype"] = serde_json::Value::String(sub.to_owned());
    }
    sign_test_jws(&outer, leaf_der, inter_der, leaf_key_pkcs8)
}

fn test_apple_jwk_and_sign(sub: &str, nonce: Option<&str>) -> (JwkSet, String) {
    let der = BASE64.decode(TEST_RSA_PKCS8_B64).unwrap();
    let kp = ring::rsa::KeyPair::from_pkcs8(&der).unwrap();
    let jwks = JwkSet {
        keys: vec![JwkKey {
            kty: "RSA".to_owned(),
            kid: "test-apple-key-1".to_owned(),
            alg: Some("RS256".to_owned()),
            n: TEST_RSA_MODULUS_B64URL.to_owned(),
            e: TEST_RSA_EXPONENT_B64URL.to_owned(),
        }],
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header = serde_json::json!({ "alg": "RS256", "kid": "test-apple-key-1" });
    let mut claims = serde_json::json!({
        "iss": "https://appleid.apple.com",
        "aud": "net.prismworkspace.Prism",
        "sub": sub,
        "exp": now_secs + 600,
    });
    if let Some(n) = nonce {
        claims["nonce"] = serde_json::Value::String(digest(n.as_bytes()));
    }
    let signing_input = format!(
        "{}.{}",
        BASE64URL.encode(serde_json::to_vec(&header).unwrap()),
        BASE64URL.encode(serde_json::to_vec(&claims).unwrap())
    );
    let rng = ring::rand::SystemRandom::new();
    let mut sig = vec![0u8; kp.public().modulus_len()];
    kp.sign(
        &ring::signature::RSA_PKCS1_SHA256,
        &rng,
        signing_input.as_bytes(),
        &mut sig,
    )
    .unwrap();
    let jwt = format!("{signing_input}.{}", BASE64URL.encode(&sig));
    (jwks, jwt)
}

fn create_account_session(
    state: &CloudState,
    sub: &str,
    name: &str,
    status: Option<EntitlementStatus>,
    expires_at: Option<i64>,
) -> (String, String, String) {
    let mut control = state.open_control().unwrap();
    let account = control
        .upsert_oauth_account("apple", sub, Some(name), None)
        .unwrap();
    if let Some(st) = status {
        control
            .set_entitlement(&account.id, st, "apple_storekit2", None, expires_at)
            .unwrap();
    }
    let (tok, sess) = control.create_session(&account.id).unwrap();
    (
        account.id,
        format!("{CLOUD_SESSION_COOKIE}={tok}"),
        sess.csrf_token,
    )
}

async fn pair_device_via_dashboard(
    app: &mut axum::Router,
    tid: &str,
    cookie: &str,
    csrf: &str,
    device_name: &str,
    token: &str,
) -> String {
    let pair_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid}/pairing"))
                .header(header::COOKIE, cookie)
                .header("x-csrf-token", csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pair_resp.status(), StatusCode::OK);
    let pair_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(pair_resp.into_body(), 65536).await.unwrap()).unwrap();
    let code = pair_json["pairing_code"].as_str().unwrap();
    let secret = code.split('|').nth(2).unwrap();

    let paired_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/pair"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "invitation": secret,
                        "token": token,
                        "name": device_name
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(paired_resp.status(), StatusCode::OK);
    let paired_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(paired_resp.into_body(), 4096).await.unwrap()).unwrap();
    paired_json["vault"].as_str().unwrap().to_owned()
}

fn make_backup_envelope(fill: u8, payload_len: usize) -> Vec<u8> {
    let mut env = b"PRISM\x01\x02".to_vec();
    env.extend(std::iter::repeat_n(fill, payload_len));
    env
}

fn make_relay_envelope(seq: u64, fill: u8, payload_len: usize) -> Vec<u8> {
    let mut env = b"PRSMRL01".to_vec();
    env.extend_from_slice(&seq.to_be_bytes());
    env.extend(std::iter::repeat_n(fill, payload_len));
    env
}

#[derive(diesel::QueryableByName)]
struct PragmaUserVersionRow {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    user_version: i64,
}

#[tokio::test]
async fn shared_2gib_default_quota_enforcement_and_legacy_v2_migration() {
    assert_eq!(DEFAULT_HUB_QUOTA_BYTES, 2_147_483_648);

    // 1. Legacy v1 DB with 5 GiB (5368709120) row migrates cleanly to 2 GiB (2147483648)
    //    at CONTROL_SCHEMA_VERSION = 2, while preserving non-default custom quotas.
    let mig_dir = tempfile::tempdir().unwrap();
    let legacy_db = mig_dir.path().join("legacy-v1-control.sqlite");
    let legacy_tid = "a".repeat(64);
    let custom_tid = "b".repeat(64);
    {
        let mut conn = SqliteConnection::establish(legacy_db.to_str().unwrap()).unwrap();
        conn.batch_execute(
            "CREATE TABLE accounts (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, email_hint TEXT, created_at INTEGER NOT NULL);
             CREATE TABLE oauth_identities (provider TEXT NOT NULL, subject_hash TEXT NOT NULL, account_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (provider, subject_hash));
             CREATE TABLE account_entitlements (account_id TEXT PRIMARY KEY, status TEXT NOT NULL, source TEXT NOT NULL, original_transaction_id_hash TEXT, expires_at INTEGER, grace_until INTEGER, updated_at INTEGER NOT NULL, billing_grace_until INTEGER, revoked_at INTEGER, in_billing_retry INTEGER NOT NULL DEFAULT 0, auto_renew_enabled INTEGER NOT NULL DEFAULT 1, last_event_signed_ms INTEGER NOT NULL DEFAULT 0, ownership_type TEXT);
             CREATE TABLE subscription_entitlements (tx_hash TEXT PRIMARY KEY, status TEXT NOT NULL, source TEXT NOT NULL, product_id TEXT, environment TEXT, ownership_type TEXT, expires_at INTEGER, billing_grace_until INTEGER, grace_until INTEGER, revoked_at INTEGER, revocation_reason INTEGER, auto_renew_enabled INTEGER NOT NULL DEFAULT 1, in_billing_retry INTEGER NOT NULL DEFAULT 0, last_tx_signed_ms INTEGER NOT NULL DEFAULT 0, last_renewal_signed_ms INTEGER NOT NULL DEFAULT 0, last_event_signed_ms INTEGER NOT NULL DEFAULT 0, last_notification_type TEXT, updated_at INTEGER NOT NULL);
             CREATE TABLE apple_notifications (notification_uuid TEXT PRIMARY KEY, tx_hash TEXT, notification_type TEXT NOT NULL, subtype TEXT, signed_date_ms INTEGER NOT NULL, outcome TEXT NOT NULL, received_at INTEGER NOT NULL);
             CREATE TABLE hubs (tenant_id TEXT PRIMARY KEY, owner_account_id TEXT, name TEXT NOT NULL, quota_bytes INTEGER NOT NULL, created_at INTEGER NOT NULL, storekit_tx_hash TEXT, entitlement_source TEXT, owner_vault_id TEXT);
             CREATE TABLE hub_memberships (tenant_id TEXT NOT NULL, account_id TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (tenant_id, account_id));
             CREATE TABLE hub_device_links (tenant_id TEXT NOT NULL, vault_id TEXT NOT NULL, account_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (tenant_id, vault_id));
             CREATE TABLE member_invites (code_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, role TEXT NOT NULL, label TEXT NOT NULL, created_by TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
             CREATE TABLE cloud_sessions (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, csrf_token TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
             CREATE TABLE oauth_states (state TEXT PRIMARY KEY, provider TEXT NOT NULL, nonce TEXT NOT NULL, pkce_verifier TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
             INSERT INTO accounts VALUES ('acc-v1', 'Legacy Owner', NULL, 100);
             INSERT INTO account_entitlements (account_id, status, source, updated_at) VALUES ('acc-v1', 'active', 'invite', 100);
             INSERT INTO hubs VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'acc-v1', 'Legacy 5G Hub', 5368709120, 100, NULL, 'invite', NULL);
             INSERT INTO hubs VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'acc-v1', 'Custom 1G Hub', 1073741824, 101, NULL, 'invite', NULL);
             INSERT INTO hub_memberships VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'acc-v1', 'owner', 100);
             INSERT INTO hub_memberships VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'acc-v1', 'owner', 101);
             PRAGMA user_version = 1;"
        ).unwrap();
    }
    let mut migrated = ControlStore::open(&legacy_db).unwrap();
    let legacy_policy = migrated
        .tenant_policy(&legacy_tid, now_seconds(), DEFAULT_WEBHOOK_LEEWAY_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(legacy_policy.quota_bytes, 2_147_483_648);
    let custom_policy = migrated
        .tenant_policy(&custom_tid, now_seconds(), DEFAULT_WEBHOOK_LEEWAY_SECONDS)
        .unwrap()
        .unwrap();
    assert_eq!(custom_policy.quota_bytes, 1_073_741_824);
    drop(migrated);
    let mut verify_conn = SqliteConnection::establish(legacy_db.to_str().unwrap()).unwrap();
    let ver = diesel::sql_query("PRAGMA user_version")
        .get_result::<PragmaUserVersionRow>(&mut verify_conn)
        .unwrap();
    assert_eq!(ver.user_version, 2);

    // 2. Live multi-hub shared quota enforcement + /api/cloud/me parity
    let dir = tempfile::tempdir().unwrap();
    let (root_der, _, _, _) = make_test_pki();
    let state = CloudState::new_with_root(test_config(dir.path()), root_der).unwrap();
    let (_aid, cookie, csrf) = create_account_session(
        &state,
        "shared-quota-owner",
        "Quota Owner",
        Some(EntitlementStatus::Active),
        Some(now_seconds() + 3600),
    );
    let mut app = cloud_router(state.clone());

    let mode_resp = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/mode")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mode_resp.status(), StatusCode::OK);
    let mode_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(mode_resp.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(mode_json["default_quota_bytes"], 2_147_483_648i64);

    // Create Hub A & Hub B; both default to 2 GiB (2_147_483_648).
    let mut hub_tids = Vec::new();
    for name in ["Hub Alpha", "Hub Beta"] {
        let resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/hubs")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::json!({ "name": name }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 8192).await.unwrap()).unwrap();
        assert_eq!(json["hub"]["quota_bytes"], 2_147_483_648i64);
        hub_tids.push(json["hub"]["tenant_id"].as_str().unwrap().to_owned());
    }
    let tid_a = hub_tids[0].clone();
    let tid_b = hub_tids[1].clone();

    let tok_a = "1".repeat(64);
    let tok_b = "2".repeat(64);
    pair_device_via_dashboard(&mut app, &tid_a, &cookie, &csrf, "Phone A", &tok_a).await;
    pair_device_via_dashboard(&mut app, &tid_b, &cookie, &csrf, "Phone B", &tok_b).await;

    // /api/cloud/me reports 2 GiB shared_quota_bytes initially.
    let me_init = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_init.status(), StatusCode::OK);
    let me_init_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(me_init.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(me_init_json["shared_quota_bytes"], 2_147_483_648i64);
    assert_eq!(me_init_json["shared_bytes_used"], 0);

    // Apply a tight shared quota (3072 bytes) across the account.
    {
        let mut control = state.open_control().unwrap();
        assert!(control.set_hub_quota_bytes(&tid_a, 3072).unwrap());
        state.policy_cache.invalidate_tenant(&tid_a);
        state.policy_cache.invalidate_tenant(&tid_b);
    }

    // Upload 1007-byte backup + 916-byte relay envelope to Hub A (total Hub A = 1923 bytes).
    let snap_a = make_backup_envelope(0x11, 1000); // 7 + 1000 = 1007 bytes
    let r_sa = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid_a}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                .body(Body::from(snap_a.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sa.status(), StatusCode::OK);

    let cap_a = "a".repeat(64);
    let ch_a = digest(cap_a.as_bytes());
    let relay_a = make_relay_envelope(1, 0x22, 900); // 16 + 900 = 916 bytes
    let r_ra = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid_a}/v1/relay/{ch_a}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_a}"))
                .header("X-Prism-Relay-Capability", &cap_a)
                .header("X-Prism-Relay-Sequence", "1")
                .body(Body::from(relay_a.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ra.status(), StatusCode::OK);

    // Upload 607-byte backup to Hub B (combined total = 1007 + 916 + 607 = 2530 <= 3072).
    let snap_b = make_backup_envelope(0x33, 600); // 7 + 600 = 607 bytes
    let r_sb = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid_b}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_b}"))
                .body(Body::from(snap_b.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sb.status(), StatusCode::OK);

    let expected_used = (snap_a.len() + relay_a.len() + snap_b.len()) as i64;
    assert_eq!(expected_used, 2530);

    // Verify /api/cloud/me matches exact shared_quota_bytes and shared_bytes_used across snapshots + relay_mailboxes.
    let me_mid = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(me_mid.status(), StatusCode::OK);
    let me_mid_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(me_mid.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(me_mid_json["shared_quota_bytes"], 3072);
    assert_eq!(me_mid_json["shared_bytes_used"], expected_used);

    // Attempting a 607-byte backup on Hub B pushes combined usage to 3137 > 3072 -> 507 atomically.
    let snap_b_over = make_backup_envelope(0x44, 600);
    let r_sb_over = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid_b}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_b}"))
                .body(Body::from(snap_b_over))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sb_over.status(), StatusCode::INSUFFICIENT_STORAGE);
    let over_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(r_sb_over.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(over_json["code"], "storage_quota_exceeded");
    assert_eq!(over_json["limit_bytes"], 3072);

    // Attempting a 616-byte relay envelope on Hub B pushes combined usage to 3146 > 3072 -> 507 atomically.
    let cap_b = "b".repeat(64);
    let ch_b = digest(cap_b.as_bytes());
    let relay_b_over = make_relay_envelope(1, 0x55, 600);
    let r_rb_over = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid_b}/v1/relay/{ch_b}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok_b}"))
                .header("X-Prism-Relay-Capability", &cap_b)
                .header("X-Prism-Relay-Sequence", "1")
                .body(Body::from(relay_b_over))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rb_over.status(), StatusCode::INSUFFICIENT_STORAGE);
    let relay_over_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(r_rb_over.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(relay_over_json["code"], "storage_quota_exceeded");
    assert_eq!(relay_over_json["limit_bytes"], 3072);

    // Verify atomicity: shared_bytes_used and Hub B snapshot/relay storage are untouched after both 507 rejections.
    let me_after = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let me_after_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(me_after.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(me_after_json["shared_bytes_used"], expected_used);
    assert_eq!(
        Store::open(&state.tenant_dir(&tid_b))
            .unwrap()
            .storage_usage_bytes()
            .unwrap(),
        snap_b.len() as i64
    );
}

#[tokio::test]
async fn streaming_tar_gz_vault_export_contains_manifest_readme_and_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, _, _, _) = make_test_pki();
    let state = CloudState::new_with_root(test_config(dir.path()), root_der).unwrap();
    let (owner_id, cookie, csrf) = create_account_session(
        &state,
        "export-owner-sub",
        "Export Owner",
        Some(EntitlementStatus::Active),
        Some(now_seconds() + 3600),
    );
    let mut app = cloud_router(state.clone());

    let create_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Export Archive Hub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: serde_json::Value =
        serde_json::from_slice(&to_bytes(create_resp.into_body(), 8192).await.unwrap()).unwrap();
    let tid = created["hub"]["tenant_id"].as_str().unwrap().to_owned();

    let tok1 = "1".repeat(64);
    let tok2 = "2".repeat(64);
    let vid1 = pair_device_via_dashboard(&mut app, &tid, &cookie, &csrf, "Mac", &tok1).await;
    let vid2 = pair_device_via_dashboard(&mut app, &tid, &cookie, &csrf, "iPhone", &tok2).await;

    let env1 = make_backup_envelope(0x7A, 256);
    let env2 = make_backup_envelope(0x9B, 512);
    let id1 = digest(&env1);
    let id2 = digest(&env2);

    for (tok, env) in [(&tok1, &env1), (&tok2, &env2)] {
        let up = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/t/{tid}/v1/backups"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .body(Body::from(env.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::OK);
    }

    // Export succeeds during Active and streams valid gzip/tar bytes.
    let resp = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/api/cloud/hubs/{tid}/export"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/gzip"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let disp = resp
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(disp.contains(&format!("homeberry-vault-{}.tar.gz", &tid[..12])));

    // Consume streamed body chunks incrementally.
    let mut stream = resp.into_body().into_data_stream();
    let mut gz_bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        gz_bytes.extend_from_slice(&chunk.unwrap());
    }

    let mut archive = tar::Archive::new(GzDecoder::new(&gz_bytes[..]));
    let mut entries: HashMap<String, Vec<u8>> = HashMap::new();
    for entry in archive.entries().unwrap() {
        let mut e = entry.unwrap();
        let path = e.path().unwrap().to_string_lossy().into_owned();
        let mut buf = Vec::new();
        e.read_to_end(&mut buf).unwrap();
        entries.insert(path, buf);
    }

    let manifest_raw = entries.get("manifest.json").expect("manifest.json missing");
    let manifest: serde_json::Value = serde_json::from_slice(manifest_raw).unwrap();
    assert_eq!(manifest["format"], "homeberry-encrypted-vault-export-v1");
    assert_eq!(manifest["hub_name"], "Export Archive Hub");
    assert_eq!(manifest["tenant_id"], tid);
    assert_eq!(manifest["zero_knowledge"], true);
    assert_eq!(manifest["snapshot_count"], 2);
    assert_eq!(
        manifest["total_ciphertext_bytes"],
        (env1.len() + env2.len()) as i64
    );

    let readme =
        std::str::from_utf8(entries.get("README.txt").expect("README.txt missing")).unwrap();
    assert!(readme.contains("Export Archive Hub"));
    assert!(readme.contains("end-to-end encrypted"));

    let path1 = format!("snapshots/{vid1}/{id1}.prismbackup");
    let path2 = format!("snapshots/{vid2}/{id2}.prismbackup");
    assert_eq!(entries.get(&path1).unwrap(), &env1);
    assert_eq!(entries.get(&path2).unwrap(), &env2);

    // GraceReadonly still allows export; Expired & Revoked reject with 402.
    {
        let mut control = state.open_control().unwrap();
        control
            .set_entitlement(
                &owner_id,
                EntitlementStatus::GraceReadonly,
                "apple_storekit2",
                None,
                Some(now_seconds() - 600),
            )
            .unwrap();
        state.policy_cache.invalidate_tenant(&tid);
    }
    let grace_resp = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/api/cloud/hubs/{tid}/export"))
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(grace_resp.status(), StatusCode::OK);

    for (status, expected_code) in [
        (EntitlementStatus::Expired, "subscription_expired"),
        (EntitlementStatus::Revoked, "subscription_revoked"),
    ] {
        {
            let mut control = state.open_control().unwrap();
            control
                .set_entitlement(&owner_id, status, "apple_storekit2", None, None)
                .unwrap();
            state.policy_cache.invalidate_tenant(&tid);
        }
        let denied = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/api/cloud/hubs/{tid}/export"))
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(denied.status(), StatusCode::PAYMENT_REQUIRED);
        let denied_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(denied.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(denied_json["code"], expected_code);
    }
}

#[tokio::test]
async fn patch_routes_reject_expired_revoked_and_grace_readonly_with_402() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, _, _, _) = make_test_pki();
    let state = CloudState::new_with_root(test_config(dir.path()), root_der).unwrap();
    let (owner_id, owner_cookie, owner_csrf) = create_account_session(
        &state,
        "patch-owner-sub",
        "Owner",
        Some(EntitlementStatus::Active),
        Some(now_seconds() + 3600),
    );
    let (member_id, member_cookie, member_csrf) =
        create_account_session(&state, "patch-member-sub", "Member", None, None);

    let mut app = cloud_router(state.clone());

    let create_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Patch Test Hub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_resp.status(), StatusCode::CREATED);
    let created: serde_json::Value =
        serde_json::from_slice(&to_bytes(create_resp.into_body(), 8192).await.unwrap()).unwrap();
    let tid = created["hub"]["tenant_id"].as_str().unwrap().to_owned();

    let dev_vid = pair_device_via_dashboard(
        &mut app,
        &tid,
        &owner_cookie,
        &owner_csrf,
        "Owner iPhone",
        &"3".repeat(64),
    )
    .await;

    let inv_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid}/members/invite"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"member","label":"Spouse"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);
    let inv_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(inv_resp.into_body(), 8192).await.unwrap()).unwrap();
    let code = inv_json["invite"]["code"].as_str().unwrap();

    let acc_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/invites/accept")
                .header(header::COOKIE, &member_cookie)
                .header("x-csrf-token", &member_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acc_resp.status(), StatusCode::OK);

    // Baseline: Active account succeeds on all 3 PATCH routes.
    let ok_hub = app
        .call(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/api/cloud/hubs/{tid}"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Renamed Hub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_hub.status(), StatusCode::OK);

    let ok_dev = app
        .call(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/api/cloud/hubs/{tid}/devices/{dev_vid}"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Renamed Phone"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_dev.status(), StatusCode::OK);

    let ok_mem = app
        .call(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/api/cloud/hubs/{tid}/members/{member_id}"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"co_admin"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_mem.status(), StatusCode::OK);

    // Every non-allowed state (GraceReadonly, Expired, Revoked) must return 402 on all 3 PATCH routes.
    for (ent_status, expected_code, expected_access_state) in [
        (
            EntitlementStatus::GraceReadonly,
            "subscription_grace_readonly",
            "grace_readonly",
        ),
        (
            EntitlementStatus::Expired,
            "subscription_expired",
            "expired",
        ),
        (
            EntitlementStatus::Revoked,
            "subscription_revoked",
            "revoked",
        ),
    ] {
        {
            let mut control = state.open_control().unwrap();
            control
                .set_entitlement(&owner_id, ent_status, "apple_storekit2", None, None)
                .unwrap();
            state.policy_cache.invalidate_tenant(&tid);
        }

        for (uri, body_str) in [
            (
                format!("/api/cloud/hubs/{tid}"),
                r#"{"name":"Blocked Rename"}"#,
            ),
            (
                format!("/api/cloud/hubs/{tid}/devices/{dev_vid}"),
                r#"{"name":"Blocked Device Rename"}"#,
            ),
            (
                format!("/api/cloud/hubs/{tid}/members/{member_id}"),
                r#"{"role":"member"}"#,
            ),
        ] {
            let resp = app
                .call(
                    axum::http::Request::builder()
                        .method("PATCH")
                        .uri(&uri)
                        .header(header::COOKIE, &owner_cookie)
                        .header("x-csrf-token", &owner_csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body_str))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PAYMENT_REQUIRED,
                "expected 402 for {uri} in {expected_access_state}"
            );
            let json: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(json["code"], expected_code);
            assert_eq!(json["access_state"], expected_access_state);
        }
    }
}

#[tokio::test]
async fn rate_limits_return_429_and_ws_error_frame() {
    // 1. POST /api/cloud/redeem-invite: per-account cap (10/min) and global cap (60/min)
    {
        let dir = tempfile::tempdir().unwrap();
        let state = CloudState::new(test_config(dir.path())).unwrap();
        let (_id, cookie, csrf) =
            create_account_session(&state, "redeem-user-1", "Redeem User", None, None);
        let mut app = cloud_router(state.clone());

        for i in 0..10 {
            let r = app
                .call(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/api/cloud/redeem-invite")
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &csrf)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(
                r.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "attempt {i} should not hit per-account cap"
            );
        }
        let limited = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/redeem-invite")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
        let limited_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(limited.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(limited_json["code"], "rate_limited");

        // Fresh state to verify the global 60/min invite_limiter across distinct accounts.
        let dir2 = tempfile::tempdir().unwrap();
        let state2 = CloudState::new(test_config(dir2.path())).unwrap();
        let mut app2 = cloud_router(state2.clone());
        for acct_idx in 0..6 {
            let (_aid, c, cs) = create_account_session(
                &state2,
                &format!("global-redeem-{acct_idx}"),
                "User",
                None,
                None,
            );
            for _ in 0..10 {
                let r = app2
                    .call(
                        axum::http::Request::builder()
                            .method("POST")
                            .uri("/api/cloud/redeem-invite")
                            .header(header::COOKIE, &c)
                            .header("x-csrf-token", &cs)
                            .header(header::CONTENT_TYPE, "application/json")
                            .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }
        let (_aid7, c7, cs7) =
            create_account_session(&state2, "global-redeem-7", "User 7", None, None);
        let global_limited = app2
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/redeem-invite")
                    .header(header::COOKIE, &c7)
                    .header("x-csrf-token", &cs7)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(global_limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(global_limited.headers().contains_key(header::RETRY_AFTER));
    }

    // 2. GET /auth/apple/start (60/min auth_limiter)
    {
        let dir = tempfile::tempdir().unwrap();
        let state = CloudState::new(test_config(dir.path())).unwrap();
        let mut app = cloud_router(state);
        for _ in 0..60 {
            let r = app
                .call(
                    axum::http::Request::builder()
                        .method("GET")
                        .uri("/auth/apple/start")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        let limited = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/auth/apple/start")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(limited.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(json["code"], "rate_limited");
    }

    // 3. POST /v1/cloud/auth/apple-native (60/min auth_limiter checked BEFORE verify_id_token)
    //    and POST /v1/cloud/hubs/create (dedicated 60/min hub_create_limiter)
    {
        let dir = tempfile::tempdir().unwrap();
        let state = CloudState::new(test_config(dir.path())).unwrap();
        state
            .apple_oauth
            .jwks
            .set_test_jwks(JwkSet { keys: vec![] });
        let mut app = cloud_router(state);

        for _ in 0..60 {
            let r = app
                .call(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/v1/cloud/auth/apple-native")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"identity_token":"bad-jwt"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let auth_limited = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/cloud/auth/apple-native")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"identity_token":"bad-jwt"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(auth_limited.headers().contains_key(header::RETRY_AFTER));
        let auth_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(auth_limited.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(auth_json["code"], "rate_limited");

        // Dedicated hub_create_limiter is NOT exhausted by auth_limiter!
        for _ in 0..60 {
            let r = app
                .call(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/v1/cloud/hubs/create")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"identity_token":"bad-jwt"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let create_limited = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/cloud/hubs/create")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"identity_token":"bad-jwt"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(create_limited.headers().contains_key(header::RETRY_AFTER));
        let create_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(create_limited.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(create_json["code"], "rate_limited");
    }

    // 4. GET /t/{tid}/v1/backups/{id} (120/min RateLimitClass::Read) & WebSocket Publish (120/min RateLimitClass::Publish)
    {
        let dir = tempfile::tempdir().unwrap();
        let (root_der, _, _, _) = make_test_pki();
        let state = CloudState::new_with_root(test_config(dir.path()), root_der).unwrap();
        let (_aid, cookie, csrf) = create_account_session(
            &state,
            "gateway-rl-owner",
            "RL Owner",
            Some(EntitlementStatus::Active),
            Some(now_seconds() + 3600),
        );
        let mut app = cloud_router(state.clone());
        let create_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/hubs")
                    .header(header::COOKIE, &cookie)
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"name":"RL Hub"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_resp.status(), StatusCode::CREATED);
        let created: serde_json::Value =
            serde_json::from_slice(&to_bytes(create_resp.into_body(), 8192).await.unwrap())
                .unwrap();
        let tid = created["hub"]["tenant_id"].as_str().unwrap().to_owned();
        let dev_token = "4".repeat(64);
        pair_device_via_dashboard(&mut app, &tid, &cookie, &csrf, "RL Device", &dev_token).await;

        let backup = make_backup_envelope(0x88, 64);
        let backup_id = digest(&backup);
        let up = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/t/{tid}/v1/backups"))
                    .header(header::AUTHORIZATION, format!("Bearer {dev_token}"))
                    .body(Body::from(backup))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up.status(), StatusCode::OK);

        for _ in 0..120 {
            let r = app
                .call(
                    axum::http::Request::builder()
                        .method("GET")
                        .uri(format!("/t/{tid}/v1/backups/{backup_id}"))
                        .header(header::AUTHORIZATION, format!("Bearer {dev_token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let read_limited = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/t/{tid}/v1/backups/{backup_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {dev_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(read_limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(read_limited.headers().contains_key(header::RETRY_AFTER));
        let rl_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(read_limited.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(rl_json["code"], "rate_limited");

        // GET /v1/backups (list) stays exempt from Read rate limit.
        let list_ok = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri(format!("/t/{tid}/v1/backups"))
                    .header(header::AUTHORIZATION, format!("Bearer {dev_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_ok.status(), StatusCode::OK);

        // WebSocket Publish rate limit (120/min per vault): spawn real TCP listener on cloud_router.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, cloud_router(state)).await;
        });

        use tokio_tungstenite::tungstenite::{Message as WsMsg, client::IntoClientRequest};
        let mut req_pub = format!("ws://{addr}/t/{tid}/v1/stream")
            .into_client_request()
            .unwrap();
        req_pub.headers_mut().insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_str(&format!("Bearer {dev_token}")).unwrap(),
        );
        let (mut ws_pub, _) = tokio_tungstenite::connect_async(req_pub).await.unwrap();

        let cap = "c".repeat(64);
        let ch = digest(cap.as_bytes());
        for i in 0..120 {
            let frame = serde_json::json!({
                "type": "publish",
                "channel": ch,
                "capability": cap,
                "payload": format!("msg-{i}"),
            })
            .to_string();
            ws_pub.send(WsMsg::Text(frame.into())).await.unwrap();
        }
        // 121st Publish frame triggers the structured rate_limited WS error frame.
        let over_frame = serde_json::json!({
            "type": "publish",
            "channel": ch,
            "capability": cap,
            "payload": "msg-120-over-limit",
        })
        .to_string();
        ws_pub.send(WsMsg::Text(over_frame.into())).await.unwrap();

        let reply = tokio::time::timeout(Duration::from_secs(3), ws_pub.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let WsMsg::Text(txt) = reply else {
            panic!("expected text error frame from WebSocket");
        };
        let err_json: serde_json::Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(err_json["type"], "error");
        assert_eq!(err_json["code"], "rate_limited");
        assert_eq!(err_json["message"], "publish rate limit exceeded");

        server.abort();
    }
}

#[tokio::test]
async fn invite_rate_limiters_do_not_throttle_hub_or_account_routes() {
    let dir = tempfile::tempdir().unwrap();
    let state = CloudState::new(test_config(dir.path())).unwrap();
    let (_owner_a_id, owner_a_cookie, owner_a_csrf) = create_account_session(
        &state,
        "invite-scope-owner-a",
        "Scope Owner A",
        Some(EntitlementStatus::Active),
        Some(now_seconds() + 3600),
    );
    let (_owner_b_id, owner_b_cookie, owner_b_csrf) = create_account_session(
        &state,
        "invite-scope-owner-b",
        "Scope Owner B",
        Some(EntitlementStatus::Active),
        Some(now_seconds() + 3600),
    );
    let mut app = cloud_router(state.clone());

    // 1. Exhaust per-account `invite_account_limiter` (10/min) for Owner A.
    for _ in 0..10 {
        let r = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/redeem-invite")
                    .header(header::COOKIE, &owner_a_cookie)
                    .header("x-csrf-token", &owner_a_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let acct_limited = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/redeem-invite")
                .header(header::COOKIE, &owner_a_cookie)
                .header("x-csrf-token", &owner_a_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acct_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // 2. Also exhaust global `invite_limiter` (60/min; 11 tokens used above + 49 below = 60).
    for (acct_idx, attempts) in [(0, 10), (1, 10), (2, 10), (3, 10), (4, 9)] {
        let (_aid, c, cs) = create_account_session(
            &state,
            &format!("invite-scope-filler-{acct_idx}"),
            "Filler",
            None,
            None,
        );
        for _ in 0..attempts {
            let r = app
                .call(
                    axum::http::Request::builder()
                        .method("POST")
                        .uri("/api/cloud/redeem-invite")
                        .header(header::COOKIE, &c)
                        .header("x-csrf-token", &cs)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        }
    }
    let global_limited = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/redeem-invite")
                .header(header::COOKIE, &owner_b_cookie)
                .header("x-csrf-token", &owner_b_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"invite_code":"wrong-code"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(global_limited.status(), StatusCode::TOO_MANY_REQUESTS);

    // 3. While both `invite_account_limiter` and `invite_limiter` are exhausted,
    //    hub lifecycle and account deletion routes must NOT return 429.
    let create_a = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &owner_a_cookie)
                .header("x-csrf-token", &owner_a_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Unthrottled Hub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(create_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(create_a.status(), StatusCode::CREATED);
    let create_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(create_a.into_body(), 8192).await.unwrap()).unwrap();
    let tid = create_json["hub"]["tenant_id"].as_str().unwrap().to_owned();

    let patch_a = app
        .call(
            axum::http::Request::builder()
                .method("PATCH")
                .uri(format!("/api/cloud/hubs/{tid}"))
                .header(header::COOKIE, &owner_a_cookie)
                .header("x-csrf-token", &owner_a_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Renamed Unthrottled Hub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(patch_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(patch_a.status(), StatusCode::OK);

    let delete_hub_a = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri(format!("/api/cloud/hubs/{tid}"))
                .header(header::COOKIE, &owner_a_cookie)
                .header("x-csrf-token", &owner_a_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(delete_hub_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(delete_hub_a.status(), StatusCode::OK);

    let delete_me_a = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &owner_a_cookie)
                .header("x-csrf-token", &owner_a_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(delete_me_a.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(delete_me_a.status(), StatusCode::OK);

    let create_b = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &owner_b_cookie)
                .header("x-csrf-token", &owner_b_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Owner B Unthrottled Hub"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_ne!(create_b.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(create_b.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn member_and_pending_invite_caps_enforce_32_per_hub() {
    assert_eq!(MAX_MEMBERS_PER_HUB, 32);
    assert_eq!(MAX_PENDING_INVITES_PER_HUB, 32);

    let dir = tempfile::tempdir().unwrap();
    let state = CloudState::new(test_config(dir.path())).unwrap();
    let (_owner_id, owner_cookie, owner_csrf) = create_account_session(
        &state,
        "cap-owner-sub",
        "Cap Owner",
        Some(EntitlementStatus::Active),
        Some(now_seconds() + 3600),
    );
    let mut app = cloud_router(state.clone());

    let mut tids = Vec::new();
    for name in ["Invites Cap Hub", "Members Cap Hub"] {
        let resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/hubs")
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::json!({ "name": name }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let j: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 8192).await.unwrap()).unwrap();
        tids.push(j["hub"]["tenant_id"].as_str().unwrap().to_owned());
    }
    let tid_invites = &tids[0];
    let tid_members = &tids[1];

    // 1. Pending invites cap: 32 pending invites succeed; 33rd is rejected with 409.
    for i in 0..MAX_PENDING_INVITES_PER_HUB {
        let r = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/api/cloud/hubs/{tid_invites}/members/invite"))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "role": "member", "label": format!("Guest {i}") })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "invite {i} should succeed");
    }
    let over_invite = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid_invites}/members/invite"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"member","label":"Guest 33"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_invite.status(), StatusCode::CONFLICT);
    let over_inv_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(over_invite.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(over_inv_json["code"], "member_limit_reached");

    // 2. Member cap: Owner (1) + 31 joined members = 32.
    //    Also issue an extra spare invite BEFORE reaching 32 members so we can test
    //    accept_member_invite_with_leeway enforcing the 32-member cap at redemption time.
    let spare_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid_members}/members/invite"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"member","label":"Spare"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spare_resp.status(), StatusCode::OK);
    let spare_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(spare_resp.into_body(), 8192).await.unwrap()).unwrap();
    let spare_code = spare_json["invite"]["code"].as_str().unwrap().to_owned();

    for i in 1..MAX_MEMBERS_PER_HUB {
        let (_mid, m_cookie, m_csrf) = create_account_session(
            &state,
            &format!("member-cap-sub-{i}"),
            &format!("Member {i}"),
            None,
            None,
        );
        let inv_resp = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(format!("/api/cloud/hubs/{tid_members}/members/invite"))
                    .header(header::COOKIE, &owner_cookie)
                    .header("x-csrf-token", &owner_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({ "role": "member", "label": format!("M{i}") })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(inv_resp.status(), StatusCode::OK);
        let inv_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(inv_resp.into_body(), 8192).await.unwrap()).unwrap();
        let code = inv_json["invite"]["code"].as_str().unwrap();

        let acc = app
            .call(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/api/cloud/invites/accept")
                    .header(header::COOKIE, &m_cookie)
                    .header("x-csrf-token", &m_csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::json!({ "code": code }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(acc.status(), StatusCode::OK);
    }

    // Creating a new invite once 32 members exist is rejected with 409.
    let new_inv_at_cap = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid_members}/members/invite"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"member","label":"Member 33"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_inv_at_cap.status(), StatusCode::CONFLICT);
    let new_inv_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(new_inv_at_cap.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(new_inv_json["code"], "member_limit_reached");

    // Accepting the pre-issued spare invite as a 33rd account is ALSO rejected with 409.
    let (_m33_id, m33_cookie, m33_csrf) =
        create_account_session(&state, "member-cap-sub-33", "Member 33", None, None);
    let spare_accept = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/invites/accept")
                .header(header::COOKIE, &m33_cookie)
                .header("x-csrf-token", &m33_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": spare_code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spare_accept.status(), StatusCode::CONFLICT);
    let spare_acc_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(spare_accept.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(spare_acc_json["code"], "member_limit_reached");

    let list_resp = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/api/cloud/hubs/{tid_members}/members"))
                .header(header::COOKIE, &owner_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(list_resp.into_body(), 32768).await.unwrap()).unwrap();
    assert_eq!(list_json["members"].as_array().unwrap().len(), 32);
}

#[tokio::test]
async fn native_hubs_create_renewal_propagates_affected_tenants_and_invalidates_cache() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let state = CloudState::new_with_root(test_config(dir.path()), root_der).unwrap();
    let (jwks, id_token) = test_apple_jwk_and_sign("renew-create-sub", Some("nonce-1"));
    state.apple_oauth.jwks.set_test_jwks(jwks);

    let mut app = cloud_router(state.clone());
    let now = now_seconds();
    let now_ms = now * 1000;
    let orig_tx = "tx-hubs-create-renewal-99";

    // 1. Provision Hub 1 with initial StoreKit JWS linked to Apple account `renew-create-sub`.
    let initial_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 3600) * 1000,
            "signedDate": now_ms + 1_000
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let prov = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/provision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "apple_storekit2",
                        "signed_transaction_jws": initial_jws,
                        "device_name": "Hub1 Phone",
                        "apple_identity_token": id_token,
                        "apple_nonce": "nonce-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov.status(), StatusCode::CREATED);
    let prov_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(prov.into_body(), 16384).await.unwrap()).unwrap();
    let tid1 = prov_json["tenant_id"].as_str().unwrap().to_owned();
    let tok1 = prov_json["token"].as_str().unwrap().to_owned();

    // 2. Lapse subscription via ASSN V2 EXPIRED webhook -> Hub 1 enters GraceReadonly and caches 402.
    let expired_notif = sign_assn_v2_notification(
        "EXPIRED",
        Some("VOLUNTARY"),
        "uuid-hubs-create-expired",
        now_ms + 2_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now - 600) * 1000,
            "signedDate": now_ms + 2_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let wh_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": expired_notif }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);

    // Populate policy_cache with GraceReadonly (402).
    let blocked = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid1}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
                .body(Body::from(make_backup_envelope(0x12, 64)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::PAYMENT_REQUIRED);

    // 3. Call POST /v1/cloud/hubs/create with renewed StoreKit JWS for the same orig_tx.
    //    This must return 201 AND immediately invalidate Hub 1's cached 402 via affected_tenants!
    let (_jwks2, id_token_2) = test_apple_jwk_and_sign("renew-create-sub", Some("nonce-2"));
    let renewed_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.yearly",
            "environment": "Production",
            "expiresDate": (now + 365 * 86400) * 1000,
            "signedDate": now_ms + 5_000
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let create2 = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/hubs/create")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "identity_token": id_token_2,
                        "nonce": "nonce-2",
                        "hub_name": "Hub 2",
                        "device_name": "Mac",
                        "signed_transaction_jws": renewed_jws
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create2.status(), StatusCode::CREATED);

    // Immediately (0ms wait, no manual cache invalidation) Hub 1 accepts writes again!
    let restored = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid1}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
                .body(Body::from(make_backup_envelope(0x13, 64)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restored.status(), StatusCode::OK);
}

#[tokio::test]
async fn cloud_me_honors_configured_webhook_expiry_leeway_secs() {
    let now = now_seconds();

    // Case A: leeway = 300s, expires_at = now - 120s -> still Active!
    {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.webhook_expiry_leeway_secs = 300;
        let state = CloudState::new(cfg).unwrap();
        let (aid, cookie, _csrf) = create_account_session(
            &state,
            "leeway-user-a",
            "Leeway A",
            Some(EntitlementStatus::Active),
            Some(now - 120),
        );
        {
            let mut control = state.open_control().unwrap();
            let tid = derive_tenant_id(&state.config.tenant_secret, "test", "leeway-a");
            control
                .register_or_link_hub(&tid, "Leeway Hub A", Some(&aid), None)
                .unwrap();
        }
        let mut app = cloud_router(state);
        let resp = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/cloud/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16384).await.unwrap()).unwrap();
        assert_eq!(json["entitlement"]["status"], "active");
        assert_eq!(json["hubs"][0]["access_state"], "active");
    }

    // Case B: leeway = 0s, expires_at = now - 120s -> GraceReadonly!
    {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.webhook_expiry_leeway_secs = 0;
        let state = CloudState::new(cfg).unwrap();
        let (aid, cookie, _csrf) = create_account_session(
            &state,
            "leeway-user-b",
            "Leeway B",
            Some(EntitlementStatus::Active),
            Some(now - 120),
        );
        {
            let mut control = state.open_control().unwrap();
            let tid = derive_tenant_id(&state.config.tenant_secret, "test", "leeway-b");
            control
                .register_or_link_hub(&tid, "Leeway Hub B", Some(&aid), None)
                .unwrap();
        }
        let mut app = cloud_router(state);
        let resp = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/cloud/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16384).await.unwrap()).unwrap();
        assert_eq!(json["entitlement"]["status"], "grace_readonly");
        assert_eq!(json["hubs"][0]["access_state"], "grace_readonly");
    }

    // Case C: leeway = 300s, expires_at = now - 600s -> beyond leeway -> GraceReadonly!
    {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.webhook_expiry_leeway_secs = 300;
        let state = CloudState::new(cfg).unwrap();
        let (_aid, cookie, _csrf) = create_account_session(
            &state,
            "leeway-user-c",
            "Leeway C",
            Some(EntitlementStatus::Active),
            Some(now - 600),
        );
        let mut app = cloud_router(state);
        let resp = app
            .call(
                axum::http::Request::builder()
                    .method("GET")
                    .uri("/api/cloud/me")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let json: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16384).await.unwrap()).unwrap();
        assert_eq!(json["entitlement"]["status"], "grace_readonly");
    }
}

#[test]
fn apple_jws_fails_closed_when_environment_or_expires_date_missing() {
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let future_ms = ((now_secs + 3600) as i64) * 1000;
    let past_ms = ((now_secs - 60) as i64) * 1000;
    let bundles = vec!["net.prismworkspace.Prism".to_owned()];
    let products = vec!["net.prismworkspace.Prism.cloud_hub.monthly".to_owned()];
    let envs = vec!["Production".to_owned(), "Sandbox".to_owned()];

    // 1. Missing or blank `environment` fails closed on both signed and active StoreKit2 JWS checks
    //    (even when allowed_environments is empty!).
    for missing_env_payload in [
        serde_json::json!({
            "originalTransactionId": "tx-no-env",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "expiresDate": future_ms
        }),
        serde_json::json!({
            "originalTransactionId": "tx-blank-env",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "   ",
            "expiresDate": future_ms
        }),
    ] {
        let jws = sign_test_jws(&missing_env_payload, &leaf_der, &inter_der, &leaf_pkcs8);
        assert!(
            verify_storekit2_jws_signed(&jws, &root_der, &bundles, &products, &envs, now_secs)
                .is_err()
        );
        assert!(
            verify_storekit2_jws_signed(&jws, &root_der, &bundles, &products, &[], now_secs)
                .is_err()
        );
        assert!(
            verify_storekit2_jws_active_with_env(
                &jws, &root_der, &bundles, &products, &envs, now_secs
            )
            .is_err()
        );
    }

    // 2. Missing `expiresDate` with no `revocationDate` fails closed on both signed and active checks.
    let no_exp_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "tx-no-exp",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production"
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_storekit2_jws_signed(&no_exp_jws, &root_der, &bundles, &products, &envs, now_secs)
            .is_err()
    );
    assert!(
        verify_storekit2_jws_active_with_env(
            &no_exp_jws,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs
        )
        .is_err()
    );

    // 3. A REVOKE transaction that omits `expiresDate` is still accepted by `verify_storekit2_jws_signed`
    //    (so ASSN/refresh can record revocation), while `verify_storekit2_jws_active_with_env` rejects it.
    let revoke_no_exp_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "tx-revoke-no-exp",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "revocationDate": past_ms
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_storekit2_jws_signed(
            &revoke_no_exp_jws,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs
        )
        .is_ok()
    );
    assert!(
        verify_storekit2_jws_active_with_env(
            &revoke_no_exp_jws,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs
        )
        .is_err()
    );

    // 4. ASSN V2 fails closed if `data.environment`, `tx.environment`, or `renewal.environment` is None.
    let valid_tx = serde_json::json!({
        "originalTransactionId": "tx-assn-env",
        "bundleId": "net.prismworkspace.Prism",
        "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
        "environment": "Production",
        "expiresDate": future_ms
    });
    let tx_no_env = serde_json::json!({
        "originalTransactionId": "tx-assn-env",
        "bundleId": "net.prismworkspace.Prism",
        "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
        "expiresDate": future_ms
    });
    let ren_no_env = serde_json::json!({
        "originalTransactionId": "tx-assn-env",
        "autoRenewStatus": 1
    });

    // data.environment = None
    let outer_no_data_env = sign_test_jws(
        &serde_json::json!({
            "notificationType": "DID_RENEW",
            "notificationUUID": "uuid-no-data-env",
            "signedDate": (now_secs as i64) * 1000,
            "data": {
                "bundleId": "net.prismworkspace.Prism",
                "signedTransactionInfo": sign_test_jws(&valid_tx, &leaf_der, &inter_der, &leaf_pkcs8),
            }
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_apple_notification_v2_with_root(
            &outer_no_data_env,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs,
        )
        .is_err()
    );

    // tx.environment = None
    let notif_tx_no_env = sign_assn_v2_notification(
        "DID_RENEW",
        None,
        "uuid-tx-no-env",
        (now_secs as i64) * 1000,
        Some(&tx_no_env),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_apple_notification_v2_with_root(
            &notif_tx_no_env,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs,
        )
        .is_err()
    );

    // renewal.environment = None
    let notif_ren_no_env = sign_assn_v2_notification(
        "DID_RENEW",
        None,
        "uuid-ren-no-env",
        (now_secs as i64) * 1000,
        Some(&valid_tx),
        Some(&ren_no_env),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_apple_notification_v2_with_root(
            &notif_ren_no_env,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs,
        )
        .is_err()
    );

    // TEST notification without `data` remains accepted.
    let test_notif = sign_test_jws(
        &serde_json::json!({
            "notificationType": "TEST",
            "notificationUUID": "uuid-test-ok"
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_apple_notification_v2_with_root(
            &test_notif,
            &root_der,
            &bundles,
            &products,
            &envs,
            now_secs,
        )
        .is_ok()
    );
}

#[tokio::test]
async fn provision_leaves_zero_tenant_dir_or_db_when_jws_resolves_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let state = CloudState::new_with_root(test_config(dir.path()), root_der).unwrap();
    let (jwks, id_token) = test_apple_jwk_and_sign("revoked-prov-sub", Some("prov-nonce"));
    state.apple_oauth.jwks.set_test_jwks(jwks);
    let mut app = cloud_router(state.clone());

    let now = now_seconds();
    let now_ms = now * 1000;
    let orig_tx = "tx-revoked-before-provision";
    let expected_tid = derive_tenant_id(&state.config.tenant_secret, "apple", orig_tx);

    // 1. ASSN V2 REFUND webhook arrives BEFORE any tenant is provisioned.
    let refund_notif = sign_assn_v2_notification(
        "REFUND",
        None,
        "uuid-pre-prov-refund",
        now_ms + 20_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "revocationDate": now_ms + 15_000,
            "revocationReason": 0,
            "signedDate": now_ms + 20_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let wh_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": refund_notif }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);

    // 2. Client submits an older unrevoked StoreKit JWS for the same originalTransactionId.
    //    `apply_subscription_event` resolves to `Revoked` -> 402 with ZERO directory/DB created!
    let older_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 3600) * 1000,
            "signedDate": now_ms + 1_000
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let prov_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/provision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "apple_storekit2",
                        "signed_transaction_jws": older_jws,
                        "device_name": "Should Not Exist"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov_resp.status(), StatusCode::PAYMENT_REQUIRED);
    let prov_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(prov_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(prov_json["code"], "subscription_revoked");
    assert_eq!(prov_json["access_state"], "revoked");
    assert!(!state.tenant_dir(&expected_tid).exists());
    assert_eq!(state.count_existing_tenants(), 0);
    assert_eq!(std::fs::read_dir(&state.tenants_dir).unwrap().count(), 0);

    // 3. Existing Apple account whose entitlement is Revoked attempting invite provision
    //    with `apple_identity_token` also fails with 402 and creates zero tenant dir/DB.
    {
        let mut control = state.open_control().unwrap();
        let acct = control
            .upsert_oauth_account("apple", "revoked-prov-sub", Some("Revoked"), None)
            .unwrap();
        control
            .set_entitlement(
                &acct.id,
                EntitlementStatus::Revoked,
                "apple_storekit2",
                None,
                None,
            )
            .unwrap();
    }
    let seed = "d".repeat(64);
    let invite_tid = derive_tenant_id(
        &state.config.tenant_secret,
        "invite",
        &format!("beta-family-invite:{seed}"),
    );
    let prov_invite_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/provision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "invite",
                        "invite_code": "beta-family-invite",
                        "household_seed": seed,
                        "apple_identity_token": id_token,
                        "apple_nonce": "prov-nonce"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov_invite_resp.status(), StatusCode::PAYMENT_REQUIRED);
    let prov_inv_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(prov_invite_resp.into_body(), 4096).await.unwrap())
            .unwrap();
    assert_eq!(prov_inv_json["code"], "subscription_revoked");
    assert!(!state.tenant_dir(&invite_tid).exists());
    assert_eq!(state.count_existing_tenants(), 0);
    assert_eq!(std::fs::read_dir(&state.tenants_dir).unwrap().count(), 0);
}
