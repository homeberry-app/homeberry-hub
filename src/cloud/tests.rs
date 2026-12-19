#![allow(clippy::unwrap_used, clippy::panic)]

use super::apple_jws::verify_storekit2_jws_with_root;
use super::config::{
    APPLE_ROOT_CA_G3_DER, MAX_HUB_QUOTA_BYTES, MIN_HUB_QUOTA_BYTES, parse_default_quota_bytes,
};
use super::*;
use crate::cloud_control::{
    DEFAULT_HUB_QUOTA_BYTES, DEFAULT_WEBHOOK_LEEWAY_SECONDS, EntitlementStatus, HubRole,
    SubscriptionEvent,
};
use crate::cloud_oauth::AppleOAuthConfig;
use axum::body::{Body, to_bytes};
use axum::http::{StatusCode, header};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL},
};
use homeberry_hub::{HubConfig, PairRequest, Store, digest, now_seconds};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tower_service::Service as _;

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

fn test_config(dir: &Path) -> CloudConfig {
    CloudConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: "https://cloud.homeberry.app".to_owned(),
        data_dir: dir.to_path_buf(),
        tenant_secret: b"unit-test-cloud-secret-at-least-32-bytes".to_vec(),
        allowed_bundle_ids: vec!["net.prismworkspace.Prism".to_owned()],
        allowed_product_ids: vec!["net.prismworkspace.Prism.cloud_hub.monthly".to_owned()],
        allowed_storekit_environments: vec!["Production".to_owned(), "Sandbox".to_owned()],
        webhook_expiry_leeway_secs: DEFAULT_WEBHOOK_LEEWAY_SECONDS,
        invite_codes: vec!["beta-family-invite".to_owned()],
        admin_subs: vec!["owner-sub-1".to_owned()],
        max_tenants: 16,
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

#[test]
fn apple_root_ca_g3_fingerprint_matches_official_apple_pki() {
    let fp = homeberry_hub::digest(APPLE_ROOT_CA_G3_DER);
    assert_eq!(
        fp,
        "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
    );
}

#[test]
fn verifies_storekit2_jws_chain_and_rejects_tampered_or_expired() {
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let future_ms = ((now_secs + 3600) as i64) * 1000;
    let past_ms = ((now_secs - 3600) as i64) * 1000;

    let valid_payload = serde_json::json!({
        "originalTransactionId": "2000000123456789",
        "bundleId": "net.prismworkspace.Prism",
        "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
        "environment": "Production",
        "expiresDate": future_ms
    });
    let jws = sign_test_jws(&valid_payload, &leaf_der, &inter_der, &leaf_pkcs8);
    let bundles = vec!["net.prismworkspace.Prism".to_owned()];
    let products = vec!["net.prismworkspace.Prism.cloud_hub.monthly".to_owned()];

    let tx =
        verify_storekit2_jws_with_root(&jws, &root_der, &bundles, &products, now_secs).unwrap();
    assert_eq!(tx.original_transaction_id, "2000000123456789");

    // Wrong root CA fails
    assert!(
        verify_storekit2_jws_with_root(&jws, APPLE_ROOT_CA_G3_DER, &bundles, &products, now_secs)
            .is_err()
    );

    // Tampered payload fails
    let mut parts: Vec<&str> = jws.split('.').collect();
    let tampered_b64 = BASE64URL.encode(
        serde_json::to_vec(&serde_json::json!({
            "originalTransactionId": "9999999999999999",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": future_ms
        }))
        .unwrap(),
    );
    parts[1] = &tampered_b64;
    assert!(
        verify_storekit2_jws_with_root(&parts.join("."), &root_der, &bundles, &products, now_secs)
            .is_err()
    );

    // Expired subscription fails
    let expired_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "2000000123456789",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": past_ms
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_storekit2_jws_with_root(&expired_jws, &root_der, &bundles, &products, now_secs)
            .is_err()
    );

    // Revoked transaction fails
    let revoked_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "2000000123456789",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": future_ms,
            "revocationDate": past_ms
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert!(
        verify_storekit2_jws_with_root(&revoked_jws, &root_der, &bundles, &products, now_secs)
            .is_err()
    );
}

#[tokio::test]
async fn enforces_strict_tenant_isolation_and_replay_protection() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let cfg = test_config(dir.path());
    let state = CloudState::new_with_root(cfg, root_der).unwrap();
    let mut app = cloud_router(state);

    // 1. Provision Tenant A via StoreKit 2 JWS
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let jws_a = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "tx-household-alpha",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": ((now_secs + 3600) as i64) * 1000
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let req_a = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/cloud/provision")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "provider": "apple_storekit2",
                "signed_transaction_jws": jws_a,
                "device_name": "Alpha Phone"
            })
            .to_string(),
        ))
        .unwrap();
    let resp_a = app.call(req_a).await.unwrap();
    assert_eq!(resp_a.status(), StatusCode::CREATED);
    let body_a: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_a.into_body(), 65536).await.unwrap()).unwrap();
    let tenant_a = body_a["tenant_id"].as_str().unwrap().to_owned();
    let token_a = body_a["token"].as_str().unwrap().to_owned();
    assert_eq!(body_a["status"], "provisioned");

    // 2. Replaying Tenant A's StoreKit JWS NEVER mints a rogue token
    let replay_req = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/cloud/provision")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "provider": "apple_storekit2",
                "signed_transaction_jws": jws_a,
                "device_name": "Rogue Phone"
            })
            .to_string(),
        ))
        .unwrap();
    let replay_resp = app.call(replay_req).await.unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(replay_resp.into_body(), 65536).await.unwrap()).unwrap();
    assert_eq!(replay_body["status"], "existing_household");
    assert!(replay_body.get("token").is_none());

    // 3. Provision Tenant B via invite code
    let req_b = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/cloud/provision")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "provider": "invite",
                "invite_code": "beta-family-invite",
                "household_seed": "b".repeat(64),
                "device_name": "Beta Mac"
            })
            .to_string(),
        ))
        .unwrap();
    let resp_b = app.call(req_b).await.unwrap();
    assert_eq!(resp_b.status(), StatusCode::CREATED);
    let body_b: serde_json::Value =
        serde_json::from_slice(&to_bytes(resp_b.into_body(), 65536).await.unwrap()).unwrap();
    let tenant_b = body_b["tenant_id"].as_str().unwrap().to_owned();
    let token_b = body_b["token"].as_str().unwrap().to_owned();
    assert_ne!(tenant_a, tenant_b);

    // 4. Tenant A can access its own /v1/backups (200)
    let ok_a = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/t/{tenant_a}/v1/backups"))
        .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.call(ok_a).await.unwrap().status(), StatusCode::OK);

    // 5. Cross-tenant isolation: Tenant A's token is REJECTED (401) on Tenant B
    let cross = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/t/{tenant_b}/v1/backups"))
        .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.call(cross).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 6. Tenant B can access its own /v1/backups (200)
    let ok_b = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/t/{tenant_b}/v1/backups"))
        .header(header::AUTHORIZATION, format!("Bearer {token_b}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(app.call(ok_b).await.unwrap().status(), StatusCode::OK);

    // 7. Admin routes are never exposed on public Cloud Hub routes
    let admin_probe = axum::http::Request::builder()
        .method("GET")
        .uri(format!("/t/{tenant_a}/admin/status"))
        .header(header::AUTHORIZATION, format!("Bearer {token_a}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        app.call(admin_probe).await.unwrap().status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn cloud_dashboard_enforces_three_hub_cap_roles_grace_and_vault_export() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, _, _, _) = make_test_pki();
    let cfg = test_config(dir.path());
    let state = CloudState::new_with_root(cfg, root_der).unwrap();

    // Seed owner + co-admin + member sessions directly via ControlStore.
    let (owner_cookie, owner_csrf, member_cookie, member_csrf) = {
        let mut control = state.open_control().unwrap();
        let owner = control
            .upsert_oauth_account("apple", "owner-sub-1", Some("Matt"), Some("m@example.com"))
            .unwrap();
        control
            .set_entitlement(
                &owner.id,
                EntitlementStatus::Active,
                "apple_storekit2",
                None,
                Some(now_seconds() + 3600),
            )
            .unwrap();
        let (otok, osess) = control.create_session(&owner.id).unwrap();

        let spouse = control
            .upsert_oauth_account("apple", "spouse-sub-2", Some("Kelsie"), None)
            .unwrap();
        let (mtok, msess) = control.create_session(&spouse.id).unwrap();
        (
            format!("{CLOUD_SESSION_COOKIE}={otok}"),
            osess.csrf_token,
            format!("{CLOUD_SESSION_COOKIE}={mtok}"),
            msess.csrf_token,
        )
    };

    let mut app = cloud_router(state.clone());

    // Mode endpoint identifies cloud mode cleanly.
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
        serde_json::from_slice(&to_bytes(mode_resp.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(mode_json["mode"], "cloud");
    assert_eq!(mode_json["max_hubs_per_account"], 3);

    // Create 3 Cloud Hubs; 4th is rejected with 409 Conflict.
    let mut hub_ids = Vec::new();
    for i in 1..=3 {
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/cloud/hubs")
            .header(header::COOKIE, &owner_cookie)
            .header("x-csrf-token", &owner_csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                serde_json::json!({ "name": format!("Family Hub {i}") }).to_string(),
            ))
            .unwrap();
        let resp = app.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 16384).await.unwrap()).unwrap();
        hub_ids.push(body["hub"]["tenant_id"].as_str().unwrap().to_owned());
    }
    let fourth = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Hub 4"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fourth.status(), StatusCode::CONFLICT);

    let tid = hub_ids[0].clone();

    // Owner generates a cloud pairing code and pairs a device via /t/{tid}/v1/pair.
    let pair_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid}/pairing"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pair_resp.status(), StatusCode::OK);
    let pair_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(pair_resp.into_body(), 65536).await.unwrap()).unwrap();
    let pairing_code = pair_json["pairing_code"].as_str().unwrap();
    assert!(pairing_code.starts_with("homeberry-cloud:v1|"));
    let secret = pairing_code.split('|').nth(2).unwrap();

    let device_token = "a".repeat(64);
    let paired_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/pair"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "invitation": secret,
                        "token": device_token,
                        "name": "Matt iPhone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(paired_resp.status(), StatusCode::OK);

    // Device can mint a new pairing code directly in-app via Bearer token.
    let in_app_pair = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/v1/cloud/hubs/{tid}/pairing-code"))
                .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(in_app_pair.status(), StatusCode::OK);

    // Upload an encrypted Prism v1 backup envelope.
    let mut fake_envelope = b"PRISM\x01\x02".to_vec();
    fake_envelope.extend_from_slice(&[0x42; 64]);
    let upload_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                .body(Body::from(fake_envelope.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);

    // Invite spouse as Co-Admin; Co-Admin can view status & export, but CANNOT delete Hub.
    let invite_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid}/members/invite"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"co_admin","label":"Kelsie"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invite_resp.status(), StatusCode::OK);
    let invite_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(invite_resp.into_body(), 16384).await.unwrap()).unwrap();
    let invite_code = invite_json["invite"]["code"].as_str().unwrap();

    let accept_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/invites/accept")
                .header(header::COOKIE, &member_cookie)
                .header("x-csrf-token", &member_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": invite_code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accept_resp.status(), StatusCode::OK);

    let coadmin_delete = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri(format!("/api/cloud/hubs/{tid}"))
                .header(header::COOKIE, &member_cookie)
                .header("x-csrf-token", &member_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(coadmin_delete.status(), StatusCode::FORBIDDEN);

    // Transition owner entitlement into 30-day read-only grace period:
    // - Backup uploads return 402 Payment Required
    // - Backup downloads (GET) STILL succeed (200)
    // - Encrypted Vault Export (.tar.gz) STILL succeeds (200) and contains manifest + ciphertext!
    {
        let mut control = state.open_control().unwrap();
        let owner = control
            .upsert_oauth_account("apple", "owner-sub-1", None, None)
            .unwrap();
        control
            .set_entitlement(
                &owner.id,
                EntitlementStatus::GraceReadonly,
                "apple_storekit2",
                None,
                Some(now_seconds() - 60),
            )
            .unwrap();
        state.policy_cache.invalidate_tenant(&tid);
    }

    let blocked_write = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                .body(Body::from(fake_envelope.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_write.status(), StatusCode::PAYMENT_REQUIRED);

    let allowed_read = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {device_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allowed_read.status(), StatusCode::OK);

    let export_resp = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/api/cloud/hubs/{tid}/export"))
                .header(header::COOKIE, &owner_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let gz_bytes = to_bytes(export_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let mut archive = tar::Archive::new(GzDecoder::new(&gz_bytes[..]));
    let names: Vec<String> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&"manifest.json".to_owned()));
    assert!(names.contains(&"README.txt".to_owned()));
    assert!(names.iter().any(|n| n.ends_with(".prismbackup")));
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

#[tokio::test]
async fn entitlement_lifecycle_billing_grace_retry_expiry_refund_revocation_and_cache() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let cfg = test_config(dir.path());
    let state = CloudState::new_with_root(cfg, root_der).unwrap();
    let mut app = cloud_router(state.clone());

    let now = now_seconds();
    let now_ms = now * 1000;

    // 1. Non-Cloud-Hub product (e.g., one-time Family Upgrade) is rejected.
    let wrong_product_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "tx-wrong-product",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.family_upgrade",
            "environment": "Production",
            "signedDate": now_ms
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let bad_prod_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/provision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "apple_storekit2",
                        "signed_transaction_jws": wrong_product_jws
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_prod_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Local Xcode StoreKit environment receipt is rejected in Production/Sandbox mode.
    let xcode_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": "tx-xcode-fake",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Xcode",
            "expiresDate": (now + 3600) * 1000,
            "signedDate": now_ms
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let xcode_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/provision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "apple_storekit2",
                        "signed_transaction_jws": xcode_jws
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xcode_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Provision an UNLINKED StoreKit-only tenant (no Apple OAuth account).
    let orig_tx = "tx-lifecycle-1001";
    let initial_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "inAppOwnershipType": "PURCHASED",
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
                        "signed_transaction_jws": initial_jws,
                        "device_name": "Primary iPhone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov_resp.status(), StatusCode::CREATED);
    let prov_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(prov_resp.into_body(), 65536).await.unwrap()).unwrap();
    let tid = prov_body["tenant_id"].as_str().unwrap().to_owned();
    let token = prov_body["token"].as_str().unwrap().to_owned();

    // Upload backup succeeds and populates TenantPolicyCache.
    let mut env_bytes = b"PRISM\x01\x02".to_vec();
    env_bytes.extend_from_slice(&[0x11; 64]);
    let up1 = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up1.status(), StatusCode::OK);
    assert!(state.policy_cache.get(&tid).is_some());

    // 4. Cancellation (DID_CHANGE_RENEWAL_STATUS / AUTO_RENEW_DISABLED) keeps paid access Active.
    let cancel_payload = sign_assn_v2_notification(
        "DID_CHANGE_RENEWAL_STATUS",
        Some("AUTO_RENEW_DISABLED"),
        "uuid-cancel-1",
        now_ms + 2_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 3600) * 1000,
            "signedDate": now_ms + 2_000
        })),
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "environment": "Production",
            "autoRenewStatus": 0,
            "signedDate": now_ms + 2_000
        })),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let cancel_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": cancel_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_resp.status(), StatusCode::OK);

    let up_after_cancel = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_after_cancel.status(), StatusCode::OK);

    // 5. Apple Billing Grace Period (DID_FAIL_TO_RENEW + GRACE_PERIOD): writes STAY ALLOWED.
    let billing_grace_payload = sign_assn_v2_notification(
        "DID_FAIL_TO_RENEW",
        Some("GRACE_PERIOD"),
        "uuid-bgrace-2",
        now_ms + 3_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now - 10) * 1000,
            "signedDate": now_ms + 3_000
        })),
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "environment": "Production",
            "gracePeriodExpiresDate": (now + 86400) * 1000,
            "isInBillingRetryPeriod": true,
            "signedDate": now_ms + 3_000
        })),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let bg_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": billing_grace_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bg_resp.status(), StatusCode::OK);
    let bg_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(bg_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(bg_json["entitlement_status"], "billing_grace");

    let up_in_bgrace = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_in_bgrace.status(), StatusCode::OK);

    // 6. Apple Billing Grace expires (GRACE_PERIOD_EXPIRED): writes return 402
    //    subscription_billing_retry while GET /v1/backups stays open (30-day recovery).
    let grace_exp_payload = sign_assn_v2_notification(
        "GRACE_PERIOD_EXPIRED",
        None,
        "uuid-gexp-3",
        now_ms + 4_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now - 10) * 1000,
            "signedDate": now_ms + 4_000
        })),
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "environment": "Production",
            "isInBillingRetryPeriod": true,
            "signedDate": now_ms + 4_000
        })),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert_eq!(
        app.call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": grace_exp_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );

    let blocked_retry = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_retry.status(), StatusCode::PAYMENT_REQUIRED);
    let retry_err: serde_json::Value =
        serde_json::from_slice(&to_bytes(blocked_retry.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(retry_err["code"], "subscription_billing_retry");

    let read_in_grace = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_in_grace.status(), StatusCode::OK);

    // 7. REFUND immediately revokes access on BOTH writes AND reads for the unlinked tenant.
    let refund_payload = sign_assn_v2_notification(
        "REFUND",
        None,
        "uuid-refund-4",
        now_ms + 5_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 86400) * 1000,
            "revocationDate": now_ms + 5_000,
            "revocationReason": 1,
            "signedDate": now_ms + 5_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert_eq!(
        app.call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": refund_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );

    let revoked_read = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_read.status(), StatusCode::PAYMENT_REQUIRED);
    let revoked_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(revoked_read.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(revoked_json["code"], "subscription_revoked");

    // 7b. REFUND_REVERSED (signed after REFUND) restores active access automatically.
    let reversal_payload = sign_assn_v2_notification(
        "REFUND_REVERSED",
        None,
        "uuid-refund-rev-4b",
        now_ms + 5_500,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 86400) * 1000,
            "signedDate": now_ms + 5_500
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert_eq!(
        app.call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": reversal_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );
    let reversed_write = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reversed_write.status(), StatusCode::OK);

    // Re-revoke via REVOKE (e.g. Family Sharing removed) then verify client-driven refresh.
    let family_revoke_payload = sign_assn_v2_notification(
        "REVOKE",
        None,
        "uuid-revoke-4c",
        now_ms + 5_750,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "inAppOwnershipType": "FAMILY_SHARED",
            "revocationDate": now_ms + 5_750,
            "revocationReason": 0,
            "signedDate": now_ms + 5_750
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert_eq!(
        app.call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": family_revoke_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        app.call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::PAYMENT_REQUIRED
    );

    // 8. Client-submitted fresh StoreKit 2 JWS via /v1/cloud/entitlement/refresh restores
    //    access immediately and invalidates the cached revoked state.
    let fresh_jws = sign_test_jws(
        &serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 30 * 86400) * 1000,
            "signedDate": now_ms + 6_000
        }),
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let refresh_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/entitlement/refresh")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signed_transaction_jws": fresh_jws }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refresh_resp.status(), StatusCode::OK);

    let restored_write = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(env_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restored_write.status(), StatusCode::OK);
}

#[tokio::test]
async fn assn_v2_webhook_verifies_signatures_deduplicates_and_blocks_out_of_order_regression() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let (_, other_inter, other_leaf, other_pkcs8) = make_test_pki();
    let cfg = test_config(dir.path());
    let state = CloudState::new_with_root(cfg, root_der).unwrap();
    let mut app = cloud_router(state.clone());

    let now = now_seconds();
    let now_ms = now * 1000;
    let orig_tx = "tx-webhook-ooo-2002";

    // Provision tenant first.
    let prov_jws = sign_test_jws(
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
                        "signed_transaction_jws": prov_jws
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov_resp.status(), StatusCode::CREATED);
    let prov_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(prov_resp.into_body(), 65536).await.unwrap()).unwrap();
    let tid = prov_body["tenant_id"].as_str().unwrap().to_owned();
    let token = prov_body["token"].as_str().unwrap().to_owned();

    // Untrusted PKI signature is rejected with 401.
    let forged = sign_assn_v2_notification(
        "REFUND",
        None,
        "uuid-forged",
        now_ms + 99_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "revocationDate": now_ms
        })),
        None,
        &other_leaf,
        &other_inter,
        &other_pkcs8,
    );
    let forged_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": forged }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_resp.status(), StatusCode::UNAUTHORIZED);

    // Non-Cloud-Hub product notification (e.g., Family Upgrade IAP) returns 200 ignored.
    let family_notif = sign_assn_v2_notification(
        "REFUND",
        None,
        "uuid-family-iap",
        now_ms + 2_000,
        Some(&serde_json::json!({
            "originalTransactionId": "tx-unrelated-iap",
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.family_upgrade",
            "environment": "Production",
            "revocationDate": now_ms
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let fam_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": family_notif }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fam_resp.status(), StatusCode::OK);
    let fam_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(fam_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(fam_json["outcome"], "ignored_non_cloud_product");

    // Newer DID_RENEW arrives first (signedDate = +10_000ms).
    let renew_payload = sign_assn_v2_notification(
        "DID_RENEW",
        None,
        "uuid-ooo-renew",
        now_ms + 10_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 30 * 86400) * 1000,
            "signedDate": now_ms + 10_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let renew_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": renew_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(renew_resp.status(), StatusCode::OK);
    let renew_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(renew_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(renew_json["outcome"], "applied");

    // Duplicate notificationUUID is acknowledged idempotently.
    let dup_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": renew_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_resp.status(), StatusCode::OK);
    let dup_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(dup_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(dup_json["outcome"], "duplicate");

    // Out-of-order delayed EXPIRED (signedDate = +5_000ms < +10_000ms) MUST NOT regress active state!
    let stale_expired = sign_assn_v2_notification(
        "EXPIRED",
        Some("VOLUNTARY"),
        "uuid-ooo-stale-expired",
        now_ms + 5_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now - 3600) * 1000,
            "signedDate": now_ms + 5_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let stale_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": stale_expired }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_resp.status(), StatusCode::OK);
    let stale_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(stale_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(stale_json["outcome"], "ignored_out_of_order");

    // Sync write STILL succeeds!
    let mut backup = b"PRISM\x01\x02".to_vec();
    backup.extend_from_slice(&[0x33; 64]);
    let ok_write = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(backup))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_write.status(), StatusCode::OK);
}

#[tokio::test]
async fn household_member_propagation_ws_disconnect_member_removal_and_escalation_guard() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, inter_der, leaf_der, leaf_pkcs8) = make_test_pki();
    let cfg = test_config(dir.path());
    let state = CloudState::new_with_root(cfg, root_der).unwrap();
    let mut app = cloud_router(state.clone());

    let now = now_seconds();
    let now_ms = now * 1000;
    let orig_tx = "tx-family-payer-3003";
    let tx_hash = digest(orig_tx.as_bytes());

    // Seed Owner (with StoreKit subscription), Spouse (Co-Admin), and Kid (Member).
    let (
        owner_cookie,
        owner_csrf,
        spouse_id,
        spouse_cookie,
        spouse_csrf,
        tid,
        spouse_device_token,
        spouse_vault_id,
    ) = {
        let mut control = state.open_control().unwrap();
        let owner = control
            .upsert_oauth_account("apple", "payer-sub", Some("Matt"), Some("m@example.com"))
            .unwrap();
        let spouse = control
            .upsert_oauth_account("apple", "spouse-sub", Some("Kelsie"), None)
            .unwrap();
        let _ = control
            .apply_subscription_event(
                SubscriptionEvent {
                    tx_hash: tx_hash.clone(),
                    notification_uuid: None,
                    notification_type: "SUBSCRIBED".into(),
                    subtype: None,
                    source: "apple_storekit2".into(),
                    product_id: Some("net.prismworkspace.Prism.cloud_hub.monthly".into()),
                    environment: Some("Production".into()),
                    ownership_type: Some("PURCHASED".into()),
                    expires_at: Some(now + 3600),
                    billing_grace_until: None,
                    revoked_at: None,
                    revocation_reason: None,
                    auto_renew_enabled: Some(true),
                    in_billing_retry: Some(false),
                    tx_signed_ms: now_ms,
                    renewal_signed_ms: 0,
                    event_signed_ms: now_ms,
                },
                now,
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap();
        control
            .bind_account_to_subscription(&owner.id, &tx_hash, now, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
            .unwrap();

        let tid = derive_tenant_id(&state.config.tenant_secret, "apple", orig_tx);
        let tdir = state.tenant_dir(&tid);
        private_directory(&tdir).unwrap();
        let mut store = Store::open(&tdir).unwrap();
        store.set_network_enabled(true).unwrap();
        let (inv1, _) = store.create_pairing().unwrap();
        let owner_tok = "1".repeat(64);
        let owner_vid = store
            .pair(PairRequest {
                invitation: inv1,
                token: owner_tok,
                name: "Matt iPhone".into(),
            })
            .unwrap();
        let (inv2, _) = store.create_pairing().unwrap();
        let spouse_tok = "2".repeat(64);
        let spouse_vid = store
            .pair(PairRequest {
                invitation: inv2,
                token: spouse_tok.clone(),
                name: "Kelsie iPhone".into(),
            })
            .unwrap();

        control
            .register_hub_with_metadata(
                &tid,
                "Miller Family Hub",
                Some(&owner.id),
                Some(&tx_hash),
                Some("apple_storekit2"),
                Some(&owner_vid),
            )
            .unwrap();
        let member_inv = control
            .create_member_invite(&tid, HubRole::CoAdmin, "Kelsie", &owner.id)
            .unwrap();
        control
            .accept_member_invite(&member_inv.code, &spouse.id)
            .unwrap();
        control
            .link_device_to_account(&tid, &spouse_vid, &spouse.id)
            .unwrap();

        // Verify privilege escalation is impossible when spouse links via device token.
        let linked = control
            .register_hub_with_metadata(
                &tid,
                "Hijack Attempt",
                Some(&spouse.id),
                None,
                None,
                Some(&spouse_vid),
            )
            .unwrap();
        assert_eq!(linked.role, HubRole::CoAdmin);

        let (otok, osess) = control.create_session(&owner.id).unwrap();
        let (stok, ssess) = control.create_session(&spouse.id).unwrap();
        (
            format!("{CLOUD_SESSION_COOKIE}={otok}"),
            osess.csrf_token,
            spouse.id,
            format!("{CLOUD_SESSION_COOKIE}={stok}"),
            ssess.csrf_token,
            tid,
            spouse_tok,
            spouse_vid,
        )
    };

    // Load tenant service & subscribe to its RelayEventBus (simulating spouse's active /v1/stream).
    let svc = state.get_or_load_tenant_service(&tid).unwrap();
    let mut ws_rx = svc.gateway.relay_bus.subscribe();

    // 1. Spouse's paired device can sync while payer is active.
    let mut env_bytes = b"PRISM\x01\x02".to_vec();
    env_bytes.extend_from_slice(&[0x77; 64]);
    let spouse_ok = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {spouse_device_token}"),
                )
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spouse_ok.status(), StatusCode::OK);

    // 2. Payer's subscription is revoked (REVOKE, e.g., Apple Family Sharing or refund):
    //    - Active WebSockets immediately receive AccessChanged broadcast
    //    - Spouse's paired device immediately gets 402 subscription_revoked
    //    - Pairing code minting and member invites return 402
    //    - Spouse's /api/cloud/me reports access_state == "revoked"
    let revoke_payload = sign_assn_v2_notification(
        "REVOKE",
        None,
        "uuid-family-revoke",
        now_ms + 5_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "inAppOwnershipType": "FAMILY_SHARED",
            "revocationDate": now_ms + 5_000,
            "revocationReason": 0,
            "signedDate": now_ms + 5_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    let rev_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": revoke_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), StatusCode::OK);

    // Active stream subscriber immediately notified to close with subscription_revoked!
    let rev_notice = ws_rx
        .try_recv()
        .expect("expected live WebSocket entitlement_changed broadcast on payer revocation");
    assert!(matches!(
        rev_notice.kind,
        crate::gateway::RelayEventKind::AccessChanged {
            code: "subscription_revoked",
            access_state: "revoked",
            ..
        }
    ));

    let spouse_blocked = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {spouse_device_token}"),
                )
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spouse_blocked.status(), StatusCode::PAYMENT_REQUIRED);
    let sb_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(spouse_blocked.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(sb_json["code"], "subscription_revoked");

    let pairing_blocked = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/v1/cloud/hubs/{tid}/pairing-code"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {spouse_device_token}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pairing_blocked.status(), StatusCode::PAYMENT_REQUIRED);

    let invite_blocked = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/api/cloud/hubs/{tid}/members/invite"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"role":"member","label":"Kid"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invite_blocked.status(), StatusCode::PAYMENT_REQUIRED);

    let spouse_me = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &spouse_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spouse_me.status(), StatusCode::OK);
    let spouse_me_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(spouse_me.into_body(), 16384).await.unwrap()).unwrap();
    assert_eq!(spouse_me_json["hubs"][0]["access_state"], "revoked");

    // 3. Payer renews (DID_RENEW) -> Spouse's device immediately regains access.
    let renew_payload = sign_assn_v2_notification(
        "DID_RENEW",
        None,
        "uuid-family-renew",
        now_ms + 10_000,
        Some(&serde_json::json!({
            "originalTransactionId": orig_tx,
            "bundleId": "net.prismworkspace.Prism",
            "productId": "net.prismworkspace.Prism.cloud_hub.monthly",
            "environment": "Production",
            "expiresDate": (now + 30 * 86400) * 1000,
            "signedDate": now_ms + 10_000
        })),
        None,
        &leaf_der,
        &inter_der,
        &leaf_pkcs8,
    );
    assert_eq!(
        app.call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/webhooks/apple")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "signedPayload": renew_payload }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );

    let spouse_restored = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {spouse_device_token}"),
                )
                .body(Body::from(env_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spouse_restored.status(), StatusCode::OK);

    // 4. Owner removes Spouse from household -> Spouse's linked device vault is IMMEDIATELY
    //    revoked, DeviceRevoked broadcasts to active streams, and stale token gets 401!
    let _ = ws_rx.try_recv(); // drain any prior notice
    let remove_resp = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri(format!("/api/cloud/hubs/{tid}/members/{spouse_id}"))
                .header(header::COOKIE, &owner_cookie)
                .header("x-csrf-token", &owner_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(remove_resp.status(), StatusCode::OK);
    let remove_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(remove_resp.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(remove_json["removed"], true);
    assert_eq!(remove_json["revoked_devices"], 1);
    let dev_notice = ws_rx
        .try_recv()
        .expect("expected DeviceRevoked broadcast for removed member's device");
    assert!(matches!(
        dev_notice.kind,
        crate::gateway::RelayEventKind::DeviceRevoked { ref vault_id } if vault_id == &spouse_vault_id
    ));

    // Reconnecting with the removed member's stale bearer token returns structured 401.
    let stale_reconnect = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(
                    header::AUTHORIZATION,
                    format!("Bearer {spouse_device_token}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_reconnect.status(), StatusCode::UNAUTHORIZED);
    let stale_err: serde_json::Value =
        serde_json::from_slice(&to_bytes(stale_reconnect.into_body(), 4096).await.unwrap())
            .unwrap();
    assert_eq!(stale_err["code"], "unauthorized_device");

    // Removed member also loses web dashboard access cleanly (403).
    let spouse_status = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri(format!("/api/cloud/hubs/{tid}/status"))
                .header(header::COOKIE, &spouse_cookie)
                .header("x-csrf-token", &spouse_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spouse_status.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn concurrent_control_store_oauth_races_and_household_quota_enforcement() {
    let dir = tempfile::tempdir().unwrap();
    let (root_der, _, _, _) = make_test_pki();
    let cfg = test_config(dir.path());
    let state = CloudState::new_with_root(cfg, root_der).unwrap();

    // 1. 8 concurrent first-time sign-ins for the SAME Apple sub must converge on 1 account
    //    with zero SQLite UNIQUE or SQLITE_BUSY errors.
    let mut auth_tasks = Vec::new();
    for _ in 0..8 {
        let st = state.clone();
        auth_tasks.push(tokio::task::spawn_blocking(move || {
            let mut control = st.open_control().unwrap();
            control
                .upsert_oauth_account("apple", "concurrent-sub-999", Some("Race User"), None)
                .unwrap()
                .id
        }));
    }
    let mut ids = Vec::new();
    for t in auth_tasks {
        ids.push(t.await.unwrap());
    }
    assert!(ids.iter().all(|id| id == &ids[0]));

    // 2. Concurrent consume_oauth_state for the SAME state token succeeds EXACTLY ONCE.
    let oauth_state = {
        let mut control = state.open_control().unwrap();
        control.create_oauth_state("apple").unwrap().0
    };
    let mut consume_tasks = Vec::new();
    for _ in 0..8 {
        let st = state.clone();
        let s = oauth_state.clone();
        consume_tasks.push(tokio::task::spawn_blocking(move || {
            let mut control = st.open_control().unwrap();
            control.consume_oauth_state(&s).unwrap().is_some()
        }));
    }
    let mut winners = 0;
    for t in consume_tasks {
        if t.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);

    // 3. Household storage quota in `hubs.quota_bytes` is enforced end-to-end across
    //    both backup uploads and relay envelopes via `/t/{tid}/*`.
    let mut app = cloud_router(state.clone());
    let prov_resp = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/provision")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "invite",
                        "invite_code": "beta-family-invite",
                        "household_seed": "c".repeat(64),
                        "device_name": "Quota Phone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prov_resp.status(), StatusCode::CREATED);
    let prov_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(prov_resp.into_body(), 65536).await.unwrap()).unwrap();
    let tid = prov_body["tenant_id"].as_str().unwrap().to_owned();
    let token = prov_body["token"].as_str().unwrap().to_owned();

    // Set tight household quota (2048 bytes) and invalidate cache.
    {
        let mut control = state.open_control().unwrap();
        assert!(control.set_hub_quota_bytes(&tid, 2048).unwrap());
        state.policy_cache.invalidate_tenant(&tid);
    }

    // First 1200-byte backup succeeds.
    let mut b1 = b"PRISM\x01\x02".to_vec();
    b1.extend_from_slice(&[0xA1; 1200]);
    let r1 = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(b1))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Second 1200-byte backup exceeds 2048-byte household quota -> 507 Insufficient Storage.
    let mut b2 = b"PRISM\x01\x02".to_vec();
    b2.extend_from_slice(&[0xB2; 1200]);
    let r2 = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/backups"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::from(b2))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::INSUFFICIENT_STORAGE);
    let r2_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(r2.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(r2_json["code"], "storage_quota_exceeded");
    assert_eq!(r2_json["limit_bytes"], 2048);

    // Relay write that pushes total snapshots + relay over 2048 bytes also returns 507.
    let cap = "f".repeat(64);
    let ch = digest(cap.as_bytes());
    let mut relay_big = b"PRSMRL01".to_vec();
    relay_big.extend_from_slice(&1u64.to_be_bytes());
    relay_big.extend_from_slice(&[0xC3; 1000]);
    let r3 = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri(format!("/t/{tid}/v1/relay/{ch}"))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header("X-Prism-Relay-Capability", &cap)
                .header("X-Prism-Relay-Sequence", "1")
                .body(Body::from(relay_big))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::INSUFFICIENT_STORAGE);
}

#[test]
fn default_quota_env_parser_enforces_safe_bounds() {
    assert_eq!(parse_default_quota_bytes(None), DEFAULT_HUB_QUOTA_BYTES);
    assert_eq!(
        parse_default_quota_bytes(Some("not-a-number")),
        DEFAULT_HUB_QUOTA_BYTES
    );
    assert_eq!(parse_default_quota_bytes(Some("0")), MIN_HUB_QUOTA_BYTES);
    assert_eq!(parse_default_quota_bytes(Some("-42")), MIN_HUB_QUOTA_BYTES);
    assert_eq!(parse_default_quota_bytes(Some("1024")), MIN_HUB_QUOTA_BYTES);
    assert_eq!(
        parse_default_quota_bytes(Some("268435456")),
        256 * 1024 * 1024
    );
    assert_eq!(
        parse_default_quota_bytes(Some("9999999999999999")),
        MAX_HUB_QUOTA_BYTES
    );
}

#[tokio::test]
async fn web_delete_account_enforces_auth_csrf_wipes_owned_hub_and_preserves_others() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.default_quota_bytes = 256 * 1024 * 1024;
    let state = CloudState::new(cfg).unwrap();
    state
        .apple_oauth
        .jwks
        .set_test_jwks(crate::cloud_oauth::JwkSet { keys: vec![] });
    let mut app = cloud_router(state.clone());

    // /api/mode reflects the configured default quota override.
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
    assert_eq!(mode_json["default_quota_bytes"], 256 * 1024 * 1024);

    let (alice_cookie, alice_csrf, bob_cookie, alice_tid, bob_tid, alice_dev_on_bob) = {
        let mut control = state.open_control().unwrap();
        let alice = control
            .upsert_oauth_account("apple", "sub-alice-del", Some("Alice"), None)
            .unwrap();
        let bob = control
            .upsert_oauth_account("apple", "sub-bob-keep", Some("Bob"), None)
            .unwrap();
        control
            .set_entitlement(&alice.id, EntitlementStatus::Active, "invite", None, None)
            .unwrap();
        control
            .set_entitlement(&bob.id, EntitlementStatus::Active, "invite", None, None)
            .unwrap();

        let alice_tid = derive_tenant_id(&state.config.tenant_secret, "test", "alice-hub");
        let bob_tid = derive_tenant_id(&state.config.tenant_secret, "test", "bob-hub");
        private_directory(&state.tenant_dir(&alice_tid)).unwrap();
        private_directory(&state.tenant_dir(&bob_tid)).unwrap();
        let mut alice_store = Store::open(&state.tenant_dir(&alice_tid)).unwrap();
        alice_store
            .configure(HubConfig {
                name: "Alice Hub".into(),
                accepting_backups: true,
            })
            .unwrap();

        let mut bob_store = Store::open(&state.tenant_dir(&bob_tid)).unwrap();
        bob_store
            .configure(HubConfig {
                name: "Bob Hub".into(),
                accepting_backups: true,
            })
            .unwrap();
        let (inv_a, _) = bob_store.create_pairing().unwrap();
        let alice_dev_tok = "a".repeat(64);
        let alice_vid_on_bob = bob_store
            .pair(PairRequest {
                invitation: inv_a,
                token: alice_dev_tok.clone(),
                name: "Alice iPhone".into(),
            })
            .unwrap();

        control
            .register_hub_with_metadata_and_quota(
                &alice_tid,
                "Alice Hub",
                Some(&alice.id),
                None,
                Some("invite"),
                None,
                state.config.default_quota_bytes,
            )
            .unwrap();
        control
            .register_hub_with_metadata(
                &bob_tid,
                "Bob Hub",
                Some(&bob.id),
                None,
                Some("invite"),
                None,
            )
            .unwrap();
        let member_inv = control
            .create_member_invite(&bob_tid, HubRole::Member, "Alice", &bob.id)
            .unwrap();
        control
            .accept_member_invite(&member_inv.code, &alice.id)
            .unwrap();
        control
            .link_device_to_account(&bob_tid, &alice_vid_on_bob, &alice.id)
            .unwrap();

        let (atok, asess) = control.create_session(&alice.id).unwrap();
        let (btok, _) = control.create_session(&bob.id).unwrap();
        (
            format!("{CLOUD_SESSION_COOKIE}={atok}"),
            asess.csrf_token,
            format!("{CLOUD_SESSION_COOKIE}={btok}"),
            alice_tid,
            bob_tid,
            alice_dev_tok,
        )
    };

    // Load both tenant runtimes to verify Alice's runtime is evicted while Bob's stays.
    let alice_svc = state.get_or_load_tenant_service(&alice_tid).unwrap();
    let bob_svc = state.get_or_load_tenant_service(&bob_tid).unwrap();
    assert!(state.tenant_dir(&alice_tid).is_dir());

    // 1. Unauthenticated -> 401.
    let unauth = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/api/cloud/me")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Missing CSRF -> 403.
    let no_csrf = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    // 3. Invalid CSRF -> 403.
    let bad_csrf = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &alice_cookie)
                .header("x-csrf-token", "wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);

    // 4. Authenticated + valid CSRF -> 200, clears cookie, wipes Alice's hub, keeps Bob's.
    let del = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &alice_cookie)
                .header("x-csrf-token", &alice_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::OK);
    let set_cookie = del
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    assert!(set_cookie.contains(&format!("{CLOUD_SESSION_COOKIE}=;")));
    assert!(set_cookie.contains("Max-Age=0"));
    let del_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(del.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(
        del_json,
        serde_json::json!({
            "ok": true,
            "deleted_account": true,
            "deleted_hubs": 1,
            "removed_memberships": 1,
        })
    );

    assert!(!state.tenant_dir(&alice_tid).exists());
    assert!(
        !alice_svc
            .gateway
            .alive
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    assert!(state.get_or_load_tenant_service(&alice_tid).is_none());

    // Bob's hub and runtime remain intact, with Alice's membership and device token removed.
    assert!(state.tenant_dir(&bob_tid).is_dir());
    assert!(
        bob_svc
            .gateway
            .alive
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    let mut bob_store = Store::open(&state.tenant_dir(&bob_tid)).unwrap();
    assert!(bob_store.authorize(&alice_dev_on_bob).unwrap().is_none());

    let alice_after = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &alice_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(alice_after.status(), StatusCode::UNAUTHORIZED);

    let bob_me = app
        .call(
            axum::http::Request::builder()
                .method("GET")
                .uri("/api/cloud/me")
                .header(header::COOKIE, &bob_cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bob_me.status(), StatusCode::OK);
    let bob_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(bob_me.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(bob_json["hubs"].as_array().unwrap().len(), 1);
    assert_eq!(bob_json["shared_quota_bytes"], 256 * 1024 * 1024);

    // 5. Creating a new hub via /api/cloud/hubs inherits default_quota_bytes.
    let bob_csrf = bob_json["csrf_token"].as_str().unwrap().to_owned();
    let created = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/api/cloud/hubs")
                .header(header::COOKIE, &bob_cookie)
                .header("x-csrf-token", &bob_csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"name":"Cabin"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(created.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(created_json["hub"]["quota_bytes"], 256 * 1024 * 1024);
}

#[tokio::test]
async fn native_delete_account_rejects_invalid_token_and_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let state = CloudState::new(test_config(dir.path())).unwrap();
    state
        .apple_oauth
        .jwks
        .set_test_jwks(crate::cloud_oauth::JwkSet { keys: vec![] });
    let mut app = cloud_router(state.clone());

    // Invalid token -> 401 on both POST /v1/cloud/account/delete and DELETE /v1/cloud/account.
    let post_bad = app
        .call(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/cloud/account/delete")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"identity_token":"not-a-jwt","nonce":"raw-nonce"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_bad.status(), StatusCode::UNAUTHORIZED);

    let fake_header = BASE64URL.encode(r#"{"alg":"RS256","kid":"missing"}"#);
    let fake_payload = BASE64URL
        .encode(r#"{"iss":"https://appleid.apple.com","aud":"x","sub":"u1","exp":9999999999}"#);
    let fake_jwt = format!("{fake_header}.{fake_payload}.{}", BASE64URL.encode(b"sig"));
    let del_bad = app
        .call(
            axum::http::Request::builder()
                .method("DELETE")
                .uri("/v1/cloud/account")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "identity_token": fake_jwt,
                        "nonce": "raw-nonce",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_bad.status(), StatusCode::UNAUTHORIZED);

    // Missing account -> idempotent deleted_account: false.
    let missing = state
        .delete_oauth_account_blocking("apple", "never-existed-sub")
        .unwrap();
    assert_eq!(
        delete_account_json(&missing),
        serde_json::json!({
            "ok": true,
            "deleted_account": false,
            "deleted_hubs": 0,
            "removed_memberships": 0,
        })
    );

    // Existing account with owned hub -> deleted, then second call returns deleted_account: false.
    let tid = derive_tenant_id(&state.config.tenant_secret, "test", "native-user-hub");
    private_directory(&state.tenant_dir(&tid)).unwrap();
    {
        let mut control = state.open_control().unwrap();
        let user = control
            .upsert_oauth_account("apple", "native-sub-1", Some("Alex"), None)
            .unwrap();
        control
            .register_hub_with_metadata(&tid, "Alex Hub", Some(&user.id), None, None, None)
            .unwrap();
    }
    assert!(state.tenant_dir(&tid).is_dir());

    let first = state
        .delete_oauth_account_blocking("apple", "native-sub-1")
        .unwrap();
    assert_eq!(
        delete_account_json(&first),
        serde_json::json!({
            "ok": true,
            "deleted_account": true,
            "deleted_hubs": 1,
            "removed_memberships": 0,
        })
    );
    assert!(!state.tenant_dir(&tid).exists());

    let second = state
        .delete_oauth_account_blocking("apple", "native-sub-1")
        .unwrap();
    assert_eq!(
        delete_account_json(&second),
        serde_json::json!({
            "ok": true,
            "deleted_account": false,
            "deleted_hubs": 0,
            "removed_memberships": 0,
        })
    );
}
