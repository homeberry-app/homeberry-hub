#![allow(clippy::unwrap_used, clippy::panic)]

use super::admin::handle_lan_admin;
use super::api::{handle, handle_inner};
use super::rate_limit::BODY_REPEAT_MAX_HITS;
use super::stream::{
    MAX_RECENT_CHANNELS, MAX_WAIT_CLIENTS, MAX_WS_CLIENTS, handle_stream_socket_with_timeouts,
    handle_stream_upgrade,
};
use super::*;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State, ws::WebSocketUpgrade};
use axum::http::{StatusCode, header};
use homeberry_hub::PairRequest;
use std::time::Duration;
use tokio::sync::Semaphore;

fn test_service() -> (tempfile::TempDir, Service) {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    store
        .set_admin_password(Some("test-admin-pass-1234"))
        .unwrap();
    let service = Service::new(
        dir.path().to_path_buf(),
        Arc::new(Semaphore::new(4)),
        Gateway::new(GatewayInner {
            endpoint: "https://127.0.0.1:8789".into(),
            fingerprint: "test-fingerprint".into(),
            alive: Arc::new(AtomicBool::new(true)),
            enrollments: Arc::new(Mutex::new(crate::enrollment::Enrollments::default())),
            events: crate::events::EventLog::default(),
            sessions: Arc::new(admin_auth::AdminSessions::default()),
            presence: Arc::new(Mutex::new(PresenceHub::default())),
            relay_bus: Arc::new(RelayEventBus::default()),
            body_guard: Arc::new(BodyDownloadGuard::default()),
            rate_limiter: Arc::new(TenantRateLimiter::default()),
            relay_connector: crate::relay_connector::RelayConnectorManager::new(dir.path()),
        }),
        None,
        None,
    );
    (dir, service)
}

async fn send_admin_request(
    service: &Service,
    method: axum::http::Method,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8789");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let req = builder.body(Body::empty()).unwrap();
    let resp = handle_lan_admin(service.clone(), req).await;
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn top_level_document_navigation_allows_same_site_and_cross_site() {
    let (_dir, service) = test_service();

    let (status, body) = send_admin_request(
        &service,
        axum::http::Method::GET,
        "/",
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<!doctype html>") || body.contains("<!DOCTYPE html>"));

    let (status, _) = send_admin_request(
        &service,
        axum::http::Method::GET,
        "/",
        &[
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, body) = send_admin_request(
        &service,
        axum::http::Method::HEAD,
        "/",
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.is_empty());
}

#[tokio::test]
async fn mutating_and_api_requests_reject_foreign_fetch_sites() {
    let (_dir, service) = test_service();

    // Non-navigation fetch to `/` with same-site must still be rejected.
    let (status, body) = send_admin_request(
        &service,
        axum::http::Method::GET,
        "/",
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("same-origin admin access required"));

    // Mutating POST to admin API with cross-site or same-site must be rejected.
    for site in ["same-site", "cross-site"] {
        let (status, body) = send_admin_request(
            &service,
            axum::http::Method::POST,
            "/admin/auth/login",
            &[
                ("sec-fetch-site", site),
                ("sec-fetch-mode", "cors"),
                ("x-prism-admin", "1"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.contains("same-origin admin access required"));
    }

    // Even a top-level navigation to an admin API endpoint must be rejected.
    let (status, body) = send_admin_request(
        &service,
        axum::http::Method::GET,
        "/admin/status",
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("same-origin admin access required"));

    // POST / even with navigate/document headers must be rejected.
    let (status, body) = send_admin_request(
        &service,
        axum::http::Method::POST,
        "/",
        &[
            ("sec-fetch-site", "same-site"),
            ("sec-fetch-mode", "navigate"),
            ("sec-fetch-dest", "document"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("same-origin admin access required"));
}

#[tokio::test]
async fn pwa_assets_serve_over_lan_https_with_strict_headers() {
    let (_dir, service) = test_service();
    let manifest_req = axum::http::Request::builder()
        .method(axum::http::Method::GET)
        .uri("/manifest.webmanifest")
        .header(header::HOST, "127.0.0.1:8789")
        .body(Body::empty())
        .unwrap();
    let manifest_resp = handle(State(service.clone()), manifest_req).await;
    assert_eq!(manifest_resp.status(), StatusCode::OK);
    assert_eq!(
        manifest_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/manifest+json; charset=utf-8"
    );
    let manifest_body = to_bytes(manifest_resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&manifest_body).unwrap();
    assert_eq!(parsed["display"], "standalone");

    let sw_req = axum::http::Request::builder()
        .method(axum::http::Method::GET)
        .uri("/sw.js")
        .header(header::HOST, "127.0.0.1:8789")
        .body(Body::empty())
        .unwrap();
    let sw_resp = handle(State(service.clone()), sw_req).await;
    assert_eq!(sw_resp.status(), StatusCode::OK);
    assert_eq!(
        sw_resp.headers().get("service-worker-allowed").unwrap(),
        "/"
    );

    for icon in [
        "/admin/icon-192.png",
        "/admin/icon-512.png",
        "/admin/apple-touch-icon.png",
    ] {
        let req = axum::http::Request::builder()
            .method(axum::http::Method::GET)
            .uri(icon)
            .header(header::HOST, "127.0.0.1:8789")
            .body(Body::empty())
            .unwrap();
        let resp = handle(State(service.clone()), req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/png"
        );
    }
}

#[tokio::test]
async fn websocket_stream_authenticates_fans_out_events_and_pushes_mailbox_updates() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{
        Message as WsMsg, client::IntoClientRequest, http::HeaderValue,
    };

    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();
    let (secret_mac, _) = store.create_pairing().unwrap();
    let mac_token = random_secret().unwrap();
    let mac_vault = store
        .pair(PairRequest {
            invitation: secret_mac,
            token: mac_token.clone(),
            name: "Mac".into(),
        })
        .unwrap();
    let (secret_phone, _) = store.create_pairing().unwrap();
    let phone_token = random_secret().unwrap();
    let phone_vault = store
        .pair(PairRequest {
            invitation: secret_phone,
            token: phone_token.clone(),
            name: "iPhone".into(),
        })
        .unwrap();
    let (secret_ipad, _) = store.create_pairing().unwrap();
    let ipad_token = random_secret().unwrap();
    let ipad_vault = store
        .pair(PairRequest {
            invitation: secret_ipad,
            token: ipad_token.clone(),
            name: "iPad".into(),
        })
        .unwrap();
    assert_ne!(mac_vault, phone_vault);
    assert_ne!(phone_vault, ipad_vault);
    let token = mac_token.clone();
    drop(store);

    let app = Router::new()
        .fallback(any(handle))
        .with_state(service.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("ws://{addr}/v1/stream");

    // 1. Missing Bearer token -> 401
    let unauth_req = url.as_str().into_client_request().unwrap();
    let unauth_err = tokio_tungstenite::connect_async(unauth_req)
        .await
        .unwrap_err();
    assert!(unauth_err.to_string().contains("401"));

    // 2. Browser Origin header -> 403
    let mut browser_req = url.as_str().into_client_request().unwrap();
    browser_req.headers_mut().insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    browser_req.headers_mut().insert(
        header::ORIGIN,
        HeaderValue::from_static("https://evil.example"),
    );
    let browser_err = tokio_tungstenite::connect_async(browser_req)
        .await
        .unwrap_err();
    assert!(browser_err.to_string().contains("403"));

    // 3. Connect two authorized devices (Mac and iPhone)
    let connect = |auth: &str| {
        let mut req = url.as_str().into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {auth}")).unwrap(),
        );
        tokio_tungstenite::connect_async(req)
    };
    let (mut mac_ws, _) = connect(&mac_token).await.unwrap();
    let (mut phone_ws, _) = connect(&phone_token).await.unwrap();

    let cap = "a".repeat(64);
    let channel = digest(cap.as_bytes());

    let sub = serde_json::json!({
        "type": "subscribe",
        "channels": [channel],
    })
    .to_string();
    mac_ws.send(WsMsg::Text(sub.clone().into())).await.unwrap();
    phone_ws.send(WsMsg::Text(sub.into())).await.unwrap();

    let mac_sub: serde_json::Value =
        serde_json::from_str(mac_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(mac_sub["type"], "subscribed");
    let phone_sub: serde_json::Value =
        serde_json::from_str(phone_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(phone_sub["type"], "subscribed");

    // 4. Invalid capability is rejected with error and never broadcast
    let bad_pub = serde_json::json!({
        "type": "publish",
        "channel": channel,
        "capability": "b".repeat(64),
        "payload": "ZmFrZQ==",
    })
    .to_string();
    mac_ws.send(WsMsg::Text(bad_pub.into())).await.unwrap();
    let err_reply: serde_json::Value =
        serde_json::from_str(mac_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(err_reply["type"], "error");

    // 5. Valid publish fans out immediately to phone (and does not echo to sender)
    let good_pub = serde_json::json!({
        "type": "publish",
        "channel": channel,
        "capability": cap,
        "payload": "dGhlbWUtY2lwaGVydGV4dA==",
    })
    .to_string();
    mac_ws.send(WsMsg::Text(good_pub.into())).await.unwrap();
    let phone_ev: serde_json::Value = serde_json::from_str(
        tokio::time::timeout(Duration::from_secs(2), phone_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(phone_ev["type"], "event");
    assert_eq!(phone_ev["channel"], channel);
    assert_eq!(phone_ev["payload"], "dGhlbWUtY2lwaGVydGV4dA==");

    // 6. Durable mailbox PUT from iPhone pushes channel_updated to Mac (different vault_id!)
    let mut envelope = Vec::new();
    envelope.extend_from_slice(b"PRSMRL01");
    envelope.extend_from_slice(&1u64.to_be_bytes());
    envelope.extend_from_slice(&[7u8; 40]);
    let put_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri(format!("/v1/relay/{channel}"))
        .header(header::AUTHORIZATION, format!("Bearer {phone_token}"))
        .header("X-Prism-Relay-Capability", &cap)
        .header("X-Prism-Relay-Sequence", "1")
        .body(Body::from(envelope))
        .unwrap();
    let put_res = handle(State(service.clone()), put_req).await;
    assert_eq!(put_res.status(), StatusCode::OK);
    let mac_upd: serde_json::Value = serde_json::from_str(
        tokio::time::timeout(Duration::from_secs(2), mac_ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mac_upd["type"], "channel_updated");
    assert_eq!(mac_upd["channel"], channel);
    let latest_gen = mac_upd["generation"].as_u64().unwrap();
    assert!(latest_gen >= 1);

    // 7. Reconnecting iPad (third distinct vault_id!) with since=0 immediately gets changed catch-up
    let (mut ipad_ws, _) = connect(&ipad_token).await.unwrap();
    let catchup_sub = serde_json::json!({
        "type": "subscribe",
        "channels": [channel],
        "since": 0,
    })
    .to_string();
    ipad_ws.send(WsMsg::Text(catchup_sub.into())).await.unwrap();
    let ipad_reply: serde_json::Value =
        serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(ipad_reply["type"], "subscribed");
    assert_eq!(ipad_reply["changed"][0], channel);

    // 8. Long-poll /v1/relay/wait from iPad wakes immediately when iPhone updates the channel
    let wait_svc = service.clone();
    let wait_token = ipad_token.clone();
    let wait_channel = channel.clone();
    let wait_handle = tokio::spawn(async move {
        let req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/relay/wait")
            .header(header::AUTHORIZATION, format!("Bearer {wait_token}"))
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "channels": [wait_channel],
                    "since": latest_gen,
                    "timeout_ms": 5000,
                }))
                .unwrap(),
            ))
            .unwrap();
        let res = handle(State(wait_svc), req).await;
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    service.gateway.relay_bus.notify(&channel);
    let waited = tokio::time::timeout(Duration::from_secs(2), wait_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(waited["changed"], true);
    assert_eq!(waited["channels"][0], channel);

    // 9. Drain channel_updated from step 8, then verify application-level ping/pong
    //    and >64 channel subscriptions up to MAX_WS_CHANNELS.
    let step8_notice: serde_json::Value =
        serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(step8_notice["type"], "channel_updated");

    ipad_ws
        .send(WsMsg::Text(r#"{"type":"ping"}"#.into()))
        .await
        .unwrap();
    let pong: serde_json::Value =
        serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(pong["type"], "pong");

    let mut many_channels: Vec<String> = (0..100)
        .map(|i| digest(format!("bulk-channel-{i}").as_bytes()))
        .collect();
    many_channels.push(channel.clone());
    ipad_ws
        .send(WsMsg::Text(
            serde_json::json!({
                "type": "subscribe",
                "channels": many_channels,
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    let bulk_reply: serde_json::Value =
        serde_json::from_str(ipad_ws.next().await.unwrap().unwrap().to_text().unwrap()).unwrap();
    assert_eq!(bulk_reply["type"], "subscribed");

    server.abort();
}

#[tokio::test]
async fn native_manage_endpoints_roundtrip_and_block_self_revoke() {
    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();

    let (secret1, _) = store.create_pairing().unwrap();
    let token1 = "a".repeat(64);
    let vault1 = store
        .pair(PairRequest {
            invitation: secret1,
            token: token1.clone(),
            name: "Matt iPhone".into(),
        })
        .unwrap();
    let (secret2, _) = store.create_pairing().unwrap();
    let token2 = "b".repeat(64);
    let vault2 = store
        .pair(PairRequest {
            invitation: secret2,
            token: token2.clone(),
            name: "Old iPad".into(),
        })
        .unwrap();
    drop(store);

    let call = |method: axum::http::Method, path: &str, body: Vec<u8>| {
        let svc = service.clone();
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token1}"))
            .body(Body::from(body))
            .unwrap();
        async move {
            let res = handle(State(svc), req).await;
            let status = res.status();
            let bytes = to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
            (status, json)
        }
    };

    // 1. Overview returns current_vault, devices, config, events
    let (st, ov) = call(axum::http::Method::GET, "/v1/manage/overview", vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ov["current_vault"], vault1);
    assert_eq!(ov["devices"].as_array().unwrap().len(), 2);

    // 2. Hub rename works
    let (st, renamed) = call(
        axum::http::Method::POST,
        "/v1/hub-name",
        serde_json::to_vec(&serde_json::json!({"name": "Home Vulcan"})).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(renamed["hub_name"], "Home Vulcan");

    // 3. Pause and resume backups
    let (st, paused) = call(
        axum::http::Method::POST,
        "/v1/manage/backups-enabled",
        serde_json::to_vec(&serde_json::json!({"accepting_backups": false})).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(paused["accepting_backups"], false);

    // 4. Generate pairing code natively
    let (st, pair) = call(axum::http::Method::POST, "/v1/manage/pairing", vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        pair["code"]
            .as_str()
            .unwrap()
            .starts_with("homeberry-hub:v1|")
    );

    // 5. Rename another device
    let (st, _) = call(
        axum::http::Method::POST,
        &format!("/v1/manage/devices/{vault2}/rename"),
        serde_json::to_vec(&serde_json::json!({"name": "Kitchen iPad"})).unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 6. Self-revoke is rejected
    let (st, _) = call(
        axum::http::Method::POST,
        &format!("/v1/manage/devices/{vault1}/revoke"),
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 7. Revoking another device succeeds
    let (st, _) = call(
        axum::http::Method::POST,
        &format!("/v1/manage/devices/{vault2}/revoke"),
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn relay_body_etag_not_modified_and_repeat_download_circuit_breaker() {
    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();
    let (secret, _) = store.create_pairing().unwrap();
    let token = "c".repeat(64);
    let _vault = store
        .pair(PairRequest {
            invitation: secret,
            token: token.clone(),
            name: "Test Mac".into(),
        })
        .unwrap();
    drop(store);

    let capability = "1".repeat(64);
    let channel = digest(capability.as_bytes());
    let relay_path = format!("/v1/relay/{channel}");
    let body_path = format!("/v1/relay/{channel}/body");

    // Build valid PRSMRL01 envelope for sequence 1 (>= 44 bytes)
    let mut env1 = Vec::new();
    env1.extend_from_slice(b"PRSMRL01");
    env1.extend_from_slice(&1u64.to_be_bytes());
    env1.extend_from_slice(&[0xAB; 64]);
    let digest1 = digest(&env1);

    let put_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri(&relay_path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &capability)
        .header("X-Prism-Relay-Sequence", "1")
        .body(Body::from(env1.clone()))
        .unwrap();
    let put_res = handle(State(service.clone()), put_req).await;
    assert_eq!(put_res.status(), StatusCode::OK);

    // If-None-Match matching current digest returns 304 Not Modified without consuming budget
    for _ in 0..6 {
        let req = Request::builder()
            .method(axum::http::Method::GET)
            .uri(&body_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .header(header::IF_NONE_MATCH, format!("\"{digest1}\""))
            .body(Body::empty())
            .unwrap();
        let res = handle(State(service.clone()), req).await;
        assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            res.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(format!("\"{digest1}\"").as_str())
        );
        let bytes = to_bytes(res.into_body(), 1024).await.unwrap();
        assert!(bytes.is_empty());
    }

    // First 4 full downloads succeed with 200 + ETag
    for _ in 0..BODY_REPEAT_MAX_HITS {
        let req = Request::builder()
            .method(axum::http::Method::GET)
            .uri(&body_path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("X-Prism-Relay-Capability", &capability)
            .body(Body::empty())
            .unwrap();
        let res = handle(State(service.clone()), req).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(format!("\"{digest1}\"").as_str())
        );
        let bytes = to_bytes(res.into_body(), 1024).await.unwrap();
        assert_eq!(bytes.as_ref(), env1.as_slice());
    }

    // 5th consecutive download of the exact same digest trips the circuit breaker (429 + Retry-After)
    let blocked_req = Request::builder()
        .method(axum::http::Method::GET)
        .uri(&body_path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &capability)
        .body(Body::empty())
        .unwrap();
    let blocked_res = handle(State(service.clone()), blocked_req).await;
    assert_eq!(blocked_res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked_res.headers().contains_key(header::RETRY_AFTER));

    // Uploading a newer snapshot (sequence 2, new digest) immediately allows download again
    let mut env2 = Vec::new();
    env2.extend_from_slice(b"PRSMRL01");
    env2.extend_from_slice(&2u64.to_be_bytes());
    env2.extend_from_slice(&[0xCD; 64]);
    let put2 = Request::builder()
        .method(axum::http::Method::POST)
        .uri(&relay_path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &capability)
        .header("X-Prism-Relay-Sequence", "2")
        .body(Body::from(env2.clone()))
        .unwrap();
    assert_eq!(
        handle(State(service.clone()), put2).await.status(),
        StatusCode::OK
    );

    let fresh_req = Request::builder()
        .method(axum::http::Method::GET)
        .uri(&body_path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &capability)
        .body(Body::empty())
        .unwrap();
    let fresh_res = handle(State(service.clone()), fresh_req).await;
    assert_eq!(fresh_res.status(), StatusCode::OK);
    let bytes2 = to_bytes(fresh_res.into_body(), 1024).await.unwrap();
    assert_eq!(bytes2.as_ref(), env2.as_slice());
}

#[tokio::test]
async fn hub_pause_blocks_sync_broadcasts_event_and_resumes_cleanly() {
    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();
    let (secret, _) = store.create_pairing().unwrap();
    let token = "d".repeat(64);
    let _vault = store
        .pair(PairRequest {
            invitation: secret,
            token: token.clone(),
            name: "Owner iPhone".into(),
        })
        .unwrap();
    drop(store);

    let mut bus_rx = service.gateway.relay_bus.subscribe();
    let capability = "2".repeat(64);
    let channel = digest(capability.as_bytes());
    let relay_path = format!("/v1/relay/{channel}");

    // Pause the Hub via POST /v1/manage/paused
    let pause_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/v1/manage/paused")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(r#"{"paused":true}"#))
        .unwrap();
    let pause_res = handle(State(service.clone()), pause_req).await;
    assert_eq!(pause_res.status(), StatusCode::OK);
    let pause_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(pause_res.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(pause_body["paused"], true);

    // Connected subscribers receive HubPaused broadcast immediately
    let notice = bus_rx.try_recv().expect("expected HubPaused broadcast");
    assert!(matches!(
        notice.kind,
        RelayEventKind::HubPaused { paused: true }
    ));

    // GET /v1/backups remains readable and reports paused: true
    let backups_req = Request::builder()
        .method(axum::http::Method::GET)
        .uri("/v1/backups")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let backups_res = handle(State(service.clone()), backups_req).await;
    assert_eq!(backups_res.status(), StatusCode::OK);
    let backups_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(backups_res.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(backups_body["paused"], true);

    // POST /v1/manage/pairing remains allowed while paused so device-link handoffs
    // can transfer paused Hubs cleanly without leaking tokens or resuming sync.
    let pairing_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/v1/manage/pairing")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from("{}"))
        .unwrap();
    let pairing_res = handle(State(service.clone()), pairing_req).await;
    assert_eq!(pairing_res.status(), StatusCode::OK);
    let pairing_body: serde_json::Value =
        serde_json::from_slice(&to_bytes(pairing_res.into_body(), 4096).await.unwrap()).unwrap();
    assert!(
        pairing_body["code"]
            .as_str()
            .is_some_and(|code| !code.is_empty()),
        "paused Hub should still mint single-use pairing handoff codes"
    );

    // Relay routes and stream upgrade return 503 with code=hub_paused
    let relay_req = Request::builder()
        .method(axum::http::Method::GET)
        .uri(&relay_path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &capability)
        .body(Body::empty())
        .unwrap();
    let relay_res = handle(State(service.clone()), relay_req).await;
    assert_eq!(relay_res.status(), StatusCode::SERVICE_UNAVAILABLE);
    let relay_err: serde_json::Value =
        serde_json::from_slice(&to_bytes(relay_res.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(relay_err["code"], "hub_paused");

    let stream_req = Request::builder()
        .method(axum::http::Method::GET)
        .uri("/v1/stream")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let stream_res = handle_stream_upgrade(service.clone(), stream_req).await;
    assert_eq!(stream_res.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Resume the Hub -> relay routes work again immediately
    let resume_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/v1/manage/paused")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(r#"{"paused":false}"#))
        .unwrap();
    let resume_res = handle(State(service.clone()), resume_req).await;
    assert_eq!(resume_res.status(), StatusCode::OK);

    let relay_ok = Request::builder()
        .method(axum::http::Method::GET)
        .uri(&relay_path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &capability)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        handle(State(service.clone()), relay_ok).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn concurrent_write_bursts_idempotent_retries_stale_conflict_and_rate_limit() {
    let (dir, service) = test_service();
    let mut service = service.with_slots(Arc::new(Semaphore::new(16)));
    service.tenant_quota_bytes = Some(4096);
    let mut store = Store::open(dir.path()).unwrap();
    let (secret, _) = store.create_pairing().unwrap();
    let token = "e".repeat(64);
    let _vault = store
        .pair(PairRequest {
            invitation: secret,
            token: token.clone(),
            name: "Burst Phone".into(),
        })
        .unwrap();
    drop(store);

    // 1. Concurrent burst of 12 distinct relay channel writes against the same SQLite DB:
    //    no SQLITE_BUSY panics, no 422s, all commit cleanly.
    let mut tasks = Vec::new();
    for i in 0..12u8 {
        let svc = service.clone();
        let tok = token.clone();
        tasks.push(tokio::spawn(async move {
            let cap = format!("{i:064x}");
            let ch = digest(cap.as_bytes());
            let mut env = b"PRSMRL01".to_vec();
            env.extend_from_slice(&1u64.to_be_bytes());
            env.extend_from_slice(&[i.wrapping_add(1); 64]);
            let req = Request::builder()
                .method(axum::http::Method::POST)
                .uri(format!("/v1/relay/{ch}"))
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header("X-Prism-Relay-Capability", &cap)
                .header("X-Prism-Relay-Sequence", "1")
                .body(Body::from(env))
                .unwrap();
            handle(State(svc), req).await.status()
        }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), StatusCode::OK);
    }

    // 2. Idempotent relay retry does NOT emit a duplicate RelayEventBus notification,
    //    and out-of-order / conflicting sequence returns structured 409 Conflict with head.
    let cap0 = format!("{:064x}", 0u8);
    let ch0 = digest(cap0.as_bytes());
    let mut env1 = b"PRSMRL01".to_vec();
    env1.extend_from_slice(&1u64.to_be_bytes());
    env1.extend_from_slice(&[1u8; 64]);

    let mut bus_rx = service.gateway.relay_bus.subscribe();
    let retry_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri(format!("/v1/relay/{ch0}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &cap0)
        .header("X-Prism-Relay-Sequence", "1")
        .body(Body::from(env1.clone()))
        .unwrap();
    assert_eq!(
        handle(State(service.clone()), retry_req).await.status(),
        StatusCode::OK
    );
    assert!(
        bus_rx.try_recv().is_err(),
        "idempotent relay retry must not re-fire channel_updated"
    );

    let mut env2 = b"PRSMRL01".to_vec();
    env2.extend_from_slice(&2u64.to_be_bytes());
    env2.extend_from_slice(&[2u8; 64]);
    let advance_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri(format!("/v1/relay/{ch0}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &cap0)
        .header("X-Prism-Relay-Sequence", "2")
        .body(Body::from(env2))
        .unwrap();
    assert_eq!(
        handle(State(service.clone()), advance_req).await.status(),
        StatusCode::OK
    );
    assert!(bus_rx.try_recv().is_ok());

    // Out-of-order older sequence 1 -> 409 Conflict with current head (sequence: 2).
    let stale_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri(format!("/v1/relay/{ch0}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Prism-Relay-Capability", &cap0)
        .header("X-Prism-Relay-Sequence", "1")
        .body(Body::from(env1))
        .unwrap();
    let stale_res = handle(State(service.clone()), stale_req).await;
    assert_eq!(stale_res.status(), StatusCode::CONFLICT);
    let stale_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(stale_res.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(stale_json["code"], "stale_relay_sequence");
    assert_eq!(stale_json["head"]["sequence"], 2);

    // 3. Household storage quota rejection (507) rolls back atomically without data loss.
    let mut big_backup = b"PRISM\x01\x02".to_vec();
    big_backup.extend_from_slice(&[0x55; 3800]);
    let quota_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/v1/backups")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(big_backup))
        .unwrap();
    let quota_res = handle(State(service.clone()), quota_req).await;
    assert_eq!(quota_res.status(), StatusCode::INSUFFICIENT_STORAGE);
    let quota_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(quota_res.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(quota_json["code"], "storage_quota_exceeded");
    assert_eq!(quota_json["limit_bytes"], 4096);

    // 4. Oversized payload without Content-Length returns 413 Payload Too Large.
    let oversized_body = vec![b'x'; 5000];
    let oversize_req = Request::builder()
        .method(axum::http::Method::POST)
        .uri("/v1/hub-name")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(oversized_body))
        .unwrap();
    let oversize_res = handle(State(service.clone()), oversize_req).await;
    assert_eq!(oversize_res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let oversize_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(oversize_res.into_body(), 4096).await.unwrap()).unwrap();
    assert_eq!(oversize_json["code"], "payload_too_large");

    // 5. SQLITE_BUSY error maps cleanly to 503 Service Unavailable + Retry-After.
    let busy_resp = map_store_error(&StoreError::Busy);
    assert_eq!(busy_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(busy_resp.headers().contains_key(header::RETRY_AFTER));
    let busy_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(busy_resp.into_body(), 1024).await.unwrap()).unwrap();
    assert_eq!(busy_json["code"], "storage_busy");

    // 6. Per-device write rate limiter returns 429 Too Many Requests + Retry-After.
    service = service.with_rate_limiter(Arc::new(TenantRateLimiter::with_limits(2, 10)));
    for attempt in 0..3 {
        let mut small = b"PRISM\x01\x02".to_vec();
        small.extend_from_slice(&[attempt; 40]);
        let req = Request::builder()
            .method(axum::http::Method::POST)
            .uri("/v1/backups")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(small))
            .unwrap();
        let res = handle(State(service.clone()), req).await;
        if attempt < 2 {
            assert_eq!(res.status(), StatusCode::OK);
        } else {
            assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
            assert!(res.headers().contains_key(header::RETRY_AFTER));
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(res.into_body(), 1024).await.unwrap()).unwrap();
            assert_eq!(body["code"], "rate_limited");
        }
    }
}

#[tokio::test]
async fn websocket_stream_reaps_silent_zombie_socket_and_releases_slot() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();
    let (secret, _) = store.create_pairing().unwrap();
    let token = "1".repeat(64);
    let vault_id = store
        .pair(PairRequest {
            invitation: secret,
            token: token.clone(),
            name: "Zombie Phone".into(),
        })
        .unwrap();
    drop(store);

    let svc_for_route = service.clone();
    let vault_for_route = vault_id.clone();
    let app = Router::new().route(
        "/v1/stream",
        axum::routing::get(move |ws: WebSocketUpgrade| {
            let svc = svc_for_route.clone();
            let vid = vault_for_route.clone();
            async move {
                let permit = svc.gateway.relay_bus.try_acquire_ws_slot().unwrap();
                ws.on_upgrade(move |socket| {
                    handle_stream_socket_with_timeouts(
                        socket,
                        svc,
                        vid,
                        permit,
                        Duration::from_millis(40),
                        Duration::from_millis(140),
                        Duration::from_secs(1),
                    )
                })
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Connect using a raw TCP stream after manual WebSocket upgrade so nothing auto-replies Pong.
    let req = format!("ws://{addr}/v1/stream")
        .into_client_request()
        .unwrap();
    let (ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    // Hold the socket open without polling/reading (so no Pong or frames are ever sent).
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        service.gateway.relay_bus.ws_slots.available_permits(),
        MAX_WS_CLIENTS - 1
    );

    // Wait past the 140ms idle deadline; the server must drop the zombie socket and release its slot.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while service.gateway.relay_bus.ws_slots.available_permits() != MAX_WS_CLIENTS {
        assert!(
            tokio::time::Instant::now() < deadline,
            "silent zombie WebSocket was not reaped after idle_timeout"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    drop(ws_stream);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn websocket_stream_access_checker_runs_on_blocking_pool_and_closes_on_denial() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::{Message as WsMsg, client::IntoClientRequest};

    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();
    let (secret, _) = store.create_pairing().unwrap();
    let token = "2".repeat(64);
    let vault_id = store
        .pair(PairRequest {
            invitation: secret,
            token: token.clone(),
            name: "Cloud Phone".into(),
        })
        .unwrap();
    drop(store);

    let worker_thread_id = std::thread::current().id();
    let checker_ran_off_worker = Arc::new(AtomicBool::new(false));
    let ran_flag = Arc::clone(&checker_ran_off_worker);
    let checker_started = Arc::new(tokio::sync::Notify::new());
    let started_notify = Arc::clone(&checker_started);
    let service = service.with_access_checker(Arc::new(move || {
        ran_flag.store(
            std::thread::current().id() != worker_thread_id,
            Ordering::SeqCst,
        );
        started_notify.notify_one();
        std::thread::sleep(Duration::from_millis(120));
        Err(AccessDeniedInfo {
            code: "subscription_grace_readonly",
            access_state: "grace_readonly",
            grace_until: Some(1_800_000_000),
            error: "Cloud Hub subscription expired.",
        })
    }));

    let svc_for_route = service.clone();
    let vault_for_route = vault_id.clone();
    let app = Router::new().route(
        "/v1/stream",
        axum::routing::get(move |ws: WebSocketUpgrade| {
            let svc = svc_for_route.clone();
            let vid = vault_for_route.clone();
            async move {
                let permit = svc.gateway.relay_bus.try_acquire_ws_slot().unwrap();
                ws.on_upgrade(move |socket| {
                    handle_stream_socket_with_timeouts(
                        socket,
                        svc,
                        vid,
                        permit,
                        Duration::from_millis(40),
                        Duration::from_secs(5),
                        Duration::from_secs(2),
                    )
                })
            }
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let req = format!("ws://{addr}/v1/stream")
        .into_client_request()
        .unwrap();
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();

    // Wait until access_checker starts its 120ms sleep, then verify the single Tokio worker
    // remains responsive (a 15ms async sleep finishes well before the 120ms blocking call).
    tokio::time::timeout(Duration::from_secs(2), checker_started.notified())
        .await
        .unwrap();
    let tick_start = tokio::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert!(
        tick_start.elapsed() < Duration::from_millis(90),
        "blocking access_checker stalled the Tokio async worker thread ({:?})",
        tick_start.elapsed()
    );
    assert!(
        checker_ran_off_worker.load(Ordering::SeqCst),
        "access_checker must execute on the blocking thread pool"
    );

    // Expect entitlement_changed frame followed by Close.
    let mut saw_entitlement = false;
    while let Ok(Some(Ok(frame))) =
        tokio::time::timeout(Duration::from_secs(2), ws_stream.next()).await
    {
        if let WsMsg::Text(text) = frame {
            let json: serde_json::Value = serde_json::from_str(&text).unwrap();
            if json["type"] == "entitlement_changed" {
                assert_eq!(json["code"], "subscription_grace_readonly");
                saw_entitlement = true;
            }
        } else if matches!(frame, WsMsg::Close(_)) {
            break;
        }
    }
    assert!(
        saw_entitlement,
        "expected entitlement_changed event before close"
    );
    server.abort();
}

#[test]
fn relay_event_bus_evicts_oldest_generation_without_clearing_recent_channels() {
    let bus = RelayEventBus::default();
    for i in 0..(MAX_RECENT_CHANNELS + 50) {
        let ch = format!("{i:064x}");
        bus.notify(&ch);
    }
    // Oldest 50 channels were evicted; the newest MAX_RECENT_CHANNELS remain intact.
    let oldest = format!("{:064x}", 0usize);
    let evicted_edge = format!("{:064x}", 49usize);
    let kept_edge = format!("{:064x}", 50usize);
    let newest = format!("{:064x}", MAX_RECENT_CHANNELS + 49);
    assert!(bus.changed_since(&[oldest, evicted_edge], 0).is_empty());
    assert_eq!(
        bus.changed_since(&[kept_edge.clone(), newest.clone()], 0),
        vec![kept_edge, newest]
    );
}

#[tokio::test]
async fn relay_wait_uses_dedicated_slots_and_does_not_starve_normal_http_requests() {
    let (dir, service) = test_service();
    let mut store = Store::open(dir.path()).unwrap();
    store.set_network_enabled(true).unwrap();
    let token = "b".repeat(64);
    let (invitation, _) = store.create_pairing().unwrap();
    let _vault = store
        .pair(PairRequest {
            invitation,
            name: "Phone".into(),
            token: token.clone(),
        })
        .unwrap();
    drop(store);

    // Tight normal-request concurrency limit (1 slot) to prove /v1/relay/wait does not consume it.
    let service = service.with_slots(Arc::new(Semaphore::new(1)));
    let channel = "a".repeat(64);

    // Hold 3 concurrent /v1/relay/wait long-polls in flight.
    let mut waiters = Vec::new();
    for _ in 0..3 {
        let svc = service.clone();
        let ch = channel.clone();
        let tok = token.clone();
        waiters.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(axum::http::Method::POST)
                .uri("/v1/relay/wait")
                .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    serde_json::json!({
                        "channels": [ch],
                        "since": 0,
                        "timeout_ms": 2_000
                    })
                    .to_string(),
                ))
                .unwrap();
            handle_inner(svc, req, false).await
        }));
    }

    // Wait until all 3 wait_slots are occupied.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while service.gateway.relay_bus.wait_slots.available_permits() != MAX_WAIT_CLIENTS - 3 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected 3 active wait permits"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Normal service.slots permit must still be 100% available!
    assert_eq!(service.slots.available_permits(), 1);

    let normal_req = Request::builder()
        .method(axum::http::Method::GET)
        .uri("/v1/backups")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let normal_resp = handle_inner(service.clone(), normal_req, false).await;
    assert_eq!(normal_resp.status(), StatusCode::OK);

    // Wake the waiters immediately by notifying the channel.
    service.gateway.relay_bus.notify(&channel);
    for waiter in waiters {
        let resp = waiter.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    assert_eq!(
        service.gateway.relay_bus.wait_slots.available_permits(),
        MAX_WAIT_CLIENTS
    );
}
