mod native;
mod provision;

pub(super) use native::{
    handle_apple_native_auth, handle_cloud_discover, handle_native_create_hub,
    handle_native_delete_account,
};
pub(super) use provision::{handle_device_create_pairing_code, handle_provision};

use crate::cloud_control::EntitlementStatus;
use crate::cloud_oauth::{OAuthProvider, pkce_s256};
use axum::{
    Json,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{Result, lock_unpoisoned};
use serde::Deserialize;
use std::time::Duration;

use super::{CloudState, cloud_err, extract_cloud_session_cookie, rate_limited_response};

pub(super) async fn handle_apple_oauth_start(State(state): State<CloudState>) -> Response {
    if let Err(retry_after) = lock_unpoisoned(&state.auth_limiter).check() {
        return rate_limited_response(
            retry_after,
            "too many authentication requests; retry shortly",
        );
    }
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
