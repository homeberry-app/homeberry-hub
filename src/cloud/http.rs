use crate::cloud_control::{
    CloudSessionInfo, DeletedAccountRecord, MAX_HUBS_PER_ACCOUNT, TenantWriteAccess,
};
use crate::cloud_oauth::OAuthProvider;
use axum::{
    Json,
    body::{Body, to_bytes},
    extract::{Path as AxumPath, Request, State},
    http::{Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use homeberry_hub::{Result, Store, web_assets};
use qrcode::{QrCode, render::svg};
use serde::Serialize;

use super::CloudState;
use super::config::{CLOUD_CSP, CLOUD_SESSION_COOKIE, ct_eq_str};

pub(super) fn is_safe_tenant_path_segment(tenant_id: &str) -> bool {
    !tenant_id.is_empty()
        && tenant_id != "."
        && tenant_id != ".."
        && !tenant_id.contains(['/', '\\'])
}

pub(super) fn delete_account_json(record: &DeletedAccountRecord) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "deleted_account": record.deleted_account,
        "deleted_hubs": record.deleted_tenant_ids.len() as u64,
        "removed_memberships": record.removed_memberships,
    })
}

pub(super) fn cloud_err(status: StatusCode, error: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": error.into() })),
    )
        .into_response()
}

pub(super) fn cloud_coded_err(
    status: StatusCode,
    code: &'static str,
    error: impl Into<String>,
) -> Response {
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "code": code,
            "error": error.into(),
        })),
    )
        .into_response()
}

pub(super) fn rate_limited_response(retry_after: u64, message: &str) -> Response {
    let mut resp = cloud_coded_err(StatusCode::TOO_MANY_REQUESTS, "rate_limited", message);
    if let Ok(val) = header::HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

pub(super) fn access_denied_info(access: &TenantWriteAccess) -> crate::gateway::AccessDeniedInfo {
    match access {
        TenantWriteAccess::Allowed { .. } => crate::gateway::AccessDeniedInfo {
            code: "active",
            access_state: "active",
            grace_until: None,
            error: "",
        },
        TenantWriteAccess::GraceReadonly {
            grace_until,
            in_billing_retry: true,
        } => crate::gateway::AccessDeniedInfo {
            code: "subscription_billing_retry",
            access_state: "billing_retry",
            grace_until: Some(*grace_until),
            error: "Cloud Hub subscription renewal failed — billing retry and 30-day read-only grace active. Backups remain downloadable while Apple retries payment.",
        },
        TenantWriteAccess::GraceReadonly {
            grace_until,
            in_billing_retry: false,
        } => crate::gateway::AccessDeniedInfo {
            code: "subscription_grace_readonly",
            access_state: "grace_readonly",
            grace_until: Some(*grace_until),
            error: "Cloud Hub subscription expired — read-only grace period active. Backups remain downloadable for 30 days. Renew or switch to a self-hosted Hub.",
        },
        TenantWriteAccess::Revoked { .. } => crate::gateway::AccessDeniedInfo {
            code: "subscription_revoked",
            access_state: "revoked",
            grace_until: None,
            error: "Cloud Hub subscription was refunded or revoked (including Apple Family Sharing changes). Renew in Homeberry or switch to a self-hosted Hub.",
        },
        TenantWriteAccess::Expired => crate::gateway::AccessDeniedInfo {
            code: "subscription_expired",
            access_state: "expired",
            grace_until: None,
            error: "Cloud Hub subscription expired. Renew in Homeberry or switch to a self-hosted Hub.",
        },
    }
}

pub(super) fn access_denied_response(access: &TenantWriteAccess) -> Response {
    let info = access_denied_info(access);
    let mut body = serde_json::json!({
        "ok": false,
        "code": info.code,
        "access_state": info.access_state,
        "error": info.error,
    });
    if let Some(grace_until) = info.grace_until
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("grace_until".into(), serde_json::json!(grace_until));
    }
    if let TenantWriteAccess::GraceReadonly {
        in_billing_retry, ..
    } = access
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert(
            "in_billing_retry".into(),
            serde_json::json!(in_billing_retry),
        );
    }
    if let TenantWriteAccess::Revoked {
        revoked_at: Some(ts),
    } = access
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("revoked_at".into(), serde_json::json!(ts));
    }
    (StatusCode::PAYMENT_REQUIRED, Json(body)).into_response()
}

fn cloud_static_response(
    status: StatusCode,
    body: impl Into<Body>,
    content_type: &'static str,
) -> Response {
    let mut response = (status, body.into()).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static(content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(CLOUD_CSP),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

pub(super) fn extract_cloud_session_cookie(headers: &axum::http::HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some(val) = trimmed.strip_prefix(&format!("{CLOUD_SESSION_COOKIE}="))
                && !val.is_empty()
            {
                return Some(val.to_owned());
            }
        }
    }
    None
}

pub(super) async fn require_session(
    state: &CloudState,
    headers: &axum::http::HeaderMap,
    require_csrf: bool,
) -> std::result::Result<(CloudSessionInfo, String), Box<Response>> {
    let Some(token) = extract_cloud_session_cookie(headers) else {
        return Err(Box::new(cloud_err(
            StatusCode::UNAUTHORIZED,
            "sign in required",
        )));
    };
    let token_clone = token.clone();
    let state_clone = state.clone();
    let session = tokio::task::spawn_blocking(move || -> Result<Option<CloudSessionInfo>> {
        let mut control = state_clone.open_control()?;
        control.validate_session(&token_clone)
    })
    .await
    .map_err(|_| {
        Box::new(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session lookup failed",
        ))
    })?
    .map_err(|_| {
        Box::new(cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "session lookup failed",
        ))
    })?;

    let Some(session) = session else {
        return Err(Box::new(cloud_err(
            StatusCode::UNAUTHORIZED,
            "session expired",
        )));
    };

    if require_csrf {
        let csrf = headers
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !ct_eq_str(csrf, &session.csrf_token) {
            return Err(Box::new(cloud_err(
                StatusCode::FORBIDDEN,
                "invalid CSRF token",
            )));
        }
    }

    Ok((session, token))
}

pub(super) fn render_qr_svg(code: &str) -> Result<String> {
    let qr = QrCode::new(code.as_bytes()).map_err(|_| "failed to encode QR code")?;
    let image = qr
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#111111"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

pub(super) fn format_cloud_pairing_code(endpoint: &str, secret: &str, expires: i64) -> String {
    format!("homeberry-cloud:v1|{endpoint}|{secret}|{expires}")
}

#[derive(Serialize)]
pub(super) struct CloudHealthResponse {
    ok: bool,
    mode: &'static str,
    version: &'static str,
    public_url: String,
    tenants: usize,
    apple_storekit2: bool,
    invite_enabled: bool,
    oauth_configured: bool,
}

pub(super) async fn handle_health(State(state): State<CloudState>) -> Json<CloudHealthResponse> {
    Json(CloudHealthResponse {
        ok: true,
        mode: "cloud",
        version: env!("CARGO_PKG_VERSION"),
        public_url: state.config.public_url.clone(),
        tenants: state.count_existing_tenants(),
        apple_storekit2: true,
        invite_enabled: !state.config.invite_codes.is_empty(),
        oauth_configured: state.apple_oauth.is_web_configured(),
    })
}

pub(super) async fn handle_mode(State(state): State<CloudState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "mode": "cloud",
        "version": env!("CARGO_PKG_VERSION"),
        "public_url": state.config.public_url,
        "max_hubs_per_account": MAX_HUBS_PER_ACCOUNT,
        "default_quota_bytes": state.config.default_quota_bytes,
        "apple_storekit2": true,
        "invite_enabled": !state.config.invite_codes.is_empty(),
        "oauth_providers": [state.apple_oauth.info()],
    }))
}

pub(super) async fn handle_static_asset(request: Request) -> Response {
    let method = request.method().clone();
    if !matches!(method, Method::GET | Method::HEAD) {
        return cloud_err(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let path = request.uri().path();
    let Some(asset) = web_assets::lookup(path) else {
        return cloud_err(StatusCode::NOT_FOUND, "not found");
    };
    let body: &'static [u8] = if method == Method::HEAD {
        &[]
    } else {
        asset.bytes
    };
    let mut resp = cloud_static_response(StatusCode::OK, body, asset.content_type);
    if asset.is_service_worker {
        resp.headers_mut().insert(
            header::HeaderName::from_static("service-worker-allowed"),
            header::HeaderValue::from_static("/"),
        );
    }
    resp
}

pub(super) async fn handle_tenant_route(
    State(state): State<CloudState>,
    AxumPath((tenant_id, rest)): AxumPath<(String, String)>,
    mut request: Request,
) -> Response {
    let Some(mut service) = state.get_or_load_tenant_service(&tenant_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "code": "tenant_not_found", "error": "tenant not found" })),
        )
            .into_response();
    };

    // Strip `/t/{tenant_id}` prefix cleanly while preserving query string.
    let rewritten_path = if let Some(query) = request.uri().query() {
        format!("/{rest}?{query}")
    } else {
        format!("/{rest}")
    };
    let Ok(new_uri) = rewritten_path.parse::<Uri>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({ "ok": false, "code": "invalid_path", "error": "invalid path" }),
            ),
        )
            .into_response();
    };
    *request.uri_mut() = new_uri;

    let inner_path = request.uri().path().to_owned();
    // Never expose admin endpoints on public multi-tenant routes.
    if inner_path.starts_with("/admin/") || inner_path == "/" {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "code": "not_found", "error": "not found" })),
        )
            .into_response();
    }

    // Resolve cached entitlement & household quota policy (fails closed with 503 if control DB is unavailable).
    let policy = match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(p)) => p,
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    };

    let is_grace_readable = matches!(*request.method(), Method::GET | Method::HEAD)
        && (inner_path == "/v1/backups"
            || inner_path.starts_with("/v1/backups/")
            || inner_path == "/v1/manage/overview");

    match &policy.access {
        TenantWriteAccess::Allowed { .. } => {}
        TenantWriteAccess::GraceReadonly { .. } => {
            if !is_grace_readable {
                let info = access_denied_info(&policy.access);
                service.gateway.events.record(
                    "warn",
                    "billing",
                    format!("Blocked sync/write during read-only grace ({})", info.code),
                );
                return access_denied_response(&policy.access);
            }
        }
        TenantWriteAccess::Revoked { .. } | TenantWriteAccess::Expired => {
            let info = access_denied_info(&policy.access);
            service.gateway.events.record(
                "warn",
                "billing",
                format!("Blocked tenant request ({})", info.code),
            );
            return access_denied_response(&policy.access);
        }
    }

    let is_quota_mutating = *request.method() == Method::POST
        && (inner_path == "/v1/backups"
            || inner_path
                .strip_prefix("/v1/relay/")
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())));

    let mut _quota_guard = None;
    if is_quota_mutating {
        let state_clone = state.clone();
        let tid = tenant_id.clone();
        let default_quota = state.config.default_quota_bytes;
        let scope_res =
            tokio::task::spawn_blocking(move || -> Result<Option<(String, i64, Vec<String>)>> {
                let mut control = state_clone.open_control()?;
                control.account_owned_quota_scope(&tid, default_quota)
            })
            .await;
        let scope = match scope_res {
            Ok(Ok(s)) => s,
            _ => {
                let mut resp = cloud_coded_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "control_store_busy",
                    "Cloud Hub control store is temporarily busy; retry shortly.",
                );
                resp.headers_mut()
                    .insert(header::RETRY_AFTER, header::HeaderValue::from_static("2"));
                return resp;
            }
        };
        if let Some((owner_id, shared_quota, owned_tids)) = scope {
            let lock = state.account_quota_lock(&owner_id);
            _quota_guard = Some(lock.lock_owned().await);
            let state_clone = state.clone();
            let current_tid = tenant_id.clone();
            let sibling_res = tokio::task::spawn_blocking(move || -> Result<i64> {
                let mut external = 0i64;
                for sib_tid in &owned_tids {
                    if sib_tid == &current_tid {
                        continue;
                    }
                    let dir = state_clone.tenant_dir(sib_tid);
                    if dir.is_dir() {
                        let mut store = Store::open(&dir)?;
                        external = external.saturating_add(store.storage_usage_bytes()?);
                    }
                }
                Ok(external)
            })
            .await;
            let external_used = match sibling_res {
                Ok(Ok(bytes)) => bytes,
                _ => {
                    return cloud_coded_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "storage_busy",
                        "Hub storage is temporarily busy; retry shortly.",
                    );
                }
            };
            service.tenant_quota_bytes = Some(shared_quota);
            service.external_used_bytes = external_used;
        } else {
            service.tenant_quota_bytes = Some(policy.quota_bytes);
            service.external_used_bytes = 0;
        }
    } else {
        service.tenant_quota_bytes = Some(policy.quota_bytes);
        service.external_used_bytes = 0;
    }

    let response = crate::gateway::handle_cloud_device_request(service, request).await;
    drop(_quota_guard);
    if inner_path == "/v1/manage/overview" && response.status() == StatusCode::OK {
        if let Ok(body_bytes) = to_bytes(response.into_body(), 512 * 1024).await
            && let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&body_bytes)
        {
            let state_clone = state.clone();
            let tid = tenant_id.clone();
            let linked = tokio::task::spawn_blocking(move || -> bool {
                state_clone
                    .open_control()
                    .and_then(|mut c| c.tenant_has_owner(&tid))
                    .unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if let Some(obj) = json.as_object_mut() {
                obj.insert("apple_linked".into(), serde_json::Value::Bool(linked));
                obj.insert(
                    "access_state".into(),
                    serde_json::json!(policy.access.access_state_str()),
                );
                obj.insert(
                    "grace_until".into(),
                    serde_json::json!(policy.access.grace_until()),
                );
                obj.insert("quota_bytes".into(), serde_json::json!(policy.quota_bytes));
            }
            return Json(json).into_response();
        }
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "overview encoding failed" })),
        )
            .into_response();
    }
    response
}
