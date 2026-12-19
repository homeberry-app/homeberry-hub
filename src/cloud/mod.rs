//! Zero-knowledge multi-tenant Cloud Hub (`homeberry-hub serve-cloud`).
//!
//! Architecture & trust boundaries:
//! - Strict per-tenant storage isolation: every household lives under
//!   `<data_dir>/tenants/<64-hex-tenant-id>/` with its own private SQLite DB (`0700`),
//!   its own `PresenceHub`, its own `RelayEventBus`, its own `Enrollments`, and scoped
//!   per-device bearer tokens. Zero shared household SQL tables exist.
//! - Isolated control plane (`<data_dir>/cloud-control.sqlite`, `0600`): stores ONLY
//!   hashed OAuth subject IDs, subscription/grace state, Hub ownership/membership roles
//!   (max 3 Hubs per account), web sessions, and member invites. Never holds notes,
//!   recovery keys, or plaintext.
//! - Zero-knowledge content: reuses `gateway::handle_cloud_device_request` directly so
//!   every backup archive and sync mailbox envelope is validated ciphertext encrypted
//!   on the user's devices before upload.
//! - 30-day read-only grace period: when a subscription lapses, writes and `/v1/stream`
//!   return `402 Payment Required` while backup downloads and encrypted vault exports
//!   remain open for 30 days so users can renew or migrate to self-hosted cleanly.

mod apple_jws;
mod auth;
mod config;
mod http;
mod hubs;
#[cfg(test)]
mod launch_readiness_tests;
mod members;
mod policy;
mod state;
#[cfg(test)]
mod tests;
mod webhooks;

pub use config::CloudConfig;
#[cfg(test)]
pub use config::derive_tenant_id;
#[allow(unused_imports)]
pub use state::{CloudState, CloudStateInner};

#[cfg(test)]
use config::CLOUD_SESSION_COOKIE;
#[cfg(test)]
use homeberry_hub::private_directory;

#[allow(unused_imports)]
use http::{
    access_denied_info, access_denied_response, cloud_coded_err, cloud_err, delete_account_json,
    extract_cloud_session_cookie, format_cloud_pairing_code, handle_health, handle_mode,
    handle_static_asset, handle_tenant_route, is_safe_tenant_path_segment, rate_limited_response,
    render_qr_svg, require_session,
};

use crate::cloud_oauth::OAuthProvider;
use axum::{
    Router,
    routing::{any, delete, get, patch, post},
};
use homeberry_hub::Result;
use tokio::net::TcpListener;

pub fn cloud_router(state: CloudState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/api/mode", get(handle_mode))
        // OAuth flows
        .route("/auth/apple/start", get(auth::handle_apple_oauth_start))
        .route(
            "/auth/apple/callback",
            post(auth::handle_apple_oauth_callback),
        )
        // App Store Server Notifications V2 & entitlement refresh
        .route(
            "/v1/cloud/webhooks/apple",
            post(webhooks::handle_apple_server_notification_v2),
        )
        .route(
            "/v1/cloud/entitlement/refresh",
            post(webhooks::handle_entitlement_refresh),
        )
        // Native app Cloud APIs
        .route("/v1/cloud/provision", post(auth::handle_provision))
        .route(
            "/v1/cloud/auth/apple-native",
            post(auth::handle_apple_native_auth),
        )
        .route("/v1/cloud/discover", post(auth::handle_cloud_discover))
        .route(
            "/v1/cloud/account/delete",
            post(auth::handle_native_delete_account),
        )
        .route(
            "/v1/cloud/account",
            delete(auth::handle_native_delete_account),
        )
        .route(
            "/v1/cloud/hubs/create",
            post(auth::handle_native_create_hub),
        )
        .route(
            "/v1/cloud/hubs/{tenant_id}/pairing-code",
            post(auth::handle_device_create_pairing_code),
        )
        // Web Dashboard multi-tenant APIs (session cookie + CSRF)
        .route("/api/cloud/logout", post(auth::handle_cloud_logout))
        .route(
            "/api/cloud/me",
            get(hubs::handle_cloud_me).delete(hubs::handle_cloud_delete_me),
        )
        .route(
            "/api/cloud/redeem-invite",
            post(hubs::handle_cloud_redeem_invite),
        )
        .route("/api/cloud/hubs", post(hubs::handle_cloud_create_hub))
        .route(
            "/api/cloud/hubs/{tenant_id}",
            patch(hubs::handle_cloud_update_hub).delete(hubs::handle_cloud_delete_hub),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/status",
            get(hubs::handle_cloud_hub_status),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/logs",
            get(hubs::handle_cloud_hub_logs),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/pairing",
            post(hubs::handle_cloud_hub_pairing),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/export",
            get(hubs::handle_cloud_export_vault),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/devices/{device_id}/revoke",
            post(hubs::handle_cloud_revoke_device),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/devices/{device_id}",
            patch(hubs::handle_cloud_rename_device),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/enroll/{enroll_id}/approve",
            post(hubs::handle_cloud_approve_enroll),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/enroll/{enroll_id}/reject",
            post(hubs::handle_cloud_reject_enroll),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members",
            get(members::handle_cloud_list_members),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members/invite",
            post(members::handle_cloud_invite_member),
        )
        .route(
            "/api/cloud/hubs/{tenant_id}/members/{account_id}",
            patch(members::handle_cloud_update_member_role)
                .delete(members::handle_cloud_remove_member),
        )
        .route(
            "/api/cloud/invites/accept",
            post(members::handle_cloud_accept_invite),
        )
        // Isolated per-tenant device sync/backup/stream routes
        .route("/t/{tenant_id}/{*rest}", any(handle_tenant_route))
        // Embedded Web Dashboard SPA static assets
        .route("/", get(handle_static_asset).head(handle_static_asset))
        .route(
            "/favicon.ico",
            get(handle_static_asset).head(handle_static_asset),
        )
        .route(
            "/manifest.webmanifest",
            get(handle_static_asset).head(handle_static_asset),
        )
        .route("/sw.js", get(handle_static_asset).head(handle_static_asset))
        .route(
            "/admin/{*asset}",
            get(handle_static_asset).head(handle_static_asset),
        )
        .with_state(state)
}

pub fn run_serve_cloud() -> Result<()> {
    let config = CloudConfig::from_env()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(32)
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let state = CloudState::new(config.clone())?;
        let listener = TcpListener::bind(config.listen).await?;
        println!(
            "Homeberry Cloud Hub v{} listening on {} (public: {}, tenants: {}, apple_oauth: {})",
            env!("CARGO_PKG_VERSION"),
            listener.local_addr()?,
            config.public_url,
            state.count_existing_tenants(),
            state.apple_oauth.is_web_configured()
        );
        axum::serve(listener, cloud_router(state)).await?;
        Ok(())
    })
}
