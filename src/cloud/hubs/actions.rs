use crate::cloud_control::TenantWriteAccess;
use axum::{
    Json,
    body::{Body, Bytes, to_bytes},
    extract::{Path as AxumPath, Query, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use flate2::{Compression, write::GzEncoder};
use homeberry_hub::{HubConfig, Result, SnapshotExportMeta, Store, lock_unpoisoned, now_seconds};
use serde::Deserialize;
use std::io::Write;

use crate::cloud::{
    CloudState, access_denied_response, cloud_err, format_cloud_pairing_code, render_qr_svg,
    require_session,
};

use super::require_hub_role;

#[derive(Deserialize)]
pub(in crate::cloud) struct LogsQuery {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

pub(in crate::cloud) async fn handle_cloud_hub_logs(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    Query(filter): Query<LogsQuery>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let q_lower = filter
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let events: Vec<_> = service
        .gateway
        .events
        .recent()
        .into_iter()
        .filter(|e| {
            filter
                .category
                .as_deref()
                .filter(|c| !c.is_empty() && *c != "all")
                .is_none_or(|c| e.category.eq_ignore_ascii_case(c))
        })
        .filter(|e| {
            filter
                .level
                .as_deref()
                .filter(|l| !l.is_empty() && *l != "all")
                .is_none_or(|l| e.level.eq_ignore_ascii_case(l))
        })
        .filter(|e| {
            q_lower.as_deref().is_none_or(|q| {
                e.message.to_ascii_lowercase().contains(q)
                    || e.category.to_ascii_lowercase().contains(q)
            })
        })
        .collect();
    Json(serde_json::json!({ "ok": true, "events": events })).into_response()
}

pub(in crate::cloud) async fn handle_cloud_hub_pairing(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let dir = service.directory.clone();
    let endpoint = format!("{}/t/{tenant_id}", state.config.public_url);
    let outcome = tokio::task::spawn_blocking(move || -> Result<(String, i64)> {
        let mut store = Store::open(&dir)?;
        store.create_discovery_pairing()
    })
    .await;

    match outcome {
        Ok(Ok((secret, expires))) => {
            let pairing_code = format_cloud_pairing_code(&endpoint, &secret, expires);
            let qr_svg = render_qr_svg(&pairing_code).unwrap_or_default();
            service
                .gateway
                .events
                .record("info", "pair", "Generated web dashboard pairing code");
            Json(serde_json::json!({
                "ok": true,
                "pairing_code": pairing_code,
                "qr_svg": qr_svg,
                "endpoint": endpoint,
                "expires": expires,
            }))
            .into_response()
        }
        _ => cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not create pairing code",
        ),
    }
}

pub(in crate::cloud) async fn handle_cloud_revoke_device(
    State(state): State<CloudState>,
    AxumPath((tenant_id, device_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    let dir = service.directory.clone();
    let dev = device_id.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<bool> {
        let mut store = Store::open(&dir)?;
        store.revoke(&dev)
    })
    .await;
    match res {
        Ok(Ok(revoked)) => {
            if revoked {
                service.gateway.relay_bus.notify_device_revoked(&device_id);
                service.gateway.events.record(
                    "warn",
                    "devices",
                    "Revoked paired device via web dashboard",
                );
            }
            Json(serde_json::json!({ "ok": true, "revoked": revoked })).into_response()
        }
        _ => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "revoke failed"),
    }
}

#[derive(Deserialize)]
struct RenameDevicePayload {
    name: String,
}

pub(in crate::cloud) async fn handle_cloud_rename_device(
    State(state): State<CloudState>,
    AxumPath((tenant_id, device_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let Ok(body) = to_bytes(request.into_body(), 2048).await else {
        return cloud_err(StatusCode::BAD_REQUEST, "invalid request body");
    };
    let Ok(payload) = serde_json::from_slice::<RenameDevicePayload>(&body) else {
        return cloud_err(StatusCode::BAD_REQUEST, "name required");
    };
    let dir = service.directory.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut store = Store::open(&dir)?;
        store.rename_device(&device_id, &payload.name)
    })
    .await;
    match res {
        Ok(Ok(())) => Json(serde_json::json!({ "ok": true })).into_response(),
        Ok(Err(err)) => cloud_err(StatusCode::BAD_REQUEST, err.to_string()),
        Err(_) => cloud_err(StatusCode::INTERNAL_SERVER_ERROR, "rename failed"),
    }
}

pub(in crate::cloud) async fn handle_cloud_approve_enroll(
    State(state): State<CloudState>,
    AxumPath((tenant_id, enroll_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy)) if policy.access.is_allowed() => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    if !service
        .gateway
        .enrollments
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .waiting(&enroll_id)
    {
        return cloud_err(
            StatusCode::NOT_FOUND,
            "enrollment request expired or not found",
        );
    }
    let dir = service.directory.clone();
    let pairing = tokio::task::spawn_blocking(move || -> Result<(String, i64)> {
        let mut store = Store::open(&dir)?;
        store.create_discovery_pairing()
    })
    .await;
    let Ok(Ok((code, expires))) = pairing else {
        return cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not approve device",
        );
    };
    if let Err(err) =
        lock_unpoisoned(&service.gateway.enrollments).approve(&enroll_id, code, expires)
    {
        return cloud_err(StatusCode::BAD_REQUEST, err.to_string());
    }
    service.gateway.events.record(
        "info",
        "enroll",
        "Approved pending device via web dashboard",
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

pub(in crate::cloud) async fn handle_cloud_reject_enroll(
    State(state): State<CloudState>,
    AxumPath((tenant_id, enroll_id)): AxumPath<(String, String)>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), true).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    lock_unpoisoned(&service.gateway.enrollments).reject(&enroll_id);
    service.gateway.events.record(
        "info",
        "enroll",
        "Rejected pending device via web dashboard",
    );
    Json(serde_json::json!({ "ok": true })).into_response()
}

const EXPORT_STREAM_CHUNK_BYTES: usize = 64 * 1024;

struct ChunkedChannelWriter {
    tx: tokio::sync::mpsc::Sender<std::result::Result<Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl ChunkedChannelWriter {
    fn new(tx: tokio::sync::mpsc::Sender<std::result::Result<Bytes, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(EXPORT_STREAM_CHUNK_BYTES),
        }
    }

    fn send_chunk(&self, data: Vec<u8>) -> std::io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.tx
            .blocking_send(Ok(Bytes::from(data)))
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "client disconnected"))
    }
}

impl Write for ChunkedChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(buf);
        while self.buf.len() >= EXPORT_STREAM_CHUNK_BYTES {
            let chunk: Vec<u8> = self.buf.drain(..EXPORT_STREAM_CHUNK_BYTES).collect();
            self.send_chunk(chunk)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.send_chunk(chunk)?;
        }
        Ok(())
    }
}

fn is_broken_pipe_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cursor: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cursor {
        if let Some(ioe) = e.downcast_ref::<std::io::Error>()
            && ioe.kind() == std::io::ErrorKind::BrokenPipe
        {
            return true;
        }
        cursor = e.source();
    }
    false
}

fn append_tar_entry<W: Write>(
    tar: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
    mtime: u64,
) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o600);
    header.set_mtime(mtime);
    header.set_cksum();
    tar.append_data(&mut header, path, data)?;
    Ok(())
}

pub(in crate::cloud) async fn handle_cloud_export_vault(
    State(state): State<CloudState>,
    AxumPath(tenant_id): AxumPath<String>,
    request: Request,
) -> Response {
    let (session, _) = match require_session(&state, request.headers(), false).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err(resp) = require_hub_role(&state, &session.account_id, &tenant_id, false).await {
        return *resp;
    }
    let Some(service) = state.get_or_load_tenant_service(&tenant_id) else {
        return cloud_err(StatusCode::NOT_FOUND, "hub not found");
    };
    match state.resolve_tenant_policy(&tenant_id).await {
        Ok(Some(policy))
            if matches!(
                policy.access,
                TenantWriteAccess::Allowed { .. } | TenantWriteAccess::GraceReadonly { .. }
            ) => {}
        Ok(Some(policy)) => return access_denied_response(&policy.access),
        Ok(None) => return access_denied_response(&TenantWriteAccess::Expired),
        Err(resp) => return *resp,
    }
    let dir = service.directory.clone();
    let check_dir = dir.clone();
    let precheck = tokio::task::spawn_blocking(move || -> Result<()> {
        let _store = Store::open(&check_dir)?;
        Ok(())
    })
    .await;
    if !matches!(precheck, Ok(Ok(()))) {
        return cloud_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not build encrypted vault export",
        );
    }

    let tid = tenant_id.clone();
    let (tx, rx) = tokio::sync::mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(8);
    let err_tx = tx.clone();

    tokio::task::spawn_blocking(move || {
        let run = || -> Result<()> {
            let mut store = Store::open(&dir)?;
            let encoder = GzEncoder::new(ChunkedChannelWriter::new(tx), Compression::default());
            let tar = std::cell::RefCell::new(tar::Builder::new(encoder));
            let exported_at = now_seconds();
            let mtime = exported_at.max(0) as u64;

            store.stream_export_snapshots(
                |cfg: &HubConfig, metas: &[SnapshotExportMeta]| {
                    let total_bytes: i64 = metas.iter().map(|s| s.bytes).sum();
                    let manifest = serde_json::json!({
                        "format": "homeberry-encrypted-vault-export-v1",
                        "hub_name": cfg.name,
                        "tenant_id": tid,
                        "exported_at_unix": exported_at,
                        "zero_knowledge": true,
                        "snapshot_count": metas.len(),
                        "total_ciphertext_bytes": total_bytes,
                        "snapshots": metas.iter().map(|s| serde_json::json!({
                            "vault": s.vault,
                            "id": s.id,
                            "stored_at": s.stored_at,
                            "bytes": s.bytes,
                            "path": format!("snapshots/{}/{}.prismbackup", s.vault, s.id),
                        })).collect::<Vec<_>>(),
                    });
                    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
                    let readme = format!(
                        "Homeberry Encrypted Vault Export\n\
                         ================================\n\n\
                         Hub: {}\n\
                         Exported encrypted snapshots: {} ({} bytes)\n\n\
                         All .prismbackup files inside snapshots/ remain end-to-end encrypted with your\n\
                         personal Homeberry recovery key. Homeberry Cloud never had access to your notes.\n\n\
                         To migrate to a self-hosted Homeberry Hub:\n\
                         1. Run `homeberry-hub serve-household` on your Mac, Linux PC, NAS, or Raspberry Pi.\n\
                         2. In Homeberry on iPhone, iPad, or Mac, open Settings -> Homeberry Hub -> Switch Hub.\n\
                         3. Pair your new self-hosted Hub and complete a fresh encrypted backup.\n\
                         4. Keep this archive as an offline cold-storage copy of your previous encrypted backups.\n",
                        cfg.name,
                        metas.len(),
                        total_bytes
                    );
                    let mut tar_guard = tar.borrow_mut();
                    append_tar_entry(&mut tar_guard, "manifest.json", &manifest_bytes, mtime)?;
                    append_tar_entry(&mut tar_guard, "README.txt", readme.as_bytes(), mtime)?;
                    Ok(())
                },
                |meta: &SnapshotExportMeta, body: &[u8]| {
                    let entry_path = format!("snapshots/{}/{}.prismbackup", meta.vault, meta.id);
                    let mut tar_guard = tar.borrow_mut();
                    append_tar_entry(&mut tar_guard, &entry_path, body, mtime)
                },
            )?;

            let encoder = tar.into_inner().into_inner()?;
            let mut writer = encoder.finish()?;
            writer.flush()?;
            Ok(())
        };

        if let Err(err) = run()
            && !is_broken_pipe_error(err.as_ref())
        {
            let _ = err_tx.blocking_send(Err(std::io::Error::other(err.to_string())));
        }
    });

    service
        .gateway
        .events
        .record("info", "backups", "Exported encrypted vault tar.gz archive");
    let short_id = &tenant_id[..12.min(tenant_id.len())];
    let disposition = format!("attachment; filename=\"homeberry-vault-{short_id}.tar.gz\"");
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/gzip"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    if let Ok(val) = header::HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }
    resp
}
