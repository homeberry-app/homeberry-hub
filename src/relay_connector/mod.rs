//! Embedded outbound PRLY0001 TLS 1.3 relay connector and zero-knowledge route enrollment.
//!
//! The Hub generates its own 32-byte route ID, Hub token, and Client token locally,
//! sending only SHA-256 hashes of the tokens to the relay provisioning API.
//! Raw capability tokens never touch the relay server; inner Hub TLS remains pinned
//! end-to-end between household devices and this Hub's local gateway port.

mod config;
#[cfg(test)]
mod tests;
mod tunnel;

use homeberry_hub::{Result, lock_unpoisoned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinSet};

pub use config::read_connector_config;

use config::{
    EnrollResponse, clear_connector_config, encode_hex, http_json_request, random_32,
    validate_api_url, write_connector_config,
};
use tunnel::{build_relay_tls, connect_one_worker};

pub const DEFAULT_RELAY_API_URL: &str = "https://relay.homeberry.app";

const WORKER_COUNT: usize = 12;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectorConfig {
    pub api_url: String,
    pub relay: String,
    pub server_name: String,
    pub endpoint: String,
    pub route: String,
    pub hub_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_pem: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct RelayStatus {
    pub enabled: bool,
    pub connected: bool,
    pub active_workers: usize,
    pub api_url: Option<String>,
    pub endpoint: Option<String>,
    pub default_api_url: String,
    pub last_error: Option<String>,
}

pub fn default_api_url() -> String {
    std::env::var("HOMEBERRY_RELAY_API_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY_API_URL.to_owned())
}

pub struct RelayConnectorManager {
    directory: PathBuf,
    active_workers: Arc<AtomicUsize>,
    current_config: Arc<Mutex<Option<ConnectorConfig>>>,
    last_error: Arc<Mutex<Option<String>>>,
    reload_tx: watch::Sender<u64>,
}

impl RelayConnectorManager {
    pub fn new(directory: &Path) -> Arc<Self> {
        let existing = read_connector_config(directory).ok().flatten();
        let (reload_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            directory: directory.to_path_buf(),
            active_workers: Arc::new(AtomicUsize::new(0)),
            current_config: Arc::new(Mutex::new(existing)),
            last_error: Arc::new(Mutex::new(None)),
            reload_tx,
        })
    }

    pub fn spawn_loop(self: &Arc<Self>, local_port: u16, events: crate::events::EventLog) {
        let manager = Arc::clone(self);
        let mut reload_rx = self.reload_tx.subscribe();
        let local_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port);

        tokio::spawn(async move {
            loop {
                let cfg = lock_unpoisoned(&manager.current_config).clone();
                let Some(cfg) = cfg else {
                    manager.active_workers.store(0, Ordering::SeqCst);
                    if reload_rx.changed().await.is_err() {
                        return;
                    }
                    continue;
                };

                let tls = match build_relay_tls(cfg.certificate_pem.as_deref()) {
                    Ok(t) => t,
                    Err(err) => {
                        if let Ok(mut guard) = manager.last_error.lock() {
                            *guard = Some(format!("Invalid relay TLS certificate: {err}"));
                        }
                        if reload_rx.changed().await.is_err() {
                            return;
                        }
                        continue;
                    }
                };

                events.record(
                    "info",
                    "relay",
                    format!("Outbound relay connector starting for {}", cfg.endpoint),
                );

                let mut workers = JoinSet::new();
                for idx in 0..WORKER_COUNT {
                    let cfg = cfg.clone();
                    let tls = tls.clone();
                    let active_workers = Arc::clone(&manager.active_workers);
                    let last_error = Arc::clone(&manager.last_error);
                    workers.spawn(async move {
                        let mut backoff_secs = 1u64;
                        loop {
                            let started = Instant::now();
                            let matched = connect_one_worker(
                                &cfg,
                                tls.clone(),
                                local_target,
                                &active_workers,
                                &last_error,
                            )
                            .await;
                            if matched {
                                backoff_secs = 1;
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                continue;
                            }
                            if started.elapsed() > Duration::from_secs(10) {
                                backoff_secs = 1;
                            }
                            let jitter = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .subsec_millis() as u64
                                % 250;
                            tokio::time::sleep(Duration::from_millis(
                                backoff_secs * 1000 + (idx as u64) * 150 + jitter,
                            ))
                            .await;
                            backoff_secs = (backoff_secs * 2).min(30);
                        }
                    });
                }

                // Run until config changes or manager drops.
                let changed = reload_rx.changed().await;
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                manager.active_workers.store(0, Ordering::SeqCst);
                if changed.is_err() {
                    return;
                }
            }
        });
    }

    pub fn status(&self) -> RelayStatus {
        let cfg = lock_unpoisoned(&self.current_config).clone();
        let active_workers = self.active_workers.load(Ordering::SeqCst);
        let last_error = lock_unpoisoned(&self.last_error).clone();
        RelayStatus {
            enabled: cfg.is_some(),
            connected: cfg.is_some() && active_workers > 0,
            active_workers,
            api_url: cfg.as_ref().map(|c| c.api_url.clone()),
            endpoint: cfg.as_ref().map(|c| c.endpoint.clone()),
            default_api_url: default_api_url(),
            last_error,
        }
    }

    /// Generates local credentials, registers only SHA-256 token hashes with the relay API,
    /// persists private connector + client configs (`0600`), and activates outbound workers.
    pub async fn enable(
        &self,
        api_url: Option<&str>,
        enrollment_token: Option<&str>,
    ) -> Result<ConnectorConfig> {
        let target_api = api_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(default_api_url);
        let (normalized_api, _, _, _, _) = validate_api_url(&target_api)?;

        // If an older relay route is active, best-effort revoke it first.
        let prev = lock_unpoisoned(&self.current_config).clone();
        if let Some(prev) = prev {
            let _ = revoke_remote(&prev).await;
        }

        let route_bytes = random_32()?;
        let hub_bytes = random_32()?;
        let client_bytes = random_32()?;
        let route_hex = encode_hex(&route_bytes);
        let hub_hex = encode_hex(&hub_bytes);
        let client_hex = encode_hex(&client_bytes);
        let hub_hash = encode_hex(&Sha256::digest(hub_bytes));
        let client_hash = encode_hex(&Sha256::digest(client_bytes));

        let req_body = serde_json::json!({
            "id": route_hex,
            "hub_token_sha256": hub_hash,
            "client_token_sha256": client_hash,
        })
        .to_string();

        let auth_header = enrollment_token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| format!("Bearer {t}"));
        let headers: Vec<(&str, &str)> = auth_header
            .as_deref()
            .map(|h| vec![("Authorization", h)])
            .unwrap_or_default();

        let (status, resp_body) = http_json_request(
            &normalized_api,
            "POST",
            "/v1/routes",
            &headers,
            Some(&req_body),
        )
        .await?;
        if status != 201 && status != 200 {
            let msg = serde_json::from_str::<serde_json::Value>(&resp_body)
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .and_then(|e| e.as_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| format!("Relay server returned HTTP {status}."));
            return Err(msg.into());
        }

        let enrolled: EnrollResponse = serde_json::from_str(&resp_body)
            .map_err(|_| "Unexpected response from relay server.")?;
        if crate::remote_access::validate_direct_endpoint(&enrolled.endpoint).is_none() {
            return Err("Relay returned an invalid HTTPS endpoint.".into());
        }

        let connector_cfg = ConnectorConfig {
            api_url: normalized_api,
            relay: enrolled.relay,
            server_name: enrolled.server_name,
            endpoint: enrolled.endpoint.clone(),
            route: route_hex.clone(),
            hub_token: hub_hex,
            certificate_pem: enrolled.certificate_pem,
        };

        let client_cfg = crate::remote_access::Configuration::new(
            enrolled.endpoint,
            route_hex,
            client_hex,
            enrolled.trusted_certificate,
        );

        write_connector_config(&self.directory, &connector_cfg)?;
        crate::remote_access::write_relay_access(&self.directory, &client_cfg)?;

        *lock_unpoisoned(&self.current_config) = Some(connector_cfg.clone());
        *lock_unpoisoned(&self.last_error) = None;
        self.reload_tx.send_modify(|n| *n = n.wrapping_add(1));

        Ok(connector_cfg)
    }

    pub async fn disable(&self) -> Result<()> {
        let previous = lock_unpoisoned(&self.current_config).take();
        *lock_unpoisoned(&self.last_error) = None;
        clear_connector_config(&self.directory);
        crate::remote_access::clear_relay_access(&self.directory);
        self.reload_tx.send_modify(|n| *n = n.wrapping_add(1));

        if let Some(prev) = previous {
            let _ = revoke_remote(&prev).await;
        }
        Ok(())
    }

    /// Synchronous convenience wrapper for tiny_http (local admin listener).
    pub fn enable_blocking(
        &self,
        api_url: Option<&str>,
        enrollment_token: Option<&str>,
    ) -> Result<ConnectorConfig> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(self.enable(api_url, enrollment_token))
    }

    pub fn disable_blocking(&self) -> Result<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(self.disable())
    }
}

async fn revoke_remote(cfg: &ConnectorConfig) -> Result<()> {
    let path = format!("/v1/routes/{}", cfg.route);
    let _ = http_json_request(
        &cfg.api_url,
        "DELETE",
        &path,
        &[("X-Relay-Hub-Token", &cfg.hub_token)],
        None,
    )
    .await?;
    Ok(())
}
