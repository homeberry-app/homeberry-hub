use homeberry_hub::lock_unpoisoned;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};

pub(in crate::gateway) const MAX_WS_CLIENTS: usize = 256;
pub(in crate::gateway) const MAX_WAIT_CLIENTS: usize = 64;
pub(in crate::gateway) const MAX_WS_CHANNELS: usize = 256;
pub(in crate::gateway) const MAX_RECENT_CHANNELS: usize = 1024;

#[derive(Clone, Debug)]
pub struct AccessDeniedInfo {
    pub code: &'static str,
    pub access_state: &'static str,
    pub grace_until: Option<i64>,
    pub error: &'static str,
}

pub type AccessChecker = Arc<dyn Fn() -> std::result::Result<(), AccessDeniedInfo> + Send + Sync>;

#[derive(Clone, Debug)]
pub(crate) enum RelayEventKind {
    ChannelUpdated {
        generation: u64,
    },
    Published {
        sender_id: u64,
        payload: String,
    },
    HubPaused {
        paused: bool,
    },
    AccessChanged {
        code: &'static str,
        access_state: &'static str,
        grace_until: Option<i64>,
    },
    DeviceRevoked {
        vault_id: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct RelayNotice {
    pub(crate) channel: String,
    pub(crate) kind: RelayEventKind,
}

pub struct RelayEventBus {
    generation: AtomicU64,
    next_client_id: AtomicU64,
    pub(in crate::gateway) ws_slots: Arc<Semaphore>,
    pub(in crate::gateway) wait_slots: Arc<Semaphore>,
    recent: Mutex<HashMap<String, u64>>,
    tx: broadcast::Sender<RelayNotice>,
}

impl Default for RelayEventBus {
    fn default() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            generation: AtomicU64::new(0),
            next_client_id: AtomicU64::new(1),
            ws_slots: Arc::new(Semaphore::new(MAX_WS_CLIENTS)),
            wait_slots: Arc::new(Semaphore::new(MAX_WAIT_CLIENTS)),
            recent: Mutex::new(HashMap::new()),
            tx,
        }
    }
}

impl RelayEventBus {
    pub(in crate::gateway) fn current_generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub(super) fn alloc_client_id(&self) -> u64 {
        self.next_client_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(in crate::gateway) fn try_acquire_ws_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.ws_slots.clone().try_acquire_owned().ok()
    }

    pub(in crate::gateway) fn try_acquire_wait_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.wait_slots.clone().try_acquire_owned().ok()
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<RelayNotice> {
        self.tx.subscribe()
    }

    /// Notify every subscribed device on this Hub (or cloud tenant) that a relay channel updated.
    ///
    /// Each paired device has its own distinct `vault_id`, while relay mailboxes are shared across
    /// paired devices by 256-bit `SHA256(capability)` channel hash. Cloud tenant isolation is
    /// enforced by giving each tenant its own `RelayEventBus` instance.
    pub(in crate::gateway) fn notify(&self, channel: &str) {
        let normalized = channel.to_ascii_lowercase();
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut map = lock_unpoisoned(&self.recent);
            if !map.contains_key(&normalized)
                && map.len() >= MAX_RECENT_CHANNELS
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, g)| **g)
                    .map(|(key, _)| key.clone())
            {
                map.remove(&oldest_key);
            }
            map.insert(normalized.clone(), generation);
        }
        let _ = self.tx.send(RelayNotice {
            channel: normalized,
            kind: RelayEventKind::ChannelUpdated { generation },
        });
    }

    pub(in crate::gateway) fn publish(&self, channel: &str, sender_id: u64, payload: String) {
        let _ = self.tx.send(RelayNotice {
            channel: channel.to_ascii_lowercase(),
            kind: RelayEventKind::Published { sender_id, payload },
        });
    }

    pub fn notify_paused(&self, paused: bool) {
        let _ = self.tx.send(RelayNotice {
            channel: String::new(),
            kind: RelayEventKind::HubPaused { paused },
        });
    }

    pub fn notify_access_changed(
        &self,
        code: &'static str,
        access_state: &'static str,
        grace_until: Option<i64>,
    ) {
        let _ = self.tx.send(RelayNotice {
            channel: String::new(),
            kind: RelayEventKind::AccessChanged {
                code,
                access_state,
                grace_until,
            },
        });
    }

    pub fn notify_device_revoked(&self, vault_id: impl Into<String>) {
        let _ = self.tx.send(RelayNotice {
            channel: String::new(),
            kind: RelayEventKind::DeviceRevoked {
                vault_id: vault_id.into(),
            },
        });
    }

    pub(in crate::gateway) fn changed_since(&self, channels: &[String], since: u64) -> Vec<String> {
        let map = lock_unpoisoned(&self.recent);
        channels
            .iter()
            .filter(|ch| {
                map.get(&ch.to_ascii_lowercase())
                    .is_some_and(|g| *g > since)
            })
            .cloned()
            .collect()
    }
}
