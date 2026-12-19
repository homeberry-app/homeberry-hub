use crate::cloud_control::{TenantPolicySnapshot, TenantWriteAccess};
use homeberry_hub::{read_unpoisoned, write_unpoisoned};
use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, Instant},
};

use super::config::{POLICY_CACHE_ACTIVE_TTL, POLICY_CACHE_DENIED_TTL, POLICY_CACHE_MAX_ENTRIES};

const KEYED_RATE_LIMIT_MAX_BUCKETS: usize = 1024;

pub(super) struct ProvisionRateLimiter {
    window: Instant,
    count: usize,
    limit: usize,
}

impl ProvisionRateLimiter {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            window: Instant::now(),
            count: 0,
            limit,
        }
    }

    pub(super) fn check(&mut self) -> std::result::Result<(), u64> {
        let window_len = Duration::from_secs(60);
        let elapsed = self.window.elapsed();
        if elapsed >= window_len {
            self.window = Instant::now();
            self.count = 0;
        }
        if self.count >= self.limit {
            let retry_after = window_len.saturating_sub(elapsed).as_secs().clamp(1, 60);
            return Err(retry_after);
        }
        self.count += 1;
        Ok(())
    }

    pub(super) fn allow(&mut self) -> bool {
        self.check().is_ok()
    }
}

pub(super) struct KeyedRateLimiter {
    limit: usize,
    window: Duration,
    buckets: HashMap<String, Vec<Instant>>,
}

impl KeyedRateLimiter {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            window: Duration::from_secs(60),
            buckets: HashMap::new(),
        }
    }

    pub(super) fn check(&mut self, key: &str) -> std::result::Result<(), u64> {
        let now = Instant::now();
        if self.buckets.len() >= KEYED_RATE_LIMIT_MAX_BUCKETS {
            self.buckets.retain(|_, hits| {
                hits.retain(|t| now.saturating_duration_since(*t) < self.window);
                !hits.is_empty()
            });
            if self.buckets.len() >= KEYED_RATE_LIMIT_MAX_BUCKETS {
                self.buckets.clear();
            }
        }
        let hits = self.buckets.entry(key.to_owned()).or_default();
        hits.retain(|t| now.saturating_duration_since(*t) < self.window);
        if hits.len() >= self.limit {
            let oldest = hits[0];
            let retry_after = self
                .window
                .saturating_sub(now.saturating_duration_since(oldest))
                .as_secs()
                .clamp(1, 60);
            return Err(retry_after);
        }
        hits.push(now);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct CachedTenantPolicy {
    snapshot: TenantPolicySnapshot,
    valid_until: Instant,
}

/// Bounded in-memory TTL cache for tenant entitlement & quota lookups so hot sync/relay
/// traffic never opens `cloud-control.sqlite` per request, while expiring strictly before
/// subscription/grace deadlines and invalidating immediately on webhook or billing changes.
#[derive(Default)]
pub struct TenantPolicyCache {
    entries: RwLock<HashMap<String, CachedTenantPolicy>>,
}

impl TenantPolicyCache {
    pub fn get(&self, tenant_id: &str) -> Option<TenantPolicySnapshot> {
        let now = Instant::now();
        let guard = read_unpoisoned(&self.entries);
        let entry = guard.get(tenant_id)?;
        if now < entry.valid_until {
            Some(entry.snapshot.clone())
        } else {
            None
        }
    }

    pub fn put(
        &self,
        tenant_id: &str,
        snapshot: TenantPolicySnapshot,
        now_unix: i64,
        leeway_secs: i64,
    ) {
        let max_ttl = match &snapshot.access {
            TenantWriteAccess::Allowed {
                expires_at,
                billing_grace_until,
                ..
            } => {
                let deadline = billing_grace_until
                    .or_else(|| expires_at.map(|e| e.saturating_add(leeway_secs.max(0))));
                match deadline {
                    Some(end) => {
                        let remaining = end.saturating_sub(now_unix);
                        if remaining <= 0 {
                            return;
                        }
                        Duration::from_secs(
                            remaining.min(POLICY_CACHE_ACTIVE_TTL.as_secs() as i64) as u64
                        )
                    }
                    None => POLICY_CACHE_ACTIVE_TTL,
                }
            }
            TenantWriteAccess::GraceReadonly { grace_until, .. } => {
                let remaining = grace_until.saturating_sub(now_unix);
                if remaining <= 0 {
                    return;
                }
                Duration::from_secs(remaining.min(POLICY_CACHE_DENIED_TTL.as_secs() as i64) as u64)
            }
            TenantWriteAccess::Revoked { .. } | TenantWriteAccess::Expired => {
                POLICY_CACHE_DENIED_TTL
            }
        };
        let now = Instant::now();
        let mut guard = write_unpoisoned(&self.entries);
        if guard.len() >= POLICY_CACHE_MAX_ENTRIES {
            guard.retain(|_, v| now < v.valid_until);
            if guard.len() >= POLICY_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            tenant_id.to_owned(),
            CachedTenantPolicy {
                snapshot,
                valid_until: now + max_ttl,
            },
        );
    }

    pub fn invalidate_tenant(&self, tenant_id: &str) {
        write_unpoisoned(&self.entries).remove(tenant_id);
    }

    #[allow(dead_code)]
    pub fn invalidate_all(&self) {
        write_unpoisoned(&self.entries).clear();
    }
}
