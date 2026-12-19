use crate::cloud_control::{TenantPolicySnapshot, TenantWriteAccess};
use homeberry_hub::{read_unpoisoned, write_unpoisoned};
use std::{
    collections::HashMap,
    sync::RwLock,
    time::{Duration, Instant},
};

use super::config::{POLICY_CACHE_ACTIVE_TTL, POLICY_CACHE_DENIED_TTL, POLICY_CACHE_MAX_ENTRIES};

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

    pub(super) fn allow(&mut self) -> bool {
        if self.window.elapsed() >= Duration::from_secs(60) {
            self.window = Instant::now();
            self.count = 0;
        }
        if self.count >= self.limit {
            return false;
        }
        self.count += 1;
        true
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
