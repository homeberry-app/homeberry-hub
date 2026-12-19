use homeberry_hub::lock_unpoisoned;
use std::{collections::HashMap, sync::Mutex, time::Duration};

const BODY_REPEAT_WINDOW: Duration = Duration::from_secs(300);
pub(super) const BODY_REPEAT_MAX_HITS: usize = 4;
const BODY_REPEAT_MAX_ENTRIES: usize = 512;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_WRITE_RATE_LIMIT_PER_MIN: usize = 120;
const DEFAULT_PRESENCE_RATE_LIMIT_PER_MIN: usize = 240;
const DEFAULT_READ_RATE_LIMIT_PER_MIN: usize = 120;
const DEFAULT_PUBLISH_RATE_LIMIT_PER_MIN: usize = 120;
const RATE_LIMIT_MAX_BUCKETS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RateLimitClass {
    Write,
    Presence,
    Read,
    Publish,
}

/// Bounded per-device sliding-window rate limiter protecting SQLite and tenant I/O from
/// runaway sync loops or abusive write bursts with clean `429 Too Many Requests` + `Retry-After`.
pub struct TenantRateLimiter {
    write_limit: usize,
    presence_limit: usize,
    read_limit: usize,
    publish_limit: usize,
    buckets: Mutex<HashMap<(String, RateLimitClass), Vec<std::time::Instant>>>,
}

impl Default for TenantRateLimiter {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_WRITE_RATE_LIMIT_PER_MIN,
            DEFAULT_PRESENCE_RATE_LIMIT_PER_MIN,
        )
    }
}

impl TenantRateLimiter {
    pub fn with_limits(write_limit: usize, presence_limit: usize) -> Self {
        Self::with_all_limits(
            write_limit,
            presence_limit,
            DEFAULT_READ_RATE_LIMIT_PER_MIN,
            DEFAULT_PUBLISH_RATE_LIMIT_PER_MIN,
        )
    }

    pub fn with_all_limits(
        write_limit: usize,
        presence_limit: usize,
        read_limit: usize,
        publish_limit: usize,
    ) -> Self {
        Self {
            write_limit: write_limit.max(1),
            presence_limit: presence_limit.max(1),
            read_limit: read_limit.max(1),
            publish_limit: publish_limit.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    #[allow(dead_code)]
    pub fn with_read_limit(mut self, read_limit: usize) -> Self {
        self.read_limit = read_limit.max(1);
        self
    }

    #[allow(dead_code)]
    pub fn with_publish_limit(mut self, publish_limit: usize) -> Self {
        self.publish_limit = publish_limit.max(1);
        self
    }

    pub fn check(&self, key: &str, class: RateLimitClass) -> std::result::Result<(), u64> {
        let now = std::time::Instant::now();
        let limit = match class {
            RateLimitClass::Write => self.write_limit,
            RateLimitClass::Presence => self.presence_limit,
            RateLimitClass::Read => self.read_limit,
            RateLimitClass::Publish => self.publish_limit,
        };
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= RATE_LIMIT_MAX_BUCKETS {
            map.retain(|_, hits| {
                hits.retain(|t| now.saturating_duration_since(*t) < RATE_LIMIT_WINDOW);
                !hits.is_empty()
            });
            if map.len() >= RATE_LIMIT_MAX_BUCKETS {
                map.clear();
            }
        }
        let hits = map.entry((key.to_owned(), class)).or_default();
        hits.retain(|t| now.saturating_duration_since(*t) < RATE_LIMIT_WINDOW);
        if hits.len() >= limit {
            let oldest = hits[0];
            let retry_after = RATE_LIMIT_WINDOW
                .saturating_sub(now.saturating_duration_since(oldest))
                .as_secs()
                .clamp(1, 60);
            return Err(retry_after);
        }
        hits.push(now);
        Ok(())
    }
}

/// Circuit breaker preventing a stuck or misbehaving client from repeatedly downloading the
/// exact same immutable relay ciphertext digest over and over and exhausting cloud egress.
#[derive(Default)]
pub struct BodyDownloadGuard {
    hits: Mutex<HashMap<(String, String, String), Vec<std::time::Instant>>>,
}

impl BodyDownloadGuard {
    pub fn check_and_record(
        &self,
        vault: &str,
        channel: &str,
        digest_hex: &str,
    ) -> std::result::Result<(), u64> {
        let now = std::time::Instant::now();
        let mut map = lock_unpoisoned(&self.hits);
        if map.len() >= BODY_REPEAT_MAX_ENTRIES {
            map.retain(|_, times| {
                times.retain(|t| now.saturating_duration_since(*t) < BODY_REPEAT_WINDOW);
                !times.is_empty()
            });
            if map.len() >= BODY_REPEAT_MAX_ENTRIES {
                map.clear();
            }
        }
        let key = (
            vault.to_owned(),
            channel.to_ascii_lowercase(),
            digest_hex.to_ascii_lowercase(),
        );
        let entry = map.entry(key).or_default();
        entry.retain(|t| now.saturating_duration_since(*t) < BODY_REPEAT_WINDOW);
        if entry.len() >= BODY_REPEAT_MAX_HITS {
            let oldest = entry[0];
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = BODY_REPEAT_WINDOW
                .saturating_sub(elapsed)
                .as_secs()
                .clamp(15, 60);
            return Err(remaining);
        }
        entry.push(now);
        Ok(())
    }
}

pub(super) fn etag_matches(if_none_match: Option<&str>, digest_hex: &str) -> bool {
    let Some(raw) = if_none_match else {
        return false;
    };
    raw.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        let without_weak = trimmed
            .strip_prefix("W/")
            .or_else(|| trimmed.strip_prefix("w/"))
            .unwrap_or(trimmed)
            .trim();
        let unquoted = without_weak
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(without_weak);
        unquoted.eq_ignore_ascii_case(digest_hex)
    })
}
