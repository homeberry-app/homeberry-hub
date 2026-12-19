use crate::RelayHead;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Structured storage/quota/concurrency errors that HTTP handlers can map to exact
/// status codes and machine-readable JSON `code` fields without leaking internals.
#[derive(Debug)]
pub enum StoreError {
    Busy,
    DeviceRevoked,
    RelayRevoked,
    StaleRelayEnvelope {
        head: RelayHead,
    },
    QuotaExceeded {
        kind: &'static str,
        used_bytes: i64,
        limit_bytes: i64,
    },
    PayloadTooLarge {
        limit_bytes: usize,
    },
    UploadsPaused,
    CapacityReached(&'static str),
    InvalidInput(&'static str),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Busy => write!(f, "storage is temporarily busy; retry shortly"),
            Self::DeviceRevoked => write!(f, "device access revoked"),
            Self::RelayRevoked => write!(f, "relay link revoked"),
            Self::StaleRelayEnvelope { .. } => write!(f, "stale relay envelope"),
            Self::QuotaExceeded {
                kind,
                used_bytes,
                limit_bytes,
            } => write!(
                f,
                "{kind} quota exceeded ({used_bytes} of {limit_bytes} bytes used)"
            ),
            Self::PayloadTooLarge { limit_bytes } => {
                write!(f, "payload exceeds maximum size of {limit_bytes} bytes")
            }
            Self::UploadsPaused => write!(f, "new backup uploads are paused"),
            Self::CapacityReached(msg) => write!(f, "{msg}"),
            Self::InvalidInput(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for StoreError {}

pub fn is_sqlite_busy_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("database is locked")
        || lower.contains("database table is locked")
        || lower.contains("database schema is locked")
        || lower.contains("sqlite_busy")
        || lower.contains("sqlite_locked")
}

/// Retries short-lived SQLite `SQLITE_BUSY` / `SQLITE_LOCKED` contention with bounded backoff,
/// converting persistent contention into `StoreError::Busy` so HTTP callers return `503`.
pub fn with_busy_retry<T, F>(mut op: F) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    const BACKOFF_MS: [u64; 4] = [15, 35, 75, 150];
    let mut attempt = 0usize;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) => {
                let busy = err
                    .downcast_ref::<StoreError>()
                    .is_some_and(|e| matches!(e, StoreError::Busy))
                    || is_sqlite_busy_message(&err.to_string());
                if !busy {
                    return Err(err);
                }
                if attempt >= BACKOFF_MS.len() {
                    return Err(Box::new(StoreError::Busy));
                }
                std::thread::sleep(std::time::Duration::from_millis(BACKOFF_MS[attempt]));
                attempt += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_retry_recovers_from_transient_contention_and_maps_persistent_busy() {
        let mut attempts = 0usize;
        let recovered: usize = with_busy_retry(|| {
            attempts += 1;
            if attempts < 3 {
                Err("database is locked".into())
            } else {
                Ok(attempts)
            }
        })
        .unwrap();
        assert_eq!(recovered, 3);

        let err =
            with_busy_retry::<(), _>(|| Err("SQLITE_BUSY: database is locked".into())).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<StoreError>(),
            Some(StoreError::Busy)
        ));
    }
}
