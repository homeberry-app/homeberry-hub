//! Opaque recovery storage. The Hub never accepts document keys or interprets pages.
pub mod admin_auth;
pub mod brand;
pub mod schema;
pub mod web_assets;

use std::{
    fs,
    path::Path,
    sync::{Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard},
};

use diesel::connection::SimpleConnection;
use diesel::dsl::{count_star, exists, max};
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Binary, Nullable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod pairing;
mod relay;
pub use pairing::{PairRequest, now_seconds, random_secret};
pub use relay::{MAX_RELAY_BYTES, RelayHead};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Acquires a `Mutex` guard, recovering cleanly from lock poisoning instead of panicking.
pub fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquires a `RwLock` read guard, recovering cleanly from lock poisoning.
pub fn read_unpoisoned<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquires a `RwLock` write guard, recovering cleanly from lock poisoning.
pub fn write_unpoisoned<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}
pub const MAX_ARCHIVE: usize = 64 * 1024 * 1024 + 35;
pub const MAX_VAULT_BYTES: i64 = 512 * 1024 * 1024;
pub const MAX_SNAPSHOTS: i64 = 128;
pub const MAX_ACTIVE_DEVICES_PER_HUB: i64 = 64;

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

diesel::define_sql_function! {
    #[sql_name = "length"]
    fn blob_length(x: Binary) -> BigInt;
}

diesel::define_sql_function! {
    #[sql_name = "length"]
    fn nullable_blob_length(x: Nullable<Binary>) -> Nullable<BigInt>;
}

#[derive(Debug, QueryableByName)]
struct PragmaVersion {
    #[diesel(sql_type = BigInt)]
    user_version: i64,
}

#[derive(Debug, QueryableByName)]
struct TotalBytes {
    #[diesel(sql_type = BigInt)]
    total: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub version: u8,
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub id: String,
    pub bytes: i64,
    pub stored_at: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HubConfig {
    pub name: String,
    pub accepting_backups: bool,
}

pub struct Store {
    db: SqliteConnection,
}

pub fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err("Hub storage paths cannot be symbolic links".into())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub fn private_directory(path: &Path) -> Result<()> {
    reject_symlink(path)?;
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

impl Store {
    pub fn open(directory: &Path) -> Result<Self> {
        let path = directory.join("hub.sqlite3");
        if !path.exists() {
            private_directory(directory)?;
        } else {
            reject_symlink(directory)?;
        }
        // Path::exists follows links, so it misses dangling links whose targets
        // SQLite would otherwise create outside the private storage directory.
        reject_symlink(&path)?;
        let path_str = path.to_str().ok_or("Hub storage path is not valid UTF-8")?;
        let mut db = SqliteConnection::establish(path_str)?;
        with_busy_retry(|| {
            db.batch_execute(
                "PRAGMA busy_timeout = 5000;
                 PRAGMA foreign_keys = ON;
                 PRAGMA cache_size = -1024;
                 PRAGMA temp_store = FILE;",
            )?;
            Ok(())
        })?;
        let version: i64 = with_busy_retry(|| {
            Ok(diesel::sql_query("PRAGMA user_version")
                .get_result::<PragmaVersion>(&mut db)?
                .user_version)
        })?;
        if version > 4 {
            return Err("unsupported Hub database version".into());
        }
        if version < 4 {
            with_busy_retry(|| {
                db.batch_execute(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = NORMAL;",
                )?;
                Ok(())
            })?;
            with_busy_retry(|| {
                db.immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    // Re-read user_version inside the IMMEDIATE transaction so concurrent
                    // opens cannot race on schema creation or v3 -> v4 ALTER TABLE.
                    let current_version: i64 = diesel::sql_query("PRAGMA user_version")
                        .get_result::<PragmaVersion>(tx)?
                        .user_version;
                    if current_version < 3 {
                        tx.batch_execute(
                            "CREATE TABLE IF NOT EXISTS vaults (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, revoked INTEGER NOT NULL DEFAULT 0) STRICT;
                             CREATE TABLE IF NOT EXISTS snapshots (vault TEXT NOT NULL REFERENCES vaults(id), id TEXT NOT NULL, body BLOB NOT NULL, stored_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), PRIMARY KEY(vault,id)) STRICT;
                             CREATE TABLE IF NOT EXISTS hub_config (singleton INTEGER PRIMARY KEY CHECK(singleton=1), name TEXT NOT NULL, accepting_backups INTEGER NOT NULL, paused INTEGER NOT NULL DEFAULT 0) STRICT;
                             CREATE TABLE IF NOT EXISTS hub_network (singleton INTEGER PRIMARY KEY CHECK(singleton=1), enabled INTEGER NOT NULL, theme_vault TEXT) STRICT;
                             CREATE TABLE IF NOT EXISTS hub_claim (singleton INTEGER PRIMARY KEY CHECK(singleton=1), ticket_hash TEXT NOT NULL, expires INTEGER NOT NULL) STRICT;
                             CREATE TABLE IF NOT EXISTS pairings (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, vault TEXT) STRICT;
                             CREATE TABLE IF NOT EXISTS devices (vault TEXT PRIMARY KEY, name TEXT NOT NULL, appearance TEXT) STRICT;
                             CREATE TABLE IF NOT EXISTS relay_mailboxes (id TEXT PRIMARY KEY, creator TEXT NOT NULL REFERENCES vaults(id), writer TEXT NOT NULL REFERENCES vaults(id), sequence INTEGER NOT NULL DEFAULT 0, digest TEXT NOT NULL DEFAULT '', body BLOB, revoked INTEGER NOT NULL DEFAULT 0) STRICT;
                             CREATE TABLE IF NOT EXISTS admin_auth (singleton INTEGER PRIMARY KEY CHECK(singleton=1), salt BLOB NOT NULL, hash BLOB NOT NULL) STRICT;",
                        )?;
                        diesel::insert_or_ignore_into(schema::hub_config::table)
                            .values((
                                schema::hub_config::singleton.eq(1),
                                schema::hub_config::name.eq(brand::HUB_NAME),
                                schema::hub_config::accepting_backups.eq(1),
                                schema::hub_config::paused.eq(0),
                            ))
                            .execute(tx)?;
                        diesel::insert_or_ignore_into(schema::hub_network::table)
                            .values((
                                schema::hub_network::singleton.eq(1),
                                schema::hub_network::enabled.eq(0),
                            ))
                            .execute(tx)?;
                        tx.batch_execute("PRAGMA user_version = 4;")?;
                    } else if current_version == 3 {
                        tx.batch_execute(
                            "ALTER TABLE hub_config ADD COLUMN paused INTEGER NOT NULL DEFAULT 0;
                             PRAGMA user_version = 4;",
                        )?;
                    }
                    Ok(())
                })
            })?;
        } else {
            with_busy_retry(|| {
                db.batch_execute("PRAGMA synchronous = NORMAL;")?;
                Ok(())
            })?;
        }
        Ok(Self { db })
    }

    pub fn config(&mut self) -> Result<HubConfig> {
        use schema::hub_config::dsl::*;
        let (cfg_name, accepting): (String, i32) = hub_config
            .filter(singleton.eq(1))
            .select((name, accepting_backups))
            .first(&mut self.db)?;
        Ok(HubConfig {
            name: cfg_name,
            accepting_backups: accepting != 0,
        })
    }

    pub fn configure(&mut self, config: HubConfig) -> Result<()> {
        use schema::hub_config::dsl::*;
        let trimmed = config.name.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 60
            || trimmed.chars().any(char::is_control)
        {
            return Err("Use a Hub name between 1 and 60 characters.".into());
        }
        diesel::update(hub_config.filter(singleton.eq(1)))
            .set((
                name.eq(trimmed),
                accepting_backups.eq(i32::from(config.accepting_backups)),
            ))
            .execute(&mut self.db)?;
        Ok(())
    }

    pub fn is_paused(&mut self) -> Result<bool> {
        use schema::hub_config::dsl::*;
        let val: i32 = hub_config
            .filter(singleton.eq(1))
            .select(paused)
            .first(&mut self.db)?;
        Ok(val != 0)
    }

    pub fn set_paused(&mut self, value: bool) -> Result<bool> {
        use schema::hub_config::dsl::*;
        diesel::update(hub_config.filter(singleton.eq(1)))
            .set(paused.eq(i32::from(value)))
            .execute(&mut self.db)?;
        Ok(value)
    }

    pub fn has_admin_password(&mut self) -> Result<bool> {
        use schema::admin_auth::dsl::*;
        let count: i64 = admin_auth
            .filter(singleton.eq(1))
            .select(count_star())
            .first(&mut self.db)?;
        Ok(count > 0)
    }

    pub fn set_admin_password(&mut self, password: Option<&str>) -> Result<()> {
        use schema::admin_auth::dsl::*;
        let trimmed = password.unwrap_or("");
        if trimmed.is_empty() {
            diesel::delete(admin_auth.filter(singleton.eq(1))).execute(&mut self.db)?;
            return Ok(());
        }
        let len = trimmed.chars().count();
        if !(8..=128).contains(&len) || trimmed.chars().any(char::is_control) {
            return Err("Use an admin password between 8 and 128 characters.".into());
        }
        let (pw_salt, pw_hash) = crate::admin_auth::hash_password(trimmed)?;
        diesel::insert_into(admin_auth)
            .values((singleton.eq(1), salt.eq(&pw_salt), hash.eq(&pw_hash)))
            .on_conflict(singleton)
            .do_update()
            .set((salt.eq(&pw_salt), hash.eq(&pw_hash)))
            .execute(&mut self.db)?;
        Ok(())
    }

    pub fn verify_admin_password(&mut self, password: &str) -> Result<bool> {
        use schema::admin_auth::dsl::*;
        let row: Option<(Vec<u8>, Vec<u8>)> = admin_auth
            .filter(singleton.eq(1))
            .select((salt, hash))
            .first(&mut self.db)
            .optional()?;
        Ok(match row {
            Some((pw_salt, pw_hash)) => {
                crate::admin_auth::verify_password(password, &pw_salt, &pw_hash)
            }
            None => false,
        })
    }

    pub fn admin_status(&mut self) -> Result<serde_json::Value> {
        let count: i64 = schema::snapshots::table
            .select(count_star())
            .first(&mut self.db)?;
        let bytes: i64 =
            diesel::sql_query("SELECT COALESCE(sum(length(body)), 0) AS total FROM snapshots")
                .get_result::<TotalBytes>(&mut self.db)?
                .total;
        let latest: Option<String> = schema::snapshots::table
            .select(max(schema::snapshots::stored_at))
            .first(&mut self.db)?;
        let active_vaults: i64 = schema::vaults::table
            .filter(schema::vaults::revoked.eq(0))
            .select(count_star())
            .first(&mut self.db)?;
        let relay_channels: i64 = schema::relay_mailboxes::table
            .filter(schema::relay_mailboxes::revoked.eq(0))
            .filter(schema::relay_mailboxes::body.is_not_null())
            .select(count_star())
            .first(&mut self.db)?;
        let relay_bytes: i64 = diesel::sql_query(
            "SELECT COALESCE(sum(length(body)), 0) AS total FROM relay_mailboxes WHERE revoked = 0 AND body IS NOT NULL",
        )
        .get_result::<TotalBytes>(&mut self.db)?
        .total;
        let admin_password_set = self.has_admin_password()?;
        let paused = self.is_paused()?;
        Ok(serde_json::json!({
            "config": self.config()?,
            "paused": paused,
            "snapshots": count,
            "bytes": bytes,
            "last_backup": latest,
            "active_vaults": active_vaults,
            "version": env!("CARGO_PKG_VERSION"),
            "network_enabled": self.network_enabled()?,
            "devices": self.devices()?,
            "appearance": self.selected_appearance()?,
            "theme_device": self.theme_device()?,
            "vault_byte_limit": MAX_VAULT_BYTES,
            "vault_snapshot_limit": MAX_SNAPSHOTS,
            "admin_password_set": admin_password_set,
            "relay_channels": relay_channels,
            "relay_bytes": relay_bytes,
        }))
    }

    /// Output is private and create-only; never print the bearer credential.
    pub fn create_vault(&mut self, output: &Path) -> Result<String> {
        use std::io::Write;
        let mut random = [0u8; 32];
        getrandom::fill(&mut random)?;
        let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let hash = digest(token.as_bytes());
        let id = digest(&random);
        let data = serde_json::to_vec_pretty(&Credentials { version: 1, token })?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(output)?;
        // Write before granting access. An interrupted setup may leave an unusable file,
        // but can never leave a granted credential whose secret was not persisted.
        file.write_all(&data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            // Persist the new filename as well as its contents before granting
            // access; fsync(file) alone does not make the directory entry durable.
            let parent = output
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            fs::File::open(parent)?.sync_all()?;
        }
        diesel::insert_into(schema::vaults::table)
            .values((
                schema::vaults::id.eq(&id),
                schema::vaults::token_hash.eq(&hash),
            ))
            .execute(&mut self.db)?;
        Ok(id)
    }

    pub fn authorize(&mut self, token: &str) -> Result<Option<String>> {
        if token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let hash = digest(token.as_bytes());
        Ok(schema::vaults::table
            .filter(schema::vaults::token_hash.eq(&hash))
            .filter(schema::vaults::revoked.eq(0))
            .select(schema::vaults::id)
            .first(&mut self.db)
            .optional()?)
    }

    pub fn revoke(&mut self, vault: &str) -> Result<bool> {
        let affected = diesel::update(
            schema::vaults::table
                .filter(schema::vaults::id.eq(vault))
                .filter(schema::vaults::revoked.eq(0)),
        )
        .set(schema::vaults::revoked.eq(1))
        .execute(&mut self.db)?;
        Ok(affected == 1)
    }

    pub fn put(&mut self, vault: &str, bytes: &[u8]) -> Result<Snapshot> {
        self.put_with_quota(vault, bytes, None)
    }

    pub fn put_with_quota(
        &mut self,
        vault: &str,
        bytes: &[u8],
        tenant_quota_bytes: Option<i64>,
    ) -> Result<Snapshot> {
        if !self.config()?.accepting_backups {
            return Err(Box::new(StoreError::UploadsPaused));
        }
        // Only recognize the existing envelope and bounds. Authenticity can only be
        // verified by a client holding its recovery key, never by this opaque store.
        if bytes.len() > MAX_ARCHIVE {
            return Err(Box::new(StoreError::PayloadTooLarge {
                limit_bytes: MAX_ARCHIVE,
            }));
        }
        if bytes.len() < 35 || !bytes.starts_with(b"PRISM\x01\x02") {
            return Err(Box::new(StoreError::InvalidInput(
                "expected a bounded Prism v1 encrypted backup envelope",
            )));
        }
        let id = digest(bytes);
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let allowed: bool = diesel::select(exists(
                        schema::vaults::table
                            .filter(schema::vaults::id.eq(vault))
                            .filter(schema::vaults::revoked.eq(0)),
                    ))
                    .get_result(tx)?;
                    if !allowed {
                        return Err(Box::new(StoreError::DeviceRevoked));
                    }
                    let already_exists: bool = diesel::select(exists(
                        schema::snapshots::table
                            .filter(schema::snapshots::vault.eq(vault))
                            .filter(schema::snapshots::id.eq(&id)),
                    ))
                    .get_result(tx)?;
                    if !already_exists {
                        diesel::insert_into(schema::snapshots::table)
                            .values((
                                schema::snapshots::vault.eq(vault),
                                schema::snapshots::id.eq(&id),
                                schema::snapshots::body.eq(bytes),
                            ))
                            .execute(tx)?;
                        // Commit the new recovery point and retention together. Failed inserts,
                        // interrupted transactions or invalid envelopes never prune old backups.
                        #[derive(QueryableByName)]
                        struct SnapshotRow {
                            #[diesel(sql_type = diesel::sql_types::Text)]
                            id: String,
                            #[diesel(sql_type = BigInt)]
                            size: i64,
                        }
                        let rows: Vec<(String, i64)> = diesel::sql_query(
                            "SELECT id, length(body) AS size FROM snapshots WHERE vault = ? ORDER BY rowid DESC",
                        )
                        .bind::<diesel::sql_types::Text, _>(vault)
                        .load::<SnapshotRow>(tx)?
                        .into_iter()
                        .map(|r| (r.id, r.size))
                        .collect();
                        for snapshot in expired_snapshots(rows) {
                            diesel::delete(
                                schema::snapshots::table
                                    .filter(schema::snapshots::vault.eq(vault))
                                    .filter(schema::snapshots::id.eq(&snapshot)),
                            )
                            .execute(tx)?;
                        }
                        if let Some(quota) = tenant_quota_bytes {
                            let snap_bytes: i64 = diesel::sql_query(
                                "SELECT COALESCE(sum(length(body)), 0) AS total FROM snapshots",
                            )
                            .get_result::<TotalBytes>(tx)?
                            .total;
                            let relay_bytes: i64 = diesel::sql_query(
                                "SELECT COALESCE(sum(length(body)), 0) AS total FROM relay_mailboxes WHERE revoked = 0 AND body IS NOT NULL",
                            )
                            .get_result::<TotalBytes>(tx)?
                            .total;
                            let total_after = snap_bytes.saturating_add(relay_bytes);
                            if total_after > quota {
                                // Returning Err inside immediate_transaction atomically rolls back
                                // both the insert and any retention pruning above.
                                return Err(Box::new(StoreError::QuotaExceeded {
                                    kind: "household_storage",
                                    used_bytes: total_after.saturating_sub(bytes.len() as i64).max(0),
                                    limit_bytes: quota,
                                }));
                            }
                        }
                    }
                    let (snap_id, snap_bytes, snap_stored_at): (String, i64, String) =
                        schema::snapshots::table
                            .filter(schema::snapshots::vault.eq(vault))
                            .filter(schema::snapshots::id.eq(&id))
                            .select((
                                schema::snapshots::id,
                                blob_length(schema::snapshots::body),
                                schema::snapshots::stored_at,
                            ))
                            .first(tx)?;
                    Ok(Snapshot {
                        id: snap_id,
                        bytes: snap_bytes,
                        stored_at: snap_stored_at,
                    })
                })
        })
    }

    pub fn list(&mut self, vault: &str) -> Result<Vec<Snapshot>> {
        let rows: Vec<(String, i64, String)> = schema::snapshots::table
            .inner_join(schema::vaults::table)
            .filter(schema::snapshots::vault.eq(vault))
            .filter(schema::vaults::revoked.eq(0))
            .order((
                schema::snapshots::stored_at.desc(),
                schema::snapshots::id.asc(),
            ))
            .select((
                schema::snapshots::id,
                blob_length(schema::snapshots::body),
                schema::snapshots::stored_at,
            ))
            .load(&mut self.db)?;
        Ok(rows
            .into_iter()
            .map(|(id, bytes, stored_at)| Snapshot {
                id,
                bytes,
                stored_at,
            })
            .collect())
    }

    pub fn get(&mut self, vault: &str, id: &str) -> Result<Option<Vec<u8>>> {
        let bytes: Option<Vec<u8>> = schema::snapshots::table
            .inner_join(schema::vaults::table)
            .filter(schema::snapshots::vault.eq(vault))
            .filter(schema::snapshots::id.eq(id))
            .filter(schema::vaults::revoked.eq(0))
            .select(schema::snapshots::body)
            .first(&mut self.db)
            .optional()?;
        if bytes.as_ref().is_some_and(|b| digest(b) != id) {
            return Err("snapshot integrity check failed".into());
        }
        Ok(bytes)
    }

    /// Returns all encrypted backup envelopes across non-revoked vaults for zero-knowledge
    /// vault export (`tar.gz` migration bundle). Blobs remain end-to-end encrypted ciphertext.
    pub fn export_all_snapshots(&mut self) -> Result<Vec<ExportedSnapshot>> {
        let rows: Vec<(String, String, String, Vec<u8>)> = schema::snapshots::table
            .inner_join(schema::vaults::table)
            .filter(schema::vaults::revoked.eq(0))
            .order((
                schema::snapshots::vault.asc(),
                schema::snapshots::stored_at.desc(),
                schema::snapshots::id.asc(),
            ))
            .select((
                schema::snapshots::vault,
                schema::snapshots::id,
                schema::snapshots::stored_at,
                schema::snapshots::body,
            ))
            .load(&mut self.db)?;
        Ok(rows
            .into_iter()
            .map(|(vault, id, stored_at, body)| ExportedSnapshot {
                vault,
                id,
                stored_at,
                body,
            })
            .collect())
    }
}

pub struct ExportedSnapshot {
    pub vault: String,
    pub id: String,
    pub stored_at: String,
    pub body: Vec<u8>,
}

/// Input is newest first. Count and byte limits apply independently per vault.
fn expired_snapshots(rows: Vec<(String, i64)>) -> Vec<String> {
    let mut retained_bytes = 0;
    rows.into_iter()
        .enumerate()
        .filter_map(|(index, (id, size))| {
            if index < MAX_SNAPSHOTS as usize && retained_bytes + size <= MAX_VAULT_BYTES {
                retained_bytes += size;
                None
            } else {
                Some(id)
            }
        })
        .collect()
}

#[cfg(test)]
mod retention_tests {
    use super::*;
    #[test]
    fn byte_limit_counts_encryption_overhead_and_keeps_newest_first() {
        let rows = (0..10)
            .map(|n| (n.to_string(), MAX_ARCHIVE as i64))
            .collect();
        // Eight maximum-size envelopes exceed 512 MiB by their encryption overhead.
        assert_eq!(expired_snapshots(rows), vec!["7", "8", "9"]);
        assert!(expired_snapshots(vec![("newest".into(), MAX_ARCHIVE as i64)]).is_empty());
    }
    #[test]
    fn count_limit_does_not_depend_on_backup_size() {
        let rows = (0..130).map(|n| (n.to_string(), 35)).collect();
        assert_eq!(expired_snapshots(rows).len(), 2);
    }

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
