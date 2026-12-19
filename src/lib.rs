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

mod error;
mod pairing;
mod relay;
mod snapshots;
pub use error::{Result, StoreError, is_sqlite_busy_message, with_busy_retry};
pub use pairing::{PairRequest, now_seconds, random_secret};
pub use relay::{MAX_RELAY_BYTES, RelayHead};
pub use snapshots::{ExportedSnapshot, SnapshotExportMeta};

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

    pub fn storage_usage_bytes(&mut self) -> Result<i64> {
        let snap_bytes: i64 =
            diesel::sql_query("SELECT COALESCE(sum(length(body)), 0) AS total FROM snapshots")
                .get_result::<TotalBytes>(&mut self.db)?
                .total;
        let relay_bytes: i64 = diesel::sql_query(
            "SELECT COALESCE(sum(length(body)), 0) AS total FROM relay_mailboxes WHERE revoked = 0 AND body IS NOT NULL",
        )
        .get_result::<TotalBytes>(&mut self.db)?
        .total;
        Ok(snap_bytes.saturating_add(relay_bytes))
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
}
