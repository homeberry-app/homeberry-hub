//! Isolated control-plane SQLite store for multi-tenant Homeberry Cloud Hub.
//!
//! Stores ONLY account identities (hashed OAuth subject IDs), subscription/grace state,
//! Hub ownership/membership roles, session tokens, member invites, device-account links,
//! and deduplicated App Store Server Notification metadata.
//! Never stores household notes, recovery keys, or backup plaintext.

mod accounts;
mod entitlements;
mod hubs;
mod members;
mod models;
mod rows;
mod sessions;
#[cfg(test)]
mod tests;

pub use hubs::resolve_shared_quota_bytes;
#[cfg(test)]
pub use models::GRACE_PERIOD_SECONDS;
#[allow(unused_imports)]
pub use models::{
    AccountEntitlement, CloudAccount, CloudHubRecord, CloudSessionInfo, DEFAULT_HUB_QUOTA_BYTES,
    DEFAULT_WEBHOOK_LEEWAY_SECONDS, DeletedAccountRecord, EntitlementStatus, HubRole,
    MAX_HUBS_PER_ACCOUNT, MAX_MEMBERS_PER_HUB, MAX_PENDING_INVITES_PER_HUB,
    SubscriptionApplyStatus, SubscriptionEvent, TenantPolicySnapshot, TenantWriteAccess,
};

use diesel::{Connection, RunQueryDsl, SqliteConnection, connection::SimpleConnection};
use homeberry_hub::{Result, digest, with_busy_retry};
use std::path::Path;

use models::CONTROL_SCHEMA_VERSION;
use rows::{PragmaUserVersion, TableColumnInfo};

pub struct ControlStore {
    pub(super) conn: SqliteConnection,
}

fn ensure_column(
    tx: &mut SqliteConnection,
    table: &str,
    column: &str,
    column_def: &str,
) -> std::result::Result<(), diesel::result::Error> {
    let cols: Vec<TableColumnInfo> =
        diesel::sql_query(format!("PRAGMA table_info({table})")).load(tx)?;
    if !cols.iter().any(|c| c.name == column) {
        tx.batch_execute(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {column_def};"
        ))?;
    }
    Ok(())
}

impl ControlStore {
    pub fn open(path: &Path) -> Result<Self> {
        let existed = path.exists();
        let mut conn =
            SqliteConnection::establish(path.to_str().ok_or("invalid control DB path")?)?;
        with_busy_retry(|| {
            conn.batch_execute(
                "PRAGMA busy_timeout=5000;
                 PRAGMA foreign_keys=ON;
                 PRAGMA cache_size=-1024;
                 PRAGMA temp_store=FILE;",
            )?;
            Ok(())
        })?;

        let version: i64 = with_busy_retry(|| {
            Ok(diesel::sql_query("PRAGMA user_version")
                .get_result::<PragmaUserVersion>(&mut conn)?
                .user_version)
        })?;
        if version > CONTROL_SCHEMA_VERSION {
            return Err("unsupported control database version".into());
        }

        if version < CONTROL_SCHEMA_VERSION {
            with_busy_retry(|| {
                conn.batch_execute(
                    "PRAGMA journal_mode=WAL;
                     PRAGMA synchronous=NORMAL;",
                )?;
                Ok(())
            })?;
            #[cfg(unix)]
            if !existed && path.exists() {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
            with_busy_retry(|| {
                conn.immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let current_version: i64 = diesel::sql_query("PRAGMA user_version")
                        .get_result::<PragmaUserVersion>(tx)?
                        .user_version;
                    if current_version >= CONTROL_SCHEMA_VERSION {
                        return Ok(());
                    }
                    if current_version < 1 {
                        for ddl in [
                            "CREATE TABLE IF NOT EXISTS accounts (
                                id TEXT PRIMARY KEY,
                                display_name TEXT NOT NULL,
                                email_hint TEXT,
                                created_at INTEGER NOT NULL
                            );",
                            "CREATE TABLE IF NOT EXISTS oauth_identities (
                                provider TEXT NOT NULL,
                                subject_hash TEXT NOT NULL,
                                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                                created_at INTEGER NOT NULL,
                                PRIMARY KEY (provider, subject_hash)
                            );",
                            "CREATE TABLE IF NOT EXISTS account_entitlements (
                                account_id TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                                status TEXT NOT NULL,
                                source TEXT NOT NULL,
                                original_transaction_id_hash TEXT,
                                expires_at INTEGER,
                                grace_until INTEGER,
                                updated_at INTEGER NOT NULL,
                                billing_grace_until INTEGER,
                                revoked_at INTEGER,
                                in_billing_retry INTEGER NOT NULL DEFAULT 0,
                                auto_renew_enabled INTEGER NOT NULL DEFAULT 1,
                                last_event_signed_ms INTEGER NOT NULL DEFAULT 0,
                                ownership_type TEXT
                            );",
                            "CREATE TABLE IF NOT EXISTS subscription_entitlements (
                                tx_hash TEXT PRIMARY KEY,
                                status TEXT NOT NULL,
                                source TEXT NOT NULL,
                                product_id TEXT,
                                environment TEXT,
                                ownership_type TEXT,
                                expires_at INTEGER,
                                billing_grace_until INTEGER,
                                grace_until INTEGER,
                                revoked_at INTEGER,
                                revocation_reason INTEGER,
                                auto_renew_enabled INTEGER NOT NULL DEFAULT 1,
                                in_billing_retry INTEGER NOT NULL DEFAULT 0,
                                last_tx_signed_ms INTEGER NOT NULL DEFAULT 0,
                                last_renewal_signed_ms INTEGER NOT NULL DEFAULT 0,
                                last_event_signed_ms INTEGER NOT NULL DEFAULT 0,
                                last_notification_type TEXT,
                                updated_at INTEGER NOT NULL
                            );",
                            "CREATE TABLE IF NOT EXISTS apple_notifications (
                                notification_uuid TEXT PRIMARY KEY,
                                tx_hash TEXT,
                                notification_type TEXT NOT NULL,
                                subtype TEXT,
                                signed_date_ms INTEGER NOT NULL,
                                outcome TEXT NOT NULL,
                                received_at INTEGER NOT NULL
                            );",
                            "CREATE TABLE IF NOT EXISTS hubs (
                                tenant_id TEXT PRIMARY KEY,
                                owner_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
                                name TEXT NOT NULL,
                                quota_bytes INTEGER NOT NULL,
                                created_at INTEGER NOT NULL,
                                storekit_tx_hash TEXT,
                                entitlement_source TEXT,
                                owner_vault_id TEXT
                            );",
                            "CREATE TABLE IF NOT EXISTS hub_memberships (
                                tenant_id TEXT NOT NULL REFERENCES hubs(tenant_id) ON DELETE CASCADE,
                                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                                role TEXT NOT NULL,
                                created_at INTEGER NOT NULL,
                                PRIMARY KEY (tenant_id, account_id)
                            );",
                            "CREATE TABLE IF NOT EXISTS hub_device_links (
                                tenant_id TEXT NOT NULL REFERENCES hubs(tenant_id) ON DELETE CASCADE,
                                vault_id TEXT NOT NULL,
                                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                                created_at INTEGER NOT NULL,
                                PRIMARY KEY (tenant_id, vault_id)
                            );",
                            "CREATE TABLE IF NOT EXISTS member_invites (
                                code_hash TEXT PRIMARY KEY,
                                tenant_id TEXT NOT NULL REFERENCES hubs(tenant_id) ON DELETE CASCADE,
                                role TEXT NOT NULL,
                                label TEXT NOT NULL,
                                created_by TEXT NOT NULL,
                                expires_at INTEGER NOT NULL,
                                used_at INTEGER
                            );",
                            "CREATE TABLE IF NOT EXISTS cloud_sessions (
                                token_hash TEXT PRIMARY KEY,
                                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                                csrf_token TEXT NOT NULL,
                                created_at INTEGER NOT NULL,
                                expires_at INTEGER NOT NULL
                            );",
                            "CREATE TABLE IF NOT EXISTS oauth_states (
                                state TEXT PRIMARY KEY,
                                provider TEXT NOT NULL,
                                nonce TEXT NOT NULL,
                                pkce_verifier TEXT NOT NULL,
                                created_at INTEGER NOT NULL,
                                expires_at INTEGER NOT NULL
                            );",
                        ] {
                            tx.batch_execute(ddl)?;
                        }
                        // Upgrade pre-versioned tables safely in place.
                        ensure_column(tx, "account_entitlements", "billing_grace_until", "INTEGER")?;
                        ensure_column(tx, "account_entitlements", "revoked_at", "INTEGER")?;
                        ensure_column(
                            tx,
                            "account_entitlements",
                            "in_billing_retry",
                            "INTEGER NOT NULL DEFAULT 0",
                        )?;
                        ensure_column(
                            tx,
                            "account_entitlements",
                            "auto_renew_enabled",
                            "INTEGER NOT NULL DEFAULT 1",
                        )?;
                        ensure_column(
                            tx,
                            "account_entitlements",
                            "last_event_signed_ms",
                            "INTEGER NOT NULL DEFAULT 0",
                        )?;
                        ensure_column(tx, "account_entitlements", "ownership_type", "TEXT")?;
                        ensure_column(tx, "hubs", "entitlement_source", "TEXT")?;
                        ensure_column(tx, "hubs", "owner_vault_id", "TEXT")?;
                        tx.batch_execute(
                            "UPDATE hubs
                             SET entitlement_source = CASE
                                 WHEN storekit_tx_hash IS NOT NULL THEN 'apple_storekit2'
                                 ELSE 'invite'
                             END
                             WHERE entitlement_source IS NULL;
                             CREATE INDEX IF NOT EXISTS idx_hubs_storekit_tx ON hubs (storekit_tx_hash);
                             CREATE INDEX IF NOT EXISTS idx_account_ent_tx ON account_entitlements (original_transaction_id_hash);
                             CREATE INDEX IF NOT EXISTS idx_hub_device_links_account ON hub_device_links (tenant_id, account_id);
                             PRAGMA user_version = 1;",
                        )?;
                    }
                    if current_version < 2 {
                        tx.batch_execute(
                            "UPDATE hubs SET quota_bytes = 2147483648 WHERE quota_bytes = 5368709120;
                             PRAGMA user_version = 2;",
                        )?;
                    }
                    Ok(())
                })
            })?;
        } else {
            with_busy_retry(|| {
                conn.batch_execute("PRAGMA synchronous=NORMAL;")?;
                Ok(())
            })?;
        }
        Ok(Self { conn })
    }
}

pub(super) fn oauth_subject_hash(provider: &str, subject: &str) -> String {
    digest(format!("{provider}:{subject}").as_bytes())
}
