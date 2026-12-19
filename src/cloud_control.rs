//! Isolated control-plane SQLite store for multi-tenant Homeberry Cloud Hub.
//!
//! Stores ONLY account identities (hashed OAuth subject IDs), subscription/grace state,
//! Hub ownership/membership roles, session tokens, member invites, device-account links,
//! and deduplicated App Store Server Notification metadata.
//! Never stores household notes, recovery keys, or backup plaintext.

use diesel::{
    Connection, OptionalExtension, QueryableByName, RunQueryDsl, SqliteConnection,
    connection::SimpleConnection,
    sql_types::{BigInt, Integer, Nullable, Text},
};
use homeberry_hub::{Result, digest, now_seconds, random_secret, with_busy_retry};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const MAX_HUBS_PER_ACCOUNT: usize = 3;
pub const DEFAULT_HUB_QUOTA_BYTES: i64 = 5 * 1024 * 1024 * 1024; // 5 GiB shared quota
pub const GRACE_PERIOD_SECONDS: i64 = 30 * 24 * 60 * 60; // 30 days read-only grace
pub const DEFAULT_WEBHOOK_LEEWAY_SECONDS: i64 = 5 * 60; // 5 min transient webhook delay buffer
const SESSION_TTL_SECONDS: i64 = 14 * 24 * 60 * 60; // 14 days
const OAUTH_STATE_TTL_SECONDS: i64 = 10 * 60; // 10 minutes
const MEMBER_INVITE_TTL_SECONDS: i64 = 7 * 24 * 60 * 60; // 7 days
const CONTROL_SCHEMA_VERSION: i64 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubRole {
    Owner,
    CoAdmin,
    Member,
}

impl HubRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::CoAdmin => "co_admin",
            Self::Member => "member",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "owner" => Some(Self::Owner),
            "co_admin" => Some(Self::CoAdmin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    pub fn can_manage_dashboard(&self) -> bool {
        matches!(self, Self::Owner | Self::CoAdmin)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementStatus {
    Active,
    BillingGrace,
    GraceReadonly,
    Revoked,
    Expired,
    None,
}

impl EntitlementStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::BillingGrace => "billing_grace",
            Self::GraceReadonly => "grace_readonly",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::None => "none",
        }
    }

    pub fn allows_full_access(&self) -> bool {
        matches!(self, Self::Active | Self::BillingGrace)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountEntitlement {
    pub status: EntitlementStatus,
    pub source: String,
    pub expires_at: Option<i64>,
    pub grace_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_grace_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default)]
    pub in_billing_grace: bool,
    #[serde(default)]
    pub in_billing_retry: bool,
    #[serde(default)]
    pub auto_renew_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantWriteAccess {
    Allowed {
        expires_at: Option<i64>,
        billing_grace_until: Option<i64>,
        in_billing_grace: bool,
        in_billing_retry: bool,
    },
    GraceReadonly {
        grace_until: i64,
        in_billing_retry: bool,
    },
    Revoked {
        revoked_at: Option<i64>,
    },
    Expired,
}

impl TenantWriteAccess {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    pub fn access_state_str(&self) -> &'static str {
        match self {
            Self::Allowed {
                in_billing_grace: true,
                ..
            } => "billing_grace",
            Self::Allowed { .. } => "active",
            Self::GraceReadonly {
                in_billing_retry: true,
                ..
            } => "billing_retry",
            Self::GraceReadonly { .. } => "grace_readonly",
            Self::Revoked { .. } => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn grace_until(&self) -> Option<i64> {
        match self {
            Self::GraceReadonly { grace_until, .. } => Some(*grace_until),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantPolicySnapshot {
    pub access: TenantWriteAccess,
    pub quota_bytes: i64,
}

#[derive(Clone, Debug)]
pub struct SubscriptionEvent {
    pub tx_hash: String,
    pub notification_uuid: Option<String>,
    pub notification_type: String,
    pub subtype: Option<String>,
    pub source: String,
    pub product_id: Option<String>,
    pub environment: Option<String>,
    pub ownership_type: Option<String>,
    pub expires_at: Option<i64>,
    pub billing_grace_until: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revocation_reason: Option<i32>,
    pub auto_renew_enabled: Option<bool>,
    pub in_billing_retry: Option<bool>,
    pub tx_signed_ms: i64,
    pub renewal_signed_ms: i64,
    pub event_signed_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionApplyStatus {
    Applied,
    DuplicateNotification,
    IgnoredOutOfOrder,
}

#[derive(Clone, Debug)]
pub struct SubscriptionApplyOutcome {
    pub status: SubscriptionApplyStatus,
    pub entitlement: AccountEntitlement,
    pub affected_tenants: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudAccount {
    pub id: String,
    pub display_name: String,
    pub email_hint: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudHubRecord {
    pub tenant_id: String,
    pub name: String,
    pub role: HubRole,
    pub owner_account_id: Option<String>,
    pub quota_bytes: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudHubMember {
    pub account_id: String,
    pub display_name: String,
    pub email_hint: Option<String>,
    pub role: HubRole,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudSessionInfo {
    pub account_id: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeletedAccountRecord {
    pub deleted_account: bool,
    pub deleted_tenant_ids: Vec<String>,
    pub removed_memberships: u64,
    pub revoked_member_devices: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct OAuthStateRecord {
    pub provider: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberInviteInfo {
    pub code: String,
    pub tenant_id: String,
    pub role: HubRole,
    pub label: String,
    pub expires_at: i64,
}

pub struct ControlStore {
    conn: SqliteConnection,
}

#[derive(QueryableByName)]
struct PragmaUserVersion {
    #[diesel(sql_type = BigInt)]
    user_version: i64,
}

#[derive(QueryableByName)]
struct TableColumnInfo {
    #[diesel(sql_type = Text)]
    name: String,
}

#[derive(QueryableByName)]
struct AccountRow {
    #[diesel(sql_type = Text)]
    id: String,
    #[diesel(sql_type = Text)]
    display_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    email_hint: Option<String>,
    #[diesel(sql_type = BigInt)]
    created_at: i64,
}

#[derive(QueryableByName)]
struct EntitlementRow {
    #[diesel(sql_type = Text)]
    status: String,
    #[diesel(sql_type = Text)]
    source: String,
    #[diesel(sql_type = Nullable<Text>)]
    original_transaction_id_hash: Option<String>,
    #[diesel(sql_type = Nullable<BigInt>)]
    expires_at: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    billing_grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    revoked_at: Option<i64>,
    #[diesel(sql_type = Integer)]
    in_billing_retry: i32,
    #[diesel(sql_type = Integer)]
    auto_renew_enabled: i32,
    #[diesel(sql_type = Nullable<Text>)]
    ownership_type: Option<String>,
}

#[derive(QueryableByName, Clone)]
struct SubscriptionRow {
    #[diesel(sql_type = Text)]
    status: String,
    #[diesel(sql_type = Text)]
    source: String,
    #[diesel(sql_type = Nullable<Text>)]
    product_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    environment: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    ownership_type: Option<String>,
    #[diesel(sql_type = Nullable<BigInt>)]
    expires_at: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    billing_grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    revoked_at: Option<i64>,
    #[diesel(sql_type = Nullable<Integer>)]
    revocation_reason: Option<i32>,
    #[diesel(sql_type = Integer)]
    auto_renew_enabled: i32,
    #[diesel(sql_type = Integer)]
    in_billing_retry: i32,
    #[diesel(sql_type = BigInt)]
    last_tx_signed_ms: i64,
    #[diesel(sql_type = BigInt)]
    last_renewal_signed_ms: i64,
    #[diesel(sql_type = BigInt)]
    last_event_signed_ms: i64,
}

#[derive(QueryableByName)]
struct HubAccessRow {
    #[diesel(sql_type = Nullable<Text>)]
    owner_account_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    storekit_tx_hash: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    entitlement_source: Option<String>,
    #[diesel(sql_type = BigInt)]
    quota_bytes: i64,
}

#[derive(QueryableByName)]
struct HubLinkRow {
    #[diesel(sql_type = Nullable<Text>)]
    owner_account_id: Option<String>,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = BigInt)]
    quota_bytes: i64,
    #[diesel(sql_type = BigInt)]
    created_at: i64,
    #[diesel(sql_type = Nullable<Text>)]
    storekit_tx_hash: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    owner_vault_id: Option<String>,
}

#[derive(QueryableByName)]
struct HubRow {
    #[diesel(sql_type = Text)]
    tenant_id: String,
    #[diesel(sql_type = Text)]
    name: String,
    #[diesel(sql_type = Text)]
    role: String,
    #[diesel(sql_type = Nullable<Text>)]
    owner_account_id: Option<String>,
    #[diesel(sql_type = BigInt)]
    quota_bytes: i64,
    #[diesel(sql_type = BigInt)]
    created_at: i64,
}

#[derive(QueryableByName)]
struct MemberRow {
    #[diesel(sql_type = Text)]
    account_id: String,
    #[diesel(sql_type = Text)]
    display_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    email_hint: Option<String>,
    #[diesel(sql_type = Text)]
    role: String,
    #[diesel(sql_type = BigInt)]
    created_at: i64,
}

#[derive(QueryableByName)]
struct SessionRow {
    #[diesel(sql_type = Text)]
    account_id: String,
    #[diesel(sql_type = Text)]
    csrf_token: String,
    #[diesel(sql_type = BigInt)]
    expires_at: i64,
}

#[derive(QueryableByName)]
struct DeviceLinkRow {
    #[diesel(sql_type = Text)]
    tenant_id: String,
    #[diesel(sql_type = Text)]
    vault_id: String,
}

#[derive(QueryableByName)]
struct OAuthStateRow {
    #[diesel(sql_type = Text)]
    provider: String,
    #[diesel(sql_type = Text)]
    nonce: String,
    #[diesel(sql_type = Text)]
    pkce_verifier: String,
    #[diesel(sql_type = BigInt)]
    expires_at: i64,
}

#[derive(QueryableByName)]
struct InviteRow {
    #[diesel(sql_type = Text)]
    tenant_id: String,
    #[diesel(sql_type = Text)]
    role: String,
    #[diesel(sql_type = Text)]
    label: String,
    #[diesel(sql_type = BigInt)]
    expires_at: i64,
    #[diesel(sql_type = Nullable<BigInt>)]
    used_at: Option<i64>,
}

#[derive(QueryableByName)]
struct ScalarCount {
    #[diesel(sql_type = BigInt)]
    value: i64,
}

#[derive(QueryableByName)]
struct ScalarText {
    #[diesel(sql_type = Text)]
    value: String,
}

#[derive(QueryableByName)]
struct ScalarOptText {
    #[diesel(sql_type = Nullable<Text>)]
    value: Option<String>,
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

fn max_opt(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entitlement(
    status_raw: &str,
    source: String,
    expires_at: Option<i64>,
    grace_until: Option<i64>,
    billing_grace_until: Option<i64>,
    revoked_at: Option<i64>,
    in_billing_retry: bool,
    auto_renew_enabled: bool,
    ownership_type: Option<String>,
    now: i64,
    webhook_leeway_secs: i64,
) -> AccountEntitlement {
    let leeway = webhook_leeway_secs.max(0);
    if status_raw == "revoked" || revoked_at.is_some() {
        return AccountEntitlement {
            status: EntitlementStatus::Revoked,
            source,
            expires_at,
            grace_until: None,
            billing_grace_until: None,
            revoked_at: revoked_at.or(Some(now)),
            in_billing_grace: false,
            in_billing_retry: false,
            auto_renew_enabled: false,
            ownership_type,
        };
    }

    let computed = match status_raw {
        "billing_grace" => {
            if let Some(bg) = billing_grace_until
                && now <= bg
            {
                EntitlementStatus::BillingGrace
            } else {
                let anchor = billing_grace_until.or(expires_at).unwrap_or(now);
                let grace = grace_until.unwrap_or(anchor + GRACE_PERIOD_SECONDS);
                if now <= grace {
                    EntitlementStatus::GraceReadonly
                } else {
                    EntitlementStatus::Expired
                }
            }
        }
        "active" => {
            if let Some(exp) = expires_at {
                if now <= exp.saturating_add(leeway) {
                    EntitlementStatus::Active
                } else if let Some(bg) = billing_grace_until
                    && now <= bg
                {
                    EntitlementStatus::BillingGrace
                } else {
                    let anchor = billing_grace_until.map(|b| b.max(exp)).unwrap_or(exp);
                    let grace = grace_until.unwrap_or(anchor + GRACE_PERIOD_SECONDS);
                    if now <= grace {
                        EntitlementStatus::GraceReadonly
                    } else {
                        EntitlementStatus::Expired
                    }
                }
            } else {
                EntitlementStatus::Active
            }
        }
        "grace_readonly" => {
            if let Some(grace) = grace_until {
                if now > grace {
                    EntitlementStatus::Expired
                } else {
                    EntitlementStatus::GraceReadonly
                }
            } else if let Some(exp) = expires_at {
                if now > exp + GRACE_PERIOD_SECONDS {
                    EntitlementStatus::Expired
                } else {
                    EntitlementStatus::GraceReadonly
                }
            } else {
                EntitlementStatus::GraceReadonly
            }
        }
        "expired" => EntitlementStatus::Expired,
        _ => EntitlementStatus::None,
    };

    let effective_grace_until = match computed {
        EntitlementStatus::GraceReadonly => grace_until.or_else(|| {
            billing_grace_until
                .or(expires_at)
                .map(|e| e + GRACE_PERIOD_SECONDS)
        }),
        EntitlementStatus::Active | EntitlementStatus::BillingGrace => grace_until.or_else(|| {
            billing_grace_until
                .or(expires_at)
                .map(|e| e + GRACE_PERIOD_SECONDS)
        }),
        _ => grace_until,
    };

    AccountEntitlement {
        in_billing_grace: computed == EntitlementStatus::BillingGrace,
        in_billing_retry: in_billing_retry
            && matches!(
                computed,
                EntitlementStatus::BillingGrace | EntitlementStatus::GraceReadonly
            ),
        status: computed,
        source,
        expires_at,
        grace_until: effective_grace_until,
        billing_grace_until: if computed == EntitlementStatus::BillingGrace {
            billing_grace_until
        } else {
            None
        },
        revoked_at: None,
        auto_renew_enabled,
        ownership_type,
    }
}

fn entitlement_to_write_access(ent: &AccountEntitlement, now: i64) -> TenantWriteAccess {
    match ent.status {
        EntitlementStatus::Active | EntitlementStatus::BillingGrace => TenantWriteAccess::Allowed {
            expires_at: ent.expires_at,
            billing_grace_until: ent.billing_grace_until,
            in_billing_grace: ent.in_billing_grace,
            in_billing_retry: ent.in_billing_retry,
        },
        EntitlementStatus::GraceReadonly => TenantWriteAccess::GraceReadonly {
            grace_until: ent.grace_until.unwrap_or(now + GRACE_PERIOD_SECONDS),
            in_billing_retry: ent.in_billing_retry,
        },
        EntitlementStatus::Revoked => TenantWriteAccess::Revoked {
            revoked_at: ent.revoked_at,
        },
        EntitlementStatus::Expired | EntitlementStatus::None => TenantWriteAccess::Expired,
    }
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

    pub fn upsert_oauth_account(
        &mut self,
        provider: &str,
        subject: &str,
        display_name: Option<&str>,
        email_hint: Option<&str>,
    ) -> Result<CloudAccount> {
        let subject_hash = oauth_subject_hash(provider, subject);
        let clean_name = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().count() <= 60)
            .unwrap_or("Homeberry Member")
            .to_owned();
        let clean_email = email_hint
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 160)
            .map(ToOwned::to_owned);

        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let existing: Option<ScalarText> = diesel::sql_query(
                        "SELECT account_id AS value FROM oauth_identities WHERE provider = ? AND subject_hash = ?",
                    )
                    .bind::<Text, _>(provider)
                    .bind::<Text, _>(&subject_hash)
                    .get_result(tx)
                    .optional()?;

                    if let Some(row) = existing {
                        if let Some(ref hint) = clean_email {
                            let _ = diesel::sql_query(
                                "UPDATE accounts SET email_hint = COALESCE(email_hint, ?) WHERE id = ?",
                            )
                            .bind::<Text, _>(hint)
                            .bind::<Text, _>(&row.value)
                            .execute(tx);
                        }
                        let acc: AccountRow = diesel::sql_query(
                            "SELECT id, display_name, email_hint, created_at FROM accounts WHERE id = ?",
                        )
                        .bind::<Text, _>(&row.value)
                        .get_result(tx)?;
                        return Ok(CloudAccount {
                            id: acc.id,
                            display_name: acc.display_name,
                            email_hint: acc.email_hint,
                            created_at: acc.created_at,
                        });
                    }

                    let account_id = random_secret()?;
                    let now = now_seconds();
                    diesel::sql_query(
                        "INSERT INTO accounts (id, display_name, email_hint, created_at) VALUES (?, ?, ?, ?)",
                    )
                    .bind::<Text, _>(&account_id)
                    .bind::<Text, _>(&clean_name)
                    .bind::<Nullable<Text>, _>(clean_email.as_deref())
                    .bind::<BigInt, _>(now)
                    .execute(tx)?;
                    diesel::sql_query(
                        "INSERT INTO oauth_identities (provider, subject_hash, account_id, created_at) VALUES (?, ?, ?, ?)",
                    )
                    .bind::<Text, _>(provider)
                    .bind::<Text, _>(&subject_hash)
                    .bind::<Text, _>(&account_id)
                    .bind::<BigInt, _>(now)
                    .execute(tx)?;
                    Ok(CloudAccount {
                        id: account_id,
                        display_name: clean_name.clone(),
                        email_hint: clean_email.clone(),
                        created_at: now,
                    })
                })
        })
    }

    pub fn get_account(&mut self, account_id: &str) -> Result<Option<CloudAccount>> {
        let row: Option<AccountRow> = diesel::sql_query(
            "SELECT id, display_name, email_hint, created_at FROM accounts WHERE id = ?",
        )
        .bind::<Text, _>(account_id)
        .get_result(&mut self.conn)
        .optional()?;
        Ok(row.map(|r| CloudAccount {
            id: r.id,
            display_name: r.display_name,
            email_hint: r.email_hint,
            created_at: r.created_at,
        }))
    }

    pub fn find_account_id_by_oauth(
        &mut self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<String>> {
        let subject_hash = oauth_subject_hash(provider, subject);
        let row: Option<ScalarText> = diesel::sql_query(
            "SELECT account_id AS value FROM oauth_identities WHERE provider = ? AND subject_hash = ?",
        )
        .bind::<Text, _>(provider)
        .bind::<Text, _>(&subject_hash)
        .get_result(&mut self.conn)
        .optional()?;
        Ok(row.map(|r| r.value))
    }

    /// Atomically deletes a Cloud Hub account, every Hub it owns (returning those tenant IDs
    /// for runtime eviction and on-disk removal), its memberships/device links on Hubs owned by
    /// other accounts (without deleting those other Hubs), invites it created, web sessions,
    /// entitlements, and hashed OAuth identity rows. Returns `deleted_account: false` when absent.
    pub fn delete_account(&mut self, account_id: &str) -> Result<DeletedAccountRecord> {
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let exists: Option<ScalarText> =
                        diesel::sql_query("SELECT id AS value FROM accounts WHERE id = ?")
                            .bind::<Text, _>(account_id)
                            .get_result(tx)
                            .optional()?;
                    if exists.is_none() {
                        return Ok(DeletedAccountRecord::default());
                    }

                    let owned_rows: Vec<ScalarText> = diesel::sql_query(
                        "SELECT tenant_id AS value FROM hubs WHERE owner_account_id = ? ORDER BY created_at ASC",
                    )
                    .bind::<Text, _>(account_id)
                    .load(tx)?;
                    let deleted_tenant_ids: Vec<String> =
                        owned_rows.into_iter().map(|r| r.value).collect();

                    // Explicitly delete child rows as well as parent rows so legacy pre-FK
                    // SQLite databases cannot leave orphan records behind.
                    for tid in &deleted_tenant_ids {
                        diesel::sql_query("DELETE FROM hub_memberships WHERE tenant_id = ?")
                            .bind::<Text, _>(tid)
                            .execute(tx)?;
                        diesel::sql_query("DELETE FROM hub_device_links WHERE tenant_id = ?")
                            .bind::<Text, _>(tid)
                            .execute(tx)?;
                        diesel::sql_query("DELETE FROM member_invites WHERE tenant_id = ?")
                            .bind::<Text, _>(tid)
                            .execute(tx)?;
                        diesel::sql_query("DELETE FROM hubs WHERE tenant_id = ?")
                            .bind::<Text, _>(tid)
                            .execute(tx)?;
                    }

                    let removed_memberships = diesel::sql_query(
                        "DELETE FROM hub_memberships WHERE account_id = ?",
                    )
                    .bind::<Text, _>(account_id)
                    .execute(tx)? as u64;

                    let linked_devices: Vec<DeviceLinkRow> = diesel::sql_query(
                        "SELECT tenant_id, vault_id FROM hub_device_links WHERE account_id = ?",
                    )
                    .bind::<Text, _>(account_id)
                    .load(tx)?;
                    let revoked_member_devices = linked_devices
                        .into_iter()
                        .map(|r| (r.tenant_id, r.vault_id))
                        .collect();

                    diesel::sql_query("DELETE FROM hub_device_links WHERE account_id = ?")
                        .bind::<Text, _>(account_id)
                        .execute(tx)?;
                    diesel::sql_query("DELETE FROM member_invites WHERE created_by = ?")
                        .bind::<Text, _>(account_id)
                        .execute(tx)?;
                    diesel::sql_query("DELETE FROM cloud_sessions WHERE account_id = ?")
                        .bind::<Text, _>(account_id)
                        .execute(tx)?;
                    diesel::sql_query("DELETE FROM account_entitlements WHERE account_id = ?")
                        .bind::<Text, _>(account_id)
                        .execute(tx)?;
                    diesel::sql_query("DELETE FROM oauth_identities WHERE account_id = ?")
                        .bind::<Text, _>(account_id)
                        .execute(tx)?;
                    diesel::sql_query("DELETE FROM accounts WHERE id = ?")
                        .bind::<Text, _>(account_id)
                        .execute(tx)?;

                    Ok(DeletedAccountRecord {
                        deleted_account: true,
                        deleted_tenant_ids,
                        removed_memberships,
                        revoked_member_devices,
                    })
                })
        })
    }

    pub fn set_entitlement(
        &mut self,
        account_id: &str,
        status: EntitlementStatus,
        source: &str,
        tx_hash: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let now = now_seconds();
        let status_str = status.as_str();
        let grace_until = match status {
            EntitlementStatus::GraceReadonly => Some(now + GRACE_PERIOD_SECONDS),
            EntitlementStatus::Active | EntitlementStatus::BillingGrace => {
                expires_at.map(|e| e + GRACE_PERIOD_SECONDS)
            }
            _ => None,
        };
        let revoked_at = if status == EntitlementStatus::Revoked {
            Some(now)
        } else {
            None
        };
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::sql_query(
                        "INSERT INTO account_entitlements
                            (account_id, status, source, original_transaction_id_hash, expires_at, grace_until, updated_at, billing_grace_until, revoked_at, in_billing_retry, auto_renew_enabled)
                         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, 0, 1)
                         ON CONFLICT(account_id) DO UPDATE SET
                            status = excluded.status,
                            source = excluded.source,
                            original_transaction_id_hash = COALESCE(excluded.original_transaction_id_hash, account_entitlements.original_transaction_id_hash),
                            expires_at = excluded.expires_at,
                            grace_until = excluded.grace_until,
                            revoked_at = excluded.revoked_at,
                            billing_grace_until = NULL,
                            in_billing_retry = 0,
                            updated_at = excluded.updated_at",
                    )
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(status_str)
                    .bind::<Text, _>(source)
                    .bind::<Nullable<Text>, _>(tx_hash)
                    .bind::<Nullable<BigInt>, _>(expires_at)
                    .bind::<Nullable<BigInt>, _>(grace_until)
                    .bind::<BigInt, _>(now)
                    .bind::<Nullable<BigInt>, _>(revoked_at)
                    .execute(tx)?;
                    Ok(())
                })
        })
    }

    /// Atomically applies a verified StoreKit 2 JWS or App Store Server Notification V2 event,
    /// enforcing `notificationUUID` deduplication and monotonic signed-timestamp ordering so
    /// out-of-order webhooks never regress newer subscription state.
    pub fn apply_subscription_event(
        &mut self,
        event: SubscriptionEvent,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<SubscriptionApplyOutcome> {
        let incoming_ms = event
            .event_signed_ms
            .max(event.tx_signed_ms)
            .max(event.renewal_signed_ms);
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    if let Some(ref uuid) = event.notification_uuid {
                        let dup: Option<ScalarText> = diesel::sql_query(
                            "SELECT outcome AS value FROM apple_notifications WHERE notification_uuid = ?",
                        )
                        .bind::<Text, _>(uuid)
                        .get_result(tx)
                        .optional()?;
                        if dup.is_some() {
                            let current = evaluate_subscription_tx(
                                tx,
                                &event.tx_hash,
                                now,
                                webhook_leeway_secs,
                            )?;
                            return Ok(SubscriptionApplyOutcome {
                                status: SubscriptionApplyStatus::DuplicateNotification,
                                entitlement: current,
                                affected_tenants: Vec::new(),
                            });
                        }
                    }

                    let existing: Option<SubscriptionRow> = diesel::sql_query(
                        "SELECT status, source, product_id, environment, ownership_type,
                                expires_at, billing_grace_until, grace_until, revoked_at,
                                revocation_reason, auto_renew_enabled, in_billing_retry,
                                last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms
                         FROM subscription_entitlements
                         WHERE tx_hash = ?",
                    )
                    .bind::<Text, _>(&event.tx_hash)
                    .get_result(tx)
                    .optional()?;

                    let ntype = event.notification_type.as_str();
                    let subtype = event.subtype.as_deref();

                    if let Some(ref cur) = existing
                        && cur.last_event_signed_ms > 0
                        && incoming_ms > 0
                    {
                        let is_strictly_older = incoming_ms < cur.last_event_signed_ms;
                        let is_stale_tie = incoming_ms == cur.last_event_signed_ms
                            && ((cur.status == "revoked"
                                && !matches!(ntype, "REFUND_REVERSED" | "REFUND" | "REVOKE"))
                                || (matches!(ntype, "EXPIRED" | "DID_FAIL_TO_RENEW")
                                    && cur.status == "active"
                                    && cur.expires_at.is_some_and(|ce| {
                                        event.expires_at.is_some_and(|ee| ee < ce)
                                    })));
                        if is_strictly_older || is_stale_tie {
                            if let Some(ref uuid) = event.notification_uuid {
                                diesel::sql_query(
                                    "INSERT OR IGNORE INTO apple_notifications
                                        (notification_uuid, tx_hash, notification_type, subtype, signed_date_ms, outcome, received_at)
                                     VALUES (?, ?, ?, ?, ?, 'ignored_out_of_order', ?)",
                                )
                                .bind::<Text, _>(uuid)
                                .bind::<Nullable<Text>, _>(Some(event.tx_hash.as_str()))
                                .bind::<Text, _>(ntype)
                                .bind::<Nullable<Text>, _>(subtype)
                                .bind::<BigInt, _>(incoming_ms)
                                .bind::<BigInt, _>(now)
                                .execute(tx)?;
                            }
                            let current = compute_entitlement(
                                &cur.status,
                                cur.source.clone(),
                                cur.expires_at,
                                cur.grace_until,
                                cur.billing_grace_until,
                                cur.revoked_at,
                                cur.in_billing_retry != 0,
                                cur.auto_renew_enabled != 0,
                                cur.ownership_type.clone(),
                                now,
                                webhook_leeway_secs,
                            );
                            return Ok(SubscriptionApplyOutcome {
                                status: SubscriptionApplyStatus::IgnoredOutOfOrder,
                                entitlement: current,
                                affected_tenants: Vec::new(),
                            });
                        }
                    }

                    let prev_expires = existing.as_ref().and_then(|r| r.expires_at);
                    let prev_grace = existing.as_ref().and_then(|r| r.grace_until);
                    let prev_billing_grace = existing.as_ref().and_then(|r| r.billing_grace_until);
                    let prev_revoked = existing.as_ref().and_then(|r| r.revoked_at);
                    let prev_rev_reason = existing.as_ref().and_then(|r| r.revocation_reason);
                    let prev_auto_renew = existing
                        .as_ref()
                        .map(|r| r.auto_renew_enabled != 0)
                        .unwrap_or(true);
                    let prev_retry = existing
                        .as_ref()
                        .map(|r| r.in_billing_retry != 0)
                        .unwrap_or(false);
                    let prev_status = existing
                        .as_ref()
                        .map(|r| r.status.as_str())
                        .unwrap_or("active");

                    let next_product = event
                        .product_id
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|r| r.product_id.clone()));
                    let next_env = event
                        .environment
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|r| r.environment.clone()));
                    let next_ownership = event
                        .ownership_type
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|r| r.ownership_type.clone()));

                    struct NextSubscriptionState {
                        status: &'static str,
                        expires_at: Option<i64>,
                        billing_grace_until: Option<i64>,
                        grace_until: Option<i64>,
                        revoked_at: Option<i64>,
                        revocation_reason: Option<i32>,
                        auto_renew_enabled: bool,
                        in_billing_retry: bool,
                        outcome_label: &'static str,
                    }

                    let next = if ntype == "REFUND_REVERSED" {
                        let exp = max_opt(event.expires_at, prev_expires);
                        NextSubscriptionState {
                            status: "active",
                            expires_at: exp,
                            billing_grace_until: None,
                            grace_until: exp.map(|e| e + GRACE_PERIOD_SECONDS),
                            revoked_at: None,
                            revocation_reason: None,
                            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
                            in_billing_retry: false,
                            outcome_label: "applied_refund_reversed",
                        }
                    } else if matches!(ntype, "REFUND" | "REVOKE") || event.revoked_at.is_some() {
                        NextSubscriptionState {
                            status: "revoked",
                            expires_at: event.expires_at.or(prev_expires),
                            billing_grace_until: None,
                            grace_until: None,
                            revoked_at: event.revoked_at.or(Some(now)),
                            revocation_reason: event.revocation_reason.or(prev_rev_reason),
                            auto_renew_enabled: false,
                            in_billing_retry: false,
                            outcome_label: "applied_revoked",
                        }
                    } else if matches!(
                        ntype,
                        "SUBSCRIBED"
                            | "DID_RENEW"
                            | "OFFER_REDEEMED"
                            | "RENEWAL_EXTENDED"
                            | "RENEWAL_EXTENSION"
                            | "STOREKIT2_JWS"
                    ) {
                        let exp = max_opt(event.expires_at, prev_expires);
                        NextSubscriptionState {
                            status: "active",
                            expires_at: exp,
                            billing_grace_until: None,
                            grace_until: exp.map(|e| e + GRACE_PERIOD_SECONDS),
                            revoked_at: None,
                            revocation_reason: None,
                            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
                            in_billing_retry: false,
                            outcome_label: "applied_active",
                        }
                    } else if ntype == "DID_FAIL_TO_RENEW" {
                        let exp = event.expires_at.or(prev_expires);
                        let bg = event.billing_grace_until.or(prev_billing_grace);
                        let has_billing_grace =
                            subtype == Some("GRACE_PERIOD") || bg.is_some_and(|g| g > now);
                        if has_billing_grace {
                            let anchor = bg.or(exp).unwrap_or(now);
                            NextSubscriptionState {
                                status: "billing_grace",
                                expires_at: exp,
                                billing_grace_until: bg.or(Some(anchor)),
                                grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
                                revoked_at: None,
                                revocation_reason: None,
                                auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
                                in_billing_retry: true,
                                outcome_label: "applied_billing_grace",
                            }
                        } else {
                            let anchor = exp.unwrap_or(now);
                            NextSubscriptionState {
                                status: "grace_readonly",
                                expires_at: exp,
                                billing_grace_until: None,
                                grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
                                revoked_at: None,
                                revocation_reason: None,
                                auto_renew_enabled: event.auto_renew_enabled.unwrap_or(true),
                                in_billing_retry: event.in_billing_retry.unwrap_or(true),
                                outcome_label: "applied_billing_retry",
                            }
                        }
                    } else if ntype == "GRACE_PERIOD_EXPIRED" {
                        let exp = event.expires_at.or(prev_expires);
                        let anchor = prev_billing_grace.or(exp).unwrap_or(now);
                        NextSubscriptionState {
                            status: "grace_readonly",
                            expires_at: exp,
                            billing_grace_until: None,
                            grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
                            revoked_at: None,
                            revocation_reason: None,
                            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(prev_auto_renew),
                            in_billing_retry: event.in_billing_retry.unwrap_or(true),
                            outcome_label: "applied_grace_period_expired",
                        }
                    } else if ntype == "EXPIRED" {
                        let exp = event.expires_at.or(prev_expires);
                        let anchor = exp.unwrap_or(now);
                        NextSubscriptionState {
                            status: "grace_readonly",
                            expires_at: exp,
                            billing_grace_until: None,
                            grace_until: Some(anchor + GRACE_PERIOD_SECONDS),
                            revoked_at: None,
                            revocation_reason: None,
                            auto_renew_enabled: false,
                            in_billing_retry: event
                                .in_billing_retry
                                .unwrap_or(subtype == Some("BILLING_RETRY")),
                            outcome_label: "applied_expired",
                        }
                    } else if ntype == "DID_CHANGE_RENEWAL_STATUS" {
                        let exp = max_opt(event.expires_at, prev_expires);
                        let auto_renew = match subtype {
                            Some("AUTO_RENEW_ENABLED") => true,
                            Some("AUTO_RENEW_DISABLED") => false,
                            _ => event.auto_renew_enabled.unwrap_or(prev_auto_renew),
                        };
                        let st = match prev_status {
                            "revoked" => "revoked",
                            "billing_grace" => "billing_grace",
                            "grace_readonly" => "grace_readonly",
                            "expired" => "expired",
                            _ => "active",
                        };
                        NextSubscriptionState {
                            status: st,
                            expires_at: exp,
                            billing_grace_until: prev_billing_grace,
                            grace_until: prev_grace
                                .or_else(|| exp.map(|e| e + GRACE_PERIOD_SECONDS)),
                            revoked_at: prev_revoked,
                            revocation_reason: prev_rev_reason,
                            auto_renew_enabled: auto_renew,
                            in_billing_retry: prev_retry,
                            outcome_label: "applied_renewal_status",
                        }
                    } else {
                        let exp = max_opt(event.expires_at, prev_expires);
                        let st = match prev_status {
                            "revoked" => "revoked",
                            "billing_grace" => "billing_grace",
                            "grace_readonly" => "grace_readonly",
                            "expired" => "expired",
                            _ => "active",
                        };
                        NextSubscriptionState {
                            status: st,
                            expires_at: exp,
                            billing_grace_until: prev_billing_grace,
                            grace_until: prev_grace
                                .or_else(|| exp.map(|e| e + GRACE_PERIOD_SECONDS)),
                            revoked_at: prev_revoked,
                            revocation_reason: prev_rev_reason,
                            auto_renew_enabled: event.auto_renew_enabled.unwrap_or(prev_auto_renew),
                            in_billing_retry: event.in_billing_retry.unwrap_or(prev_retry),
                            outcome_label: "recorded_noop",
                        }
                    };
                    let NextSubscriptionState {
                        status: next_status,
                        expires_at: next_expires,
                        billing_grace_until: next_billing_grace,
                        grace_until: next_grace,
                        revoked_at: next_revoked,
                        revocation_reason: next_rev_reason,
                        auto_renew_enabled: next_auto_renew,
                        in_billing_retry: next_in_retry,
                        outcome_label,
                    } = next;

                    let next_tx_signed = existing
                        .as_ref()
                        .map(|r| r.last_tx_signed_ms)
                        .unwrap_or(0)
                        .max(event.tx_signed_ms);
                    let next_renewal_signed = existing
                        .as_ref()
                        .map(|r| r.last_renewal_signed_ms)
                        .unwrap_or(0)
                        .max(event.renewal_signed_ms);
                    let next_event_signed = existing
                        .as_ref()
                        .map(|r| r.last_event_signed_ms)
                        .unwrap_or(0)
                        .max(incoming_ms);

                    diesel::sql_query(
                        "INSERT INTO subscription_entitlements
                            (tx_hash, status, source, product_id, environment, ownership_type,
                             expires_at, billing_grace_until, grace_until, revoked_at,
                             revocation_reason, auto_renew_enabled, in_billing_retry,
                             last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms,
                             last_notification_type, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(tx_hash) DO UPDATE SET
                            status = excluded.status,
                            source = excluded.source,
                            product_id = COALESCE(excluded.product_id, subscription_entitlements.product_id),
                            environment = COALESCE(excluded.environment, subscription_entitlements.environment),
                            ownership_type = COALESCE(excluded.ownership_type, subscription_entitlements.ownership_type),
                            expires_at = excluded.expires_at,
                            billing_grace_until = excluded.billing_grace_until,
                            grace_until = excluded.grace_until,
                            revoked_at = excluded.revoked_at,
                            revocation_reason = excluded.revocation_reason,
                            auto_renew_enabled = excluded.auto_renew_enabled,
                            in_billing_retry = excluded.in_billing_retry,
                            last_tx_signed_ms = excluded.last_tx_signed_ms,
                            last_renewal_signed_ms = excluded.last_renewal_signed_ms,
                            last_event_signed_ms = excluded.last_event_signed_ms,
                            last_notification_type = excluded.last_notification_type,
                            updated_at = excluded.updated_at",
                    )
                    .bind::<Text, _>(&event.tx_hash)
                    .bind::<Text, _>(next_status)
                    .bind::<Text, _>(&event.source)
                    .bind::<Nullable<Text>, _>(next_product.as_deref())
                    .bind::<Nullable<Text>, _>(next_env.as_deref())
                    .bind::<Nullable<Text>, _>(next_ownership.as_deref())
                    .bind::<Nullable<BigInt>, _>(next_expires)
                    .bind::<Nullable<BigInt>, _>(next_billing_grace)
                    .bind::<Nullable<BigInt>, _>(next_grace)
                    .bind::<Nullable<BigInt>, _>(next_revoked)
                    .bind::<Nullable<Integer>, _>(next_rev_reason)
                    .bind::<Integer, _>(i32::from(next_auto_renew))
                    .bind::<Integer, _>(i32::from(next_in_retry))
                    .bind::<BigInt, _>(next_tx_signed)
                    .bind::<BigInt, _>(next_renewal_signed)
                    .bind::<BigInt, _>(next_event_signed)
                    .bind::<Nullable<Text>, _>(Some(ntype))
                    .bind::<BigInt, _>(now)
                    .execute(tx)?;

                    // Propagate subscription status changes to any linked accounts (excluding admin allowlist).
                    diesel::sql_query(
                        "UPDATE account_entitlements
                         SET status = ?,
                             expires_at = ?,
                             grace_until = ?,
                             billing_grace_until = ?,
                             revoked_at = ?,
                             in_billing_retry = ?,
                             auto_renew_enabled = ?,
                             last_event_signed_ms = ?,
                             ownership_type = COALESCE(?, ownership_type),
                             updated_at = ?
                         WHERE original_transaction_id_hash = ?
                           AND source != 'admin_allowlist'",
                    )
                    .bind::<Text, _>(next_status)
                    .bind::<Nullable<BigInt>, _>(next_expires)
                    .bind::<Nullable<BigInt>, _>(next_grace)
                    .bind::<Nullable<BigInt>, _>(next_billing_grace)
                    .bind::<Nullable<BigInt>, _>(next_revoked)
                    .bind::<Integer, _>(i32::from(next_in_retry))
                    .bind::<Integer, _>(i32::from(next_auto_renew))
                    .bind::<BigInt, _>(next_event_signed)
                    .bind::<Nullable<Text>, _>(next_ownership.as_deref())
                    .bind::<BigInt, _>(now)
                    .bind::<Text, _>(&event.tx_hash)
                    .execute(tx)?;

                    if let Some(ref uuid) = event.notification_uuid {
                        diesel::sql_query(
                            "INSERT OR IGNORE INTO apple_notifications
                                (notification_uuid, tx_hash, notification_type, subtype, signed_date_ms, outcome, received_at)
                             VALUES (?, ?, ?, ?, ?, ?, ?)",
                        )
                        .bind::<Text, _>(uuid)
                        .bind::<Nullable<Text>, _>(Some(event.tx_hash.as_str()))
                        .bind::<Text, _>(ntype)
                        .bind::<Nullable<Text>, _>(subtype)
                        .bind::<BigInt, _>(incoming_ms)
                        .bind::<Text, _>(outcome_label)
                        .bind::<BigInt, _>(now)
                        .execute(tx)?;
                    }

                    let affected: Vec<ScalarText> = diesel::sql_query(
                        "SELECT DISTINCT h.tenant_id AS value
                         FROM hubs h
                         LEFT JOIN account_entitlements ae ON ae.account_id = h.owner_account_id
                         WHERE h.storekit_tx_hash = ? OR ae.original_transaction_id_hash = ?",
                    )
                    .bind::<Text, _>(&event.tx_hash)
                    .bind::<Text, _>(&event.tx_hash)
                    .load(tx)?;

                    let entitlement = compute_entitlement(
                        next_status,
                        event.source.clone(),
                        next_expires,
                        next_grace,
                        next_billing_grace,
                        next_revoked,
                        next_in_retry,
                        next_auto_renew,
                        next_ownership,
                        now,
                        webhook_leeway_secs,
                    );

                    Ok(SubscriptionApplyOutcome {
                        status: SubscriptionApplyStatus::Applied,
                        entitlement,
                        affected_tenants: affected.into_iter().map(|r| r.value).collect(),
                    })
                })
        })
    }

    /// Associates an Apple account's entitlement with a verified StoreKit subscription record.
    pub fn bind_account_to_subscription(
        &mut self,
        account_id: &str,
        tx_hash: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<AccountEntitlement> {
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let sub: Option<SubscriptionRow> = diesel::sql_query(
                        "SELECT status, source, product_id, environment, ownership_type,
                                expires_at, billing_grace_until, grace_until, revoked_at,
                                revocation_reason, auto_renew_enabled, in_billing_retry,
                                last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms
                         FROM subscription_entitlements
                         WHERE tx_hash = ?",
                    )
                    .bind::<Text, _>(tx_hash)
                    .get_result(tx)
                    .optional()?;
                    let Some(s) = sub else {
                        return Err("subscription record not found".into());
                    };
                    diesel::sql_query(
                        "INSERT INTO account_entitlements
                            (account_id, status, source, original_transaction_id_hash, expires_at,
                             grace_until, updated_at, billing_grace_until, revoked_at,
                             in_billing_retry, auto_renew_enabled, last_event_signed_ms, ownership_type)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         ON CONFLICT(account_id) DO UPDATE SET
                            status = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.status ELSE excluded.status END,
                            source = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.source ELSE excluded.source END,
                            original_transaction_id_hash = excluded.original_transaction_id_hash,
                            expires_at = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.expires_at ELSE excluded.expires_at END,
                            grace_until = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.grace_until ELSE excluded.grace_until END,
                            billing_grace_until = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.billing_grace_until ELSE excluded.billing_grace_until END,
                            revoked_at = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.revoked_at ELSE excluded.revoked_at END,
                            in_billing_retry = CASE WHEN account_entitlements.source = 'admin_allowlist' THEN account_entitlements.in_billing_retry ELSE excluded.in_billing_retry END,
                            auto_renew_enabled = excluded.auto_renew_enabled,
                            last_event_signed_ms = excluded.last_event_signed_ms,
                            ownership_type = COALESCE(excluded.ownership_type, account_entitlements.ownership_type),
                            updated_at = excluded.updated_at",
                    )
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(&s.status)
                    .bind::<Text, _>(&s.source)
                    .bind::<Nullable<Text>, _>(Some(tx_hash))
                    .bind::<Nullable<BigInt>, _>(s.expires_at)
                    .bind::<Nullable<BigInt>, _>(s.grace_until)
                    .bind::<BigInt, _>(now)
                    .bind::<Nullable<BigInt>, _>(s.billing_grace_until)
                    .bind::<Nullable<BigInt>, _>(s.revoked_at)
                    .bind::<Integer, _>(s.in_billing_retry)
                    .bind::<Integer, _>(s.auto_renew_enabled)
                    .bind::<BigInt, _>(s.last_event_signed_ms)
                    .bind::<Nullable<Text>, _>(s.ownership_type.as_deref())
                    .execute(tx)?;
                    evaluate_account_entitlement_tx(tx, account_id, now, webhook_leeway_secs)
                })
        })
    }

    pub fn evaluate_entitlement(
        &mut self,
        account_id: &str,
        now: i64,
    ) -> Result<AccountEntitlement> {
        self.evaluate_entitlement_with_leeway(account_id, now, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
    }

    pub fn evaluate_entitlement_with_leeway(
        &mut self,
        account_id: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<AccountEntitlement> {
        evaluate_account_entitlement_tx(&mut self.conn, account_id, now, webhook_leeway_secs)
    }

    pub fn tenant_has_owner(&mut self, tenant_id: &str) -> Result<bool> {
        let owner: Option<ScalarOptText> =
            diesel::sql_query("SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?")
                .bind::<Text, _>(tenant_id)
                .get_result(&mut self.conn)
                .optional()?;
        Ok(matches!(owner, Some(ScalarOptText { value: Some(_) })))
    }

    #[allow(dead_code)]
    pub fn tenant_write_access(&mut self, tenant_id: &str, now: i64) -> Result<TenantWriteAccess> {
        self.tenant_write_access_with_leeway(tenant_id, now, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
    }

    pub fn tenant_write_access_with_leeway(
        &mut self,
        tenant_id: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<TenantWriteAccess> {
        Ok(self
            .tenant_policy(tenant_id, now, webhook_leeway_secs)?
            .map(|p| p.access)
            .unwrap_or(TenantWriteAccess::Expired))
    }

    /// Evaluates the authoritative tenant access policy + storage quota for `tenant_id`.
    /// Covers linked owner accounts, unlinked StoreKit-provisioned tenants, and invite hubs,
    /// failing closed when no active entitlement exists.
    pub fn tenant_policy(
        &mut self,
        tenant_id: &str,
        now: i64,
        webhook_leeway_secs: i64,
    ) -> Result<Option<TenantPolicySnapshot>> {
        tenant_policy_tx(&mut self.conn, tenant_id, now, webhook_leeway_secs)
    }

    #[allow(dead_code)]
    pub fn set_hub_quota_bytes(&mut self, tenant_id: &str, quota_bytes: i64) -> Result<bool> {
        let clamped = quota_bytes.max(1024);
        with_busy_retry(|| {
            let rows = diesel::sql_query("UPDATE hubs SET quota_bytes = ? WHERE tenant_id = ?")
                .bind::<BigInt, _>(clamped)
                .bind::<Text, _>(tenant_id)
                .execute(&mut self.conn)?;
            Ok(rows > 0)
        })
    }

    #[allow(dead_code)]
    pub fn register_or_link_hub(
        &mut self,
        tenant_id: &str,
        name: &str,
        owner_account_id: Option<&str>,
        storekit_tx_hash: Option<&str>,
    ) -> Result<CloudHubRecord> {
        let source = if storekit_tx_hash.is_some() {
            Some("apple_storekit2")
        } else {
            None
        };
        self.register_hub_with_metadata(
            tenant_id,
            name,
            owner_account_id,
            storekit_tx_hash,
            source,
            None,
        )
    }

    #[allow(dead_code)]
    pub fn register_hub_with_metadata(
        &mut self,
        tenant_id: &str,
        name: &str,
        owner_account_id: Option<&str>,
        storekit_tx_hash: Option<&str>,
        entitlement_source: Option<&str>,
        owner_vault_id: Option<&str>,
    ) -> Result<CloudHubRecord> {
        self.register_hub_with_metadata_and_quota(
            tenant_id,
            name,
            owner_account_id,
            storekit_tx_hash,
            entitlement_source,
            owner_vault_id,
            DEFAULT_HUB_QUOTA_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_hub_with_metadata_and_quota(
        &mut self,
        tenant_id: &str,
        name: &str,
        owner_account_id: Option<&str>,
        storekit_tx_hash: Option<&str>,
        entitlement_source: Option<&str>,
        owner_vault_id: Option<&str>,
        quota_bytes: i64,
    ) -> Result<CloudHubRecord> {
        let now = now_seconds();
        let clean_name = sanitize_hub_name(name);
        let initial_quota = quota_bytes.max(1024);
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let existing: Option<HubLinkRow> = diesel::sql_query(
                        "SELECT owner_account_id, name, quota_bytes, created_at, storekit_tx_hash, owner_vault_id
                         FROM hubs
                         WHERE tenant_id = ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .get_result(tx)
                    .optional()?;

                    if let Some(ref row) = existing {
                        // Existing Hub: NEVER escalate a non-owner account to Owner!
                        if let Some(existing_owner) = row.owner_account_id.as_deref() {
                            if let Some(caller_id) = owner_account_id {
                                if caller_id == existing_owner {
                                    diesel::sql_query(
                                        "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                                         VALUES (?, ?, 'owner', ?)
                                         ON CONFLICT(tenant_id, account_id) DO NOTHING",
                                    )
                                    .bind::<Text, _>(tenant_id)
                                    .bind::<Text, _>(caller_id)
                                    .bind::<BigInt, _>(now)
                                    .execute(tx)?;
                                    if let Some(vid) = owner_vault_id {
                                        link_device_tx(tx, tenant_id, vid, caller_id, now)?;
                                    }
                                    return Ok(CloudHubRecord {
                                        tenant_id: tenant_id.to_owned(),
                                        name: row.name.clone(),
                                        role: HubRole::Owner,
                                        owner_account_id: Some(existing_owner.to_owned()),
                                        quota_bytes: row.quota_bytes,
                                        created_at: row.created_at,
                                    });
                                } else {
                                    // Another household account: preserve CoAdmin if already granted, else Member.
                                    diesel::sql_query(
                                        "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                                         VALUES (?, ?, 'member', ?)
                                         ON CONFLICT(tenant_id, account_id) DO NOTHING",
                                    )
                                    .bind::<Text, _>(tenant_id)
                                    .bind::<Text, _>(caller_id)
                                    .bind::<BigInt, _>(now)
                                    .execute(tx)?;
                                    let actual_role = role_for_hub_tx(tx, caller_id, tenant_id)?
                                        .unwrap_or(HubRole::Member);
                                    if let Some(vid) = owner_vault_id {
                                        link_device_tx(tx, tenant_id, vid, caller_id, now)?;
                                    }
                                    return Ok(CloudHubRecord {
                                        tenant_id: tenant_id.to_owned(),
                                        name: row.name.clone(),
                                        role: actual_role,
                                        owner_account_id: Some(existing_owner.to_owned()),
                                        quota_bytes: row.quota_bytes,
                                        created_at: row.created_at,
                                    });
                                }
                            }
                            return Ok(CloudHubRecord {
                                tenant_id: tenant_id.to_owned(),
                                name: row.name.clone(),
                                role: HubRole::Owner,
                                owner_account_id: Some(existing_owner.to_owned()),
                                quota_bytes: row.quota_bytes,
                                created_at: row.created_at,
                            });
                        }

                        // Existing unlinked Hub (owner_account_id IS NULL).
                        if let Some(caller_id) = owner_account_id {
                            // If we recorded the bootstrap owner device, require either matching
                            // owner_vault_id OR matching StoreKit tx hash to claim ownership.
                            let vault_matches = row
                                .owner_vault_id
                                .as_deref()
                                .is_none_or(|ov| owner_vault_id == Some(ov));
                            let tx_matches = row
                                .storekit_tx_hash
                                .as_deref()
                                .is_some_and(|htx| storekit_tx_hash == Some(htx));
                            if !vault_matches && !tx_matches {
                                diesel::sql_query(
                                    "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                                     VALUES (?, ?, 'member', ?)
                                     ON CONFLICT(tenant_id, account_id) DO NOTHING",
                                )
                                .bind::<Text, _>(tenant_id)
                                .bind::<Text, _>(caller_id)
                                .bind::<BigInt, _>(now)
                                .execute(tx)?;
                                if let Some(vid) = owner_vault_id {
                                    link_device_tx(tx, tenant_id, vid, caller_id, now)?;
                                }
                                let actual_role = role_for_hub_tx(tx, caller_id, tenant_id)?
                                    .unwrap_or(HubRole::Member);
                                return Ok(CloudHubRecord {
                                    tenant_id: tenant_id.to_owned(),
                                    name: row.name.clone(),
                                    role: actual_role,
                                    owner_account_id: None,
                                    quota_bytes: row.quota_bytes,
                                    created_at: row.created_at,
                                });
                            }
                            let owned_count = count_owned_hubs_tx(tx, caller_id)?;
                            if owned_count >= MAX_HUBS_PER_ACCOUNT {
                                return Err(format!(
                                    "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
                                )
                                .into());
                            }
                            diesel::sql_query(
                                "UPDATE hubs
                                 SET owner_account_id = ?,
                                     storekit_tx_hash = COALESCE(storekit_tx_hash, ?),
                                     entitlement_source = COALESCE(entitlement_source, ?)
                                 WHERE tenant_id = ? AND owner_account_id IS NULL",
                            )
                            .bind::<Text, _>(caller_id)
                            .bind::<Nullable<Text>, _>(storekit_tx_hash)
                            .bind::<Nullable<Text>, _>(entitlement_source)
                            .bind::<Text, _>(tenant_id)
                            .execute(tx)?;
                            diesel::sql_query(
                                "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                                 VALUES (?, ?, 'owner', ?)
                                 ON CONFLICT(tenant_id, account_id) DO UPDATE SET role = 'owner'",
                            )
                            .bind::<Text, _>(tenant_id)
                            .bind::<Text, _>(caller_id)
                            .bind::<BigInt, _>(now)
                            .execute(tx)?;
                            if let Some(vid) = owner_vault_id {
                                link_device_tx(tx, tenant_id, vid, caller_id, now)?;
                            }
                            return Ok(CloudHubRecord {
                                tenant_id: tenant_id.to_owned(),
                                name: row.name.clone(),
                                role: HubRole::Owner,
                                owner_account_id: Some(caller_id.to_owned()),
                                quota_bytes: row.quota_bytes,
                                created_at: row.created_at,
                            });
                        }

                        return Ok(CloudHubRecord {
                            tenant_id: tenant_id.to_owned(),
                            name: row.name.clone(),
                            role: HubRole::Owner,
                            owner_account_id: None,
                            quota_bytes: row.quota_bytes,
                            created_at: row.created_at,
                        });
                    }

                    // Brand-new Hub row.
                    if let Some(owner_id) = owner_account_id {
                        let owned_count = count_owned_hubs_tx(tx, owner_id)?;
                        if owned_count >= MAX_HUBS_PER_ACCOUNT {
                            return Err(format!(
                                "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
                            )
                            .into());
                        }
                    }

                    diesel::sql_query(
                        "INSERT INTO hubs
                            (tenant_id, owner_account_id, name, quota_bytes, created_at, storekit_tx_hash, entitlement_source, owner_vault_id)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Nullable<Text>, _>(owner_account_id)
                    .bind::<Text, _>(&clean_name)
                    .bind::<BigInt, _>(initial_quota)
                    .bind::<BigInt, _>(now)
                    .bind::<Nullable<Text>, _>(storekit_tx_hash)
                    .bind::<Nullable<Text>, _>(entitlement_source)
                    .bind::<Nullable<Text>, _>(owner_vault_id)
                    .execute(tx)?;

                    if let Some(owner_id) = owner_account_id {
                        diesel::sql_query(
                            "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                             VALUES (?, ?, 'owner', ?)
                             ON CONFLICT(tenant_id, account_id) DO NOTHING",
                        )
                        .bind::<Text, _>(tenant_id)
                        .bind::<Text, _>(owner_id)
                        .bind::<BigInt, _>(now)
                        .execute(tx)?;
                        if let Some(vid) = owner_vault_id {
                            link_device_tx(tx, tenant_id, vid, owner_id, now)?;
                        }
                    }

                    Ok(CloudHubRecord {
                        tenant_id: tenant_id.to_owned(),
                        name: clean_name.clone(),
                        role: HubRole::Owner,
                        owner_account_id: owner_account_id.map(ToOwned::to_owned),
                        quota_bytes: initial_quota,
                        created_at: now,
                    })
                })
        })
    }

    pub fn hub_entitlement_link(
        &mut self,
        tenant_id: &str,
    ) -> Result<Option<(Option<String>, Option<String>)>> {
        let row: Option<HubAccessRow> = diesel::sql_query(
            "SELECT owner_account_id, storekit_tx_hash, entitlement_source, quota_bytes FROM hubs WHERE tenant_id = ?",
        )
        .bind::<Text, _>(tenant_id)
        .get_result(&mut self.conn)
        .optional()?;
        Ok(row.map(|r| (r.storekit_tx_hash, r.entitlement_source)))
    }

    #[allow(dead_code)]
    pub fn link_device_to_account(
        &mut self,
        tenant_id: &str,
        vault_id: &str,
        account_id: &str,
    ) -> Result<()> {
        let now = now_seconds();
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    link_device_tx(tx, tenant_id, vault_id, account_id, now)?;
                    Ok(())
                })
        })
    }

    pub fn count_owned_hubs(&mut self, account_id: &str) -> Result<usize> {
        count_owned_hubs_tx(&mut self.conn, account_id)
    }

    pub fn list_hubs_for_account(&mut self, account_id: &str) -> Result<Vec<CloudHubRecord>> {
        let rows: Vec<HubRow> = diesel::sql_query(
            "SELECT h.tenant_id, h.name, m.role, h.owner_account_id, h.quota_bytes, h.created_at
             FROM hubs h
             JOIN hub_memberships m ON m.tenant_id = h.tenant_id
             WHERE m.account_id = ?
             ORDER BY h.created_at ASC",
        )
        .bind::<Text, _>(account_id)
        .load(&mut self.conn)?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                Some(CloudHubRecord {
                    tenant_id: r.tenant_id,
                    name: r.name,
                    role: HubRole::parse(&r.role)?,
                    owner_account_id: r.owner_account_id,
                    quota_bytes: r.quota_bytes,
                    created_at: r.created_at,
                })
            })
            .collect())
    }

    pub fn role_for_hub(&mut self, account_id: &str, tenant_id: &str) -> Result<Option<HubRole>> {
        role_for_hub_tx(&mut self.conn, account_id, tenant_id)
    }

    pub fn rename_hub(&mut self, tenant_id: &str, name: &str) -> Result<String> {
        let clean = sanitize_hub_name(name);
        with_busy_retry(|| {
            diesel::sql_query("UPDATE hubs SET name = ? WHERE tenant_id = ?")
                .bind::<Text, _>(&clean)
                .bind::<Text, _>(tenant_id)
                .execute(&mut self.conn)?;
            Ok(clean.clone())
        })
    }

    pub fn delete_hub(&mut self, tenant_id: &str) -> Result<bool> {
        with_busy_retry(|| {
            let rows = diesel::sql_query("DELETE FROM hubs WHERE tenant_id = ?")
                .bind::<Text, _>(tenant_id)
                .execute(&mut self.conn)?;
            Ok(rows > 0)
        })
    }

    pub fn list_members(&mut self, tenant_id: &str) -> Result<Vec<CloudHubMember>> {
        let rows: Vec<MemberRow> = diesel::sql_query(
            "SELECT m.account_id, a.display_name, a.email_hint, m.role, m.created_at
             FROM hub_memberships m
             JOIN accounts a ON a.id = m.account_id
             WHERE m.tenant_id = ?
             ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'co_admin' THEN 1 ELSE 2 END, m.created_at ASC",
        )
        .bind::<Text, _>(tenant_id)
        .load(&mut self.conn)?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                Some(CloudHubMember {
                    account_id: r.account_id,
                    display_name: r.display_name,
                    email_hint: r.email_hint,
                    role: HubRole::parse(&r.role)?,
                    created_at: r.created_at,
                })
            })
            .collect())
    }

    pub fn create_member_invite(
        &mut self,
        tenant_id: &str,
        role: HubRole,
        label: &str,
        created_by: &str,
    ) -> Result<MemberInviteInfo> {
        if matches!(role, HubRole::Owner) {
            return Err("cannot invite another owner".into());
        }
        let code = random_secret()?;
        let code_hash = digest(code.as_bytes());
        let expires_at = now_seconds() + MEMBER_INVITE_TTL_SECONDS;
        let clean_label = sanitize_hub_name(label);
        with_busy_retry(|| {
            diesel::sql_query(
                "INSERT INTO member_invites (code_hash, tenant_id, role, label, created_by, expires_at, used_at)
                 VALUES (?, ?, ?, ?, ?, ?, NULL)",
            )
            .bind::<Text, _>(&code_hash)
            .bind::<Text, _>(tenant_id)
            .bind::<Text, _>(role.as_str())
            .bind::<Text, _>(&clean_label)
            .bind::<Text, _>(created_by)
            .bind::<BigInt, _>(expires_at)
            .execute(&mut self.conn)?;
            Ok(())
        })?;
        Ok(MemberInviteInfo {
            code,
            tenant_id: tenant_id.to_owned(),
            role,
            label: clean_label,
            expires_at,
        })
    }

    #[allow(dead_code)]
    pub fn accept_member_invite(
        &mut self,
        code: &str,
        account_id: &str,
    ) -> Result<(String, HubRole)> {
        self.accept_member_invite_with_leeway(code, account_id, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
    }

    pub fn accept_member_invite_with_leeway(
        &mut self,
        code: &str,
        account_id: &str,
        webhook_leeway_secs: i64,
    ) -> Result<(String, HubRole)> {
        let now = now_seconds();
        let code_hash = digest(code.trim().as_bytes());
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let row: Option<InviteRow> = diesel::sql_query(
                        "SELECT tenant_id, role, label, expires_at, used_at FROM member_invites WHERE code_hash = ?",
                    )
                    .bind::<Text, _>(&code_hash)
                    .get_result(tx)
                    .optional()?;
                    let Some(inv) = row else {
                        return Err("invalid invite code".into());
                    };
                    if inv.used_at.is_some() || now > inv.expires_at {
                        return Err("invite code expired or already used".into());
                    }
                    let policy = tenant_policy_tx(tx, &inv.tenant_id, now, webhook_leeway_secs)?;
                    match policy.map(|p| p.access) {
                        Some(TenantWriteAccess::Allowed { .. }) => {}
                        Some(TenantWriteAccess::Revoked { .. }) => {
                            return Err("subscription_revoked: This Hub's subscription has been revoked.".into());
                        }
                        Some(TenantWriteAccess::GraceReadonly { .. }) => {
                            return Err("subscription_grace_readonly: This Hub's subscription is in read-only grace.".into());
                        }
                        _ => {
                            return Err("subscription_expired: This Hub's subscription has expired.".into());
                        }
                    }
                    let role = HubRole::parse(&inv.role).ok_or("invalid invite role")?;
                    let updated = diesel::sql_query(
                        "UPDATE member_invites SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
                    )
                    .bind::<BigInt, _>(now)
                    .bind::<Text, _>(&code_hash)
                    .execute(tx)?;
                    if updated != 1 {
                        return Err("invite code expired or already used".into());
                    }
                    diesel::sql_query(
                        "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                         VALUES (?, ?, ?, ?)
                         ON CONFLICT(tenant_id, account_id) DO UPDATE SET
                            role = CASE WHEN hub_memberships.role = 'owner' THEN 'owner' ELSE excluded.role END",
                    )
                    .bind::<Text, _>(&inv.tenant_id)
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(role.as_str())
                    .bind::<BigInt, _>(now)
                    .execute(tx)?;
                    if !inv.label.is_empty() && inv.label != "Homeberry Hub" {
                        let _ = diesel::sql_query(
                            "UPDATE accounts SET display_name = ? WHERE id = ? AND display_name = 'Homeberry Member'",
                        )
                        .bind::<Text, _>(&inv.label)
                        .bind::<Text, _>(account_id)
                        .execute(tx);
                    }
                    Ok((inv.tenant_id, role))
                })
        })
    }

    pub fn set_member_role(
        &mut self,
        tenant_id: &str,
        target_account_id: &str,
        role: HubRole,
    ) -> Result<bool> {
        if matches!(role, HubRole::Owner) {
            return Err("cannot promote member to owner".into());
        }
        with_busy_retry(|| {
            let rows = diesel::sql_query(
                "UPDATE hub_memberships SET role = ? WHERE tenant_id = ? AND account_id = ? AND role != 'owner'",
            )
            .bind::<Text, _>(role.as_str())
            .bind::<Text, _>(tenant_id)
            .bind::<Text, _>(target_account_id)
            .execute(&mut self.conn)?;
            Ok(rows > 0)
        })
    }

    #[allow(dead_code)]
    pub fn remove_member(&mut self, tenant_id: &str, target_account_id: &str) -> Result<bool> {
        self.remove_member_and_list_devices(tenant_id, target_account_id)
            .map(|(removed, _)| removed)
    }

    /// Removes a non-owner household member and returns any device `vault_id`s linked to that
    /// member on this Hub so the caller can immediately revoke their bearer tokens and close
    /// active WebSocket streams.
    pub fn remove_member_and_list_devices(
        &mut self,
        tenant_id: &str,
        target_account_id: &str,
    ) -> Result<(bool, Vec<String>)> {
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let rows = diesel::sql_query(
                        "DELETE FROM hub_memberships WHERE tenant_id = ? AND account_id = ? AND role != 'owner'",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(target_account_id)
                    .execute(tx)?;
                    if rows == 0 {
                        return Ok((false, Vec::new()));
                    }
                    let linked: Vec<ScalarText> = diesel::sql_query(
                        "SELECT vault_id AS value FROM hub_device_links WHERE tenant_id = ? AND account_id = ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(target_account_id)
                    .load(tx)?;
                    diesel::sql_query(
                        "DELETE FROM hub_device_links WHERE tenant_id = ? AND account_id = ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(target_account_id)
                    .execute(tx)?;
                    Ok((true, linked.into_iter().map(|r| r.value).collect()))
                })
        })
    }

    pub fn create_session(&mut self, account_id: &str) -> Result<(String, CloudSessionInfo)> {
        let token = random_secret()?;
        let csrf_token = random_secret()?;
        let now = now_seconds();
        let expires_at = now + SESSION_TTL_SECONDS;
        let token_hash = digest(token.as_bytes());
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::sql_query("DELETE FROM cloud_sessions WHERE expires_at < ?")
                        .bind::<BigInt, _>(now)
                        .execute(tx)?;
                    diesel::sql_query(
                        "INSERT INTO cloud_sessions (token_hash, account_id, csrf_token, created_at, expires_at)
                         VALUES (?, ?, ?, ?, ?)",
                    )
                    .bind::<Text, _>(&token_hash)
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(&csrf_token)
                    .bind::<BigInt, _>(now)
                    .bind::<BigInt, _>(expires_at)
                    .execute(tx)?;
                    Ok(())
                })
        })?;
        Ok((
            token,
            CloudSessionInfo {
                account_id: account_id.to_owned(),
                csrf_token,
                expires_at,
            },
        ))
    }

    pub fn validate_session(&mut self, token: &str) -> Result<Option<CloudSessionInfo>> {
        let now = now_seconds();
        let token_hash = digest(token.as_bytes());
        let row: Option<SessionRow> = diesel::sql_query(
            "SELECT account_id, csrf_token, expires_at FROM cloud_sessions WHERE token_hash = ?",
        )
        .bind::<Text, _>(&token_hash)
        .get_result(&mut self.conn)
        .optional()?;
        let Some(s) = row else { return Ok(None) };
        if now > s.expires_at {
            let _ = diesel::sql_query("DELETE FROM cloud_sessions WHERE token_hash = ?")
                .bind::<Text, _>(&token_hash)
                .execute(&mut self.conn);
            return Ok(None);
        }
        Ok(Some(CloudSessionInfo {
            account_id: s.account_id,
            csrf_token: s.csrf_token,
            expires_at: s.expires_at,
        }))
    }

    pub fn delete_session(&mut self, token: &str) -> Result<()> {
        let token_hash = digest(token.as_bytes());
        with_busy_retry(|| {
            diesel::sql_query("DELETE FROM cloud_sessions WHERE token_hash = ?")
                .bind::<Text, _>(&token_hash)
                .execute(&mut self.conn)?;
            Ok(())
        })
    }

    pub fn create_oauth_state(&mut self, provider: &str) -> Result<(String, String, String)> {
        let state = random_secret()?;
        let nonce = random_secret()?;
        let pkce_verifier = random_secret()?;
        let now = now_seconds();
        let expires_at = now + OAUTH_STATE_TTL_SECONDS;
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::sql_query("DELETE FROM oauth_states WHERE expires_at < ?")
                        .bind::<BigInt, _>(now)
                        .execute(tx)?;
                    diesel::sql_query(
                        "INSERT INTO oauth_states (state, provider, nonce, pkce_verifier, created_at, expires_at)
                         VALUES (?, ?, ?, ?, ?, ?)",
                    )
                    .bind::<Text, _>(&state)
                    .bind::<Text, _>(provider)
                    .bind::<Text, _>(&nonce)
                    .bind::<Text, _>(&pkce_verifier)
                    .bind::<BigInt, _>(now)
                    .bind::<BigInt, _>(expires_at)
                    .execute(tx)?;
                    Ok(())
                })
        })?;
        Ok((state, nonce, pkce_verifier))
    }

    pub fn consume_oauth_state(&mut self, state: &str) -> Result<Option<OAuthStateRecord>> {
        let now = now_seconds();
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let row: Option<OAuthStateRow> = diesel::sql_query(
                        "SELECT provider, nonce, pkce_verifier, expires_at FROM oauth_states WHERE state = ?",
                    )
                    .bind::<Text, _>(state)
                    .get_result(tx)
                    .optional()?;
                    let Some(r) = row else { return Ok(None) };
                    let deleted = diesel::sql_query("DELETE FROM oauth_states WHERE state = ?")
                        .bind::<Text, _>(state)
                        .execute(tx)?;
                    if deleted != 1 || now > r.expires_at {
                        return Ok(None);
                    }
                    Ok(Some(OAuthStateRecord {
                        provider: r.provider,
                        nonce: r.nonce,
                        pkce_verifier: r.pkce_verifier,
                    }))
                })
        })
    }
}

fn evaluate_subscription_tx(
    tx: &mut SqliteConnection,
    tx_hash: &str,
    now: i64,
    webhook_leeway_secs: i64,
) -> Result<AccountEntitlement> {
    let sub: Option<SubscriptionRow> = diesel::sql_query(
        "SELECT status, source, product_id, environment, ownership_type,
                expires_at, billing_grace_until, grace_until, revoked_at,
                revocation_reason, auto_renew_enabled, in_billing_retry,
                last_tx_signed_ms, last_renewal_signed_ms, last_event_signed_ms
         FROM subscription_entitlements
         WHERE tx_hash = ?",
    )
    .bind::<Text, _>(tx_hash)
    .get_result(tx)
    .optional()?;
    let Some(s) = sub else {
        return Ok(AccountEntitlement {
            status: EntitlementStatus::None,
            source: "none".into(),
            expires_at: None,
            grace_until: None,
            billing_grace_until: None,
            revoked_at: None,
            in_billing_grace: false,
            in_billing_retry: false,
            auto_renew_enabled: false,
            ownership_type: None,
        });
    };
    Ok(compute_entitlement(
        &s.status,
        s.source,
        s.expires_at,
        s.grace_until,
        s.billing_grace_until,
        s.revoked_at,
        s.in_billing_retry != 0,
        s.auto_renew_enabled != 0,
        s.ownership_type,
        now,
        webhook_leeway_secs,
    ))
}

fn evaluate_account_entitlement_tx(
    tx: &mut SqliteConnection,
    account_id: &str,
    now: i64,
    webhook_leeway_secs: i64,
) -> Result<AccountEntitlement> {
    let row: Option<EntitlementRow> = diesel::sql_query(
        "SELECT status, source, original_transaction_id_hash, expires_at, grace_until,
                billing_grace_until, revoked_at, in_billing_retry, auto_renew_enabled, ownership_type
         FROM account_entitlements
         WHERE account_id = ?",
    )
    .bind::<Text, _>(account_id)
    .get_result(tx)
    .optional()?;
    let Some(r) = row else {
        return Ok(AccountEntitlement {
            status: EntitlementStatus::None,
            source: "none".into(),
            expires_at: None,
            grace_until: None,
            billing_grace_until: None,
            revoked_at: None,
            in_billing_grace: false,
            in_billing_retry: false,
            auto_renew_enabled: false,
            ownership_type: None,
        });
    };
    if r.source != "admin_allowlist"
        && let Some(ref tx_hash) = r.original_transaction_id_hash
    {
        let sub_ent = evaluate_subscription_tx(tx, tx_hash, now, webhook_leeway_secs)?;
        if sub_ent.status != EntitlementStatus::None {
            return Ok(sub_ent);
        }
    }
    Ok(compute_entitlement(
        &r.status,
        r.source,
        r.expires_at,
        r.grace_until,
        r.billing_grace_until,
        r.revoked_at,
        r.in_billing_retry != 0,
        r.auto_renew_enabled != 0,
        r.ownership_type,
        now,
        webhook_leeway_secs,
    ))
}

fn tenant_policy_tx(
    tx: &mut SqliteConnection,
    tenant_id: &str,
    now: i64,
    webhook_leeway_secs: i64,
) -> Result<Option<TenantPolicySnapshot>> {
    let hub: Option<HubAccessRow> = diesel::sql_query(
        "SELECT owner_account_id, storekit_tx_hash, entitlement_source, quota_bytes
         FROM hubs
         WHERE tenant_id = ?",
    )
    .bind::<Text, _>(tenant_id)
    .get_result(tx)
    .optional()?;
    let Some(hub) = hub else {
        return Ok(None);
    };

    let owner_ent = if let Some(ref owner_id) = hub.owner_account_id {
        Some(evaluate_account_entitlement_tx(
            tx,
            owner_id,
            now,
            webhook_leeway_secs,
        )?)
    } else {
        None
    };

    let sub_ent = if let Some(ref tx_hash) = hub.storekit_tx_hash {
        let ent = evaluate_subscription_tx(tx, tx_hash, now, webhook_leeway_secs)?;
        if ent.status != EntitlementStatus::None {
            Some(ent)
        } else {
            None
        }
    } else {
        None
    };

    let access = match (owner_ent, sub_ent) {
        // Owner has an active entitlement (admin, invite, or active subscription).
        (Some(ref o), _) if o.status.allows_full_access() => entitlement_to_write_access(o, now),
        // Hub's own StoreKit subscription is active (covers unlinked StoreKit hubs or renewed tx).
        (_, Some(ref s)) if s.status.allows_full_access() => entitlement_to_write_access(s, now),
        // Prefer the Hub's concrete StoreKit subscription state when present (e.g., Revoked/Grace/Expired).
        (_, Some(ref s)) => entitlement_to_write_access(s, now),
        // Otherwise use the owner account's entitlement state if it has one.
        (Some(ref o), None) if o.status != EntitlementStatus::None => {
            entitlement_to_write_access(o, now)
        }
        // Beta invite-provisioned Hub without a StoreKit transaction remains allowed.
        (_, None)
            if matches!(
                hub.entitlement_source.as_deref(),
                Some("invite" | "admin_allowlist")
            ) =>
        {
            TenantWriteAccess::Allowed {
                expires_at: None,
                billing_grace_until: None,
                in_billing_grace: false,
                in_billing_retry: false,
            }
        }
        // Fail closed when no valid entitlement exists!
        _ => TenantWriteAccess::Expired,
    };

    Ok(Some(TenantPolicySnapshot {
        access,
        quota_bytes: hub.quota_bytes,
    }))
}

fn count_owned_hubs_tx(tx: &mut SqliteConnection, account_id: &str) -> Result<usize> {
    let count: ScalarCount =
        diesel::sql_query("SELECT COUNT(*) AS value FROM hubs WHERE owner_account_id = ?")
            .bind::<Text, _>(account_id)
            .get_result(tx)?;
    Ok(count.value.max(0) as usize)
}

fn role_for_hub_tx(
    tx: &mut SqliteConnection,
    account_id: &str,
    tenant_id: &str,
) -> Result<Option<HubRole>> {
    let row: Option<ScalarText> = diesel::sql_query(
        "SELECT role AS value FROM hub_memberships WHERE tenant_id = ? AND account_id = ?",
    )
    .bind::<Text, _>(tenant_id)
    .bind::<Text, _>(account_id)
    .get_result(tx)
    .optional()?;
    Ok(row.and_then(|r| HubRole::parse(&r.value)))
}

fn link_device_tx(
    tx: &mut SqliteConnection,
    tenant_id: &str,
    vault_id: &str,
    account_id: &str,
    now: i64,
) -> Result<()> {
    diesel::sql_query(
        "INSERT INTO hub_device_links (tenant_id, vault_id, account_id, created_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(tenant_id, vault_id) DO UPDATE SET account_id = excluded.account_id",
    )
    .bind::<Text, _>(tenant_id)
    .bind::<Text, _>(vault_id)
    .bind::<Text, _>(account_id)
    .bind::<BigInt, _>(now)
    .execute(tx)?;
    Ok(())
}

fn oauth_subject_hash(provider: &str, subject: &str) -> String {
    digest(format!("{provider}:{subject}").as_bytes())
}

fn sanitize_hub_name(raw: &str) -> String {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(48)
        .collect();
    if trimmed.is_empty() {
        "Homeberry Hub".into()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn enforces_three_hub_cap_roles_and_thirty_day_grace_period() {
        let dir = tempdir().unwrap();
        let mut store = ControlStore::open(&dir.path().join("control.sqlite")).unwrap();

        let owner = store
            .upsert_oauth_account(
                "apple",
                "apple-sub-owner",
                Some("Matt"),
                Some("m@example.com"),
            )
            .unwrap();
        let spouse = store
            .upsert_oauth_account("apple", "apple-sub-spouse", Some("Kelsie"), None)
            .unwrap();

        let now = now_seconds();
        store
            .set_entitlement(
                &owner.id,
                EntitlementStatus::Active,
                "apple_storekit2",
                None,
                Some(now + 3600),
            )
            .unwrap();

        // Can create up to 3 Hubs; 4th is rejected.
        for i in 1..=3 {
            let tid = digest(format!("tenant-{i}").as_bytes());
            store
                .register_or_link_hub(&tid, &format!("Hub {i}"), Some(&owner.id), None)
                .unwrap();
        }
        let tid4 = digest(b"tenant-4");
        assert!(
            store
                .register_or_link_hub(&tid4, "Hub 4", Some(&owner.id), None)
                .is_err()
        );

        let tid1 = digest(b"tenant-1");
        let invite = store
            .create_member_invite(&tid1, HubRole::CoAdmin, "Kelsie", &owner.id)
            .unwrap();
        let (joined_tid, joined_role) = store
            .accept_member_invite(&invite.code, &spouse.id)
            .unwrap();
        assert_eq!(joined_tid, tid1);
        assert_eq!(joined_role, HubRole::CoAdmin);
        // Invite is single-use.
        assert!(
            store
                .accept_member_invite(&invite.code, &spouse.id)
                .is_err()
        );

        // Linking an already-owned Hub by another member NEVER escalates them to Owner.
        let non_owner_link = store
            .register_or_link_hub(&tid1, "Hijack", Some(&spouse.id), None)
            .unwrap();
        assert_eq!(non_owner_link.role, HubRole::CoAdmin);
        assert_eq!(
            store.role_for_hub(&spouse.id, &tid1).unwrap(),
            Some(HubRole::CoAdmin)
        );

        // Grace period transitions cleanly after subscription expiry (and respects webhook leeway).
        assert!(
            store
                .tenant_write_access(&tid1, now + 100)
                .unwrap()
                .is_allowed()
        );
        // Within 5-minute webhook delay leeway past expires_at -> still Allowed (no false lockout).
        assert!(
            store
                .tenant_write_access(&tid1, now + 3600 + 120)
                .unwrap()
                .is_allowed()
        );
        // Past leeway -> 30-day GraceReadonly.
        assert!(matches!(
            store.tenant_write_access(&tid1, now + 7200).unwrap(),
            TenantWriteAccess::GraceReadonly { .. }
        ));
        // Past 30-day grace -> Expired.
        assert_eq!(
            store
                .tenant_write_access(&tid1, now + 3600 + GRACE_PERIOD_SECONDS + 10)
                .unwrap(),
            TenantWriteAccess::Expired
        );
    }

    #[test]
    fn out_of_order_subscription_events_never_regress_newer_state() {
        let dir = tempdir().unwrap();
        let mut store = ControlStore::open(&dir.path().join("control.sqlite")).unwrap();
        let now = now_seconds();
        let tx_hash = digest(b"orig-tx-ooo");

        // 1. Newer renewal arrives first (signed at t = 2000, expires in +30d).
        let renew = store
            .apply_subscription_event(
                SubscriptionEvent {
                    tx_hash: tx_hash.clone(),
                    notification_uuid: Some("uuid-renew-2".into()),
                    notification_type: "DID_RENEW".into(),
                    subtype: None,
                    source: "apple_storekit2".into(),
                    product_id: Some("net.prismworkspace.Prism.cloud_hub.monthly".into()),
                    environment: Some("Production".into()),
                    ownership_type: Some("PURCHASED".into()),
                    expires_at: Some(now + 30 * 86400),
                    billing_grace_until: None,
                    revoked_at: None,
                    revocation_reason: None,
                    auto_renew_enabled: Some(true),
                    in_billing_retry: Some(false),
                    tx_signed_ms: 2_000_000,
                    renewal_signed_ms: 2_000_000,
                    event_signed_ms: 2_000_000,
                },
                now,
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap();
        assert_eq!(renew.status, SubscriptionApplyStatus::Applied);
        assert_eq!(renew.entitlement.status, EntitlementStatus::Active);

        // 2. Duplicate notificationUUID is idempotently deduplicated.
        let dup = store
            .apply_subscription_event(
                SubscriptionEvent {
                    tx_hash: tx_hash.clone(),
                    notification_uuid: Some("uuid-renew-2".into()),
                    notification_type: "DID_RENEW".into(),
                    subtype: None,
                    source: "apple_storekit2".into(),
                    product_id: None,
                    environment: None,
                    ownership_type: None,
                    expires_at: Some(now + 30 * 86400),
                    billing_grace_until: None,
                    revoked_at: None,
                    revocation_reason: None,
                    auto_renew_enabled: Some(true),
                    in_billing_retry: Some(false),
                    tx_signed_ms: 2_000_000,
                    renewal_signed_ms: 2_000_000,
                    event_signed_ms: 2_000_000,
                },
                now,
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap();
        assert_eq!(dup.status, SubscriptionApplyStatus::DuplicateNotification);

        // 3. Delayed older EXPIRED webhook (signed at t = 1000) MUST be ignored!
        let stale_expired = store
            .apply_subscription_event(
                SubscriptionEvent {
                    tx_hash: tx_hash.clone(),
                    notification_uuid: Some("uuid-expired-1".into()),
                    notification_type: "EXPIRED".into(),
                    subtype: Some("VOLUNTARY".into()),
                    source: "apple_storekit2".into(),
                    product_id: None,
                    environment: None,
                    ownership_type: None,
                    expires_at: Some(now - 600),
                    billing_grace_until: None,
                    revoked_at: None,
                    revocation_reason: None,
                    auto_renew_enabled: Some(false),
                    in_billing_retry: Some(false),
                    tx_signed_ms: 1_000_000,
                    renewal_signed_ms: 1_000_000,
                    event_signed_ms: 1_000_000,
                },
                now,
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap();
        assert_eq!(
            stale_expired.status,
            SubscriptionApplyStatus::IgnoredOutOfOrder
        );
        assert_eq!(stale_expired.entitlement.status, EntitlementStatus::Active);

        // 4. Newer REFUND event (signed at t = 3000) immediately revokes access!
        let refunded = store
            .apply_subscription_event(
                SubscriptionEvent {
                    tx_hash: tx_hash.clone(),
                    notification_uuid: Some("uuid-refund-3".into()),
                    notification_type: "REFUND".into(),
                    subtype: None,
                    source: "apple_storekit2".into(),
                    product_id: None,
                    environment: None,
                    ownership_type: None,
                    expires_at: Some(now + 30 * 86400),
                    billing_grace_until: None,
                    revoked_at: Some(now),
                    revocation_reason: Some(0),
                    auto_renew_enabled: Some(false),
                    in_billing_retry: Some(false),
                    tx_signed_ms: 3_000_000,
                    renewal_signed_ms: 3_000_000,
                    event_signed_ms: 3_000_000,
                },
                now,
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap();
        assert_eq!(refunded.status, SubscriptionApplyStatus::Applied);
        assert_eq!(refunded.entitlement.status, EntitlementStatus::Revoked);

        // 5. Delayed older DID_RENEW (signed at t = 2500) cannot un-revoke!
        let stale_renew = store
            .apply_subscription_event(
                SubscriptionEvent {
                    tx_hash: tx_hash.clone(),
                    notification_uuid: Some("uuid-renew-2b".into()),
                    notification_type: "DID_RENEW".into(),
                    subtype: None,
                    source: "apple_storekit2".into(),
                    product_id: None,
                    environment: None,
                    ownership_type: None,
                    expires_at: Some(now + 60 * 86400),
                    billing_grace_until: None,
                    revoked_at: None,
                    revocation_reason: None,
                    auto_renew_enabled: Some(true),
                    in_billing_retry: Some(false),
                    tx_signed_ms: 2_500_000,
                    renewal_signed_ms: 2_500_000,
                    event_signed_ms: 2_500_000,
                },
                now,
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap();
        assert_eq!(
            stale_renew.status,
            SubscriptionApplyStatus::IgnoredOutOfOrder
        );
        assert_eq!(stale_renew.entitlement.status, EntitlementStatus::Revoked);
    }

    #[test]
    fn upgrades_legacy_unversioned_control_db_in_place_without_data_loss() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy-control.sqlite");
        {
            let mut conn = SqliteConnection::establish(db_path.to_str().unwrap()).unwrap();
            conn.batch_execute(
                "CREATE TABLE accounts (id TEXT PRIMARY KEY, display_name TEXT NOT NULL, email_hint TEXT, created_at INTEGER NOT NULL);
                 CREATE TABLE oauth_identities (provider TEXT NOT NULL, subject_hash TEXT NOT NULL, account_id TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (provider, subject_hash));
                 CREATE TABLE account_entitlements (account_id TEXT PRIMARY KEY, status TEXT NOT NULL, source TEXT NOT NULL, original_transaction_id_hash TEXT, expires_at INTEGER, grace_until INTEGER, updated_at INTEGER NOT NULL);
                 CREATE TABLE hubs (tenant_id TEXT PRIMARY KEY, owner_account_id TEXT, name TEXT NOT NULL, quota_bytes INTEGER NOT NULL, created_at INTEGER NOT NULL, storekit_tx_hash TEXT);
                 CREATE TABLE hub_memberships (tenant_id TEXT NOT NULL, account_id TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (tenant_id, account_id));
                 CREATE TABLE member_invites (code_hash TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, role TEXT NOT NULL, label TEXT NOT NULL, created_by TEXT NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER);
                 CREATE TABLE cloud_sessions (token_hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, csrf_token TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                 CREATE TABLE oauth_states (state TEXT PRIMARY KEY, provider TEXT NOT NULL, nonce TEXT NOT NULL, pkce_verifier TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
                 INSERT INTO accounts VALUES ('acc-1', 'Legacy User', NULL, 100);
                 INSERT INTO account_entitlements VALUES ('acc-1', 'active', 'invite', NULL, NULL, NULL, 100);
                 INSERT INTO hubs VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'acc-1', 'Legacy Hub', 5368709120, 100, NULL);
                 INSERT INTO hub_memberships VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'acc-1', 'owner', 100);",
            )
            .unwrap();
        }
        let mut store = ControlStore::open(&db_path).unwrap();
        let policy = store
            .tenant_policy(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                now_seconds(),
                DEFAULT_WEBHOOK_LEEWAY_SECONDS,
            )
            .unwrap()
            .unwrap();
        assert!(policy.access.is_allowed());
        assert_eq!(policy.quota_bytes, DEFAULT_HUB_QUOTA_BYTES);
        assert_eq!(store.list_hubs_for_account("acc-1").unwrap().len(), 1);
    }

    #[test]
    fn delete_account_removes_owned_hubs_and_other_memberships_atomically() {
        let dir = tempdir().unwrap();
        let mut store = ControlStore::open(&dir.path().join("control.sqlite")).unwrap();
        let alice = store
            .upsert_oauth_account("apple", "apple-sub-alice", Some("Alice"), None)
            .unwrap();
        let bob = store
            .upsert_oauth_account("apple", "apple-sub-bob", Some("Bob"), None)
            .unwrap();

        store
            .set_entitlement(&alice.id, EntitlementStatus::Active, "invite", None, None)
            .unwrap();
        store
            .set_entitlement(&bob.id, EntitlementStatus::Active, "invite", None, None)
            .unwrap();

        let alice_hub = "1".repeat(64);
        let bob_hub = "2".repeat(64);
        let custom_quota = 256 * 1024 * 1024;
        let created_alice = store
            .register_hub_with_metadata_and_quota(
                &alice_hub,
                "Alice Hub",
                Some(&alice.id),
                None,
                Some("invite"),
                Some("vault-alice-1"),
                custom_quota,
            )
            .unwrap();
        assert_eq!(created_alice.quota_bytes, custom_quota);

        store
            .register_hub_with_metadata(
                &bob_hub,
                "Bob Hub",
                Some(&bob.id),
                None,
                Some("invite"),
                Some("vault-bob-1"),
            )
            .unwrap();

        // Bob is a member of Alice's hub; Alice is a co-admin of Bob's hub with a linked device.
        let inv_bob = store
            .create_member_invite(&alice_hub, HubRole::Member, "Bob", &alice.id)
            .unwrap();
        store.accept_member_invite(&inv_bob.code, &bob.id).unwrap();

        let inv_alice = store
            .create_member_invite(&bob_hub, HubRole::CoAdmin, "Alice", &bob.id)
            .unwrap();
        store
            .accept_member_invite(&inv_alice.code, &alice.id)
            .unwrap();
        store
            .link_device_to_account(&bob_hub, "vault-alice-on-bob", &alice.id)
            .unwrap();
        let pending_by_alice = store
            .create_member_invite(&bob_hub, HubRole::Member, "Guest", &alice.id)
            .unwrap();

        let (alice_tok, _) = store.create_session(&alice.id).unwrap();
        assert_eq!(
            store
                .find_account_id_by_oauth("apple", "apple-sub-alice")
                .unwrap()
                .as_deref(),
            Some(alice.id.as_str())
        );

        let deleted = store.delete_account(&alice.id).unwrap();
        assert!(deleted.deleted_account);
        assert_eq!(deleted.deleted_tenant_ids, vec![alice_hub.clone()]);
        assert_eq!(deleted.removed_memberships, 1);
        assert_eq!(
            deleted.revoked_member_devices,
            vec![(bob_hub.clone(), "vault-alice-on-bob".to_owned())]
        );

        // Alice, her OAuth mapping, session, and owned hub are all gone.
        assert!(store.get_account(&alice.id).unwrap().is_none());
        assert!(
            store
                .find_account_id_by_oauth("apple", "apple-sub-alice")
                .unwrap()
                .is_none()
        );
        assert!(store.validate_session(&alice_tok).unwrap().is_none());
        assert!(store.list_hubs_for_account(&alice.id).unwrap().is_empty());

        // Bob and Bob's hub remain intact, without Alice or her unredeemed invite.
        assert!(store.get_account(&bob.id).unwrap().is_some());
        let bob_hubs = store.list_hubs_for_account(&bob.id).unwrap();
        assert_eq!(bob_hubs.len(), 1);
        assert_eq!(bob_hubs[0].tenant_id, bob_hub);
        assert_eq!(store.list_members(&bob_hub).unwrap().len(), 1);
        assert!(
            store
                .accept_member_invite(&pending_by_alice.code, &bob.id)
                .is_err()
        );

        // Second deletion is cleanly idempotent.
        let again = store.delete_account(&alice.id).unwrap();
        assert_eq!(again, DeletedAccountRecord::default());
    }
}
