//! Isolated control-plane SQLite store for multi-tenant Homeberry Cloud Hub.
//!
//! Stores ONLY account identities (hashed OAuth subject IDs), subscription/grace state,
//! Hub ownership/membership roles, session tokens, and member invites.
//! Never stores household notes, recovery keys, or backup plaintext.

use diesel::{
    Connection, OptionalExtension, QueryableByName, RunQueryDsl, SqliteConnection,
    sql_types::{BigInt, Nullable, Text},
};
use homeberry_hub::{Result, digest, now_seconds, random_secret};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const MAX_HUBS_PER_ACCOUNT: usize = 3;
pub const DEFAULT_HUB_QUOTA_BYTES: i64 = 5 * 1024 * 1024 * 1024; // 5 GiB shared quota
pub const GRACE_PERIOD_SECONDS: i64 = 30 * 24 * 60 * 60; // 30 days read-only grace
const SESSION_TTL_SECONDS: i64 = 14 * 24 * 60 * 60; // 14 days
const OAUTH_STATE_TTL_SECONDS: i64 = 10 * 60; // 10 minutes
const MEMBER_INVITE_TTL_SECONDS: i64 = 7 * 24 * 60 * 60; // 7 days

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementStatus {
    Active,
    GraceReadonly,
    Expired,
    None,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountEntitlement {
    pub status: EntitlementStatus,
    pub source: String,
    pub expires_at: Option<i64>,
    pub grace_until: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantWriteAccess {
    Allowed,
    GraceReadonly { grace_until: i64 },
    Expired,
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
    #[diesel(sql_type = Nullable<BigInt>)]
    expires_at: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    grace_until: Option<i64>,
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

impl ControlStore {
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn = SqliteConnection::establish(path.to_str().ok_or("invalid control DB path")?)?;
        for pragma in [
            "PRAGMA journal_mode=WAL;",
            "PRAGMA synchronous=FULL;",
            "PRAGMA foreign_keys=ON;",
            "PRAGMA busy_timeout=5000;",
        ] {
            diesel::sql_query(pragma).execute(&mut conn)?;
        }
        #[cfg(unix)]
        if path.exists() {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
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
                updated_at INTEGER NOT NULL
            );",
            "CREATE TABLE IF NOT EXISTS hubs (
                tenant_id TEXT PRIMARY KEY,
                owner_account_id TEXT REFERENCES accounts(id) ON DELETE SET NULL,
                name TEXT NOT NULL,
                quota_bytes INTEGER NOT NULL,
                created_at INTEGER NOT NULL,
                storekit_tx_hash TEXT
            );",
            "CREATE TABLE IF NOT EXISTS hub_memberships (
                tenant_id TEXT NOT NULL REFERENCES hubs(tenant_id) ON DELETE CASCADE,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                role TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, account_id)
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
            diesel::sql_query(ddl).execute(&mut conn)?;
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
        let subject_hash = digest(format!("{provider}:{subject}").as_bytes());
        let existing: Option<ScalarText> = diesel::sql_query(
            "SELECT account_id AS value FROM oauth_identities WHERE provider = ? AND subject_hash = ?",
        )
        .bind::<Text, _>(provider)
        .bind::<Text, _>(&subject_hash)
        .get_result(&mut self.conn)
        .optional()?;

        if let Some(row) = existing {
            if let Some(hint) = email_hint.filter(|s| !s.trim().is_empty()) {
                let _ = diesel::sql_query(
                    "UPDATE accounts SET email_hint = COALESCE(email_hint, ?) WHERE id = ?",
                )
                .bind::<Text, _>(hint.trim())
                .bind::<Text, _>(&row.value)
                .execute(&mut self.conn);
            }
            return self.get_account(&row.value)?.ok_or_else(|| "account missing".into());
        }

        let account_id = random_secret()?;
        let now = now_seconds();
        let clean_name = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.chars().count() <= 60)
            .unwrap_or("Homeberry Member")
            .to_owned();
        let clean_email = email_hint
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 160)
            .map(ToOwned::to_owned);

        self.conn.immediate_transaction(|tx| {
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
            Ok::<_, diesel::result::Error>(())
        })?;

        Ok(CloudAccount {
            id: account_id,
            display_name: clean_name,
            email_hint: clean_email,
            created_at: now,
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

    pub fn set_entitlement(
        &mut self,
        account_id: &str,
        status: EntitlementStatus,
        source: &str,
        tx_hash: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let now = now_seconds();
        let status_str = match status {
            EntitlementStatus::Active => "active",
            EntitlementStatus::GraceReadonly => "grace_readonly",
            EntitlementStatus::Expired => "expired",
            EntitlementStatus::None => "none",
        };
        let grace_until = match status {
            EntitlementStatus::GraceReadonly => Some(now + GRACE_PERIOD_SECONDS),
            EntitlementStatus::Active => expires_at.map(|e| e + GRACE_PERIOD_SECONDS),
            _ => None,
        };
        diesel::sql_query(
            "INSERT INTO account_entitlements (account_id, status, source, original_transaction_id_hash, expires_at, grace_until, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(account_id) DO UPDATE SET
                status = excluded.status,
                source = excluded.source,
                original_transaction_id_hash = COALESCE(excluded.original_transaction_id_hash, account_entitlements.original_transaction_id_hash),
                expires_at = excluded.expires_at,
                grace_until = excluded.grace_until,
                updated_at = excluded.updated_at",
        )
        .bind::<Text, _>(account_id)
        .bind::<Text, _>(status_str)
        .bind::<Text, _>(source)
        .bind::<Nullable<Text>, _>(tx_hash)
        .bind::<Nullable<BigInt>, _>(expires_at)
        .bind::<Nullable<BigInt>, _>(grace_until)
        .bind::<BigInt, _>(now)
        .execute(&mut self.conn)?;
        Ok(())
    }

    pub fn evaluate_entitlement(&mut self, account_id: &str, now: i64) -> Result<AccountEntitlement> {
        let row: Option<EntitlementRow> = diesel::sql_query(
            "SELECT status, source, expires_at, grace_until FROM account_entitlements WHERE account_id = ?",
        )
        .bind::<Text, _>(account_id)
        .get_result(&mut self.conn)
        .optional()?;
        let Some(r) = row else {
            return Ok(AccountEntitlement {
                status: EntitlementStatus::None,
                source: "none".into(),
                expires_at: None,
                grace_until: None,
            });
        };
        let computed = match r.status.as_str() {
            "active" => {
                if let Some(exp) = r.expires_at
                    && now > exp
                {
                    let grace = r.grace_until.unwrap_or(exp + GRACE_PERIOD_SECONDS);
                    if now <= grace {
                        EntitlementStatus::GraceReadonly
                    } else {
                        EntitlementStatus::Expired
                    }
                } else {
                    EntitlementStatus::Active
                }
            }
            "grace_readonly" => {
                if let Some(grace) = r.grace_until
                    && now > grace
                {
                    EntitlementStatus::Expired
                } else {
                    EntitlementStatus::GraceReadonly
                }
            }
            "expired" => EntitlementStatus::Expired,
            _ => EntitlementStatus::None,
        };
        Ok(AccountEntitlement {
            status: computed,
            source: r.source,
            expires_at: r.expires_at,
            grace_until: r
                .grace_until
                .or_else(|| r.expires_at.map(|e| e + GRACE_PERIOD_SECONDS)),
        })
    }

    pub fn tenant_has_owner(&mut self, tenant_id: &str) -> Result<bool> {
        let owner: Option<ScalarOptText> = diesel::sql_query(
            "SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?",
        )
        .bind::<Text, _>(tenant_id)
        .get_result(&mut self.conn)
        .optional()?;
        Ok(matches!(owner, Some(ScalarOptText { value: Some(_) })))
    }

    pub fn tenant_write_access(&mut self, tenant_id: &str, now: i64) -> Result<TenantWriteAccess> {
        let owner: Option<ScalarOptText> = diesel::sql_query(
            "SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?",
        )
        .bind::<Text, _>(tenant_id)
        .get_result(&mut self.conn)
        .optional()?;
        let Some(ScalarOptText {
            value: Some(owner_id),
        }) = owner
        else {
            // Unlinked legacy StoreKit/invite tenant remains allowed until linked or revoked.
            return Ok(TenantWriteAccess::Allowed);
        };
        let ent = self.evaluate_entitlement(&owner_id, now)?;
        match ent.status {
            EntitlementStatus::Active => Ok(TenantWriteAccess::Allowed),
            EntitlementStatus::None => {
                // Only block writes when a subscription actually entered grace or expired;
                // a tenant that was legitimately provisioned via invite/StoreKit and later linked
                // to an Apple Account without a separate account-level record stays active.
                Ok(TenantWriteAccess::Allowed)
            }
            EntitlementStatus::GraceReadonly => Ok(TenantWriteAccess::GraceReadonly {
                grace_until: ent.grace_until.unwrap_or(now + GRACE_PERIOD_SECONDS),
            }),
            EntitlementStatus::Expired => Ok(TenantWriteAccess::Expired),
        }
    }

    pub fn register_or_link_hub(
        &mut self,
        tenant_id: &str,
        name: &str,
        owner_account_id: Option<&str>,
        storekit_tx_hash: Option<&str>,
    ) -> Result<CloudHubRecord> {
        let now = now_seconds();
        let clean_name = sanitize_hub_name(name);
        let existing_owner: Option<ScalarOptText> = diesel::sql_query(
            "SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?",
        )
        .bind::<Text, _>(tenant_id)
        .get_result(&mut self.conn)
        .optional()?;

        if let Some(owner_id) = owner_account_id {
            let owned_count = self.count_owned_hubs(owner_id)?;
            let already_owned = existing_owner
                .as_ref()
                .and_then(|o| o.value.as_deref())
                == Some(owner_id);
            if !already_owned && owned_count >= MAX_HUBS_PER_ACCOUNT {
                return Err(format!(
                    "Account limit reached: at most {MAX_HUBS_PER_ACCOUNT} Cloud Hubs per account."
                )
                .into());
            }
        }

        self.conn.immediate_transaction(|tx| {
            if existing_owner.is_none() {
                diesel::sql_query(
                    "INSERT INTO hubs (tenant_id, owner_account_id, name, quota_bytes, created_at, storekit_tx_hash)
                     VALUES (?, ?, ?, ?, ?, ?)",
                )
                .bind::<Text, _>(tenant_id)
                .bind::<Nullable<Text>, _>(owner_account_id)
                .bind::<Text, _>(&clean_name)
                .bind::<BigInt, _>(DEFAULT_HUB_QUOTA_BYTES)
                .bind::<BigInt, _>(now)
                .bind::<Nullable<Text>, _>(storekit_tx_hash)
                .execute(tx)?;
            } else if let Some(owner_id) = owner_account_id {
                diesel::sql_query(
                    "UPDATE hubs SET owner_account_id = COALESCE(owner_account_id, ?) WHERE tenant_id = ?",
                )
                .bind::<Text, _>(owner_id)
                .bind::<Text, _>(tenant_id)
                .execute(tx)?;
            }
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
            }
            Ok::<_, diesel::result::Error>(())
        })?;

        Ok(CloudHubRecord {
            tenant_id: tenant_id.to_owned(),
            name: clean_name,
            role: HubRole::Owner,
            owner_account_id: owner_account_id.map(ToOwned::to_owned),
            quota_bytes: DEFAULT_HUB_QUOTA_BYTES,
            created_at: now,
        })
    }

    pub fn count_owned_hubs(&mut self, account_id: &str) -> Result<usize> {
        let count: ScalarCount = diesel::sql_query(
            "SELECT COUNT(*) AS value FROM hubs WHERE owner_account_id = ?",
        )
        .bind::<Text, _>(account_id)
        .get_result(&mut self.conn)?;
        Ok(count.value.max(0) as usize)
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
        let row: Option<ScalarText> = diesel::sql_query(
            "SELECT role AS value FROM hub_memberships WHERE tenant_id = ? AND account_id = ?",
        )
        .bind::<Text, _>(tenant_id)
        .bind::<Text, _>(account_id)
        .get_result(&mut self.conn)
        .optional()?;
        Ok(row.and_then(|r| HubRole::parse(&r.value)))
    }

    pub fn rename_hub(&mut self, tenant_id: &str, name: &str) -> Result<String> {
        let clean = sanitize_hub_name(name);
        diesel::sql_query("UPDATE hubs SET name = ? WHERE tenant_id = ?")
            .bind::<Text, _>(&clean)
            .bind::<Text, _>(tenant_id)
            .execute(&mut self.conn)?;
        Ok(clean)
    }

    pub fn delete_hub(&mut self, tenant_id: &str) -> Result<bool> {
        let rows = diesel::sql_query("DELETE FROM hubs WHERE tenant_id = ?")
            .bind::<Text, _>(tenant_id)
            .execute(&mut self.conn)?;
        Ok(rows > 0)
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
        Ok(MemberInviteInfo {
            code,
            tenant_id: tenant_id.to_owned(),
            role,
            label: clean_label,
            expires_at,
        })
    }

    pub fn accept_member_invite(&mut self, code: &str, account_id: &str) -> Result<(String, HubRole)> {
        let now = now_seconds();
        let code_hash = digest(code.trim().as_bytes());
        let row: Option<InviteRow> = diesel::sql_query(
            "SELECT tenant_id, role, label, expires_at, used_at FROM member_invites WHERE code_hash = ?",
        )
        .bind::<Text, _>(&code_hash)
        .get_result(&mut self.conn)
        .optional()?;
        let Some(inv) = row else {
            return Err("invalid invite code".into());
        };
        if inv.used_at.is_some() || now > inv.expires_at {
            return Err("invite code expired or already used".into());
        }
        let role = HubRole::parse(&inv.role).ok_or("invalid invite role")?;
        self.conn.immediate_transaction(|tx| {
            let updated = diesel::sql_query(
                "UPDATE member_invites SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
            )
            .bind::<BigInt, _>(now)
            .bind::<Text, _>(&code_hash)
            .execute(tx)?;
            if updated != 1 {
                return Err(diesel::result::Error::RollbackTransaction);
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
            Ok(())
        })?;
        Ok((inv.tenant_id, role))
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
        let rows = diesel::sql_query(
            "UPDATE hub_memberships SET role = ? WHERE tenant_id = ? AND account_id = ? AND role != 'owner'",
        )
        .bind::<Text, _>(role.as_str())
        .bind::<Text, _>(tenant_id)
        .bind::<Text, _>(target_account_id)
        .execute(&mut self.conn)?;
        Ok(rows > 0)
    }

    pub fn remove_member(&mut self, tenant_id: &str, target_account_id: &str) -> Result<bool> {
        let rows = diesel::sql_query(
            "DELETE FROM hub_memberships WHERE tenant_id = ? AND account_id = ? AND role != 'owner'",
        )
        .bind::<Text, _>(tenant_id)
        .bind::<Text, _>(target_account_id)
        .execute(&mut self.conn)?;
        Ok(rows > 0)
    }

    pub fn create_session(&mut self, account_id: &str) -> Result<(String, CloudSessionInfo)> {
        let token = random_secret()?;
        let csrf_token = random_secret()?;
        let now = now_seconds();
        let expires_at = now + SESSION_TTL_SECONDS;
        let token_hash = digest(token.as_bytes());
        diesel::sql_query("DELETE FROM cloud_sessions WHERE expires_at < ?")
            .bind::<BigInt, _>(now)
            .execute(&mut self.conn)?;
        diesel::sql_query(
            "INSERT INTO cloud_sessions (token_hash, account_id, csrf_token, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind::<Text, _>(&token_hash)
        .bind::<Text, _>(account_id)
        .bind::<Text, _>(&csrf_token)
        .bind::<BigInt, _>(now)
        .bind::<BigInt, _>(expires_at)
        .execute(&mut self.conn)?;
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
        diesel::sql_query("DELETE FROM cloud_sessions WHERE token_hash = ?")
            .bind::<Text, _>(&token_hash)
            .execute(&mut self.conn)?;
        Ok(())
    }

    pub fn create_oauth_state(
        &mut self,
        provider: &str,
    ) -> Result<(String, String, String)> {
        let state = random_secret()?;
        let nonce = random_secret()?;
        let pkce_verifier = random_secret()?;
        let now = now_seconds();
        let expires_at = now + OAUTH_STATE_TTL_SECONDS;
        diesel::sql_query("DELETE FROM oauth_states WHERE expires_at < ?")
            .bind::<BigInt, _>(now)
            .execute(&mut self.conn)?;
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
        .execute(&mut self.conn)?;
        Ok((state, nonce, pkce_verifier))
    }

    pub fn consume_oauth_state(&mut self, state: &str) -> Result<Option<OAuthStateRecord>> {
        let now = now_seconds();
        let row: Option<OAuthStateRow> = diesel::sql_query(
            "SELECT provider, nonce, pkce_verifier, expires_at FROM oauth_states WHERE state = ?",
        )
        .bind::<Text, _>(state)
        .get_result(&mut self.conn)
        .optional()?;
        let _ = diesel::sql_query("DELETE FROM oauth_states WHERE state = ?")
            .bind::<Text, _>(state)
            .execute(&mut self.conn);
        let Some(r) = row else { return Ok(None) };
        if now > r.expires_at {
            return Ok(None);
        }
        Ok(Some(OAuthStateRecord {
            provider: r.provider,
            nonce: r.nonce,
            pkce_verifier: r.pkce_verifier,
        }))
    }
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
            .upsert_oauth_account("apple", "apple-sub-owner", Some("Matt"), Some("m@example.com"))
            .unwrap();
        let spouse = store
            .upsert_oauth_account("apple", "apple-sub-spouse", Some("Kelsie"), None)
            .unwrap();

        let now = now_seconds();
        store
            .set_entitlement(&owner.id, EntitlementStatus::Active, "apple_storekit2", None, Some(now + 3600))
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
        let (joined_tid, joined_role) = store.accept_member_invite(&invite.code, &spouse.id).unwrap();
        assert_eq!(joined_tid, tid1);
        assert_eq!(joined_role, HubRole::CoAdmin);
        // Invite is single-use.
        assert!(store.accept_member_invite(&invite.code, &spouse.id).is_err());

        // Grace period transitions cleanly after subscription expiry.
        assert_eq!(
            store.tenant_write_access(&tid1, now + 100).unwrap(),
            TenantWriteAccess::Allowed
        );
        assert!(matches!(
            store.tenant_write_access(&tid1, now + 7200).unwrap(),
            TenantWriteAccess::GraceReadonly { .. }
        ));
        assert_eq!(
            store
                .tenant_write_access(&tid1, now + 3600 + GRACE_PERIOD_SECONDS + 10)
                .unwrap(),
            TenantWriteAccess::Expired
        );
    }
}
