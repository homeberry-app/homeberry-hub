use diesel::{
    OptionalExtension, RunQueryDsl, SqliteConnection,
    sql_types::{BigInt, Nullable, Text},
};
use homeberry_hub::{Result, now_seconds, with_busy_retry};

use super::ControlStore;
use super::models::{
    CloudHubRecord, DEFAULT_HUB_QUOTA_BYTES, HubRole, MAX_HUBS_PER_ACCOUNT, MAX_MEMBERS_PER_HUB,
};
use super::rows::{HubAccessRow, HubLinkRow, HubRow, ScalarCount, ScalarOptText, ScalarText};

#[derive(diesel::QueryableByName)]
struct OwnedHubQuotaRow {
    #[diesel(sql_type = Text)]
    tenant_id: String,
    #[diesel(sql_type = BigInt)]
    quota_bytes: i64,
}

/// Resolves the shared per-account storage quota across owned Hubs:
/// if any owned Hub has a custom `quota_bytes != DEFAULT_HUB_QUOTA_BYTES`, returns
/// `MIN(quota_bytes)` across those custom values; otherwise returns `default_quota_bytes`.
pub fn resolve_shared_quota_bytes(
    hub_quotas: impl IntoIterator<Item = i64>,
    default_quota_bytes: i64,
) -> i64 {
    let mut min_custom: Option<i64> = None;
    for q in hub_quotas {
        if q != DEFAULT_HUB_QUOTA_BYTES {
            min_custom = Some(min_custom.map_or(q, |m| m.min(q)));
        }
    }
    min_custom.unwrap_or(default_quota_bytes)
}

impl ControlStore {
    #[allow(dead_code)]
    pub fn set_hub_quota_bytes(&mut self, tenant_id: &str, quota_bytes: i64) -> Result<bool> {
        let clamped = quota_bytes.max(1024);
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let owner: Option<ScalarOptText> = diesel::sql_query(
                        "SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .get_result(tx)
                    .optional()?;
                    let Some(owner) = owner else {
                        return Ok(false);
                    };
                    let rows = if let Some(aid) = owner.value {
                        diesel::sql_query(
                            "UPDATE hubs SET quota_bytes = ? WHERE owner_account_id = ?",
                        )
                        .bind::<BigInt, _>(clamped)
                        .bind::<Text, _>(aid)
                        .execute(tx)?
                    } else {
                        diesel::sql_query("UPDATE hubs SET quota_bytes = ? WHERE tenant_id = ?")
                            .bind::<BigInt, _>(clamped)
                            .bind::<Text, _>(tenant_id)
                            .execute(tx)?
                    };
                    Ok(rows > 0)
                })
        })
    }

    pub fn account_owned_quota_scope(
        &mut self,
        tenant_id: &str,
        default_quota_bytes: i64,
    ) -> Result<Option<(String, i64, Vec<String>)>> {
        let owner: Option<ScalarOptText> =
            diesel::sql_query("SELECT owner_account_id AS value FROM hubs WHERE tenant_id = ?")
                .bind::<Text, _>(tenant_id)
                .get_result(&mut self.conn)
                .optional()?;
        let Some(ScalarOptText {
            value: Some(owner_id),
        }) = owner
        else {
            return Ok(None);
        };
        let owned: Vec<OwnedHubQuotaRow> = diesel::sql_query(
            "SELECT tenant_id, quota_bytes FROM hubs WHERE owner_account_id = ? ORDER BY created_at ASC",
        )
        .bind::<Text, _>(&owner_id)
        .load(&mut self.conn)?;
        let shared_quota =
            resolve_shared_quota_bytes(owned.iter().map(|h| h.quota_bytes), default_quota_bytes);
        let tids = owned.into_iter().map(|h| h.tenant_id).collect();
        Ok(Some((owner_id, shared_quota, tids)))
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
                                    if role_for_hub_tx(tx, caller_id, tenant_id)?.is_none() {
                                        let member_count = count_hub_members_tx(tx, tenant_id)?;
                                        if member_count >= MAX_MEMBERS_PER_HUB {
                                            return Err(format!(
                                                "Member limit reached: at most {MAX_MEMBERS_PER_HUB} members per Cloud Hub."
                                            )
                                            .into());
                                        }
                                        diesel::sql_query(
                                            "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                                             VALUES (?, ?, 'member', ?)
                                             ON CONFLICT(tenant_id, account_id) DO NOTHING",
                                        )
                                        .bind::<Text, _>(tenant_id)
                                        .bind::<Text, _>(caller_id)
                                        .bind::<BigInt, _>(now)
                                        .execute(tx)?;
                                    }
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
                                if role_for_hub_tx(tx, caller_id, tenant_id)?.is_none() {
                                    let member_count = count_hub_members_tx(tx, tenant_id)?;
                                    if member_count >= MAX_MEMBERS_PER_HUB {
                                        return Err(format!(
                                            "Member limit reached: at most {MAX_MEMBERS_PER_HUB} members per Cloud Hub."
                                        )
                                        .into());
                                    }
                                    diesel::sql_query(
                                        "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                                         VALUES (?, ?, 'member', ?)
                                         ON CONFLICT(tenant_id, account_id) DO NOTHING",
                                    )
                                    .bind::<Text, _>(tenant_id)
                                    .bind::<Text, _>(caller_id)
                                    .bind::<BigInt, _>(now)
                                    .execute(tx)?;
                                }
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
}

pub(super) fn count_owned_hubs_tx(tx: &mut SqliteConnection, account_id: &str) -> Result<usize> {
    let count: ScalarCount =
        diesel::sql_query("SELECT COUNT(*) AS value FROM hubs WHERE owner_account_id = ?")
            .bind::<Text, _>(account_id)
            .get_result(tx)?;
    Ok(count.value.max(0) as usize)
}

pub(super) fn count_hub_members_tx(tx: &mut SqliteConnection, tenant_id: &str) -> Result<usize> {
    let count: ScalarCount =
        diesel::sql_query("SELECT COUNT(*) AS value FROM hub_memberships WHERE tenant_id = ?")
            .bind::<Text, _>(tenant_id)
            .get_result(tx)?;
    Ok(count.value.max(0) as usize)
}

pub(super) fn role_for_hub_tx(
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

pub(super) fn link_device_tx(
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

pub(super) fn sanitize_hub_name(raw: &str) -> String {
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
