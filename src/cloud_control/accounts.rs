use diesel::{
    OptionalExtension, RunQueryDsl,
    sql_types::{BigInt, Nullable, Text},
};
use homeberry_hub::{Result, now_seconds, random_secret, with_busy_retry};

use super::models::{CloudAccount, DeletedAccountRecord};
use super::rows::{AccountRow, DeviceLinkRow, ScalarText};
use super::{ControlStore, oauth_subject_hash};

impl ControlStore {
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
}
