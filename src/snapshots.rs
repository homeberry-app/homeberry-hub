use super::*;

pub struct ExportedSnapshot {
    pub vault: String,
    pub id: String,
    pub stored_at: String,
    pub body: Vec<u8>,
}

pub struct SnapshotExportMeta {
    pub vault: String,
    pub id: String,
    pub stored_at: String,
    pub bytes: i64,
}

impl Store {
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
        self.put_with_shared_quota(vault, bytes, tenant_quota_bytes, 0)
    }

    pub fn put_with_shared_quota(
        &mut self,
        vault: &str,
        bytes: &[u8],
        tenant_quota_bytes: Option<i64>,
        external_used_bytes: i64,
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
                            let local_after = snap_bytes.saturating_add(relay_bytes);
                            let total_after = external_used_bytes.max(0).saturating_add(local_after);
                            if total_after > quota {
                                // Returning Err inside immediate_transaction atomically rolls back
                                // both the insert and any retention pruning above.
                                return Err(Box::new(StoreError::QuotaExceeded {
                                    kind: "household_storage",
                                    used_bytes: total_after
                                        .saturating_sub(bytes.len() as i64)
                                        .max(0),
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
    #[allow(dead_code)]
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

    /// Streams encrypted backup envelopes inside a single SQLite `DEFERRED` read transaction
    /// so manifest metadata and streamed BLOBs share a consistent WAL snapshot without
    /// buffering all ciphertext in memory at once.
    pub fn stream_export_snapshots<FHeader, FEntry>(
        &mut self,
        mut on_header: FHeader,
        mut on_entry: FEntry,
    ) -> Result<()>
    where
        FHeader: FnMut(&HubConfig, &[SnapshotExportMeta]) -> Result<()>,
        FEntry: FnMut(&SnapshotExportMeta, &[u8]) -> Result<()>,
    {
        self.db
            .transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                let (cfg_name, accepting): (String, i32) = schema::hub_config::table
                    .filter(schema::hub_config::singleton.eq(1))
                    .select((
                        schema::hub_config::name,
                        schema::hub_config::accepting_backups,
                    ))
                    .first(tx)?;
                let cfg = HubConfig {
                    name: cfg_name,
                    accepting_backups: accepting != 0,
                };
                let rows: Vec<(String, String, String, i64)> = schema::snapshots::table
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
                        blob_length(schema::snapshots::body),
                    ))
                    .load(tx)?;
                let metas: Vec<SnapshotExportMeta> = rows
                    .into_iter()
                    .map(|(vault, id, stored_at, bytes)| SnapshotExportMeta {
                        vault,
                        id,
                        stored_at,
                        bytes,
                    })
                    .collect();
                on_header(&cfg, &metas)?;
                for meta in &metas {
                    let body: Vec<u8> = schema::snapshots::table
                        .filter(schema::snapshots::vault.eq(&meta.vault))
                        .filter(schema::snapshots::id.eq(&meta.id))
                        .select(schema::snapshots::body)
                        .first(tx)?;
                    if digest(&body) != meta.id {
                        return Err("snapshot integrity check failed".into());
                    }
                    on_entry(meta, &body)?;
                }
                Ok(())
            })
    }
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
}
