//! Opaque latest-state mailboxes. Each direction has an independent 256-bit capability.
//! Full snapshots supersede earlier snapshots; acknowledgements never erase a newer one.
use super::*;
use diesel::dsl::{count_star, exists};

pub const MAX_RELAY_BYTES: usize = 64 * 1024 * 1024 + 128;
const MAX_MAILBOXES: i64 = 512;
const MAX_RELAY_STORAGE: i64 = 512 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct RelayHead {
    pub sequence: i64,
    pub id: String,
    pub bytes: i64,
    pub available: bool,
    pub revoked: bool,
}

fn capability(channel: &str, secret: &str) -> Result<()> {
    homeberry_sync_core::verify_capability(channel, secret)
        .map_err(|_| Box::new(StoreError::InvalidInput("invalid relay capability")).into())
}

fn authorized(db: &mut SqliteConnection, vault: &str) -> Result<()> {
    let active: bool = diesel::select(exists(
        schema::vaults::table
            .filter(schema::vaults::id.eq(vault))
            .filter(schema::vaults::revoked.eq(0)),
    ))
    .get_result(db)?;
    if !active {
        return Err(Box::new(StoreError::DeviceRevoked));
    }
    Ok(())
}

fn head(db: &mut SqliteConnection, channel: &str) -> Result<RelayHead> {
    let row: Option<(i64, String, Option<i64>, i32)> = schema::relay_mailboxes::table
        .filter(schema::relay_mailboxes::id.eq(channel))
        .select((
            schema::relay_mailboxes::sequence,
            schema::relay_mailboxes::digest,
            nullable_blob_length(schema::relay_mailboxes::body),
            schema::relay_mailboxes::revoked,
        ))
        .first(db)
        .optional()?;
    Ok(match row {
        Some((sequence, id, size, revoked_int)) => {
            let revoked = revoked_int != 0;
            RelayHead {
                sequence,
                id,
                bytes: size.unwrap_or(0),
                available: size.is_some() && !revoked,
                revoked,
            }
        }
        None => RelayHead {
            sequence: 0,
            id: String::new(),
            bytes: 0,
            available: false,
            revoked: false,
        },
    })
}

impl Store {
    pub fn relay_head(&mut self, vault: &str, channel: &str, secret: &str) -> Result<RelayHead> {
        capability(channel, secret)?;
        authorized(&mut self.db, vault)?;
        head(&mut self.db, channel)
    }

    pub fn relay_put(
        &mut self,
        vault: &str,
        channel: &str,
        secret: &str,
        sequence: i64,
        body: &[u8],
    ) -> Result<RelayHead> {
        self.relay_put_with_quota(vault, channel, secret, sequence, body, None)
            .map(|(head, _)| head)
    }

    /// Stores a relay envelope atomically, returning `(head, advanced)`.
    /// `advanced` is `false` on an idempotent retry of the exact same `(sequence, digest)`
    /// so callers avoid broadcasting spurious channel notifications.
    pub fn relay_put_with_quota(
        &mut self,
        vault: &str,
        channel: &str,
        secret: &str,
        sequence: i64,
        body: &[u8],
        tenant_quota_bytes: Option<i64>,
    ) -> Result<(RelayHead, bool)> {
        self.relay_put_with_shared_quota(
            vault,
            channel,
            secret,
            sequence,
            body,
            tenant_quota_bytes,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn relay_put_with_shared_quota(
        &mut self,
        vault: &str,
        channel: &str,
        secret: &str,
        sequence: i64,
        body: &[u8],
        tenant_quota_bytes: Option<i64>,
        external_used_bytes: i64,
    ) -> Result<(RelayHead, bool)> {
        capability(channel, secret)?;
        if body.len() > MAX_RELAY_BYTES {
            return Err(Box::new(StoreError::PayloadTooLarge {
                limit_bytes: MAX_RELAY_BYTES,
            }));
        }
        if sequence <= 0 || body.len() < 44 || !body.starts_with(b"PRSMRL01") {
            return Err(Box::new(StoreError::InvalidInput("invalid relay envelope")));
        }
        let embedded = u64::from_be_bytes(body[8..16].try_into()?);
        if embedded != sequence as u64 {
            return Err(Box::new(StoreError::InvalidInput(
                "relay sequence mismatch",
            )));
        }
        let id = digest(body);
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    authorized(tx, vault)?;
                    let current = head(tx, channel)?;
                    if current.revoked {
                        return Err(Box::new(StoreError::RelayRevoked));
                    }
                    if sequence < current.sequence
                        || (sequence == current.sequence && id != current.id)
                    {
                        return Err(Box::new(StoreError::StaleRelayEnvelope { head: current }));
                    }
                    if sequence == current.sequence {
                        return Ok((current, false));
                    }
                    let count: i64 = schema::relay_mailboxes::table
                        .filter(schema::relay_mailboxes::creator.eq(vault))
                        .select(count_star())
                        .first(tx)?;
                    if current.sequence == 0 && count >= MAX_MAILBOXES {
                        return Err(Box::new(StoreError::CapacityReached(
                            "relay channel capacity reached",
                        )));
                    }
                    let total: i64 = diesel::sql_query(
                        "SELECT coalesce(sum(length(body)), 0) AS total FROM relay_mailboxes WHERE writer = ? AND id <> ?",
                    )
                    .bind::<diesel::sql_types::Text, _>(vault)
                    .bind::<diesel::sql_types::Text, _>(channel)
                    .get_result::<TotalBytes>(tx)?
                    .total;
                    if total + body.len() as i64 > MAX_RELAY_STORAGE {
                        return Err(Box::new(StoreError::QuotaExceeded {
                            kind: "relay_vault_storage",
                            used_bytes: total,
                            limit_bytes: MAX_RELAY_STORAGE,
                        }));
                    }
                    if let Some(quota) = tenant_quota_bytes {
                        let snap_bytes: i64 = diesel::sql_query(
                            "SELECT COALESCE(sum(length(body)), 0) AS total FROM snapshots",
                        )
                        .get_result::<TotalBytes>(tx)?
                        .total;
                        let other_relay_bytes: i64 = diesel::sql_query(
                            "SELECT COALESCE(sum(length(body)), 0) AS total FROM relay_mailboxes WHERE revoked = 0 AND body IS NOT NULL AND id <> ?",
                        )
                        .bind::<diesel::sql_types::Text, _>(channel)
                        .get_result::<TotalBytes>(tx)?
                        .total;
                        let local_used = snap_bytes.saturating_add(other_relay_bytes);
                        let used = external_used_bytes.max(0).saturating_add(local_used);
                        if used.saturating_add(body.len() as i64) > quota {
                            return Err(Box::new(StoreError::QuotaExceeded {
                                kind: "household_storage",
                                used_bytes: used,
                                limit_bytes: quota,
                            }));
                        }
                    }
                    diesel::insert_into(schema::relay_mailboxes::table)
                        .values((
                            schema::relay_mailboxes::id.eq(channel),
                            schema::relay_mailboxes::creator.eq(vault),
                            schema::relay_mailboxes::writer.eq(vault),
                            schema::relay_mailboxes::sequence.eq(sequence),
                            schema::relay_mailboxes::digest.eq(&id),
                            schema::relay_mailboxes::body.eq(Some(body)),
                        ))
                        .on_conflict(schema::relay_mailboxes::id)
                        .do_update()
                        .set((
                            schema::relay_mailboxes::writer.eq(vault),
                            schema::relay_mailboxes::sequence.eq(sequence),
                            schema::relay_mailboxes::digest.eq(&id),
                            schema::relay_mailboxes::body.eq(Some(body)),
                        ))
                        .execute(tx)?;
                    Ok((head(tx, channel)?, true))
                })
        })
    }

    pub fn relay_body(
        &mut self,
        vault: &str,
        channel: &str,
        secret: &str,
    ) -> Result<Option<Vec<u8>>> {
        capability(channel, secret)?;
        authorized(&mut self.db, vault)?;
        Ok(schema::relay_mailboxes::table
            .filter(schema::relay_mailboxes::id.eq(channel))
            .filter(schema::relay_mailboxes::revoked.eq(0))
            .select(schema::relay_mailboxes::body)
            .first::<Option<Vec<u8>>>(&mut self.db)
            .optional()?
            .flatten())
    }

    pub fn relay_ack(
        &mut self,
        vault: &str,
        channel: &str,
        secret: &str,
        sequence: i64,
        id: &str,
    ) -> Result<()> {
        capability(channel, secret)?;
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    authorized(tx, vault)?;
                    diesel::update(
                        schema::relay_mailboxes::table
                            .filter(schema::relay_mailboxes::id.eq(channel))
                            .filter(schema::relay_mailboxes::sequence.eq(sequence))
                            .filter(schema::relay_mailboxes::digest.eq(id)),
                    )
                    .set(schema::relay_mailboxes::body.eq(None::<Vec<u8>>))
                    .execute(tx)?;
                    Ok(())
                })
        })
    }

    pub fn relay_revoke(&mut self, vault: &str, channel: &str, secret: &str) -> Result<()> {
        capability(channel, secret)?;
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    authorized(tx, vault)?;
                    let count: i64 = schema::relay_mailboxes::table
                        .filter(schema::relay_mailboxes::creator.eq(vault))
                        .select(count_star())
                        .first(tx)?;
                    let already_exists: bool = diesel::select(exists(
                        schema::relay_mailboxes::table
                            .filter(schema::relay_mailboxes::id.eq(channel)),
                    ))
                    .get_result(tx)?;
                    if !already_exists && count >= MAX_MAILBOXES {
                        return Err(Box::new(StoreError::CapacityReached(
                            "relay channel capacity reached",
                        )));
                    }
                    diesel::insert_into(schema::relay_mailboxes::table)
                        .values((
                            schema::relay_mailboxes::id.eq(channel),
                            schema::relay_mailboxes::creator.eq(vault),
                            schema::relay_mailboxes::writer.eq(vault),
                            schema::relay_mailboxes::revoked.eq(1),
                        ))
                        .on_conflict(schema::relay_mailboxes::id)
                        .do_update()
                        .set((
                            schema::relay_mailboxes::revoked.eq(1),
                            schema::relay_mailboxes::body.eq(None::<Vec<u8>>),
                        ))
                        .execute(tx)?;
                    Ok(())
                })
        })
    }
}
