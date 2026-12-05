use super::*;
use diesel::dsl::{count_star, exists, max};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn random_secret() -> Result<String> {
    let mut random = [0; 32];
    getrandom::fill(&mut random)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequest {
    pub invitation: String,
    pub token: String,
    pub name: String,
}

impl Store {
    pub fn network_enabled(&mut self) -> Result<bool> {
        let enabled: i32 = schema::hub_network::table
            .filter(schema::hub_network::singleton.eq(1))
            .select(schema::hub_network::enabled)
            .first(&mut self.db)?;
        Ok(enabled != 0)
    }

    pub fn set_network_enabled(&mut self, enabled: bool) -> Result<()> {
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::update(
                        schema::hub_network::table.filter(schema::hub_network::singleton.eq(1)),
                    )
                    .set(schema::hub_network::enabled.eq(i32::from(enabled)))
                    .execute(tx)?;
                    if !enabled {
                        diesel::delete(
                            schema::pairings::table.filter(schema::pairings::vault.is_null()),
                        )
                        .execute(tx)?;
                    }
                    Ok(())
                })
        })
    }

    pub fn pairing_status(&mut self, hash: &str) -> Result<&'static str> {
        let row: Option<(i64, Option<String>)> = schema::pairings::table
            .filter(schema::pairings::hash.eq(hash))
            .select((schema::pairings::expires, schema::pairings::vault))
            .first(&mut self.db)
            .optional()?;
        Ok(match row {
            Some((_, Some(_))) => "paired",
            Some((expires, None)) if expires > now_seconds() && self.network_enabled()? => {
                "waiting"
            }
            _ => "expired",
        })
    }

    pub fn create_pairing(&mut self) -> Result<(String, i64)> {
        let secret = random_secret()?;
        let expires = now_seconds() + 300;
        let secret_hash = digest(secret.as_bytes());
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::delete(
                        schema::pairings::table.filter(schema::pairings::vault.is_null()),
                    )
                    .execute(tx)?;
                    diesel::update(
                        schema::hub_network::table.filter(schema::hub_network::singleton.eq(1)),
                    )
                    .set(schema::hub_network::enabled.eq(1))
                    .execute(tx)?;
                    diesel::insert_into(schema::pairings::table)
                        .values((
                            schema::pairings::hash.eq(&secret_hash),
                            schema::pairings::expires.eq(expires),
                        ))
                        .execute(tx)?;
                    Ok(())
                })
        })?;
        Ok((secret, expires))
    }

    pub fn has_paired_devices(&mut self) -> Result<bool> {
        Ok(
            diesel::select(exists(schema::vaults::table.select(schema::vaults::id)))
                .get_result(&mut self.db)?,
        )
    }

    /// Experimental first-use ownership: selected local Hub is trusted by the user.
    /// Reserve atomically so two phones cannot independently claim an unused Hub.
    pub fn create_initial_pairing(&mut self, ticket: &str) -> Result<Option<(String, i64)>> {
        if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid ticket".into());
        }
        let ticket_hash = digest(ticket.as_bytes());
        let secret = digest(format!("prism-hub-initial-v1|{ticket}").as_bytes());
        let secret_hash = digest(secret.as_bytes());
        self.db
            .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                let count: i64 = schema::vaults::table.select(count_star()).first(tx)?;
                if count != 0 {
                    return Ok(None);
                }
                let claim: Option<(String, i64)> = schema::hub_claim::table
                    .filter(schema::hub_claim::singleton.eq(1))
                    .select((schema::hub_claim::ticket_hash, schema::hub_claim::expires))
                    .first(tx)
                    .optional()?;
                let now = now_seconds();
                if claim
                    .as_ref()
                    .is_some_and(|(id, expires)| id != &ticket_hash && *expires > now)
                {
                    return Ok(None);
                }
                let expires = claim
                    .filter(|(id, expires)| id == &ticket_hash && *expires > now)
                    .map(|(_, expires)| expires)
                    .unwrap_or(now + 300);
                diesel::insert_into(schema::hub_claim::table)
                    .values((
                        schema::hub_claim::singleton.eq(1),
                        schema::hub_claim::ticket_hash.eq(&ticket_hash),
                        schema::hub_claim::expires.eq(expires),
                    ))
                    .on_conflict(schema::hub_claim::singleton)
                    .do_update()
                    .set((
                        schema::hub_claim::ticket_hash.eq(&ticket_hash),
                        schema::hub_claim::expires.eq(expires),
                    ))
                    .execute(tx)?;
                diesel::delete(
                    schema::pairings::table
                        .filter(schema::pairings::vault.is_null())
                        .filter(schema::pairings::expires.le(now)),
                )
                .execute(tx)?;
                diesel::insert_or_ignore_into(schema::pairings::table)
                    .values((
                        schema::pairings::hash.eq(&secret_hash),
                        schema::pairings::expires.eq(expires),
                    ))
                    .execute(tx)?;
                diesel::update(
                    schema::hub_network::table.filter(schema::hub_network::singleton.eq(1)),
                )
                .set(schema::hub_network::enabled.eq(1))
                .execute(tx)?;
                Ok(Some((secret, expires)))
            })
    }

    /// Independent approvals must not invalidate another device's in-progress setup.
    pub fn create_discovery_pairing(&mut self) -> Result<(String, i64)> {
        let secret = random_secret()?;
        let expires = now_seconds() + 300;
        let secret_hash = digest(secret.as_bytes());
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    diesel::delete(
                        schema::pairings::table
                            .filter(schema::pairings::vault.is_null())
                            .filter(schema::pairings::expires.le(now_seconds())),
                    )
                    .execute(tx)?;
                    let count: i64 = schema::pairings::table
                        .filter(schema::pairings::vault.is_null())
                        .select(count_star())
                        .first(tx)?;
                    if count >= 32 {
                        return Err(Box::new(StoreError::CapacityReached(
                            "too many pending pairings",
                        )));
                    }
                    diesel::update(
                        schema::hub_network::table.filter(schema::hub_network::singleton.eq(1)),
                    )
                    .set(schema::hub_network::enabled.eq(1))
                    .execute(tx)?;
                    diesel::insert_into(schema::pairings::table)
                        .values((
                            schema::pairings::hash.eq(&secret_hash),
                            schema::pairings::expires.eq(expires),
                        ))
                        .execute(tx)?;
                    Ok(())
                })
        })?;
        Ok((secret, expires))
    }

    pub fn pair(&mut self, input: PairRequest) -> Result<String> {
        if !self.network_enabled()?
            || input.name.trim().is_empty()
            || input.name.chars().count() > 60
            || input.name.chars().any(char::is_control)
            || [&input.invitation, &input.token]
                .iter()
                .any(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Box::new(StoreError::InvalidInput("invalid pairing")));
        }
        let invite = digest(input.invitation.as_bytes());
        let token_hash = digest(input.token.as_bytes());
        let trimmed_name = input.name.trim().to_owned();
        with_busy_retry(|| {
            self.db
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let row: Option<(i64, Option<String>)> = schema::pairings::table
                        .filter(schema::pairings::hash.eq(&invite))
                        .select((schema::pairings::expires, schema::pairings::vault))
                        .first(tx)
                        .optional()?;
                    let Some((expires, assigned)) = row else {
                        return Err(Box::new(StoreError::InvalidInput("invitation unavailable")));
                    };
                    if let Some(id) = assigned {
                        let valid: bool = diesel::select(exists(
                            schema::vaults::table
                                .filter(schema::vaults::id.eq(&id))
                                .filter(schema::vaults::token_hash.eq(&token_hash))
                                .filter(schema::vaults::revoked.eq(0)),
                        ))
                        .get_result(tx)?;
                        if !valid {
                            return Err(Box::new(StoreError::InvalidInput(
                                "invitation already used",
                            )));
                        }
                        return Ok(id);
                    }
                    if expires <= now_seconds() {
                        return Err(Box::new(StoreError::InvalidInput("invitation expired")));
                    }
                    let active_devices: i64 = schema::vaults::table
                        .filter(schema::vaults::revoked.eq(0))
                        .select(count_star())
                        .first(tx)?;
                    if active_devices >= MAX_ACTIVE_DEVICES_PER_HUB {
                        return Err(Box::new(StoreError::CapacityReached(
                            "paired device limit reached",
                        )));
                    }
                    let id = token_hash.clone();
                    diesel::insert_into(schema::vaults::table)
                        .values((
                            schema::vaults::id.eq(&id),
                            schema::vaults::token_hash.eq(&token_hash),
                        ))
                        .execute(tx)?;
                    diesel::insert_into(schema::devices::table)
                        .values((
                            schema::devices::vault.eq(&id),
                            schema::devices::name.eq(&trimmed_name),
                        ))
                        .execute(tx)?;
                    let device_count: i64 =
                        schema::devices::table.select(count_star()).first(tx)?;
                    if device_count == 1 {
                        diesel::update(
                            schema::hub_network::table
                                .filter(schema::hub_network::singleton.eq(1))
                                .filter(schema::hub_network::theme_vault.is_null()),
                        )
                        .set(schema::hub_network::theme_vault.eq(Some(&id)))
                        .execute(tx)?;
                    }
                    diesel::update(
                        schema::pairings::table.filter(schema::pairings::hash.eq(&invite)),
                    )
                    .set(schema::pairings::vault.eq(Some(&id)))
                    .execute(tx)?;
                    Ok(id)
                })
        })
    }

    pub fn devices(&mut self) -> Result<serde_json::Value> {
        let rows: Vec<(String, String, Option<String>, i32)> = schema::devices::table
            .inner_join(schema::vaults::table)
            .order((schema::devices::name.asc(), schema::devices::vault.asc()))
            .select((
                schema::devices::vault,
                schema::devices::name,
                schema::devices::appearance,
                schema::vaults::revoked,
            ))
            .load(&mut self.db)?;
        let mut out = Vec::with_capacity(rows.len());
        for (vault_id, name, appearance_raw, revoked) in rows {
            let latest: Option<String> = schema::snapshots::table
                .filter(schema::snapshots::vault.eq(&vault_id))
                .select(max(schema::snapshots::stored_at))
                .first(&mut self.db)?;
            let appearance = appearance_raw
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .unwrap_or(serde_json::Value::Null);
            out.push(serde_json::json!({
                "id": vault_id,
                "name": name,
                "revoked": revoked != 0,
                "last_backup": latest,
                "appearance": appearance,
            }));
        }
        Ok(serde_json::Value::Array(out))
    }

    pub fn rename_device(&mut self, vault: &str, name: &str) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 60
            || trimmed.chars().any(char::is_control)
        {
            return Err("Use a device name between 1 and 60 characters.".into());
        }
        let updated =
            diesel::update(schema::devices::table.filter(schema::devices::vault.eq(vault)))
                .set(schema::devices::name.eq(trimmed))
                .execute(&mut self.db)?;
        if updated == 0 {
            return Err("device not found".into());
        }
        Ok(())
    }
}

impl Store {
    pub fn vault_active(&mut self, vault: &str) -> Result<bool> {
        Ok(diesel::select(exists(
            schema::vaults::table
                .filter(schema::vaults::id.eq(vault))
                .filter(schema::vaults::revoked.eq(0)),
        ))
        .get_result(&mut self.db)?)
    }

    pub fn device_appearance(&mut self, vault: &str, value: serde_json::Value) -> Result<()> {
        let mode = value["mode"].as_str().ok_or("missing appearance mode")?;
        if !["system", "light", "dark"].contains(&mode) {
            return Err("invalid mode".into());
        }
        for scheme in ["light", "dark"] {
            for key in [
                "canvas",
                "paper",
                "ink",
                "muted",
                "rule",
                "accent",
                "on-accent",
            ] {
                let hex = value[scheme][key].as_str().ok_or("missing color")?;
                if hex.len() != 7
                    || !hex.starts_with('#')
                    || !hex[1..].bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("invalid color".into());
                }
            }
        }
        let encoded = serde_json::to_string(&value)?;
        if encoded.len() > 4096 || !self.vault_active(vault)? {
            return Err("invalid appearance".into());
        }
        diesel::update(schema::devices::table.filter(schema::devices::vault.eq(vault)))
            .set(schema::devices::appearance.eq(Some(&encoded)))
            .execute(&mut self.db)?;
        Ok(())
    }

    pub fn theme_device(&mut self) -> Result<Option<String>> {
        Ok(schema::hub_network::table
            .filter(schema::hub_network::singleton.eq(1))
            .select(schema::hub_network::theme_vault)
            .first(&mut self.db)?)
    }

    pub fn set_theme_device(&mut self, id: &str) -> Result<()> {
        if id == "default" {
            diesel::update(schema::hub_network::table.filter(schema::hub_network::singleton.eq(1)))
                .set(schema::hub_network::theme_vault.eq(None::<String>))
                .execute(&mut self.db)?;
            return Ok(());
        }
        let known: bool = diesel::select(exists(
            schema::devices::table
                .inner_join(schema::vaults::table)
                .filter(schema::devices::vault.eq(id))
                .filter(schema::vaults::revoked.eq(0)),
        ))
        .get_result(&mut self.db)?;
        if !known {
            return Err("device unavailable".into());
        }
        diesel::update(schema::hub_network::table.filter(schema::hub_network::singleton.eq(1)))
            .set(schema::hub_network::theme_vault.eq(Some(id)))
            .execute(&mut self.db)?;
        Ok(())
    }

    pub fn selected_appearance(&mut self) -> Result<serde_json::Value> {
        let Some(theme_id) = self.theme_device()? else {
            return Ok(serde_json::Value::Null);
        };
        let encoded: Option<String> = schema::devices::table
            .inner_join(schema::vaults::table)
            .filter(schema::devices::vault.eq(&theme_id))
            .filter(schema::vaults::revoked.eq(0))
            .select(schema::devices::appearance)
            .first::<Option<String>>(&mut self.db)
            .optional()?
            .flatten();
        Ok(encoded
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or(serde_json::Value::Null))
    }
}

impl Store {
    /// Local administrator recovery remains possible after a device is revoked/lost.
    pub fn recovery_list(&mut self, vault: &str) -> Result<Vec<Snapshot>> {
        let rows: Vec<(String, i64, String)> = schema::snapshots::table
            .filter(schema::snapshots::vault.eq(vault))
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

    pub fn recovery_get(&mut self, vault: &str, id: &str) -> Result<Option<Vec<u8>>> {
        let bytes: Option<Vec<u8>> = schema::snapshots::table
            .filter(schema::snapshots::vault.eq(vault))
            .filter(schema::snapshots::id.eq(id))
            .select(schema::snapshots::body)
            .first(&mut self.db)
            .optional()?;
        if bytes.as_ref().is_some_and(|b| digest(b) != id) {
            return Err("backup integrity check failed".into());
        }
        Ok(bytes)
    }
}
