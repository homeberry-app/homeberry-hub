use diesel::{
    OptionalExtension, RunQueryDsl,
    sql_types::{BigInt, Text},
};
use homeberry_hub::{Result, digest, now_seconds, random_secret, with_busy_retry};

use super::ControlStore;
use super::models::{
    CloudSessionInfo, OAUTH_STATE_TTL_SECONDS, OAuthStateRecord, SESSION_TTL_SECONDS,
};
use super::rows::{OAuthStateRow, SessionRow};

impl ControlStore {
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
