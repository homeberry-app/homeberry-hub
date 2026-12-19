use crate::lock_unpoisoned;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PBKDF2_ITERATIONS: u32 = 210_000;
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_SESSIONS: usize = 16;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_FAILURES_PER_WINDOW: usize = 5;

pub struct AdminSessions {
    sessions: Mutex<HashMap<[u8; 32], Instant>>,
    failures: Mutex<Vec<Instant>>,
}

impl Default for AdminSessions {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            failures: Mutex::new(Vec::new()),
        }
    }
}

impl AdminSessions {
    pub fn check_rate_limit(&self) -> bool {
        let mut guard = lock_unpoisoned(&self.failures);
        let cutoff = Instant::now() - RATE_WINDOW;
        guard.retain(|t| *t > cutoff);
        guard.len() < MAX_FAILURES_PER_WINDOW
    }

    pub fn record_failure(&self) {
        let mut guard = lock_unpoisoned(&self.failures);
        let cutoff = Instant::now() - RATE_WINDOW;
        guard.retain(|t| *t > cutoff);
        guard.push(Instant::now());
    }

    pub fn create_session(&self) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| "randomness unavailable")?;
        let token = hex(&raw);
        let hash = sha256_bytes(token.as_bytes());
        let now = Instant::now();
        let mut guard = lock_unpoisoned(&self.sessions);
        guard.retain(|_, exp| *exp > now);
        if guard.len() >= MAX_SESSIONS
            && let Some(oldest) = guard.iter().min_by_key(|(_, exp)| *exp).map(|(k, _)| *k)
        {
            guard.remove(&oldest);
        }
        guard.insert(hash, now + SESSION_TTL);
        Ok(token)
    }

    pub fn validate(&self, token: &str) -> bool {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let hash = sha256_bytes(token.as_bytes());
        let now = Instant::now();
        let mut guard = lock_unpoisoned(&self.sessions);
        if let Some(exp) = guard.get_mut(&hash) {
            if *exp > now {
                *exp = now + SESSION_TTL;
                return true;
            }
            guard.remove(&hash);
        }
        false
    }

    pub fn revoke(&self, token: &str) {
        let hash = sha256_bytes(token.as_bytes());
        lock_unpoisoned(&self.sessions).remove(&hash);
    }

    pub fn revoke_all(&self) {
        lock_unpoisoned(&self.sessions).clear();
    }
}

pub fn hash_password(
    password: &str,
) -> Result<(Vec<u8>, Vec<u8>), Box<dyn std::error::Error + Send + Sync>> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| "randomness unavailable")?;
    let derived = pbkdf2_hmac_sha256(password.as_bytes(), &salt, PBKDF2_ITERATIONS);
    Ok((salt.to_vec(), derived.to_vec()))
}

pub fn verify_password(password: &str, salt: &[u8], expected_hash: &[u8]) -> bool {
    if salt.len() != 16 || expected_hash.len() != 32 {
        return false;
    }
    let derived = pbkdf2_hmac_sha256(password.as_bytes(), salt, PBKDF2_ITERATIONS);
    constant_time_eq(&derived, expected_hash)
}

pub fn extract_session_cookie(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(value) = trimmed.strip_prefix("prism_admin_session=") {
            return Some(value.trim().to_owned());
        }
    }
    None
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if password.len() > BLOCK_SIZE {
        let hashed = sha256_bytes(password);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }
    let mut o_key_pad = [0x5cu8; BLOCK_SIZE];
    let mut i_key_pad = [0x36u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        o_key_pad[i] ^= key_block[i];
        i_key_pad[i] ^= key_block[i];
    }
    let mut inner_base = Sha256::new();
    inner_base.update(i_key_pad);
    let mut outer_base = Sha256::new();
    outer_base.update(o_key_pad);

    let hmac = |data: &[u8]| -> [u8; 32] {
        let mut inner = inner_base.clone();
        inner.update(data);
        let inner_hash: [u8; 32] = inner.finalize().into();
        let mut outer = outer_base.clone();
        outer.update(inner_hash);
        outer.finalize().into()
    };

    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(&salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac(&u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_and_session_lifecycle() {
        let (salt, hash) = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password("correct-horse-battery", &salt, &hash));
        assert!(!verify_password("wrong-password", &salt, &hash));

        let sessions = AdminSessions::default();
        let token = sessions.create_session().unwrap();
        assert!(sessions.validate(&token));
        assert_eq!(
            extract_session_cookie(&format!("foo=bar; prism_admin_session={token}; baz=1"))
                .as_deref(),
            Some(token.as_str())
        );
        sessions.revoke(&token);
        assert!(!sessions.validate(&token));
    }

    #[test]
    fn rate_limiter_blocks_after_five_failures() {
        let sessions = AdminSessions::default();
        for _ in 0..MAX_FAILURES_PER_WINDOW {
            assert!(sessions.check_rate_limit());
            sessions.record_failure();
        }
        assert!(!sessions.check_rate_limit());
    }
}
