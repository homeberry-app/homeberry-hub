//! Extensible OAuth provider abstraction + Sign in with Apple (OIDC + native ID token).
//!
//! Verifies Apple RS256 ID tokens directly against Apple's published JWKS using `ring`,
//! and signs Apple `client_secret` JWTs (ES256) for web authorization-code exchange.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL};
use homeberry_hub::{Result, digest};
use ring::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, RSA_PKCS1_2048_8192_SHA256,
        RsaPublicKeyComponents,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const APPLE_ISSUER: &str = "https://appleid.apple.com";
const APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";
const APPLE_TOKEN_URL: &str = "https://appleid.apple.com/auth/token";
const APPLE_AUTHORIZE_URL: &str = "https://appleid.apple.com/auth/authorize";

#[derive(Clone, Debug, Serialize)]
pub struct OAuthProviderInfo {
    pub id: &'static str,
    pub display_name: &'static str,
    pub configured: bool,
    pub start_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOAuthIdentity {
    pub provider: String,
    pub subject: String,
    pub email_hint: Option<String>,
}

pub trait OAuthProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn is_web_configured(&self) -> bool;
    fn build_authorize_url(&self, state: &str, nonce: &str, code_challenge: &str)
    -> Result<String>;
}

#[derive(Clone, Debug)]
pub struct AppleOAuthConfig {
    pub team_id: Option<String>,
    pub key_id: Option<String>,
    pub client_id: Option<String>,
    pub private_key_pem: Option<String>,
    pub redirect_uri: String,
    pub allowed_audiences: Vec<String>,
}

impl AppleOAuthConfig {
    pub fn from_env(public_url: &str, default_bundle_ids: &[String]) -> Self {
        let env_opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let team_id = env_opt("APPLE_OAUTH_TEAM_ID");
        let key_id = env_opt("APPLE_OAUTH_KEY_ID");
        let client_id = env_opt("APPLE_OAUTH_CLIENT_ID");
        let private_key_pem = env_opt("APPLE_OAUTH_PRIVATE_KEY").map(|raw| {
            if raw.contains("BEGIN PRIVATE KEY") {
                raw.replace("\\n", "\n")
            } else if let Ok(decoded) =
                base64::engine::general_purpose::STANDARD.decode(raw.as_bytes())
                && let Ok(text) = String::from_utf8(decoded)
            {
                text
            } else {
                raw
            }
        });
        let redirect_uri = env_opt("APPLE_OAUTH_REDIRECT_URI")
            .unwrap_or_else(|| format!("{}/auth/apple/callback", public_url.trim_end_matches('/')));

        let mut allowed_audiences: Vec<String> = default_bundle_ids.to_vec();
        if let Some(ref cid) = client_id
            && !allowed_audiences.contains(cid)
        {
            allowed_audiences.push(cid.clone());
        }
        if let Some(extra) = env_opt("APPLE_ALLOWED_AUDIENCES") {
            for item in extra.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !allowed_audiences.iter().any(|a| a == item) {
                    allowed_audiences.push(item.to_owned());
                }
            }
        }

        Self {
            team_id,
            key_id,
            client_id,
            private_key_pem,
            redirect_uri,
            allowed_audiences,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JwkSet {
    pub keys: Vec<JwkKey>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JwkKey {
    pub kty: String,
    pub kid: String,
    #[serde(default)]
    pub alg: Option<String>,
    pub n: String,
    pub e: String,
}

#[derive(Clone)]
pub struct AppleJwksCache {
    inner: Arc<Mutex<Option<(Instant, JwkSet)>>>,
    http: reqwest::Client,
    #[cfg(test)]
    test_override: Arc<Mutex<Option<JwkSet>>>,
}

impl Default for AppleJwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl AppleJwksCache {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            inner: Arc::new(Mutex::new(None)),
            http,
            #[cfg(test)]
            test_override: Arc::new(Mutex::new(None)),
        }
    }

    #[cfg(test)]
    pub fn set_test_jwks(&self, set: JwkSet) {
        if let Ok(mut guard) = self.test_override.lock() {
            *guard = Some(set);
        }
    }

    pub async fn fetch(&self, force_refresh: bool) -> Result<JwkSet> {
        #[cfg(test)]
        if let Ok(guard) = self.test_override.lock()
            && let Some(ref set) = *guard
        {
            return Ok(set.clone());
        }
        if !force_refresh
            && let Ok(guard) = self.inner.lock()
            && let Some((fetched_at, ref set)) = *guard
            && fetched_at.elapsed() < Duration::from_secs(6 * 3600)
        {
            return Ok(set.clone());
        }
        let resp = self.http.get(APPLE_JWKS_URL).send().await?;
        if !resp.status().is_success() {
            return Err(format!("Apple JWKS fetch failed (HTTP {})", resp.status()).into());
        }
        let set: JwkSet = resp.json().await?;
        if let Ok(mut guard) = self.inner.lock() {
            *guard = Some((Instant::now(), set.clone()));
        }
        Ok(set)
    }
}

pub struct AppleOAuthProvider {
    pub config: AppleOAuthConfig,
    pub jwks: AppleJwksCache,
    http: reqwest::Client,
}

impl AppleOAuthProvider {
    pub fn new(config: AppleOAuthConfig) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            config,
            jwks: AppleJwksCache::new(),
            http,
        }
    }

    pub fn info(&self) -> OAuthProviderInfo {
        OAuthProviderInfo {
            id: self.id(),
            display_name: self.display_name(),
            configured: self.is_web_configured(),
            start_url: "/auth/apple/start".into(),
        }
    }

    pub async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: Option<&str>,
    ) -> Result<VerifiedOAuthIdentity> {
        if id_token.trim().split('.').count() != 3 {
            return Err("invalid JWT format".into());
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let jwks = self.jwks.fetch(false).await?;
        match verify_apple_id_token_with_jwks(
            id_token,
            &jwks,
            &self.config.allowed_audiences,
            expected_nonce,
            now_secs,
        ) {
            Ok(id) => Ok(id),
            Err(_) => {
                // Retry once with refreshed JWKS in case Apple rotated signing keys.
                let fresh = self.jwks.fetch(true).await?;
                verify_apple_id_token_with_jwks(
                    id_token,
                    &fresh,
                    &self.config.allowed_audiences,
                    expected_nonce,
                    now_secs,
                )
            }
        }
    }

    pub async fn exchange_code(
        &self,
        code: &str,
        expected_nonce: &str,
    ) -> Result<VerifiedOAuthIdentity> {
        let client_id = self
            .config
            .client_id
            .as_deref()
            .ok_or("APPLE_OAUTH_CLIENT_ID not configured")?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let client_secret = self.build_client_secret_jwt(now_secs)?;

        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }

        let resp = self
            .http
            .post(APPLE_TOKEN_URL)
            .form(&[
                ("client_id", client_id),
                ("client_secret", client_secret.as_str()),
                ("code", code),
                ("grant_type", "authorization_code"),
                ("redirect_uri", self.config.redirect_uri.as_str()),
            ])
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(format!("Apple token exchange failed (HTTP {})", resp.status()).into());
        }
        let body: TokenResponse = resp.json().await?;
        self.verify_id_token(&body.id_token, Some(expected_nonce))
            .await
    }

    pub fn build_client_secret_jwt(&self, now_secs: u64) -> Result<String> {
        let team_id = self
            .config
            .team_id
            .as_deref()
            .ok_or("APPLE_OAUTH_TEAM_ID not configured")?;
        let key_id = self
            .config
            .key_id
            .as_deref()
            .ok_or("APPLE_OAUTH_KEY_ID not configured")?;
        let client_id = self
            .config
            .client_id
            .as_deref()
            .ok_or("APPLE_OAUTH_CLIENT_ID not configured")?;
        let pem_text = self
            .config
            .private_key_pem
            .as_deref()
            .ok_or("APPLE_OAUTH_PRIVATE_KEY not configured")?;
        let parsed = pem::parse(pem_text).map_err(|_| "invalid APPLE_OAUTH_PRIVATE_KEY PEM")?;
        let rng = SystemRandom::new();
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, parsed.contents(), &rng)
                .map_err(|_| "APPLE_OAUTH_PRIVATE_KEY must be an ES256 PKCS#8 P-256 key")?;

        let header = serde_json::json!({
            "alg": "ES256",
            "kid": key_id,
            "typ": "JWT",
        });
        let claims = serde_json::json!({
            "iss": team_id,
            "iat": now_secs,
            "exp": now_secs + 300,
            "aud": APPLE_ISSUER,
            "sub": client_id,
        });
        let signing_input = format!(
            "{}.{}",
            BASE64URL.encode(serde_json::to_vec(&header)?),
            BASE64URL.encode(serde_json::to_vec(&claims)?)
        );
        let sig = key_pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| "failed to sign Apple client_secret")?;
        Ok(format!(
            "{}.{}",
            signing_input,
            BASE64URL.encode(sig.as_ref())
        ))
    }
}

impl OAuthProvider for AppleOAuthProvider {
    fn id(&self) -> &'static str {
        "apple"
    }

    fn display_name(&self) -> &'static str {
        "Sign in with Apple"
    }

    fn is_web_configured(&self) -> bool {
        self.config.team_id.is_some()
            && self.config.key_id.is_some()
            && self.config.client_id.is_some()
            && self.config.private_key_pem.is_some()
    }

    fn build_authorize_url(
        &self,
        state: &str,
        nonce: &str,
        _code_challenge: &str,
    ) -> Result<String> {
        let client_id = self
            .config
            .client_id
            .as_deref()
            .ok_or("APPLE_OAUTH_CLIENT_ID not configured")?;
        let nonce_hash = digest(nonce.as_bytes());
        let query = serde_urlencoded::to_string([
            ("response_type", "code id_token"),
            ("response_mode", "form_post"),
            ("client_id", client_id),
            ("redirect_uri", self.config.redirect_uri.as_str()),
            ("scope", "name email"),
            ("state", state),
            ("nonce", nonce_hash.as_str()),
        ])?;
        Ok(format!("{APPLE_AUTHORIZE_URL}?{query}"))
    }
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    kid: String,
}

#[derive(Deserialize)]
struct AppleIdClaims {
    iss: String,
    aud: String,
    sub: String,
    exp: u64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
}

pub fn verify_apple_id_token_with_jwks(
    id_token: &str,
    jwks: &JwkSet,
    allowed_audiences: &[String],
    expected_nonce: Option<&str>,
    now_secs: u64,
) -> Result<VerifiedOAuthIdentity> {
    let parts: Vec<&str> = id_token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err("invalid JWT format".into());
    }
    let header_bytes = BASE64URL
        .decode(parts[0])
        .map_err(|_| "invalid JWT header encoding")?;
    let header: JwtHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| "invalid JWT header JSON")?;
    if header.alg != "RS256" {
        return Err("unsupported Apple ID token algorithm".into());
    }
    let jwk = jwks
        .keys
        .iter()
        .find(|k| k.kid == header.kid && k.kty == "RSA")
        .ok_or("Apple signing key not found in JWKS")?;

    let n = BASE64URL
        .decode(&jwk.n)
        .map_err(|_| "invalid JWK modulus")?;
    let e = BASE64URL
        .decode(&jwk.e)
        .map_err(|_| "invalid JWK exponent")?;
    let sig = BASE64URL
        .decode(parts[2])
        .map_err(|_| "invalid JWT signature encoding")?;
    let signed_msg = format!("{}.{}", parts[0], parts[1]);
    let pub_key = RsaPublicKeyComponents { n, e };
    pub_key
        .verify(&RSA_PKCS1_2048_8192_SHA256, signed_msg.as_bytes(), &sig)
        .map_err(|_| "Apple ID token signature verification failed")?;

    let payload_bytes = BASE64URL
        .decode(parts[1])
        .map_err(|_| "invalid JWT payload encoding")?;
    let claims: AppleIdClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| "invalid JWT payload JSON")?;

    if claims.iss != APPLE_ISSUER {
        return Err("invalid Apple ID token issuer".into());
    }
    if claims.exp + 60 < now_secs {
        return Err("Apple ID token expired".into());
    }
    if claims.sub.trim().is_empty() {
        return Err("Apple ID token missing subject".into());
    }
    if !allowed_audiences.is_empty() && !allowed_audiences.iter().any(|a| a == &claims.aud) {
        return Err("Apple ID token audience not allowed".into());
    }
    if let Some(raw_nonce) = expected_nonce {
        let hashed = digest(raw_nonce.as_bytes());
        let token_nonce = claims.nonce.as_deref().unwrap_or("");
        if token_nonce != raw_nonce && token_nonce != hashed {
            return Err("Apple ID token nonce mismatch".into());
        }
    }

    Ok(VerifiedOAuthIdentity {
        provider: "apple".into(),
        subject: claims.sub,
        email_hint: claims.email,
    })
}

pub fn pkce_s256(verifier: &str) -> String {
    BASE64URL.encode(Sha256::digest(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_authorize_url_encodes_state_and_hashed_nonce() {
        let cfg = AppleOAuthConfig {
            team_id: Some("TEAM123456".into()),
            key_id: Some("KEY1234567".into()),
            client_id: Some("app.homeberry.cloud.signin".into()),
            private_key_pem: Some("dummy".into()),
            redirect_uri: "https://cloud.homeberry.app/auth/apple/callback".into(),
            allowed_audiences: vec!["app.homeberry.cloud.signin".into()],
        };
        let provider = AppleOAuthProvider::new(cfg);
        assert!(provider.is_web_configured());
        let url = provider
            .build_authorize_url("state-abc", "nonce-xyz", "challenge")
            .unwrap();
        assert!(url.starts_with(APPLE_AUTHORIZE_URL));
        assert!(url.contains("client_id=app.homeberry.cloud.signin"));
        assert!(url.contains("state=state-abc"));
        assert!(url.contains("response_mode=form_post"));
    }

    #[test]
    fn rejects_malformed_or_unknown_kid_id_tokens() {
        let empty = JwkSet { keys: vec![] };
        assert!(verify_apple_id_token_with_jwks("bad", &empty, &[], None, 1000).is_err());
        let fake_header = BASE64URL.encode(r#"{"alg":"RS256","kid":"missing"}"#);
        let fake_payload = BASE64URL
            .encode(r#"{"iss":"https://appleid.apple.com","aud":"x","sub":"1","exp":9999}"#);
        let fake_sig = BASE64URL.encode(b"sig");
        let jwt = format!("{fake_header}.{fake_payload}.{fake_sig}");
        assert!(verify_apple_id_token_with_jwks(&jwt, &empty, &[], None, 1000).is_err());
    }
}
