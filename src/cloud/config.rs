use crate::cloud_control::{DEFAULT_HUB_QUOTA_BYTES, DEFAULT_WEBHOOK_LEEWAY_SECONDS};
use crate::cloud_oauth::AppleOAuthConfig;
use hmac::{Hmac, Mac};
use homeberry_hub::{Result, private_directory, random_secret};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

type HmacSha256 = Hmac<Sha256>;

/// Official Apple Root CA - G3 (DER), SHA-256:
/// `63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179`
pub(super) const APPLE_ROOT_CA_G3_DER: &[u8] = include_bytes!("../../assets/AppleRootCA-G3.cer");

pub(super) const DEFAULT_BUNDLE_IDS: &[&str] =
    &["net.prismworkspace.Prism", "net.prismworkspace.PrismMac"];
pub(super) const DEFAULT_PRODUCT_IDS: &[&str] = &[
    "net.prismworkspace.Prism.cloud_hub.monthly",
    "net.prismworkspace.Prism.cloud_hub.yearly",
];
pub(super) const DEFAULT_STOREKIT_ENVIRONMENTS: &[&str] = &["Production", "Sandbox"];
pub(super) const MAX_JWS_BYTES: usize = 64 * 1024;
pub(super) const MAX_X5C_CERT_BYTES: usize = 8 * 1024;
pub(super) const POLICY_CACHE_ACTIVE_TTL: Duration = Duration::from_secs(60);
pub(super) const POLICY_CACHE_DENIED_TTL: Duration = Duration::from_secs(15);
pub(super) const POLICY_CACHE_MAX_ENTRIES: usize = 4096;
pub(super) const CLOUD_SESSION_COOKIE: &str = "homeberry_cloud_session";
pub(super) const MIN_HUB_QUOTA_BYTES: i64 = 16 * 1024 * 1024; // 16 MiB floor for env overrides
pub(super) const MAX_HUB_QUOTA_BYTES: i64 = 1024 * 1024 * 1024 * 1024; // 1 TiB ceiling for env overrides
pub(super) const CLOUD_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; manifest-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://appleid.apple.com";

#[derive(Clone, Debug)]
pub struct CloudConfig {
    pub listen: SocketAddr,
    pub public_url: String,
    pub data_dir: PathBuf,
    pub tenant_secret: Vec<u8>,
    pub allowed_bundle_ids: Vec<String>,
    pub allowed_product_ids: Vec<String>,
    pub allowed_storekit_environments: Vec<String>,
    pub webhook_expiry_leeway_secs: i64,
    pub invite_codes: Vec<String>,
    pub admin_subs: Vec<String>,
    pub max_tenants: usize,
    pub default_quota_bytes: i64,
    pub apple_oauth: AppleOAuthConfig,
}

impl CloudConfig {
    pub fn from_env() -> Result<Self> {
        let port: u16 = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(8080);
        let listen: SocketAddr = std::env::var("CLOUD_LISTEN")
            .unwrap_or_else(|_| format!("0.0.0.0:{port}"))
            .parse()?;

        let public_url = non_empty_env("CLOUD_PUBLIC_URL")
            .or_else(|| {
                non_empty_env("RAILWAY_PUBLIC_DOMAIN").map(|domain| format!("https://{domain}"))
            })
            .unwrap_or_else(|| format!("http://127.0.0.1:{port}"))
            .trim_end_matches('/')
            .to_owned();

        let data_dir = non_empty_env("CLOUD_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if Path::new("/data").exists() {
                    PathBuf::from("/data")
                } else {
                    PathBuf::from("cloud-data")
                }
            });

        private_directory(&data_dir)?;
        let tenant_secret = load_or_create_tenant_secret(&data_dir)?;

        let allowed_bundle_ids = non_empty_env("CLOUD_BUNDLE_IDS")
            .map(|s| split_csv(&s))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| DEFAULT_BUNDLE_IDS.iter().map(|s| (*s).to_owned()).collect());

        let allowed_product_ids = non_empty_env("CLOUD_PRODUCT_IDS")
            .map(|s| split_csv(&s))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                DEFAULT_PRODUCT_IDS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            });

        let allowed_storekit_environments = non_empty_env("CLOUD_STOREKIT_ENVIRONMENTS")
            .map(|s| split_csv(&s))
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                DEFAULT_STOREKIT_ENVIRONMENTS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect()
            });

        let webhook_expiry_leeway_secs = non_empty_env("CLOUD_WEBHOOK_LEEWAY_SECONDS")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(DEFAULT_WEBHOOK_LEEWAY_SECONDS)
            .clamp(0, 3600);

        let invite_codes = non_empty_env("CLOUD_INVITE_CODES")
            .map(|s| split_csv(&s))
            .unwrap_or_default();

        let admin_subs = non_empty_env("CLOUD_ADMIN_SUBS")
            .map(|s| split_csv(&s))
            .unwrap_or_default();

        let max_tenants = non_empty_env("CLOUD_MAX_TENANTS")
            .and_then(|v| v.parse().ok())
            .unwrap_or(4096);

        let default_quota_bytes =
            parse_default_quota_bytes(non_empty_env("CLOUD_DEFAULT_QUOTA_BYTES").as_deref());

        let apple_oauth = AppleOAuthConfig::from_env(&public_url, &allowed_bundle_ids);

        Ok(Self {
            listen,
            public_url,
            data_dir,
            tenant_secret,
            allowed_bundle_ids,
            allowed_product_ids,
            allowed_storekit_environments,
            webhook_expiry_leeway_secs,
            invite_codes,
            admin_subs,
            max_tenants,
            default_quota_bytes,
            apple_oauth,
        })
    }
}

pub(super) fn parse_default_quota_bytes(raw: Option<&str>) -> i64 {
    raw.and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(DEFAULT_HUB_QUOTA_BYTES)
        .clamp(MIN_HUB_QUOTA_BYTES, MAX_HUB_QUOTA_BYTES)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn load_or_create_tenant_secret(data_dir: &Path) -> Result<Vec<u8>> {
    if let Some(env_secret) = non_empty_env("CLOUD_TENANT_SECRET") {
        if env_secret.len() < 32 {
            return Err("CLOUD_TENANT_SECRET must be at least 32 characters".into());
        }
        return Ok(env_secret.into_bytes());
    }
    let path = data_dir.join("cloud-tenant-secret.key");
    if path.exists() {
        let raw = fs::read_to_string(&path)?;
        let trimmed = raw.trim();
        if trimmed.len() >= 32 {
            return Ok(trimmed.as_bytes().to_vec());
        }
    }
    let generated = random_secret()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = data_dir.join("cloud-tenant-secret.tmp");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(generated.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &path)?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, generated.as_bytes())?;
    }
    Ok(generated.into_bytes())
}

pub fn derive_tenant_id(secret: &[u8], namespace: &str, subject: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(namespace.as_bytes());
    mac.update(b":");
    mac.update(subject.as_bytes());
    let bytes = mac.finalize().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn is_valid_tenant_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(super) fn ct_eq_str(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    let mut diff = 0u8;
    for (x, y) in ha.iter().zip(hb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
