mod archive;
#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::Duration;

#[allow(unused_imports)]
pub use archive::{atomic_replace_binary, sha256_hex, verify_sha256};

use archive::install_verified_archive;

pub const DEFAULT_MANIFEST_URL: &str = "https://updates.homeberry.app/hub/manifest.json";
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub(super) const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Debug)]
pub enum UpdaterError {
    InvalidUrl(&'static str),
    Http(String),
    InvalidManifest(String),
    AlreadyUpToDate(String),
    UnsupportedTarget(String),
    MissingDigest,
    InvalidDigest,
    DigestMismatch { expected: String, actual: String },
    ReadOnlyInstall,
    InvalidArchive(String),
    Io(String),
}

impl fmt::Display for UpdaterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => f.write_str(msg),
            Self::Http(msg) => f.write_str(msg),
            Self::InvalidManifest(msg) => write!(f, "Invalid update manifest JSON: {msg}"),
            Self::AlreadyUpToDate(ver) => write!(f, "Already running the latest version (v{ver})."),
            Self::UnsupportedTarget(target) => {
                write!(f, "No prebuilt Hub package available for target {target}.")
            }
            Self::MissingDigest => f.write_str("Update manifest is missing a SHA-256 digest."),
            Self::InvalidDigest => {
                f.write_str("Update manifest contains an invalid SHA-256 digest.")
            }
            Self::DigestMismatch { expected, actual } => write!(
                f,
                "Update integrity check failed (SHA-256 mismatch: expected {expected}, got {actual})."
            ),
            Self::ReadOnlyInstall => f.write_str(
                "This Hub installation directory is read-only or running in Docker. Update with `docker compose pull && docker compose up -d` or run `sudo homeberry-hub update`.",
            ),
            Self::InvalidArchive(msg) => f.write_str(msg),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for UpdaterError {}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpdateTargetAsset {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub tag: Option<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub targets: BTreeMap<String, UpdateTargetAsset>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub tag: Option<String>,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub target: String,
    pub update_available: bool,
    pub target_supported: bool,
    pub can_self_update: bool,
    pub manifest_url: String,
    pub download_url: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateApplyResult {
    pub ok: bool,
    pub previous_version: String,
    pub version: String,
    pub restarting: bool,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn current_target() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64", target_env = "musl"))]
    {
        return "x86_64-unknown-linux-musl";
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64", target_env = "musl"))]
    {
        return "aarch64-unknown-linux-musl";
    }
    #[allow(unreachable_code)]
    match (env::consts::OS, env::consts::ARCH) {
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        ("windows", "aarch64") => "aarch64-pc-windows-msvc",
        _ => "unsupported",
    }
}

pub fn manifest_url_from_env(override_url: Option<&str>) -> String {
    if let Some(url) = override_url.filter(|u| !u.trim().is_empty()) {
        return url.trim().to_owned();
    }
    env::var("HOMEBERRY_UPDATE_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MANIFEST_URL.to_owned())
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    fn parse(v: &str) -> Option<(u64, u64, u64)> {
        let trimmed = v
            .trim()
            .trim_start_matches("hub-")
            .trim_start_matches('v')
            .split('-')
            .next()?;
        let mut parts = trimmed.split('.');
        let major = parts.next()?.parse::<u64>().ok()?;
        let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
        Some((major, minor, patch))
    }
    match (parse(current), parse(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

pub fn can_self_update_exe(exe_path: &Path) -> bool {
    // Docker containers usually run as root or immutable image layers where container pull is preferred.
    if Path::new("/.dockerenv").exists() {
        return false;
    }
    let Some(dir) = exe_path.parent() else {
        return false;
    };
    let probe = dir.join(format!(".homeberry-update-probe-{}", std::process::id()));
    match fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn validate_fetch_url(url: &str) -> Result<(), UpdaterError> {
    if url.starts_with("https://") {
        return Ok(());
    }
    // Allow loopback HTTP only when explicitly configured via env for local/staging testing.
    if url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:") {
        return Ok(());
    }
    Err(UpdaterError::InvalidUrl("Update URL must use HTTPS."))
}

async fn fetch_bytes_async(
    url: &str,
    max_seconds: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, UpdaterError> {
    validate_fetch_url(url)?;
    let is_https = url.starts_with("https://");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(max_seconds))
        .user_agent(format!("HomeberryHub/{}", current_version()))
        .https_only(is_https)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .build()
        .map_err(|e| UpdaterError::Http(format!("Could not build HTTP client: {e}")))?;

    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| UpdaterError::Http(format!("Update fetch failed: {e}")))?;
    if !response.status().is_success() {
        return Err(UpdaterError::Http(format!(
            "Update fetch failed with HTTP {}",
            response.status()
        )));
    }
    if let Some(len) = response.content_length()
        && len as usize > max_bytes
    {
        return Err(UpdaterError::Http(format!(
            "Update response exceeds maximum size ({max_bytes} bytes)."
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| UpdaterError::Http(format!("Update download interrupted: {e}")))?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(UpdaterError::Http(format!(
                "Update response exceeds maximum size ({max_bytes} bytes)."
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub async fn check_for_update_async(
    override_url: Option<&str>,
) -> Result<UpdateCheckResult, UpdaterError> {
    let url = manifest_url_from_env(override_url);
    let bytes = fetch_bytes_async(&url, 15, MAX_MANIFEST_BYTES).await?;
    let manifest: UpdateManifest =
        serde_json::from_slice(&bytes).map_err(|e| UpdaterError::InvalidManifest(e.to_string()))?;
    Ok(evaluate_manifest(
        &manifest,
        current_version(),
        current_target(),
        &url,
        env::current_exe().ok().as_deref(),
    ))
}

pub fn check_for_update(override_url: Option<&str>) -> Result<UpdateCheckResult, UpdaterError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| UpdaterError::Io(format!("Could not start async runtime: {e}")))?;
    rt.block_on(check_for_update_async(override_url))
}

pub fn evaluate_manifest(
    manifest: &UpdateManifest,
    current: &str,
    target: &str,
    manifest_url: &str,
    exe_path: Option<&Path>,
) -> UpdateCheckResult {
    let asset = manifest.targets.get(target);
    let update_available = is_newer_version(current, &manifest.version);
    let can_self_update = exe_path.is_some_and(can_self_update_exe);
    UpdateCheckResult {
        current_version: current.to_owned(),
        latest_version: manifest.version.clone(),
        tag: manifest.tag.clone(),
        published_at: manifest.published_at.clone(),
        notes: manifest.notes.clone(),
        target: target.to_owned(),
        update_available,
        target_supported: asset.is_some(),
        can_self_update,
        manifest_url: manifest_url.to_owned(),
        download_url: asset.map(|a| a.url.clone()),
        sha256: asset.map(|a| a.sha256.clone()),
    }
}

pub async fn apply_update_async(
    override_url: Option<&str>,
    force: bool,
) -> Result<UpdateApplyResult, UpdaterError> {
    let check = check_for_update_async(override_url).await?;
    if !check.update_available && !force {
        return Err(UpdaterError::AlreadyUpToDate(check.current_version));
    }
    let download_url = check
        .download_url
        .ok_or_else(|| UpdaterError::UnsupportedTarget(check.target.clone()))?;
    let expected_sha = check.sha256.ok_or(UpdaterError::MissingDigest)?;

    let current_exe = env::current_exe()
        .map_err(|e| UpdaterError::Io(format!("Cannot locate current executable: {e}")))?;
    if !can_self_update_exe(&current_exe) {
        return Err(UpdaterError::ReadOnlyInstall);
    }

    let archive_bytes = fetch_bytes_async(&download_url, 180, MAX_ARCHIVE_BYTES).await?;
    verify_sha256(&archive_bytes, &expected_sha)?;

    let current_exe_for_install = current_exe.clone();
    tokio::task::spawn_blocking(move || {
        install_verified_archive(&current_exe_for_install, &archive_bytes)
    })
    .await
    .map_err(|e| UpdaterError::Io(format!("Update install task failed: {e}")))??;

    Ok(UpdateApplyResult {
        ok: true,
        previous_version: check.current_version,
        version: check.latest_version,
        restarting: true,
    })
}

pub fn apply_update(
    override_url: Option<&str>,
    force: bool,
) -> Result<UpdateApplyResult, UpdaterError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| UpdaterError::Io(format!("Could not start async runtime: {e}")))?;
    rt.block_on(apply_update_async(override_url, force))
}

/// Schedules a clean process exit so systemd (`Restart=on-failure`), launchd, or Docker
/// restarts the service into the newly replaced binary after the HTTP response flushes.
pub fn schedule_process_restart() {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_millis(650));
        std::process::exit(75);
    });
}

pub fn run_cli(args: &[String]) -> homeberry_hub::Result<()> {
    let mut check_only = false;
    let mut force = false;
    let mut override_url: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--check" => check_only = true,
            "--force" => force = true,
            "--url" => {
                idx += 1;
                override_url = Some(
                    args.get(idx)
                        .ok_or("--url requires a manifest URL")?
                        .clone(),
                );
            }
            other => {
                return Err(format!(
                    "unknown update option `{other}` (usage: homeberry-hub update [--check] [--force] [--url URL])"
                )
                .into());
            }
        }
        idx += 1;
    }

    if check_only {
        let info = check_for_update(override_url.as_deref())?;
        println!(
            "Current: v{} | Latest: v{} | Target: {}",
            info.current_version, info.latest_version, info.target
        );
        if info.update_available {
            println!("Update available! Run `homeberry-hub update` to install.");
            if let Some(notes) = info.notes.filter(|n| !n.is_empty()) {
                println!("Notes: {notes}");
            }
        } else {
            println!("Homeberry Hub is up to date.");
        }
        return Ok(());
    }

    let applied = apply_update(override_url.as_deref(), force)?;
    println!(
        "Updated Homeberry Hub from v{} to v{}.",
        applied.previous_version, applied.version
    );
    println!(
        "Restart the Hub service if it is running in the background (e.g. `sudo systemctl restart prism-hub` or `homeberry-hub status`)."
    );
    Ok(())
}
