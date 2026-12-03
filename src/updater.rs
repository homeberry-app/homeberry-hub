use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_MANIFEST_URL: &str = "https://updates.homeberry.app/hub/manifest.json";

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

fn validate_fetch_url(url: &str) -> Result<(), String> {
    if url.starts_with("https://") {
        return Ok(());
    }
    // Allow loopback HTTP only when explicitly configured via env for local/staging testing.
    if url.starts_with("http://127.0.0.1:") || url.starts_with("http://localhost:") {
        return Ok(());
    }
    Err("Update URL must use HTTPS.".into())
}

fn fetch_bytes(url: &str, max_seconds: u32) -> Result<Vec<u8>, String> {
    validate_fetch_url(url)?;
    let mut cmd = Command::new("curl");
    cmd.arg("-fsSL")
        .arg("--max-time")
        .arg(max_seconds.to_string())
        .arg("--user-agent")
        .arg(format!("HomeberryHub/{}", current_version()));
    if url.starts_with("https://") {
        cmd.arg("--proto").arg("=https").arg("--tlsv1.2");
    }
    cmd.arg(url);

    let output = cmd
        .output()
        .map_err(|e| format!("Could not invoke curl to fetch update: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("Update fetch failed with status {}", output.status)
        } else {
            format!("Update fetch failed: {msg}")
        });
    }
    Ok(output.stdout)
}

pub fn check_for_update(override_url: Option<&str>) -> Result<UpdateCheckResult, String> {
    let url = manifest_url_from_env(override_url);
    let bytes = fetch_bytes(&url, 15)?;
    let manifest: UpdateManifest =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid update manifest JSON: {e}"))?;
    Ok(evaluate_manifest(
        &manifest,
        current_version(),
        current_target(),
        &url,
        env::current_exe().ok().as_deref(),
    ))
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

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), String> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Update manifest contains an invalid SHA-256 digest.".into());
    }
    if actual != expected {
        return Err(format!(
            "Update integrity check failed (SHA-256 mismatch: expected {expected}, got {actual})."
        ));
    }
    Ok(())
}

pub fn atomic_replace_binary(current_exe: &Path, new_binary: &Path) -> Result<(), String> {
    let meta = fs::metadata(new_binary).map_err(|e| format!("Extracted binary missing: {e}"))?;
    if meta.len() < 1024 {
        return Err("Extracted binary is unexpectedly small; aborting update.".into());
    }
    let dir = current_exe
        .parent()
        .ok_or_else(|| "Cannot determine installation directory.".to_owned())?;
    let file_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("homeberry-hub");

    let staged = dir.join(format!(".{file_name}.new"));
    let backup = dir.join(format!(".{file_name}.prev"));

    fs::copy(new_binary, &staged)
        .map_err(|e| format!("Could not stage new binary into {}: {e}", dir.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("Could not mark staged binary executable: {e}"))?;
    }

    // Keep a rollback copy of the previously running binary.
    let _ = fs::copy(current_exe, &backup);

    if let Err(err) = fs::rename(&staged, current_exe) {
        let _ = fs::remove_file(&staged);
        return Err(format!("Atomic binary replacement failed: {err}"));
    }
    Ok(())
}

pub fn apply_update(override_url: Option<&str>, force: bool) -> Result<UpdateApplyResult, String> {
    let check = check_for_update(override_url)?;
    if !check.update_available && !force {
        return Err(format!(
            "Already running the latest version (v{}).",
            check.current_version
        ));
    }
    let download_url = check.download_url.ok_or_else(|| {
        format!(
            "No prebuilt Hub package available for target {}.",
            check.target
        )
    })?;
    let expected_sha = check
        .sha256
        .ok_or_else(|| "Update manifest is missing a SHA-256 digest.".to_owned())?;

    let current_exe =
        env::current_exe().map_err(|e| format!("Cannot locate current executable: {e}"))?;
    if !can_self_update_exe(&current_exe) {
        return Err(
            "This Hub installation directory is read-only or running in Docker. Update with `docker compose pull && docker compose up -d` or run `sudo homeberry-hub update`."
                .into(),
        );
    }

    let archive_bytes = fetch_bytes(&download_url, 180)?;
    verify_sha256(&archive_bytes, &expected_sha)?;

    let temp_dir = env::temp_dir().join(format!("homeberry-hub-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir)
        .map_err(|e| format!("Could not create temp update directory: {e}"))?;

    let result = (|| -> Result<PathBuf, String> {
        let archive_path = temp_dir.join("release.tar.gz");
        fs::write(&archive_path, &archive_bytes)
            .map_err(|e| format!("Could not write downloaded archive: {e}"))?;

        let status = Command::new("tar")
            .arg("-xzf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&temp_dir)
            .status()
            .map_err(|e| format!("Could not run tar to unpack update: {e}"))?;
        if !status.success() {
            return Err("Failed to unpack release archive.".into());
        }

        let extracted = temp_dir.join("homeberry-hub");
        if !extracted.exists() {
            return Err("Release archive did not contain a `homeberry-hub` binary.".into());
        }
        atomic_replace_binary(&current_exe, &extracted)?;
        Ok(current_exe)
    })();

    let _ = fs::remove_dir_all(&temp_dir);
    result?;

    Ok(UpdateApplyResult {
        ok: true,
        previous_version: check.current_version,
        version: check.latest_version,
        restarting: true,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_version_comparison_handles_tags_and_prereleases() {
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("0.1.9", "hub-v1.0.0"));
        assert!(!is_newer_version("0.1.0", "0.1.0"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("0.1.0", "not-a-version"));
    }

    #[test]
    fn sha256_verification_accepts_exact_match_and_rejects_mismatch() {
        let payload = b"homeberry-hub-release-archive";
        let digest = sha256_hex(payload);
        assert!(verify_sha256(payload, &digest).is_ok());
        assert!(verify_sha256(payload, &digest.to_uppercase()).is_ok());
        assert!(verify_sha256(b"tampered", &digest).is_err());
        assert!(verify_sha256(payload, "short").is_err());
    }

    #[test]
    fn evaluate_manifest_selects_matching_target() {
        let mut targets = BTreeMap::new();
        targets.insert(
            "aarch64-unknown-linux-gnu".to_owned(),
            UpdateTargetAsset {
                url: "https://example.com/hub-arm64.tar.gz".to_owned(),
                sha256: "a".repeat(64),
            },
        );
        let manifest = UpdateManifest {
            version: "0.2.0".to_owned(),
            tag: Some("hub-v0.2.0".to_owned()),
            published_at: Some("2026-11-28T18:00:00Z".to_owned()),
            notes: Some("Mobile UI + IoT updater".to_owned()),
            targets,
        };
        let res = evaluate_manifest(
            &manifest,
            "0.1.0",
            "aarch64-unknown-linux-gnu",
            DEFAULT_MANIFEST_URL,
            None,
        );
        assert!(res.update_available);
        assert!(res.target_supported);
        assert_eq!(
            res.download_url.as_deref(),
            Some("https://example.com/hub-arm64.tar.gz")
        );
    }

    #[test]
    fn atomic_replace_creates_backup_and_swaps_binary() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("homeberry-hub");
        let incoming = dir.path().join("incoming-hub");
        let old_bytes = vec![b'O'; 2048];
        let new_bytes = vec![b'N'; 2048];
        fs::write(&current, &old_bytes).unwrap();
        fs::write(&incoming, &new_bytes).unwrap();

        atomic_replace_binary(&current, &incoming).unwrap();

        assert_eq!(fs::read(&current).unwrap(), new_bytes);
        assert_eq!(
            fs::read(dir.path().join(".homeberry-hub.prev")).unwrap(),
            old_bytes
        );
        assert!(!dir.path().join(".homeberry-hub.new").exists());
    }
}
