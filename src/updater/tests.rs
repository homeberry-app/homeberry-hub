use super::archive::extract_hub_binary_from_tar_gz;
use super::*;
use flate2::{Compression, write::GzEncoder};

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

#[test]
fn extract_hub_binary_reads_in_process_tar_gz_and_rejects_missing() {
    let dir = tempfile::tempdir().unwrap();
    let payload = vec![b'H'; 2048];
    let mut tar_gz = Vec::new();
    {
        let encoder = GzEncoder::new(&mut tar_gz, Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "homeberry-hub", payload.as_slice())
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap();
    }
    let dest = dir.path().join("extracted");
    extract_hub_binary_from_tar_gz(&tar_gz, &dest).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), payload);

    let mut empty_tar_gz = Vec::new();
    {
        let encoder = GzEncoder::new(&mut empty_tar_gz, Compression::default());
        let builder = tar::Builder::new(encoder);
        builder.into_inner().unwrap().finish().unwrap();
    }
    assert!(extract_hub_binary_from_tar_gz(&empty_tar_gz, &dest).is_err());
}

#[test]
fn validate_fetch_url_requires_https_except_loopback() {
    assert!(validate_fetch_url("https://updates.homeberry.app/manifest.json").is_ok());
    assert!(validate_fetch_url("http://127.0.0.1:8080/manifest.json").is_ok());
    assert!(validate_fetch_url("http://updates.homeberry.app/manifest.json").is_err());
}
