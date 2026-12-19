use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use tar::Archive;

use super::{MAX_ARCHIVE_BYTES, UpdaterError};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), UpdaterError> {
    let actual = sha256_hex(bytes);
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UpdaterError::InvalidDigest);
    }
    if actual != expected {
        return Err(UpdaterError::DigestMismatch { expected, actual });
    }
    Ok(())
}

pub(super) fn extract_hub_binary_from_tar_gz(
    archive_bytes: &[u8],
    dest: &Path,
) -> Result<(), UpdaterError> {
    let decoder = GzDecoder::new(Cursor::new(archive_bytes));
    let mut archive = Archive::new(decoder);
    let entries = archive.entries().map_err(|e| {
        UpdaterError::InvalidArchive(format!("Failed to read release archive: {e}"))
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            UpdaterError::InvalidArchive(format!("Corrupt entry in release archive: {e}"))
        })?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().map_err(|e| {
            UpdaterError::InvalidArchive(format!("Invalid archive entry path: {e}"))
        })?;
        // Accept only top-level `homeberry-hub` or `./homeberry-hub` regular file entries.
        let normalized = path.strip_prefix(".").unwrap_or(path.as_ref());
        if normalized == Path::new("homeberry-hub") {
            let mut limited = entry.take((MAX_ARCHIVE_BYTES + 1) as u64);
            let mut bytes = Vec::new();
            limited.read_to_end(&mut bytes).map_err(|e| {
                UpdaterError::InvalidArchive(format!("Could not extract release binary: {e}"))
            })?;
            if bytes.len() > MAX_ARCHIVE_BYTES {
                return Err(UpdaterError::InvalidArchive(
                    "Extracted binary exceeds maximum permitted size.".into(),
                ));
            }
            fs::write(dest, &bytes)
                .map_err(|e| UpdaterError::Io(format!("Could not write extracted binary: {e}")))?;
            return Ok(());
        }
    }
    Err(UpdaterError::InvalidArchive(
        "Release archive did not contain a `homeberry-hub` binary.".into(),
    ))
}

pub fn atomic_replace_binary(current_exe: &Path, new_binary: &Path) -> Result<(), UpdaterError> {
    let meta = fs::metadata(new_binary)
        .map_err(|e| UpdaterError::Io(format!("Extracted binary missing: {e}")))?;
    if meta.len() < 1024 {
        return Err(UpdaterError::InvalidArchive(
            "Extracted binary is unexpectedly small; aborting update.".into(),
        ));
    }
    let dir = current_exe
        .parent()
        .ok_or_else(|| UpdaterError::Io("Cannot determine installation directory.".into()))?;
    let file_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("homeberry-hub");

    let staged = dir.join(format!(".{file_name}.new"));
    let backup = dir.join(format!(".{file_name}.prev"));

    fs::copy(new_binary, &staged).map_err(|e| {
        UpdaterError::Io(format!(
            "Could not stage new binary into {}: {e}",
            dir.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755)).map_err(|e| {
            UpdaterError::Io(format!("Could not mark staged binary executable: {e}"))
        })?;
    }

    // Keep a rollback copy of the previously running binary.
    let _ = fs::copy(current_exe, &backup);

    if let Err(err) = fs::rename(&staged, current_exe) {
        let _ = fs::remove_file(&staged);
        return Err(UpdaterError::Io(format!(
            "Atomic binary replacement failed: {err}"
        )));
    }
    Ok(())
}

pub(super) fn install_verified_archive(
    current_exe: &Path,
    archive_bytes: &[u8],
) -> Result<PathBuf, UpdaterError> {
    let temp_dir = env::temp_dir().join(format!("homeberry-hub-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir)
        .map_err(|e| UpdaterError::Io(format!("Could not create temp update directory: {e}")))?;

    let extracted = temp_dir.join("homeberry-hub");
    let result = extract_hub_binary_from_tar_gz(archive_bytes, &extracted)
        .and_then(|()| atomic_replace_binary(current_exe, &extracted));

    let _ = fs::remove_dir_all(&temp_dir);
    result?;
    Ok(current_exe.to_path_buf())
}
