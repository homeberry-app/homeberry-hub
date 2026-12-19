#![allow(clippy::unwrap_used, clippy::panic)]

use homeberry_hub::{Credentials, MAX_SNAPSHOTS, Store};

fn vault(store: &mut Store, directory: &std::path::Path, name: &str) -> (String, Credentials) {
    let file = directory.join(name);
    let id = store.create_vault(&file).unwrap();
    let credentials = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    (id, credentials)
}
fn envelope(seed: u8) -> Vec<u8> {
    let mut bytes = b"PRISM\x01\x02".to_vec();
    bytes.extend([seed; 40]);
    bytes
}

#[test]
fn receipt_survives_reopen_and_retry_without_duplicate_or_cross_vault_access() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let (a, key) = vault(&mut store, dir.path(), "a.json");
    let (b, _) = vault(&mut store, dir.path(), "b.json");
    assert_eq!(store.authorize(&key.token).unwrap(), Some(a.clone()));
    assert_eq!(store.authorize(&"0".repeat(64)).unwrap(), None);
    let receipt = store.put(&a, &envelope(1)).unwrap();
    drop(store);
    let mut store = Store::open(dir.path()).unwrap();
    assert_eq!(store.put(&a, &envelope(1)).unwrap(), receipt);
    assert_eq!(store.list(&a).unwrap().len(), 1);
    assert_eq!(store.get(&a, &receipt.id).unwrap(), Some(envelope(1)));
    assert_eq!(store.get(&b, &receipt.id).unwrap(), None);
    assert!(store.list(&b).unwrap().is_empty());
}

#[test]
fn revoked_credential_cannot_read_or_write_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let (id, key) = vault(&mut store, dir.path(), "key.json");
    let receipt = store.put(&id, &envelope(3)).unwrap();
    assert!(store.revoke(&id).unwrap());
    drop(store);
    let mut store = Store::open(dir.path()).unwrap();
    assert_eq!(store.authorize(&key.token).unwrap(), None);
    assert_eq!(store.get(&id, &receipt.id).unwrap(), None);
    assert!(store.list(&id).unwrap().is_empty());
    assert!(store.put(&id, &envelope(4)).is_err());
}

#[test]
fn rejects_plaintext_wrong_purpose_and_oversize_without_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let (id, _) = vault(&mut store, dir.path(), "key.json");
    assert!(store.put(&id, b"private journal contents").is_err());
    let mut page = envelope(1);
    page[6] = 1;
    assert!(store.put(&id, &page).is_err());
    let mut huge = envelope(1);
    huge.resize(homeberry_hub::MAX_ARCHIVE + 1, 0);
    assert!(store.put(&id, &huge).is_err());
    assert!(store.list(&id).unwrap().is_empty());
}

#[test]
fn full_vault_rotates_oldest_atomically_and_accepts_idempotent_retry() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let (id, _) = vault(&mut store, dir.path(), "key.json");
    for n in 0..MAX_SNAPSHOTS {
        store.put(&id, &envelope(n as u8)).unwrap();
    }
    let oldest = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(envelope(0)));
    let newest = store.put(&id, &envelope(254)).unwrap();
    assert!(store.get(&id, &oldest).unwrap().is_none());
    assert_eq!(store.put(&id, &envelope(254)).unwrap(), newest);
    assert!(store.put(&id, b"invalid").is_err());
    assert!(store.get(&id, &newest.id).unwrap().is_some());
    assert_eq!(store.list(&id).unwrap().len() as i64, MAX_SNAPSHOTS);
}

#[test]
fn credentials_are_private_and_never_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    vault(&mut store, dir.path(), "key.json");
    let file = dir.path().join("key.json");
    let before = std::fs::read(&file).unwrap();
    assert!(store.create_vault(&file).is_err());
    assert_eq!(std::fs::read(&file).unwrap(), before);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(dir.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}

#[test]
fn retention_failure_rolls_back_new_backup_and_keeps_every_old_recovery_point() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let (id, _) = vault(&mut store, dir.path(), "key.json");
    for n in 0..MAX_SNAPSHOTS {
        store.put(&id, &envelope(n as u8)).unwrap();
    }
    let before = store.list(&id).unwrap();
    {
        use diesel::connection::SimpleConnection;
        use diesel::{Connection, SqliteConnection};
        let mut db =
            SqliteConnection::establish(dir.path().join("hub.sqlite3").to_str().unwrap()).unwrap();
        db.batch_execute("CREATE TRIGGER fail_retention BEFORE DELETE ON snapshots BEGIN SELECT RAISE(ABORT, 'simulated disk failure'); END")
            .unwrap();
    }
    assert!(store.put(&id, &envelope(250)).is_err());
    drop(store);
    let mut store = Store::open(dir.path()).unwrap();
    assert_eq!(store.list(&id).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn database_symlinks_cannot_create_or_modify_files_outside_the_hub() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    for existing in [false, true] {
        let directory = root
            .path()
            .join(if existing { "existing" } else { "dangling" });
        std::fs::create_dir(&directory).unwrap();
        let target = root.path().join(if existing {
            "existing.sqlite"
        } else {
            "missing.sqlite"
        });
        if existing {
            std::fs::write(&target, b"unrelated data").unwrap();
        }
        symlink(&target, directory.join("hub.sqlite3")).unwrap();
        assert!(Store::open(&directory).is_err());
        if existing {
            assert_eq!(std::fs::read(&target).unwrap(), b"unrelated data");
        } else {
            assert!(
                !target.exists(),
                "Opening the Hub must not follow a dangling database link"
            );
        }
    }
}
