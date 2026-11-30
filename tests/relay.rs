use homeberry_hub::Store;
use sha2::{Digest, Sha256};
fn mailbox() -> (String, String) {
    let secret = "ab".repeat(32);
    let channel = format!("{:x}", Sha256::digest(secret.as_bytes()));
    (channel, secret)
}
fn packet(sequence: u64, value: u8) -> Vec<u8> {
    let mut bytes = b"PRSMRL01".to_vec();
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([value; 64]);
    bytes
}
#[test]
fn durable_latest_state_retry_ack_race_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let a = store.create_vault(&dir.path().join("a")).unwrap();
    let b = store.create_vault(&dir.path().join("b")).unwrap();
    let (channel, secret) = mailbox();
    let first = store
        .relay_put(&a, &channel, &secret, 1, &packet(1, 7))
        .unwrap();
    drop(store);
    let mut store = Store::open(dir.path()).unwrap();
    assert_eq!(store.relay_head(&b, &channel, &secret).unwrap(), first);
    assert_eq!(
        store.relay_body(&b, &channel, &secret).unwrap(),
        Some(packet(1, 7))
    );
    assert!(store.relay_head(&b, &channel, &"cd".repeat(32)).is_err());
    assert!(
        store
            .relay_put(&a, &channel, &secret, 1, &packet(1, 8))
            .is_err()
    );
    let newer = store
        .relay_put(&a, &channel, &secret, 2, &packet(2, 9))
        .unwrap();
    store
        .relay_ack(&b, &channel, &secret, 1, &first.id)
        .unwrap();
    assert_eq!(
        store.relay_body(&b, &channel, &secret).unwrap(),
        Some(packet(2, 9))
    );
    store
        .relay_ack(&b, &channel, &secret, 2, &newer.id)
        .unwrap();
    let retry = store
        .relay_put(&a, &channel, &secret, 2, &packet(2, 9))
        .unwrap();
    assert!(!retry.available);
    assert!(
        store
            .relay_put(&a, &channel, &secret, 1, &packet(1, 7))
            .is_err()
    );
    store.relay_revoke(&b, &channel, &secret).unwrap();
    drop(store);
    let mut store = Store::open(dir.path()).unwrap();
    assert!(store.relay_head(&a, &channel, &secret).unwrap().revoked);
    assert!(
        store
            .relay_put(&a, &channel, &secret, 3, &packet(3, 1))
            .is_err()
    );
    assert!(store.relay_body(&a, &channel, &secret).unwrap().is_none());
}
#[test]
fn rejects_plaintext_mismatched_counter_and_revoked_device() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let a = store.create_vault(&dir.path().join("a")).unwrap();
    let (channel, secret) = mailbox();
    assert!(store.relay_put(&a, &channel, &secret, 1, &[0; 64]).is_err());
    assert!(
        store
            .relay_put(&a, &channel, &secret, 2, &packet(1, 7))
            .is_err()
    );
    assert!(
        store
            .relay_put(&a, &channel, &secret, 0, &packet(0, 7))
            .is_err()
    );
    let mut huge = packet(1, 7);
    huge.resize(homeberry_hub::MAX_RELAY_BYTES + 1, 0);
    assert!(store.relay_put(&a, &channel, &secret, 1, &huge).is_err());
    store.revoke(&a).unwrap();
    assert!(store.relay_head(&a, &channel, &secret).is_err());
    assert!(
        store
            .relay_put(&a, &channel, &secret, 1, &packet(1, 7))
            .is_err()
    );
    assert!(store.relay_body(&a, &channel, &secret).is_err());
    assert!(store.relay_ack(&a, &channel, &secret, 1, "").is_err());
    assert!(store.relay_revoke(&a, &channel, &secret).is_err());
}
