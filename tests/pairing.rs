use homeberry_hub::{PairRequest, Store, now_seconds, random_secret};

#[test]
fn pairing_is_single_device_retryable_and_revocation_sticks() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(root.path()).unwrap();
    assert!(!store.network_enabled().unwrap());
    let (invitation, expires) = store.create_pairing().unwrap();
    assert!(expires > now_seconds() && expires <= now_seconds() + 300);
    let token = random_secret().unwrap();
    let request = || PairRequest {
        invitation: invitation.clone(),
        token: token.clone(),
        name: "Family phone".into(),
    };
    let id = store.pair(request()).unwrap();
    assert_eq!(store.pair(request()).unwrap(), id);
    assert!(
        store
            .pair(PairRequest {
                invitation,
                token: random_secret().unwrap(),
                name: "Other phone".into()
            })
            .is_err()
    );
    assert_eq!(store.authorize(&token).unwrap(), Some(id.clone()));
    assert!(store.revoke(&id).unwrap());
    assert!(store.authorize(&token).unwrap().is_none());
    drop(store);
    let mut store = Store::open(root.path()).unwrap();
    assert!(store.authorize(&token).unwrap().is_none());
    assert_eq!(store.devices().unwrap().as_array().unwrap().len(), 1);
}

#[test]
fn expired_replaced_and_disabled_invitations_cannot_grant_access() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(root.path()).unwrap();
    let (old, _) = store.create_pairing().unwrap();
    let (new, _) = store.create_pairing().unwrap();
    let request = |invitation| PairRequest {
        invitation,
        token: random_secret().unwrap(),
        name: "Phone".into(),
    };
    assert!(store.pair(request(old)).is_err());
    {
        use diesel::connection::SimpleConnection;
        use diesel::{Connection, SqliteConnection};
        let mut db =
            SqliteConnection::establish(root.path().join("hub.sqlite3").to_str().unwrap()).unwrap();
        db.batch_execute("UPDATE pairings SET expires=0").unwrap();
    }
    assert!(store.pair(request(new)).is_err());
    let (disabled, _) = store.create_pairing().unwrap();
    store.set_network_enabled(false).unwrap();
    assert!(store.pair(request(disabled)).is_err());
    assert!(store.devices().unwrap().as_array().unwrap().is_empty());
}

#[test]
fn device_themes_are_isolated_and_validated() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(root.path()).unwrap();
    let mut ids = Vec::new();
    for name in ["First", "Second"] {
        let (invitation, _) = store.create_pairing().unwrap();
        ids.push(
            store
                .pair(PairRequest {
                    invitation,
                    token: random_secret().unwrap(),
                    name: name.into(),
                })
                .unwrap(),
        );
    }
    assert_eq!(store.theme_device().unwrap(), Some(ids[0].clone()));
    let colors = serde_json::json!({"canvas":"#112233","paper":"#112233","ink":"#ffffff","muted":"#eeeeee","rule":"#444444","accent":"#aabbcc","on-accent":"#000000"});
    let first = serde_json::json!({"mode":"dark","light":colors,"dark":colors});
    let second = serde_json::json!({"mode":"light","light":colors,"dark":colors});
    store.device_appearance(&ids[0], first.clone()).unwrap();
    store.device_appearance(&ids[1], second.clone()).unwrap();
    assert_eq!(store.selected_appearance().unwrap(), first);
    store.set_theme_device(&ids[1]).unwrap();
    assert_eq!(store.selected_appearance().unwrap(), second);
    assert!(
        store
            .device_appearance(
                &ids[1],
                serde_json::json!({"mode":"dark","light":{"canvas":"url(https://evil)"}})
            )
            .is_err()
    );
    assert_eq!(store.selected_appearance().unwrap(), second);
    store.revoke(&ids[1]).unwrap();
    assert!(store.selected_appearance().unwrap().is_null());
    assert!(store.set_theme_device(&ids[1]).is_err());
    store.set_theme_device("default").unwrap();
    let (invitation, _) = store.create_pairing().unwrap();
    store
        .pair(PairRequest {
            invitation,
            token: random_secret().unwrap(),
            name: "Third".into(),
        })
        .unwrap();
    assert!(store.theme_device().unwrap().is_none());
}

#[test]
fn displayed_pairing_status_tracks_only_its_own_code() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(root.path()).unwrap();
    let (old, _) = store.create_pairing().unwrap();
    let old_id = homeberry_hub::digest(old.as_bytes());
    assert_eq!(store.pairing_status(&old_id).unwrap(), "waiting");
    let (new, _) = store.create_pairing().unwrap();
    let new_id = homeberry_hub::digest(new.as_bytes());
    assert_eq!(store.pairing_status(&old_id).unwrap(), "expired");
    store
        .pair(PairRequest {
            invitation: new,
            token: random_secret().unwrap(),
            name: "Phone".into(),
        })
        .unwrap();
    assert_eq!(store.pairing_status(&new_id).unwrap(), "paired");
    let (unused, _) = store.create_pairing().unwrap();
    let unused_id = homeberry_hub::digest(unused.as_bytes());
    assert_eq!(store.pairing_status(&unused_id).unwrap(), "waiting");
    store.set_network_enabled(false).unwrap();
    assert_eq!(store.pairing_status(&unused_id).unwrap(), "expired");
    drop(store);
    let mut store = Store::open(root.path()).unwrap();
    assert_eq!(store.pairing_status(&new_id).unwrap(), "paired");
}

#[test]
fn first_claim_is_exclusive_restart_safe_and_never_reopens_after_revocation() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(root.path()).unwrap();
    let ticket = random_secret().unwrap();
    let first = store.create_initial_pairing(&ticket).unwrap().unwrap();
    assert!(
        store
            .create_initial_pairing(&random_secret().unwrap())
            .unwrap()
            .is_none()
    );
    drop(store);
    let mut store = Store::open(root.path()).unwrap();
    assert_eq!(
        store.create_initial_pairing(&ticket).unwrap().unwrap(),
        first
    );
    let vault = store
        .pair(PairRequest {
            invitation: first.0,
            token: random_secret().unwrap(),
            name: "First phone".into(),
        })
        .unwrap();
    assert!(store.create_initial_pairing(&ticket).unwrap().is_none());
    store.revoke(&vault).unwrap();
    assert!(
        store
            .create_initial_pairing(&random_secret().unwrap())
            .unwrap()
            .is_none()
    );
}

#[test]
fn multiple_phone_approvals_remain_independent() {
    let root = tempfile::tempdir().unwrap();
    let mut store = Store::open(root.path()).unwrap();
    let (a, _) = store.create_discovery_pairing().unwrap();
    let (b, _) = store.create_discovery_pairing().unwrap();
    for invitation in [a, b] {
        store
            .pair(PairRequest {
                invitation,
                token: random_secret().unwrap(),
                name: "Phone".into(),
            })
            .unwrap();
    }
    assert_eq!(store.devices().unwrap().as_array().unwrap().len(), 2);
}
