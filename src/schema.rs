diesel::table! {
    vaults (id) {
        id -> Text,
        token_hash -> Text,
        revoked -> Integer,
    }
}

diesel::table! {
    snapshots (vault, id) {
        vault -> Text,
        id -> Text,
        body -> Binary,
        stored_at -> Text,
    }
}

diesel::table! {
    hub_config (singleton) {
        singleton -> Integer,
        name -> Text,
        accepting_backups -> Integer,
        paused -> Integer,
    }
}

diesel::table! {
    hub_network (singleton) {
        singleton -> Integer,
        enabled -> Integer,
        theme_vault -> Nullable<Text>,
    }
}

diesel::table! {
    hub_claim (singleton) {
        singleton -> Integer,
        ticket_hash -> Text,
        expires -> BigInt,
    }
}

diesel::table! {
    pairings (hash) {
        hash -> Text,
        expires -> BigInt,
        vault -> Nullable<Text>,
    }
}

diesel::table! {
    devices (vault) {
        vault -> Text,
        name -> Text,
        appearance -> Nullable<Text>,
    }
}

diesel::table! {
    relay_mailboxes (id) {
        id -> Text,
        creator -> Text,
        writer -> Text,
        sequence -> BigInt,
        digest -> Text,
        body -> Nullable<Binary>,
        revoked -> Integer,
    }
}

diesel::table! {
    admin_auth (singleton) {
        singleton -> Integer,
        salt -> Binary,
        hash -> Binary,
    }
}

diesel::joinable!(snapshots -> vaults (vault));
diesel::joinable!(devices -> vaults (vault));

diesel::allow_tables_to_appear_in_same_query!(
    vaults,
    snapshots,
    hub_config,
    hub_network,
    hub_claim,
    pairings,
    devices,
    relay_mailboxes,
    admin_auth,
);
