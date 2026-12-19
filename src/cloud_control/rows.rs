use diesel::{
    QueryableByName,
    sql_types::{BigInt, Integer, Nullable, Text},
};

#[derive(QueryableByName)]
pub(super) struct PragmaUserVersion {
    #[diesel(sql_type = BigInt)]
    pub(super) user_version: i64,
}

#[derive(QueryableByName)]
pub(super) struct TableColumnInfo {
    #[diesel(sql_type = Text)]
    pub(super) name: String,
}

#[derive(QueryableByName)]
pub(super) struct AccountRow {
    #[diesel(sql_type = Text)]
    pub(super) id: String,
    #[diesel(sql_type = Text)]
    pub(super) display_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) email_hint: Option<String>,
    #[diesel(sql_type = BigInt)]
    pub(super) created_at: i64,
}

#[derive(QueryableByName)]
pub(super) struct EntitlementRow {
    #[diesel(sql_type = Text)]
    pub(super) status: String,
    #[diesel(sql_type = Text)]
    pub(super) source: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) original_transaction_id_hash: Option<String>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) expires_at: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) billing_grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) revoked_at: Option<i64>,
    #[diesel(sql_type = Integer)]
    pub(super) in_billing_retry: i32,
    #[diesel(sql_type = Integer)]
    pub(super) auto_renew_enabled: i32,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) ownership_type: Option<String>,
}

#[derive(QueryableByName, Clone)]
pub(super) struct SubscriptionRow {
    #[diesel(sql_type = Text)]
    pub(super) status: String,
    #[diesel(sql_type = Text)]
    pub(super) source: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) product_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) environment: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) ownership_type: Option<String>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) expires_at: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) billing_grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) grace_until: Option<i64>,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) revoked_at: Option<i64>,
    #[diesel(sql_type = Nullable<Integer>)]
    pub(super) revocation_reason: Option<i32>,
    #[diesel(sql_type = Integer)]
    pub(super) auto_renew_enabled: i32,
    #[diesel(sql_type = Integer)]
    pub(super) in_billing_retry: i32,
    #[diesel(sql_type = BigInt)]
    pub(super) last_tx_signed_ms: i64,
    #[diesel(sql_type = BigInt)]
    pub(super) last_renewal_signed_ms: i64,
    #[diesel(sql_type = BigInt)]
    pub(super) last_event_signed_ms: i64,
}

#[derive(QueryableByName)]
pub(super) struct HubAccessRow {
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) owner_account_id: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) storekit_tx_hash: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) entitlement_source: Option<String>,
    #[diesel(sql_type = BigInt)]
    pub(super) quota_bytes: i64,
}

#[derive(QueryableByName)]
pub(super) struct HubLinkRow {
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) owner_account_id: Option<String>,
    #[diesel(sql_type = Text)]
    pub(super) name: String,
    #[diesel(sql_type = BigInt)]
    pub(super) quota_bytes: i64,
    #[diesel(sql_type = BigInt)]
    pub(super) created_at: i64,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) storekit_tx_hash: Option<String>,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) owner_vault_id: Option<String>,
}

#[derive(QueryableByName)]
pub(super) struct HubRow {
    #[diesel(sql_type = Text)]
    pub(super) tenant_id: String,
    #[diesel(sql_type = Text)]
    pub(super) name: String,
    #[diesel(sql_type = Text)]
    pub(super) role: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) owner_account_id: Option<String>,
    #[diesel(sql_type = BigInt)]
    pub(super) quota_bytes: i64,
    #[diesel(sql_type = BigInt)]
    pub(super) created_at: i64,
}

#[derive(QueryableByName)]
pub(super) struct MemberRow {
    #[diesel(sql_type = Text)]
    pub(super) account_id: String,
    #[diesel(sql_type = Text)]
    pub(super) display_name: String,
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) email_hint: Option<String>,
    #[diesel(sql_type = Text)]
    pub(super) role: String,
    #[diesel(sql_type = BigInt)]
    pub(super) created_at: i64,
}

#[derive(QueryableByName)]
pub(super) struct SessionRow {
    #[diesel(sql_type = Text)]
    pub(super) account_id: String,
    #[diesel(sql_type = Text)]
    pub(super) csrf_token: String,
    #[diesel(sql_type = BigInt)]
    pub(super) expires_at: i64,
}

#[derive(QueryableByName)]
pub(super) struct DeviceLinkRow {
    #[diesel(sql_type = Text)]
    pub(super) tenant_id: String,
    #[diesel(sql_type = Text)]
    pub(super) vault_id: String,
}

#[derive(QueryableByName)]
pub(super) struct OAuthStateRow {
    #[diesel(sql_type = Text)]
    pub(super) provider: String,
    #[diesel(sql_type = Text)]
    pub(super) nonce: String,
    #[diesel(sql_type = Text)]
    pub(super) pkce_verifier: String,
    #[diesel(sql_type = BigInt)]
    pub(super) expires_at: i64,
}

#[derive(QueryableByName)]
pub(super) struct InviteRow {
    #[diesel(sql_type = Text)]
    pub(super) tenant_id: String,
    #[diesel(sql_type = Text)]
    pub(super) role: String,
    #[diesel(sql_type = Text)]
    pub(super) label: String,
    #[diesel(sql_type = BigInt)]
    pub(super) expires_at: i64,
    #[diesel(sql_type = Nullable<BigInt>)]
    pub(super) used_at: Option<i64>,
}

#[derive(QueryableByName)]
pub(super) struct ScalarCount {
    #[diesel(sql_type = BigInt)]
    pub(super) value: i64,
}

#[derive(QueryableByName)]
pub(super) struct ScalarText {
    #[diesel(sql_type = Text)]
    pub(super) value: String,
}

#[derive(QueryableByName)]
pub(super) struct ScalarOptText {
    #[diesel(sql_type = Nullable<Text>)]
    pub(super) value: Option<String>,
}
