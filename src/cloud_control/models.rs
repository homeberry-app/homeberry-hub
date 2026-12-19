use serde::{Deserialize, Serialize};

pub const MAX_HUBS_PER_ACCOUNT: usize = 3;
pub const MAX_MEMBERS_PER_HUB: usize = 32;
pub const MAX_PENDING_INVITES_PER_HUB: usize = 32;
pub const DEFAULT_HUB_QUOTA_BYTES: i64 = 2 * 1024 * 1024 * 1024; // 2 GiB shared quota
pub const GRACE_PERIOD_SECONDS: i64 = 30 * 24 * 60 * 60; // 30 days read-only grace
pub const DEFAULT_WEBHOOK_LEEWAY_SECONDS: i64 = 5 * 60; // 5 min transient webhook delay buffer
pub(super) const SESSION_TTL_SECONDS: i64 = 14 * 24 * 60 * 60; // 14 days
pub(super) const OAUTH_STATE_TTL_SECONDS: i64 = 10 * 60; // 10 minutes
pub(super) const MEMBER_INVITE_TTL_SECONDS: i64 = 7 * 24 * 60 * 60; // 7 days
pub(super) const CONTROL_SCHEMA_VERSION: i64 = 2;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubRole {
    Owner,
    CoAdmin,
    Member,
}

impl HubRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::CoAdmin => "co_admin",
            Self::Member => "member",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "owner" => Some(Self::Owner),
            "co_admin" => Some(Self::CoAdmin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }

    pub fn can_manage_dashboard(&self) -> bool {
        matches!(self, Self::Owner | Self::CoAdmin)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementStatus {
    Active,
    BillingGrace,
    GraceReadonly,
    Revoked,
    Expired,
    None,
}

impl EntitlementStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::BillingGrace => "billing_grace",
            Self::GraceReadonly => "grace_readonly",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::None => "none",
        }
    }

    pub fn allows_full_access(&self) -> bool {
        matches!(self, Self::Active | Self::BillingGrace)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountEntitlement {
    pub status: EntitlementStatus,
    pub source: String,
    pub expires_at: Option<i64>,
    pub grace_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billing_grace_until: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
    #[serde(default)]
    pub in_billing_grace: bool,
    #[serde(default)]
    pub in_billing_retry: bool,
    #[serde(default)]
    pub auto_renew_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership_type: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantWriteAccess {
    Allowed {
        expires_at: Option<i64>,
        billing_grace_until: Option<i64>,
        in_billing_grace: bool,
        in_billing_retry: bool,
    },
    GraceReadonly {
        grace_until: i64,
        in_billing_retry: bool,
    },
    Revoked {
        revoked_at: Option<i64>,
    },
    Expired,
}

impl TenantWriteAccess {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed { .. })
    }

    pub fn access_state_str(&self) -> &'static str {
        match self {
            Self::Allowed {
                in_billing_grace: true,
                ..
            } => "billing_grace",
            Self::Allowed { .. } => "active",
            Self::GraceReadonly {
                in_billing_retry: true,
                ..
            } => "billing_retry",
            Self::GraceReadonly { .. } => "grace_readonly",
            Self::Revoked { .. } => "revoked",
            Self::Expired => "expired",
        }
    }

    pub fn grace_until(&self) -> Option<i64> {
        match self {
            Self::GraceReadonly { grace_until, .. } => Some(*grace_until),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantPolicySnapshot {
    pub access: TenantWriteAccess,
    pub quota_bytes: i64,
}

#[derive(Clone, Debug)]
pub struct SubscriptionEvent {
    pub tx_hash: String,
    pub notification_uuid: Option<String>,
    pub notification_type: String,
    pub subtype: Option<String>,
    pub source: String,
    pub product_id: Option<String>,
    pub environment: Option<String>,
    pub ownership_type: Option<String>,
    pub expires_at: Option<i64>,
    pub billing_grace_until: Option<i64>,
    pub revoked_at: Option<i64>,
    pub revocation_reason: Option<i32>,
    pub auto_renew_enabled: Option<bool>,
    pub in_billing_retry: Option<bool>,
    pub tx_signed_ms: i64,
    pub renewal_signed_ms: i64,
    pub event_signed_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionApplyStatus {
    Applied,
    DuplicateNotification,
    IgnoredOutOfOrder,
}

#[derive(Clone, Debug)]
pub struct SubscriptionApplyOutcome {
    pub status: SubscriptionApplyStatus,
    pub entitlement: AccountEntitlement,
    pub affected_tenants: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudAccount {
    pub id: String,
    pub display_name: String,
    pub email_hint: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudHubRecord {
    pub tenant_id: String,
    pub name: String,
    pub role: HubRole,
    pub owner_account_id: Option<String>,
    pub quota_bytes: i64,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudHubMember {
    pub account_id: String,
    pub display_name: String,
    pub email_hint: Option<String>,
    pub role: HubRole,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CloudSessionInfo {
    pub account_id: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeletedAccountRecord {
    pub deleted_account: bool,
    pub deleted_tenant_ids: Vec<String>,
    pub removed_memberships: u64,
    pub revoked_member_devices: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct OAuthStateRecord {
    pub provider: String,
    pub nonce: String,
    pub pkce_verifier: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MemberInviteInfo {
    pub code: String,
    pub tenant_id: String,
    pub role: HubRole,
    pub label: String,
    pub expires_at: i64,
}
