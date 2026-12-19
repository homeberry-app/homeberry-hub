use diesel::{
    OptionalExtension, RunQueryDsl,
    sql_types::{BigInt, Text},
};
use homeberry_hub::{Result, digest, now_seconds, random_secret, with_busy_retry};

use super::ControlStore;
use super::entitlements::tenant_policy_tx;
use super::hubs::{count_hub_members_tx, role_for_hub_tx, sanitize_hub_name};
use super::models::{
    CloudHubMember, DEFAULT_WEBHOOK_LEEWAY_SECONDS, HubRole, MAX_MEMBERS_PER_HUB,
    MAX_PENDING_INVITES_PER_HUB, MEMBER_INVITE_TTL_SECONDS, MemberInviteInfo, TenantWriteAccess,
};
use super::rows::{InviteRow, MemberRow, ScalarCount, ScalarText};

impl ControlStore {
    pub fn list_members(&mut self, tenant_id: &str) -> Result<Vec<CloudHubMember>> {
        let rows: Vec<MemberRow> = diesel::sql_query(
            "SELECT m.account_id, a.display_name, a.email_hint, m.role, m.created_at
             FROM hub_memberships m
             JOIN accounts a ON a.id = m.account_id
             WHERE m.tenant_id = ?
             ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'co_admin' THEN 1 ELSE 2 END, m.created_at ASC",
        )
        .bind::<Text, _>(tenant_id)
        .load(&mut self.conn)?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                Some(CloudHubMember {
                    account_id: r.account_id,
                    display_name: r.display_name,
                    email_hint: r.email_hint,
                    role: HubRole::parse(&r.role)?,
                    created_at: r.created_at,
                })
            })
            .collect())
    }

    pub fn create_member_invite(
        &mut self,
        tenant_id: &str,
        role: HubRole,
        label: &str,
        created_by: &str,
    ) -> Result<MemberInviteInfo> {
        if matches!(role, HubRole::Owner) {
            return Err("cannot invite another owner".into());
        }
        let now = now_seconds();
        let code = random_secret()?;
        let code_hash = digest(code.as_bytes());
        let expires_at = now + MEMBER_INVITE_TTL_SECONDS;
        let clean_label = sanitize_hub_name(label);
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let pending_count: ScalarCount = diesel::sql_query(
                        "SELECT COUNT(*) AS value FROM member_invites
                         WHERE tenant_id = ? AND used_at IS NULL AND expires_at > ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<BigInt, _>(now)
                    .get_result(tx)?;
                    if pending_count.value.max(0) as usize >= MAX_PENDING_INVITES_PER_HUB {
                        return Err(format!(
                            "Invite limit reached: at most {MAX_PENDING_INVITES_PER_HUB} pending invites per Cloud Hub."
                        )
                        .into());
                    }
                    if count_hub_members_tx(tx, tenant_id)? >= MAX_MEMBERS_PER_HUB {
                        return Err(format!(
                            "Member limit reached: at most {MAX_MEMBERS_PER_HUB} members per Cloud Hub."
                        )
                        .into());
                    }
                    diesel::sql_query(
                        "INSERT INTO member_invites (code_hash, tenant_id, role, label, created_by, expires_at, used_at)
                         VALUES (?, ?, ?, ?, ?, ?, NULL)",
                    )
                    .bind::<Text, _>(&code_hash)
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(role.as_str())
                    .bind::<Text, _>(&clean_label)
                    .bind::<Text, _>(created_by)
                    .bind::<BigInt, _>(expires_at)
                    .execute(tx)?;
                    Ok(())
                })
        })?;
        Ok(MemberInviteInfo {
            code,
            tenant_id: tenant_id.to_owned(),
            role,
            label: clean_label,
            expires_at,
        })
    }

    #[allow(dead_code)]
    pub fn accept_member_invite(
        &mut self,
        code: &str,
        account_id: &str,
    ) -> Result<(String, HubRole)> {
        self.accept_member_invite_with_leeway(code, account_id, DEFAULT_WEBHOOK_LEEWAY_SECONDS)
    }

    pub fn accept_member_invite_with_leeway(
        &mut self,
        code: &str,
        account_id: &str,
        webhook_leeway_secs: i64,
    ) -> Result<(String, HubRole)> {
        let now = now_seconds();
        let code_hash = digest(code.trim().as_bytes());
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let row: Option<InviteRow> = diesel::sql_query(
                        "SELECT tenant_id, role, label, expires_at, used_at FROM member_invites WHERE code_hash = ?",
                    )
                    .bind::<Text, _>(&code_hash)
                    .get_result(tx)
                    .optional()?;
                    let Some(inv) = row else {
                        return Err("invalid invite code".into());
                    };
                    if inv.used_at.is_some() || now > inv.expires_at {
                        return Err("invite code expired or already used".into());
                    }
                    let policy = tenant_policy_tx(tx, &inv.tenant_id, now, webhook_leeway_secs)?;
                    match policy.map(|p| p.access) {
                        Some(TenantWriteAccess::Allowed { .. }) => {}
                        Some(TenantWriteAccess::Revoked { .. }) => {
                            return Err("subscription_revoked: This Hub's subscription has been revoked.".into());
                        }
                        Some(TenantWriteAccess::GraceReadonly { .. }) => {
                            return Err("subscription_grace_readonly: This Hub's subscription is in read-only grace.".into());
                        }
                        _ => {
                            return Err("subscription_expired: This Hub's subscription has expired.".into());
                        }
                    }
                    let role = HubRole::parse(&inv.role).ok_or("invalid invite role")?;
                    if role_for_hub_tx(tx, account_id, &inv.tenant_id)?.is_none()
                        && count_hub_members_tx(tx, &inv.tenant_id)? >= MAX_MEMBERS_PER_HUB
                    {
                        return Err(format!(
                            "Member limit reached: at most {MAX_MEMBERS_PER_HUB} members per Cloud Hub."
                        )
                        .into());
                    }
                    let updated = diesel::sql_query(
                        "UPDATE member_invites SET used_at = ? WHERE code_hash = ? AND used_at IS NULL",
                    )
                    .bind::<BigInt, _>(now)
                    .bind::<Text, _>(&code_hash)
                    .execute(tx)?;
                    if updated != 1 {
                        return Err("invite code expired or already used".into());
                    }
                    diesel::sql_query(
                        "INSERT INTO hub_memberships (tenant_id, account_id, role, created_at)
                         VALUES (?, ?, ?, ?)
                         ON CONFLICT(tenant_id, account_id) DO UPDATE SET
                            role = CASE WHEN hub_memberships.role = 'owner' THEN 'owner' ELSE excluded.role END",
                    )
                    .bind::<Text, _>(&inv.tenant_id)
                    .bind::<Text, _>(account_id)
                    .bind::<Text, _>(role.as_str())
                    .bind::<BigInt, _>(now)
                    .execute(tx)?;
                    if !inv.label.is_empty() && inv.label != "Homeberry Hub" {
                        let _ = diesel::sql_query(
                            "UPDATE accounts SET display_name = ? WHERE id = ? AND display_name = 'Homeberry Member'",
                        )
                        .bind::<Text, _>(&inv.label)
                        .bind::<Text, _>(account_id)
                        .execute(tx);
                    }
                    Ok((inv.tenant_id, role))
                })
        })
    }

    pub fn set_member_role(
        &mut self,
        tenant_id: &str,
        target_account_id: &str,
        role: HubRole,
    ) -> Result<bool> {
        if matches!(role, HubRole::Owner) {
            return Err("cannot promote member to owner".into());
        }
        with_busy_retry(|| {
            let rows = diesel::sql_query(
                "UPDATE hub_memberships SET role = ? WHERE tenant_id = ? AND account_id = ? AND role != 'owner'",
            )
            .bind::<Text, _>(role.as_str())
            .bind::<Text, _>(tenant_id)
            .bind::<Text, _>(target_account_id)
            .execute(&mut self.conn)?;
            Ok(rows > 0)
        })
    }

    #[allow(dead_code)]
    pub fn remove_member(&mut self, tenant_id: &str, target_account_id: &str) -> Result<bool> {
        self.remove_member_and_list_devices(tenant_id, target_account_id)
            .map(|(removed, _)| removed)
    }

    /// Removes a non-owner household member and returns any device `vault_id`s linked to that
    /// member on this Hub so the caller can immediately revoke their bearer tokens and close
    /// active WebSocket streams.
    pub fn remove_member_and_list_devices(
        &mut self,
        tenant_id: &str,
        target_account_id: &str,
    ) -> Result<(bool, Vec<String>)> {
        with_busy_retry(|| {
            self.conn
                .immediate_transaction::<_, Box<dyn std::error::Error + Send + Sync>, _>(|tx| {
                    let rows = diesel::sql_query(
                        "DELETE FROM hub_memberships WHERE tenant_id = ? AND account_id = ? AND role != 'owner'",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(target_account_id)
                    .execute(tx)?;
                    if rows == 0 {
                        return Ok((false, Vec::new()));
                    }
                    let linked: Vec<ScalarText> = diesel::sql_query(
                        "SELECT vault_id AS value FROM hub_device_links WHERE tenant_id = ? AND account_id = ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(target_account_id)
                    .load(tx)?;
                    diesel::sql_query(
                        "DELETE FROM hub_device_links WHERE tenant_id = ? AND account_id = ?",
                    )
                    .bind::<Text, _>(tenant_id)
                    .bind::<Text, _>(target_account_id)
                    .execute(tx)?;
                    Ok((true, linked.into_iter().map(|r| r.value).collect()))
                })
        })
    }
}
