use crate::cloud_control::SubscriptionEvent;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD as BASE64URL},
};
use homeberry_hub::{Result, digest};
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use serde::{Deserialize, de::DeserializeOwned};
use std::time::Duration;
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage, anchor_from_trusted_cert};

use super::config::{MAX_JWS_BYTES, MAX_X5C_CERT_BYTES};

#[derive(Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    x5c: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreKit2Transaction {
    pub original_transaction_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub transaction_id: Option<String>,
    pub bundle_id: String,
    pub product_id: String,
    #[serde(default)]
    pub purchase_date: Option<i64>,
    #[serde(default)]
    pub expires_date: Option<i64>,
    #[serde(default)]
    pub signed_date: Option<i64>,
    #[serde(default)]
    pub revocation_date: Option<i64>,
    #[serde(default)]
    pub revocation_reason: Option<i32>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub in_app_ownership_type: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreKit2RenewalInfo {
    pub original_transaction_id: String,
    #[serde(default)]
    pub auto_renew_status: Option<i32>,
    #[serde(default)]
    #[allow(dead_code)]
    pub expiration_intent: Option<i32>,
    #[serde(default)]
    pub grace_period_expires_date: Option<i64>,
    #[serde(default)]
    pub is_in_billing_retry_period: Option<bool>,
    #[serde(default)]
    pub signed_date: Option<i64>,
    #[serde(default)]
    pub product_id: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleNotificationV2Payload {
    pub notification_type: String,
    #[serde(default)]
    pub subtype: Option<String>,
    #[serde(rename = "notificationUUID")]
    pub notification_uuid: String,
    #[serde(default)]
    pub signed_date: Option<i64>,
    #[serde(default)]
    pub data: Option<AppleNotificationV2Data>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppleNotificationV2Data {
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub signed_transaction_info: Option<String>,
    #[serde(default)]
    pub signed_renewal_info: Option<String>,
}

pub enum VerifiedAppleNotification {
    Subscription(Box<SubscriptionEvent>),
    Test { notification_uuid: String },
    IgnoredNonCloudProduct { notification_uuid: String },
}

/// Converts a 64-byte raw IEEE P1363 ECDSA P-256 `(r || s)` signature (used by JWS ES256)
/// into ASN.1 DER format expected by X.509/WebPKI signature verification.
fn es256_raw_to_der(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() != 64 {
        return Err("ES256 signature must be 64 bytes".into());
    }
    fn encode_int(bytes: &[u8]) -> Vec<u8> {
        let mut trimmed = bytes;
        while trimmed.len() > 1 && trimmed[0] == 0 {
            trimmed = &trimmed[1..];
        }
        let mut out = Vec::with_capacity(trimmed.len() + 3);
        out.push(0x02);
        if trimmed[0] & 0x80 != 0 {
            out.push((trimmed.len() + 1) as u8);
            out.push(0x00);
        } else {
            out.push(trimmed.len() as u8);
        }
        out.extend_from_slice(trimmed);
        out
    }
    let r = encode_int(&raw[..32]);
    let s = encode_int(&raw[32..]);
    let mut seq = Vec::with_capacity(r.len() + s.len() + 2);
    seq.push(0x30);
    seq.push((r.len() + s.len()) as u8);
    seq.extend_from_slice(&r);
    seq.extend_from_slice(&s);
    Ok(seq)
}

/// Cryptographically verifies any Apple StoreKit 2 / App Store Server Notification V2 JWS
/// against a pinned Root CA (`APPLE_ROOT_CA_G3_DER` in production) using `x5c` chain
/// verification + ES256 leaf signature, then deserializes the verified JSON payload.
pub fn verify_apple_jws_with_root<T: DeserializeOwned>(
    jws: &str,
    root_ca_der: &[u8],
    now_unix_secs: u64,
) -> Result<T> {
    let trimmed = jws.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_JWS_BYTES {
        return Err("invalid StoreKit JWS length".into());
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return Err("invalid StoreKit JWS structure".into());
    }
    let header_bytes = BASE64URL
        .decode(parts[0])
        .map_err(|_| "invalid JWS header encoding")?;
    let payload_bytes = BASE64URL
        .decode(parts[1])
        .map_err(|_| "invalid JWS payload encoding")?;
    let sig_raw = BASE64URL
        .decode(parts[2])
        .map_err(|_| "invalid JWS signature encoding")?;

    let header: JwsHeader =
        serde_json::from_slice(&header_bytes).map_err(|_| "invalid JWS header JSON")?;
    if header.alg != "ES256" || header.x5c.is_empty() || header.x5c.len() > 6 {
        return Err("StoreKit JWS must use ES256 with x5c certificate chain".into());
    }

    let mut chain_der: Vec<CertificateDer<'static>> = Vec::with_capacity(header.x5c.len());
    for cert_b64 in &header.x5c {
        let der = BASE64
            .decode(cert_b64.trim())
            .map_err(|_| "invalid x5c certificate encoding")?;
        if der.is_empty() || der.len() > MAX_X5C_CERT_BYTES {
            return Err("invalid x5c certificate size".into());
        }
        chain_der.push(CertificateDer::from(der));
    }

    let root_der = CertificateDer::from(root_ca_der);
    let anchor: TrustAnchor<'_> =
        anchor_from_trusted_cert(&root_der).map_err(|_| "invalid root CA trust anchor")?;
    let anchors = [anchor];

    let leaf = EndEntityCert::try_from(&chain_der[0])
        .map_err(|_| "invalid leaf certificate in StoreKit x5c chain")?;
    let intermediates = &chain_der[1..];
    let now = UnixTime::since_unix_epoch(Duration::from_secs(now_unix_secs));

    leaf.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        &anchors,
        intermediates,
        now,
        KeyUsage::client_auth(),
        None,
        None,
    )
    .or_else(|_| {
        leaf.verify_for_usage(
            ALL_VERIFICATION_ALGS,
            &anchors,
            intermediates,
            now,
            KeyUsage::required_if_present(&[
                0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x06, 0x0b, 0x01,
            ]),
            None,
            None,
        )
    })
    .map_err(|_| "StoreKit x5c certificate chain failed Apple Root CA verification")?;

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_der = es256_raw_to_der(&sig_raw)?;
    leaf.verify_signature(
        webpki::ring::ECDSA_P256_SHA256,
        signing_input.as_bytes(),
        &sig_der,
    )
    .map_err(|_| "StoreKit JWS signature verification failed")?;

    serde_json::from_slice(&payload_bytes).map_err(|_| "invalid StoreKit payload JSON".into())
}

fn environment_allowed(env: Option<&str>, allowed_environments: &[String]) -> bool {
    let Some(env) = env.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if allowed_environments.is_empty() {
        return !env.eq_ignore_ascii_case("Xcode");
    }
    allowed_environments
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(env))
}

/// Cryptographically verifies a StoreKit 2 transaction JWS and validates bundle, product, and
/// environment without rejecting expired or revoked transactions (used by ASSN v2 & refreshes).
pub fn verify_storekit2_jws_signed(
    jws: &str,
    root_ca_der: &[u8],
    allowed_bundle_ids: &[String],
    allowed_product_ids: &[String],
    allowed_environments: &[String],
    now_unix_secs: u64,
) -> Result<StoreKit2Transaction> {
    let tx: StoreKit2Transaction = verify_apple_jws_with_root(jws, root_ca_der, now_unix_secs)?;
    if tx.original_transaction_id.trim().is_empty() {
        return Err("missing originalTransactionId in StoreKit transaction".into());
    }
    if !allowed_bundle_ids.is_empty() && !allowed_bundle_ids.iter().any(|b| b == &tx.bundle_id) {
        return Err("StoreKit transaction bundleId is not authorized".into());
    }
    if !allowed_product_ids.is_empty() && !allowed_product_ids.iter().any(|p| p == &tx.product_id) {
        return Err("StoreKit transaction productId is not eligible for Cloud Hub".into());
    }
    if !environment_allowed(tx.environment.as_deref(), allowed_environments) {
        return Err("StoreKit transaction environment is not allowed".into());
    }
    if tx.revocation_date.is_none() && tx.expires_date.is_none() {
        return Err("missing expiresDate in StoreKit transaction".into());
    }
    Ok(tx)
}

/// Cryptographically verifies an active StoreKit 2 JWS transaction against a pinned Root CA
/// (`APPLE_ROOT_CA_G3_DER` in production) using `x5c` chain verification + ES256 leaf signature.
#[allow(dead_code)]
pub fn verify_storekit2_jws_with_root(
    jws: &str,
    root_ca_der: &[u8],
    allowed_bundle_ids: &[String],
    allowed_product_ids: &[String],
    now_unix_secs: u64,
) -> Result<StoreKit2Transaction> {
    verify_storekit2_jws_active_with_env(
        jws,
        root_ca_der,
        allowed_bundle_ids,
        allowed_product_ids,
        &[],
        now_unix_secs,
    )
}

pub fn verify_storekit2_jws_active_with_env(
    jws: &str,
    root_ca_der: &[u8],
    allowed_bundle_ids: &[String],
    allowed_product_ids: &[String],
    allowed_environments: &[String],
    now_unix_secs: u64,
) -> Result<StoreKit2Transaction> {
    let tx = verify_storekit2_jws_signed(
        jws,
        root_ca_der,
        allowed_bundle_ids,
        allowed_product_ids,
        allowed_environments,
        now_unix_secs,
    )?;
    if tx.revocation_date.is_some() {
        return Err("StoreKit subscription has been revoked".into());
    }
    let Some(expires_ms) = tx.expires_date else {
        return Err("missing expiresDate in StoreKit transaction".into());
    };
    let now_ms = (now_unix_secs as i64) * 1000;
    if expires_ms <= now_ms {
        return Err("StoreKit subscription has expired".into());
    }
    Ok(tx)
}

pub(super) fn transaction_to_subscription_event(
    tx: &StoreKit2Transaction,
    now_unix_secs: u64,
) -> SubscriptionEvent {
    let tx_hash = digest(tx.original_transaction_id.as_bytes());
    let signed_ms = tx
        .signed_date
        .or(tx.purchase_date)
        .unwrap_or((now_unix_secs as i64) * 1000);
    let ntype = if tx.revocation_date.is_some() {
        "REVOKE"
    } else if tx
        .expires_date
        .is_some_and(|ms| ms <= (now_unix_secs as i64) * 1000)
    {
        "EXPIRED"
    } else {
        "STOREKIT2_JWS"
    };
    SubscriptionEvent {
        tx_hash,
        notification_uuid: None,
        notification_type: ntype.to_owned(),
        subtype: None,
        source: "apple_storekit2".to_owned(),
        product_id: Some(tx.product_id.clone()),
        environment: tx.environment.clone(),
        ownership_type: tx.in_app_ownership_type.clone(),
        expires_at: tx.expires_date.map(|ms| ms / 1000),
        billing_grace_until: None,
        revoked_at: tx.revocation_date.map(|ms| ms / 1000),
        revocation_reason: tx.revocation_reason,
        auto_renew_enabled: Some(tx.revocation_date.is_none()),
        in_billing_retry: Some(false),
        tx_signed_ms: signed_ms,
        renewal_signed_ms: 0,
        event_signed_ms: signed_ms,
    }
}

/// Cryptographically verifies an App Store Server Notification V2 (`signedPayload`) and its
/// nested `signedTransactionInfo` and `signedRenewalInfo` JWS payloads against `root_ca_der`.
pub fn verify_apple_notification_v2_with_root(
    signed_payload: &str,
    root_ca_der: &[u8],
    allowed_bundle_ids: &[String],
    allowed_product_ids: &[String],
    allowed_environments: &[String],
    now_unix_secs: u64,
) -> Result<VerifiedAppleNotification> {
    let notif: AppleNotificationV2Payload =
        verify_apple_jws_with_root(signed_payload, root_ca_der, now_unix_secs)?;
    if notif.notification_uuid.trim().is_empty() || notif.notification_type.trim().is_empty() {
        return Err("missing notificationUUID or notificationType".into());
    }
    if notif.notification_type == "TEST" {
        return Ok(VerifiedAppleNotification::Test {
            notification_uuid: notif.notification_uuid,
        });
    }
    let Some(data) = notif.data else {
        return Err("missing notification data payload".into());
    };
    if let Some(ref bid) = data.bundle_id
        && !allowed_bundle_ids.is_empty()
        && !allowed_bundle_ids.iter().any(|b| b == bid)
    {
        return Err("notification bundleId is not authorized".into());
    }
    if !environment_allowed(data.environment.as_deref(), allowed_environments) {
        return Err("notification environment is not allowed".into());
    }

    let tx: Option<StoreKit2Transaction> = if let Some(ref tx_jws) = data.signed_transaction_info {
        let parsed: StoreKit2Transaction =
            verify_apple_jws_with_root(tx_jws, root_ca_der, now_unix_secs)?;
        if parsed.original_transaction_id.trim().is_empty() {
            return Err("missing originalTransactionId in notification transaction".into());
        }
        if !allowed_bundle_ids.is_empty()
            && !allowed_bundle_ids.iter().any(|b| b == &parsed.bundle_id)
        {
            return Err("notification transaction bundleId is not authorized".into());
        }
        if !environment_allowed(parsed.environment.as_deref(), allowed_environments) {
            return Err("notification transaction environment is not allowed".into());
        }
        if !allowed_product_ids.is_empty()
            && !allowed_product_ids.iter().any(|p| p == &parsed.product_id)
        {
            return Ok(VerifiedAppleNotification::IgnoredNonCloudProduct {
                notification_uuid: notif.notification_uuid,
            });
        }
        Some(parsed)
    } else {
        None
    };

    let renewal: Option<StoreKit2RenewalInfo> = if let Some(ref ren_jws) = data.signed_renewal_info
    {
        let parsed: StoreKit2RenewalInfo =
            verify_apple_jws_with_root(ren_jws, root_ca_der, now_unix_secs)?;
        if parsed.original_transaction_id.trim().is_empty() {
            return Err("missing originalTransactionId in renewal info".into());
        }
        if !environment_allowed(parsed.environment.as_deref(), allowed_environments) {
            return Err("notification renewal environment is not allowed".into());
        }
        if let Some(ref prod) = parsed.product_id
            && !allowed_product_ids.is_empty()
            && !allowed_product_ids.iter().any(|p| p == prod)
        {
            return Ok(VerifiedAppleNotification::IgnoredNonCloudProduct {
                notification_uuid: notif.notification_uuid,
            });
        }
        Some(parsed)
    } else {
        None
    };

    let orig_tx_id = match (&tx, &renewal) {
        (Some(t), Some(r)) => {
            if t.original_transaction_id != r.original_transaction_id {
                return Err(
                    "notification transaction and renewal originalTransactionId mismatch".into(),
                );
            }
            t.original_transaction_id.clone()
        }
        (Some(t), None) => t.original_transaction_id.clone(),
        (None, Some(r)) => r.original_transaction_id.clone(),
        (None, None) => {
            return Err(
                "notification missing both signedTransactionInfo and signedRenewalInfo".into(),
            );
        }
    };

    let tx_signed_ms = tx
        .as_ref()
        .and_then(|t| t.signed_date.or(t.purchase_date))
        .unwrap_or(0);
    let renewal_signed_ms = renewal.as_ref().and_then(|r| r.signed_date).unwrap_or(0);
    let event_signed_ms = notif
        .signed_date
        .unwrap_or(0)
        .max(tx_signed_ms)
        .max(renewal_signed_ms);

    let event = SubscriptionEvent {
        tx_hash: digest(orig_tx_id.as_bytes()),
        notification_uuid: Some(notif.notification_uuid),
        notification_type: notif.notification_type,
        subtype: notif.subtype,
        source: "apple_storekit2".to_owned(),
        product_id: tx
            .as_ref()
            .map(|t| t.product_id.clone())
            .or_else(|| renewal.as_ref().and_then(|r| r.product_id.clone())),
        environment: tx
            .as_ref()
            .and_then(|t| t.environment.clone())
            .or_else(|| renewal.as_ref().and_then(|r| r.environment.clone()))
            .or(data.environment),
        ownership_type: tx.as_ref().and_then(|t| t.in_app_ownership_type.clone()),
        expires_at: tx.as_ref().and_then(|t| t.expires_date).map(|ms| ms / 1000),
        billing_grace_until: renewal
            .as_ref()
            .and_then(|r| r.grace_period_expires_date)
            .map(|ms| ms / 1000),
        revoked_at: tx
            .as_ref()
            .and_then(|t| t.revocation_date)
            .map(|ms| ms / 1000),
        revocation_reason: tx.as_ref().and_then(|t| t.revocation_reason),
        auto_renew_enabled: renewal
            .as_ref()
            .and_then(|r| r.auto_renew_status)
            .map(|s| s == 1),
        in_billing_retry: renewal.as_ref().and_then(|r| r.is_in_billing_retry_period),
        tx_signed_ms,
        renewal_signed_ms,
        event_signed_ms,
    };

    Ok(VerifiedAppleNotification::Subscription(Box::new(event)))
}
