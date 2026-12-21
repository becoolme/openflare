//! Authenticated control-plane identity claims for the container agent.
//!
//! The activity channel is small but security-critical: a forged claim can keep
//! a container alive past its inactivity timeout. The shim therefore signs the
//! exact bounded JSON body with a per-tenant service secret. The agent checks
//! the signature before interpreting the JSON, then binds the typed identity to
//! the expected tenant, workerd session, class storage key, actor id, and
//! canonical Docker object name. `expiresAtUnixMs` bounds replay lifetime; it
//! is never used as the activity timestamp itself.

use hmac::{Hmac, KeyInit, Mac};
use of_securefs::ServiceSecret;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::reaper::{valid_activity_base, valid_object_name};

/// Maximum future lifetime accepted for one signed activity claim. Replay of
/// even a captured valid claim therefore cannot extend container lifetime by
/// more than this window.
pub const MAX_CLAIM_FUTURE_MS: u64 = 30_000;

/// Per-tenant control-plane authentication. The secret is printable service
/// key material loaded through `of_securefs::load_service_secret`; `Debug` is
/// redacted by that type.
#[derive(Clone, Debug)]
pub struct ControlAuthConfig {
    /// Exact tenant this per-tenant agent serves.
    pub tenant_id: String,
    /// HMAC key shared only by of-host's shim and this tenant's agent.
    pub secret: ServiceSecret,
}

impl ControlAuthConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_identity_part(&self.tenant_id) {
            return Err("control auth tenant id contains forbidden characters".to_string());
        }
        if self.secret.len() < 32 {
            return Err("control auth secret must be at least 32 bytes".to_string());
        }
        Ok(())
    }
}

/// Typed activity claim after authentication and canonical identity checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActivityIdentity {
    pub tenant_id: String,
    pub worker_id: String,
    pub class_name: String,
    pub unique_key: String,
    pub actor_id: String,
    pub container: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ActivityClaimWire {
    schema_version: u32,
    tenant_id: String,
    worker_id: String,
    class_name: String,
    unique_key: String,
    actor_id: String,
    container: String,
    expires_at_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlAuthError {
    BadSignatureEncoding,
    BadSignature,
    InvalidJson,
    UnsupportedSchema,
    InvalidIdentity,
    WrongTenant,
    ContainerMismatch,
    Expired,
    ExpiryTooFar,
}

/// Serialize one typed identity into the canonical claim body signed by the
/// shim. Keeping construction and verification in one module prevents the two
/// sides from drifting into different spellings or identity semantics.
pub fn encode_activity_claim(identity: &ActivityIdentity, expires_at_unix_ms: u64) -> Vec<u8> {
    serde_json::to_vec(&ActivityClaimWire {
        schema_version: 1,
        tenant_id: identity.tenant_id.clone(),
        worker_id: identity.worker_id.clone(),
        class_name: identity.class_name.clone(),
        unique_key: identity.unique_key.clone(),
        actor_id: identity.actor_id.clone(),
        container: identity.container.clone(),
        expires_at_unix_ms,
    })
    .expect("activity identity serialization is infallible")
}

/// Hex HMAC-SHA256 over the exact claim body bytes. The header is lowercase
/// hex; verification accepts only one header instance and never canonicalizes
/// the body before comparison.
pub fn sign_activity_claim(secret: &ServiceSecret, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

/// Verify signature first, then decode and validate the typed claim. `body`
/// must already be bounded by the transport layer.
pub fn verify_activity_claim(
    body: &[u8],
    signature_hex: &[u8],
    auth: &ControlAuthConfig,
    session_id: &str,
    now_ms: u64,
) -> Result<ActivityIdentity, ControlAuthError> {
    let signature_hex =
        std::str::from_utf8(signature_hex).map_err(|_| ControlAuthError::BadSignatureEncoding)?;
    let signature =
        hex::decode(signature_hex).map_err(|_| ControlAuthError::BadSignatureEncoding)?;
    // HMAC accepts keys of any length; the secret loader has already enforced
    // entropy/length, so construction cannot fail in practice.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(auth.secret.as_bytes())
        .map_err(|_| ControlAuthError::BadSignatureEncoding)?;
    mac.update(body);
    mac.verify_slice(&signature)
        .map_err(|_| ControlAuthError::BadSignature)?;

    let wire: ActivityClaimWire =
        serde_json::from_slice(body).map_err(|_| ControlAuthError::InvalidJson)?;
    if wire.schema_version != 1 {
        return Err(ControlAuthError::UnsupportedSchema);
    }
    if wire.expires_at_unix_ms <= now_ms {
        return Err(ControlAuthError::Expired);
    }
    if wire.expires_at_unix_ms.saturating_sub(now_ms) > MAX_CLAIM_FUTURE_MS {
        return Err(ControlAuthError::ExpiryTooFar);
    }
    if wire.tenant_id != auth.tenant_id {
        return Err(ControlAuthError::WrongTenant);
    }
    if !valid_identity_part(&wire.worker_id)
        || !valid_class_name(&wire.class_name)
        || !valid_unique_key(&wire.unique_key)
        || !valid_actor_id(&wire.actor_id)
    {
        return Err(ControlAuthError::InvalidIdentity);
    }

    // Container-enabled DO uniqueKeys are server-minted lowercase hex storage
    // identities. Because both parts are canonical, exact concatenation is
    // unambiguous even though actor ids may themselves contain '-'.
    let expected_container = format!("workerd-{session_id}-{}-{}", wire.unique_key, wire.actor_id);
    if wire.container != expected_container || !valid_activity_base(&wire.container) {
        return Err(ControlAuthError::ContainerMismatch);
    }

    Ok(ActivityIdentity {
        tenant_id: wire.tenant_id,
        worker_id: wire.worker_id,
        class_name: wire.class_name,
        unique_key: wire.unique_key,
        actor_id: wire.actor_id,
        container: wire.container,
    })
}

fn valid_identity_part(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b':'))
}

fn valid_class_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    value.len() <= 128
        && (first.is_ascii_alphabetic() || matches!(first, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

fn valid_unique_key(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_actor_id(value: &str) -> bool {
    // `idFromName` actor ids are canonical object-name fragments rather than
    // fixed hex. The exact container concatenation above makes hyphens
    // unambiguous; `%`/`/` remain forbidden to prevent encoded aliases.
    !value.is_empty() && value.len() <= 128 && valid_object_name(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use of_securefs::{parse_service_secret, SecretPurpose};

    const TENANT: &str = "tenant:alpha";
    const SESSION: &str = "of-session";
    const WORKER: &str = "w-alpha";
    const CLASS: &str = "Counter";
    const UNIQUE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ACTOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn secret() -> ServiceSecret {
        parse_service_secret(
            b"0123456789abcdef0123456789abcdef",
            SecretPurpose::ServiceHmac,
        )
        .unwrap()
    }

    fn auth() -> ControlAuthConfig {
        ControlAuthConfig {
            tenant_id: TENANT.into(),
            secret: secret(),
        }
    }

    fn body(unique: &str, actor: &str, expires: u64) -> Vec<u8> {
        let container = format!("workerd-{SESSION}-{unique}-{actor}");
        format!(
            "{{\"schemaVersion\":1,\"tenantId\":\"{TENANT}\",\"workerId\":\"{WORKER}\",\"className\":\"{CLASS}\",\"uniqueKey\":\"{unique}\",\"actorId\":\"{actor}\",\"container\":\"{container}\",\"expiresAtUnixMs\":{expires}}}"
        )
        .into_bytes()
    }

    fn sign(secret: &ServiceSecret, body: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    #[test]
    fn valid_claim_round_trips_typed_identity() {
        let auth = auth();
        let body = body(UNIQUE, ACTOR, 10_000);
        let sig = sign(&auth.secret, &body);
        let claim = verify_activity_claim(&body, sig.as_bytes(), &auth, SESSION, 1_000).unwrap();
        assert_eq!(claim.tenant_id, TENANT);
        assert_eq!(claim.worker_id, WORKER);
        assert_eq!(claim.unique_key, UNIQUE);
        assert_eq!(
            claim.container,
            format!("workerd-{SESSION}-{UNIQUE}-{ACTOR}")
        );
    }

    #[test]
    fn forged_or_mutated_claim_fails_closed() {
        let auth = auth();
        let body = body(UNIQUE, ACTOR, 10_000);
        let sig = sign(&auth.secret, &body);
        let mut mutated = body.clone();
        let len = mutated.len();
        mutated[len - 20] = b'9';
        assert_eq!(
            verify_activity_claim(&mutated, sig.as_bytes(), &auth, SESSION, 1_000),
            Err(ControlAuthError::BadSignature)
        );

        let other = parse_service_secret(
            b"abcdef0123456789abcdef0123456789",
            SecretPurpose::ServiceHmac,
        )
        .unwrap();
        let wrong_sig = sign(&other, &body);
        assert_eq!(
            verify_activity_claim(&body, wrong_sig.as_bytes(), &auth, SESSION, 1_000),
            Err(ControlAuthError::BadSignature)
        );
    }

    #[test]
    fn wrong_tenant_expired_far_future_and_mismatch_are_rejected() {
        let auth = auth();
        for (mutated_body, expected) in [
            (body(UNIQUE, ACTOR, 1_000), ControlAuthError::Expired),
            (
                body(UNIQUE, ACTOR, 1_000 + MAX_CLAIM_FUTURE_MS + 1),
                ControlAuthError::ExpiryTooFar,
            ),
        ] {
            let sig = sign(&auth.secret, &mutated_body);
            assert_eq!(
                verify_activity_claim(&mutated_body, sig.as_bytes(), &auth, SESSION, 1_000),
                Err(expected)
            );
        }

        let mut value: serde_json::Value =
            serde_json::from_slice(&body(UNIQUE, ACTOR, 10_000)).unwrap();
        value["tenantId"] = serde_json::json!("tenant:other");
        let wrong_tenant = serde_json::to_vec(&value).unwrap();
        let sig = sign(&auth.secret, &wrong_tenant);
        assert_eq!(
            verify_activity_claim(&wrong_tenant, sig.as_bytes(), &auth, SESSION, 1_000),
            Err(ControlAuthError::WrongTenant)
        );

        let mut value: serde_json::Value =
            serde_json::from_slice(&body(UNIQUE, ACTOR, 10_000)).unwrap();
        value["container"] = serde_json::json!("workerd-of-session-other");
        let mismatch = serde_json::to_vec(&value).unwrap();
        let sig = sign(&auth.secret, &mismatch);
        assert_eq!(
            verify_activity_claim(&mismatch, sig.as_bytes(), &auth, SESSION, 1_000),
            Err(ControlAuthError::ContainerMismatch)
        );
    }
}
