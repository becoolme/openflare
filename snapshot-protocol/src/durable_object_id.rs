//! Durable Object id derivation compatible with workerd's
//! `ActorIdFactoryImpl`.
//!
//! workerd keys one actor namespace by the raw bytes of its `uniqueKey`
//! string. `idFromName` is the first 16 bytes of
//! `HMAC-SHA256(SHA256(uniqueKey), name)`, followed by a 16-byte MAC over
//! those bytes with the same key. `idFromString` accepts only the canonical
//! lowercase hex form whose MAC half verifies for the same namespace.

use sha2::{Digest, Sha256};

/// Length of one hex-encoded actor id.
pub const DURABLE_OBJECT_ID_HEX_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DurableObjectIdError {
    #[error("durable object id must be 64 lowercase hex characters")]
    InvalidShape,
    #[error("durable object id is not valid for this namespace")]
    WrongNamespace,
}

fn namespace_key(unique_key: &str) -> ring::hmac::Key {
    // SHA256(uniqueKey) is the HMAC key; the uniqueKey text itself is
    // hashed as bytes, not hex-decoded.
    let digest = Sha256::digest(unique_key.as_bytes());
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, digest.as_ref())
}

fn hmac256(key: &ring::hmac::Key, data: &[u8]) -> [u8; 32] {
    ring::hmac::sign(key, data)
        .as_ref()
        .try_into()
        .expect("sha256 len")
}

fn compute_mac(key: &ring::hmac::Key, first: &[u8; 16]) -> [u8; 16] {
    hmac256(key, first)[..16].try_into().expect("slice len")
}

/// Derive the actor id workerd's `idFromName(name)` returns inside the
/// namespace identified by `unique_key`.
pub fn durable_object_id_from_name(unique_key: &str, name: &str) -> String {
    let key = namespace_key(unique_key);
    let first: [u8; 16] = hmac256(&key, name.as_bytes())[..16]
        .try_into()
        .expect("slice len");
    let mac = compute_mac(&key, &first);
    let mut id = [0u8; 32];
    id[..16].copy_from_slice(&first);
    id[16..].copy_from_slice(&mac);
    hex::encode(id)
}

/// Validate `id` exactly the way the runtime validates an actor id before
/// using it as a storage stem: canonical lowercase hex plus the namespace
/// MAC. Uppercase hex is rejected because workerd's on-disk stem is the
/// canonical lowercase rendering.
pub fn validate_durable_object_id(unique_key: &str, id: &str) -> Result<(), DurableObjectIdError> {
    if id.len() != DURABLE_OBJECT_ID_HEX_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DurableObjectIdError::InvalidShape);
    }
    let bytes = hex::decode(id).map_err(|_| DurableObjectIdError::InvalidShape)?;
    let first: [u8; 16] = bytes[..16]
        .try_into()
        .map_err(|_| DurableObjectIdError::InvalidShape)?;
    let key = namespace_key(unique_key);
    if compute_mac(&key, &first) != bytes[16..] {
        return Err(DurableObjectIdError::WrongNamespace);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const UKEY: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    // Golden ids returned by a real workerd 1.20261006.1 process for
    // `env.COUNTER.idFromName(<name>).toString()` in a namespace whose
    // uniqueKey is UKEY.
    #[test]
    fn id_from_name_matches_real_workerd_goldens() {
        assert_eq!(
            durable_object_id_from_name(UKEY, "one"),
            "d11a5693ae1f4b3a3d4c35c97457ddbadd15218f5372db4bc0aec8e1cda8d1e3"
        );
        assert_eq!(
            durable_object_id_from_name(UKEY, "lobby"),
            "856c8e4b4501cf2bb220881ffcca90a13f403694eae4b0b3295d7caaed0f16f6"
        );
        assert_eq!(
            durable_object_id_from_name(UKEY, "room alpha"),
            "6675fadae9137bb03d2232494c3989219b4046713f1120dd1cd4ca282ed5187d"
        );
    }

    #[test]
    fn validation_accepts_only_the_namespaces_canonical_id() {
        let id = durable_object_id_from_name(UKEY, "one");
        assert_eq!(validate_durable_object_id(UKEY, &id), Ok(()));
        assert_eq!(
            validate_durable_object_id("f".repeat(64).as_str(), &id),
            Err(DurableObjectIdError::WrongNamespace)
        );
        assert_eq!(
            validate_durable_object_id(UKEY, &id.to_uppercase()),
            Err(DurableObjectIdError::InvalidShape)
        );
        assert_eq!(
            validate_durable_object_id(UKEY, &id[..63]),
            Err(DurableObjectIdError::InvalidShape)
        );
        let mut tampered = id.clone();
        tampered.replace_range(62..64, "00");
        assert_eq!(
            validate_durable_object_id(UKEY, &tampered),
            Err(DurableObjectIdError::WrongNamespace)
        );
    }
}
