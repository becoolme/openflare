//! Shared regression helpers for the trusted-key contract in the shipped
//! example deployment configs.

#![allow(dead_code)]

use chrono::{DateTime, Utc};
use snapshot_protocol::compute_desired::verify_compute_desired;
use snapshot_protocol::{RevisionGuard, SigningKey, TrustedKey};

/// Key id of the published TypeScript `compute.desired` fixture. This key
/// must never appear as a trusted key in an example an operator can deploy.
pub const FIXTURE_KEY_ID: &str = "bf29c9743adb0a97f43ae4bc";
/// Public half of the published TypeScript `compute.desired` fixture key.
pub const FIXTURE_PUBLIC_KEY: &str = "MCowBQYDK2VwAyEAO4cbNjsO7FQzisOvZshKKMa67lIim3ikig7RdntOAZM=";

/// A deterministic local stand-in for the operator-generated key. The seed
/// is test-only input; the example file itself carries placeholders.
pub fn operator_key() -> TrustedKey {
    SigningKey::from_seed(&[0x39; 32]).unwrap().trusted_key()
}

/// Render the two trusted-key placeholders the way deployment tooling must.
pub fn substitute_operator_key(text: &str) -> String {
    let key = operator_key();
    text.replace("__OF_KEY_ID__", &key.key_id)
        .replace("__OF_PUBKEY__", &key.public_key)
}

/// The example source must force the operator to render a key; shipping the
/// fixture literal would make the holder of its private half a trusted
/// control plane for every copied deployment.
pub fn assert_example_key_placeholders(name: &str, raw: &str) {
    let key_id_entries = raw.matches("keyId =").count();
    let key_id_placeholders = raw.matches("keyId = \"__OF_KEY_ID__\"").count();
    let public_key_entries = raw.matches("publicKey =").count();
    let public_key_placeholders = raw.matches("publicKey = \"__OF_PUBKEY__\"").count();
    assert!(
        key_id_entries > 0 && key_id_entries == key_id_placeholders,
        "{name} must keep every trusted key id as a deploy-time placeholder"
    );
    assert!(
        public_key_entries > 0 && public_key_entries == public_key_placeholders,
        "{name} must keep every trusted public key as a deploy-time placeholder"
    );
    assert!(
        !raw.contains(FIXTURE_KEY_ID) && !raw.contains(FIXTURE_PUBLIC_KEY),
        "{name} must not trust the published compute.desired fixture key"
    );
}

/// Replay the committed fixture envelope against keys rendered into an
/// example. The fixture payload carries dummy tenants; rejection happens in
/// signature verification before any tenant state can be applied.
pub fn assert_fixture_envelope_rejected(keys: &[TrustedKey]) {
    assert!(
        !keys
            .iter()
            .any(|key| key.key_id == FIXTURE_KEY_ID || key.public_key == FIXTURE_PUBLIC_KEY),
        "test setup must not trust the fixture key"
    );
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../snapshot-protocol/fixtures/ts_compute_desired.json"
    ))
    .expect("fixture parses");
    let envelope = fixture["envelope"].as_str().expect("envelope string");
    let verify_at: DateTime<Utc> =
        DateTime::parse_from_rfc3339(fixture["verifyAt"].as_str().expect("verifyAt string"))
            .expect("verifyAt is rfc3339")
            .with_timezone(&Utc);
    let mut guard = RevisionGuard::new();
    let err = verify_compute_desired(envelope.as_bytes(), "cell-001", keys, &mut guard, verify_at)
        .expect_err("the fixture envelope must not verify under operator keys");
    assert_eq!(err.code(), "SNAPSHOT_UNKNOWN_KEY_ID");
    assert_eq!(
        guard.last_accepted(),
        0,
        "a rejected fixture envelope must not advance the revision fence"
    );
}
