//! The extra anchor lets a client reach a private-CA server, and only that:
//! verification stays on for every other certificate.

mod support;

use of_tls::{load_bundle, with_anchors, TrustError};

#[tokio::test]
async fn extra_anchor_trusts_the_private_ca_and_verification_stays_on() {
    let pki = support::mint();
    let url = support::serve(&pki).await;

    // Bundled roots only: the private CA is unknown, the handshake fails.
    let plain = reqwest::Client::builder().no_proxy().build().unwrap();
    let err = plain.get(&url).send().await.unwrap_err();
    assert!(
        err.is_connect(),
        "expected a TLS/connect failure, got {err}"
    );

    // With the CA as an extra anchor the same server is trusted.
    let ca = support::temp_file("plane-ca.pem", pki.ca_pem.as_bytes());
    let anchors = load_bundle(&ca).unwrap();
    assert_eq!(anchors.len(), 1);
    let trusted = with_anchors(reqwest::Client::builder().no_proxy(), &anchors)
        .build()
        .unwrap();
    let resp = trusted.get(&url).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.text().await.unwrap(), "ok");

    // An anchor for a different CA does not turn verification off.
    let other = support::mint();
    let other_ca = support::temp_file("other-ca.pem", other.ca_pem.as_bytes());
    let wrong = with_anchors(
        reqwest::Client::builder().no_proxy(),
        &load_bundle(&other_ca).unwrap(),
    )
    .build()
    .unwrap();
    let err = wrong.get(&url).send().await.unwrap_err();
    assert!(
        err.is_connect(),
        "expected a TLS/connect failure, got {err}"
    );
}

#[test]
fn bundle_with_several_cas_loads_every_anchor() {
    let a = support::mint();
    let b = support::mint();
    let path = support::temp_file("bundle.pem", format!("{}{}", a.ca_pem, b.ca_pem).as_bytes());
    assert_eq!(load_bundle(&path).unwrap().len(), 2);
}

#[test]
fn unusable_bundles_are_errors_not_silently_ignored() {
    let missing = std::env::temp_dir().join("of-tls-test-definitely-missing/plane-ca.pem");
    assert!(matches!(
        load_bundle(&missing),
        Err(TrustError::Read { .. })
    ));

    let no_pem = support::temp_file("notes.txt", b"this is not a certificate\n");
    assert!(matches!(
        load_bundle(&no_pem),
        Err(TrustError::Empty { .. })
    ));

    let bad_der = support::temp_file(
        "bad.pem",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    );
    assert!(matches!(
        load_bundle(&bad_der),
        Err(TrustError::Invalid { .. } | TrustError::Parse { .. })
    ));

    let huge = support::temp_file(
        "huge.pem",
        &vec![b'a'; (of_tls::MAX_BUNDLE_BYTES + 1) as usize],
    );
    assert!(matches!(
        load_bundle(&huge),
        Err(TrustError::TooLarge { .. })
    ));
}
