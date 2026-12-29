//! `init_from_env` installs the bundle named by OF_TLS_EXTRA_CA_FILE as the
//! process-wide anchors used by `client_builder`. This file is its own test
//! binary, so the process-global state and environment are not shared with
//! other tests.

mod support;

use of_tls::{client_builder, init_from_env, TrustError, EXTRA_CA_FILE_ENV};

#[tokio::test]
async fn init_from_env_feeds_client_builder() {
    let pki = support::mint();
    let url = support::serve(&pki).await;
    let ca = support::temp_file("plane-ca.pem", pki.ca_pem.as_bytes());

    std::env::set_var(EXTRA_CA_FILE_ENV, &ca);
    assert_eq!(init_from_env().unwrap(), 1);

    let resp = client_builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // A second initialization is refused rather than silently swapping the
    // trust store under running clients.
    assert!(matches!(
        init_from_env(),
        Err(TrustError::AlreadyInitialized)
    ));
}
