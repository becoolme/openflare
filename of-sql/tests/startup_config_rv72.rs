//! RV-R72: fail-closed gate for `backend="none"` and s3 http endpoints.

fn cfg(persistence: &str) -> of_sql::service::ServiceConfig {
    let raw = format!(
        r#"
dbRoot = "/tmp/of-sql-rv72"
listenTcp = "127.0.0.1:8090"
bookmarkSecretFile = "/tmp/b"
authSecretFile = "/tmp/a"
[persistence]
{persistence}
"#
    );
    toml::from_str(&raw).unwrap_or_else(|e| panic!("parse: {e}"))
}

#[test]
fn backend_none_requires_explicit_dev_switch() {
    let denied = cfg(r#"backend = "none""#).validate().unwrap_err();
    assert!(denied.contains("allowDevBackend"), "{denied}");
    assert!(cfg("backend = \"none\"\nallowDevBackend = false")
        .validate()
        .is_err());
    assert!(cfg("backend = \"none\"\nallowDevBackend = true")
        .validate()
        .is_ok());
}

#[test]
fn s3_endpoint_must_be_https_unless_loopback_or_dev() {
    let s3 = |ep: &str, extra: &str| {
        cfg(&format!(
            "backend = \"s3\"\n{extra}\n[persistence.s3]\nendpoint = \"{ep}\"\nregion = \"r\"\nbucket = \"b\"\naccessKeyFile = \"/tmp/ak\"\nsecretKeyFile = \"/tmp/sk\"\n"
        ))
    };
    assert!(s3("https://s3.example.com", "").validate().is_ok());
    assert!(s3("http://127.0.0.1:9000", "").validate().is_ok());
    assert!(s3("http://s3.example.com", "").validate().is_err());
    assert!(s3("http://s3.example.com", "allowDevBackend = true")
        .validate()
        .is_ok());
}

#[test]
fn body_read_timeout_defaults_and_is_bounded() {
    let default = cfg("backend = \"none\"\nallowDevBackend = true");
    assert_eq!(default.body_read_timeout_ms, 30_000);
    assert!(default.validate().is_ok());

    let with = |ms: u64| {
        toml::from_str::<of_sql::service::ServiceConfig>(&format!(
            r#"
dbRoot = "/tmp/of-sql-rv72"
listenTcp = "127.0.0.1:8090"
bookmarkSecretFile = "/tmp/b"
authSecretFile = "/tmp/a"
bodyReadTimeoutMs = {ms}
[persistence]
backend = "none"
allowDevBackend = true
"#
        ))
        .unwrap()
    };
    assert!(with(0).validate().is_err());
    assert!(with(99).validate().is_err());
    assert!(with(100).validate().is_ok());
    assert!(with(300_001).validate().is_err());
}
