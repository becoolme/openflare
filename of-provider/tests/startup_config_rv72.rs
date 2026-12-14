//! RV-R72: startup config bounds + endpoint protocol rules.
use of_provider::config::ProviderConfig;

const BASE: &str = r#"
cellId = "cell-1"
listenerDir = "/tmp/of-rv72-listeners"
[desired]
path = "/tmp/of-rv72-envelope.json"
trustedKeys = [
  { keyId = "k", publicKey = "MCowBQYDK2VwAyEAO4cbNjsO7FQzisOvZshKKMa67lIim3ikig7RdntOAZM=" },
]
"#;

fn parse(top: &str, tables: &str) -> ProviderConfig {
    // top-level keys must precede the first [table]
    let (head, tail) = BASE.split_once("[desired]").unwrap();
    let text = format!("{head}\n{top}\n[desired]{tail}\n{tables}");
    toml::from_str(&text).unwrap_or_else(|e| panic!("parse: {e}"))
}

fn err(top: &str, tables: &str) -> String {
    parse(top, tables).validate().unwrap_err().to_string()
}

const S3: &str = "region = \"r\"\nbucket = \"b\"\naccessKeyEnv = \"A\"\nsecretKeyEnv = \"S\"\n";

#[test]
fn baseline_is_valid() {
    parse("", "").validate().unwrap();
}

#[test]
fn timeouts_outside_100ms_to_300s_are_rejected_with_field_name() {
    for (top, field) in [
        ("operationTimeoutMs = 99", "operationTimeoutMs"),
        ("operationTimeoutMs = 0", "operationTimeoutMs"),
        ("bodyReadTimeoutMs = 300001", "bodyReadTimeoutMs"),
        ("drainTimeoutMs = 0", "drainTimeoutMs"),
    ] {
        let e = err(top, "");
        assert!(
            e.contains(field) && e.contains("[100, 300_000]"),
            "{top}: {e}"
        );
    }
    for (tables, field) in [
        (
            format!("[s3]\nendpoint = \"https://s3.example.com\"\n{S3}timeoutMs = 50"),
            "s3.timeoutMs",
        ),
        (
            "[kvrocks]\nurlEnv = \"U\"\ntimeoutMs = 400000".to_string(),
            "kvrocks.timeoutMs",
        ),
        (
            "[kvrocks]\nurlEnv = \"U\"\nconnectTimeoutMs = 1".to_string(),
            "kvrocks.connectTimeoutMs",
        ),
        (
            "[ofSql]\naddr = \"http://of-sql:8082\"\nauthSecretFile = \"/tmp/x\"\ntimeoutMs = 0"
                .to_string(),
            "ofSql.timeoutMs",
        ),
    ] {
        let e = err("", &tables);
        assert!(e.contains(field), "{tables}: {e}");
    }
}

#[test]
fn concurrency_must_be_positive_and_tenant_not_above_global() {
    assert!(err("tenantConcurrency = 0", "").contains("tenantConcurrency"));
    assert!(err("globalConcurrency = 0", "").contains("globalConcurrency"));
    assert!(err("tenantConcurrency = 100\nglobalConcurrency = 10", "").contains("<="));
    parse("tenantConcurrency = 10\nglobalConcurrency = 10", "")
        .validate()
        .unwrap();
}

#[test]
fn inflight_body_bytes_default_and_validate() {
    let cfg = parse("", "");
    assert_eq!(cfg.tenant_inflight_body_bytes, 512 * 1024 * 1024);
    assert!(err("tenantInflightBodyBytes = 0", "").contains("tenantInflightBodyBytes"));
    assert!(
        err("tenantInflightBodyBytes = 1099511627777", "").contains("tenantInflightBodyBytes")
    );
    parse("tenantInflightBodyBytes = 1099511627776", "")
        .validate()
        .unwrap();
}

#[test]
fn vectorize_index_limits_default_and_validate() {
    let cfg = parse("", "[vectorize]\ndir = \"/tmp/vx\"");
    cfg.validate().unwrap();
    let vx = cfg.vectorize.as_ref().unwrap();
    assert_eq!(vx.max_vectors_per_index, 100_000);
    assert_eq!(vx.max_bytes_per_index, 1024 * 1024 * 1024);

    for (body, field) in [
        ("maxVectorsPerIndex = 0", "vectorize.maxVectorsPerIndex"),
        (
            "maxVectorsPerIndex = 10000001",
            "vectorize.maxVectorsPerIndex",
        ),
        ("maxBytesPerIndex = 0", "vectorize.maxBytesPerIndex"),
        (
            "maxBytesPerIndex = 1099511627777",
            "vectorize.maxBytesPerIndex",
        ),
    ] {
        let tables = format!("[vectorize]\ndir = \"/tmp/vx\"\n{body}");
        let e = err("", &tables);
        assert!(e.contains(field), "{body}: {e}");
    }
}

#[test]
fn ttls_must_be_positive_and_bounded() {
    let s3 = |ttl: i64| {
        format!("[s3]\nendpoint = \"https://s3.example.com\"\n{S3}multipartTtlMs = {ttl}")
    };
    assert!(err("", &s3(0)).contains("s3.multipartTtlMs"));
    assert!(err("", &s3(-5)).contains("s3.multipartTtlMs"));
    assert!(err("", &s3(31 * 24 * 3600 * 1000)).contains("s3.multipartTtlMs"));
    parse("", &s3(604_800_000)).validate().unwrap();
    let r2 = |ttl: i64| format!("[r2]\ndir = \"/tmp/r2\"\nstagingTtlMs = {ttl}");
    assert!(err("", &r2(0)).contains("r2.stagingTtlMs"));
    assert!(err("", &r2(i64::MAX)).contains("r2.stagingTtlMs"));
}

#[test]
fn fs_kv_sweep_batch_must_be_positive_and_bounded() {
    let kv = |batch: usize| format!("[kv]\ndir = \"/tmp/kv\"\nsweepBatch = {batch}");
    assert!(err("", &kv(0)).contains("kv.sweepBatch"));
    assert!(err("", &kv(100_001)).contains("kv.sweepBatch"));
    parse("", &kv(1_024)).validate().unwrap();
    // Older configs without the sweep keys still parse: both have
    // documented defaults.
    parse("", "[kv]\ndir = \"/tmp/kv\"").validate().unwrap();
}

#[test]
fn kvrocks_sweep_batch_must_be_positive_and_bounded() {
    let kv = |batch: usize| format!("[kvrocks]\nurlEnv = \"U\"\nsweepBatch = {batch}");
    assert!(err("", &kv(0)).contains("kvrocks.sweepBatch"));
    assert!(err("", &kv(100_001)).contains("kvrocks.sweepBatch"));
    parse("", &kv(1_024)).validate().unwrap();
    // Older configs without the sweep keys still parse: both have
    // documented defaults, and 0 disables the sweep interval.
    parse("", "[kvrocks]\nurlEnv = \"U\"").validate().unwrap();
    parse("", "[kvrocks]\nurlEnv = \"U\"\nsweepIntervalMs = 0")
        .validate()
        .unwrap();
}

#[test]
fn sweep_intervals_must_be_zero_disable_or_at_least_1000ms() {
    // Regression (#963): a 0 or tiny sweep/GC interval used to
    // busy-loop full sweeps on the blocking pool. 0 remains the
    // documented disable; enabled intervals floor at 1000 ms.
    let kv = |ms: u64| format!("[kv]\ndir = \"/tmp/kv\"\nsweepIntervalMs = {ms}");
    for bad in [1, 60, 999] {
        assert!(
            err("", &kv(bad)).contains("kv.sweepIntervalMs"),
            "kv {bad} accepted"
        );
    }
    parse("", &kv(0)).validate().unwrap();
    parse("", &kv(1_000)).validate().unwrap();
    parse("", &kv(60_000)).validate().unwrap();

    let kvrocks = |ms: u64| format!("[kvrocks]\nurlEnv = \"U\"\nsweepIntervalMs = {ms}");
    for bad in [1, 999] {
        assert!(
            err("", &kvrocks(bad)).contains("kvrocks.sweepIntervalMs"),
            "kvrocks {bad} accepted"
        );
    }
    parse("", &kvrocks(0)).validate().unwrap();
    parse("", &kvrocks(1_000)).validate().unwrap();

    let r2 = |ms: u64| format!("[r2]\ndir = \"/tmp/r2\"\nstagingGcIntervalMs = {ms}");
    for bad in [1, 60, 999] {
        assert!(
            err("", &r2(bad)).contains("r2.stagingGcIntervalMs"),
            "r2 staging gc {bad} accepted"
        );
    }
    // 0 disables the staging GC sweeper; the default (unset) is valid.
    parse("", &r2(0)).validate().unwrap();
    parse("", &r2(1_000)).validate().unwrap();
    parse("", "[r2]\ndir = \"/tmp/r2\"").validate().unwrap();
}

#[test]
fn s3_endpoint_requires_https_unless_loopback_or_dev_switch() {
    let s3 = |ep: &str| format!("[s3]\nendpoint = \"{ep}\"\n{S3}");
    parse("", &s3("https://s3.example.com")).validate().unwrap();
    parse("", &s3("http://127.0.0.1:9000")).validate().unwrap();
    parse("", &s3("http://localhost:9000")).validate().unwrap();
    parse("", &s3("http://[::1]:9000")).validate().unwrap();
    for bad in [
        "http://s3.example.com",
        "http://203.0.113.9:9000",
        "http://localhost.evil.com",
        "s3.example.com",
    ] {
        let e = err("", &s3(bad));
        assert!(e.contains("s3.endpoint"), "{bad}: {e}");
    }
    // In-cluster Service FQDN with explicit port (in-cluster S3, e.g. silo).
    parse("", &s3("http://of-r2-silo.openflare-data.svc:9000"))
        .validate()
        .unwrap();
    for bad in [
        "http://of-r2-silo:9000",
        "http://of-r2-silo.openflare-data.svc",
        "http://10.43.0.10:9000",
    ] {
        let e = err("", &s3(bad));
        assert!(e.contains("s3.endpoint"), "{bad}: {e}");
    }
    // Explicit dev switch re-allows plain http.
    parse("allowDevBackend = true", &s3("http://s3.example.com"))
        .validate()
        .unwrap();
}

#[test]
fn of_sql_addr_allows_cluster_http_but_not_public_http() {
    let sql = |a: &str| format!("[ofSql]\naddr = \"{a}\"\nauthSecretFile = \"/tmp/x\"");
    for ok in [
        "http://of-sql:8082",
        "http://127.0.0.1:8090",
        "http://of-sql.ns.svc.cluster.local:8082",
    ] {
        parse("", &sql(ok)).validate().unwrap();
    }
    let e = err("", &sql("http://sql.example.com:8082"));
    assert!(e.contains("ofSql.addr"), "{e}");
    parse(
        "allowDevBackend = true",
        &sql("http://sql.example.com:8082"),
    )
    .validate()
    .unwrap();
}

#[test]
fn of_sql_replicas_are_optional_but_validated() {
    let sql = |replicas: &str| {
        format!(
            "[ofSql]\naddr = \"http://of-sql:8082\"\nauthSecretFile = \"/tmp/x\"\nreplicas = [{replicas}]"
        )
    };
    parse("", &sql("")).validate().unwrap();
    parse(
        "",
        &sql("\"http://of-sql-replica-0:8082\", \"http://127.0.0.1:8091\""),
    )
    .validate()
    .unwrap();
    for bad in [
        "\"http://sql.example.com:8082\"",
        "\"http://of-sql-replica-0:8082/\"",
        "\"\"",
    ] {
        let e = err("", &sql(bad));
        assert!(e.contains("ofSql.replicas"), "{bad}: {e}");
    }
    let many = (0..9)
        .map(|i| format!("\"http://replica-{i}:8082\""))
        .collect::<Vec<_>>()
        .join(", ");
    assert!(err("", &sql(&many)).contains("ofSql.replicas"));
    parse(
        "allowDevBackend = true",
        &sql("\"http://sql.example.com:8082\""),
    )
    .validate()
    .unwrap();
}

// ---------------------------------------------- MIG-15 r3 session pool

/// `[pg]` + `[pgProxy]` + `[hyperdrive.pool]` with `body` inside the
/// pool table — the shape a standalone `of-provider.toml` uses.
fn pool_toml(body: &str) -> String {
    format!(
        "[pg]\ncredentialsFile = \"/tmp/pg-credentials.json\"\n\n\
         [pgProxy]\nlisten = \"127.0.0.1:19543\"\n\n\
         [hyperdrive.pool]\n{body}"
    )
}

#[test]
fn hyperdrive_pool_defaults_are_bounded_and_valid() {
    let cfg = parse("", &pool_toml(""));
    cfg.validate().unwrap();
    let pool = cfg.hyperdrive.expect("pool configured").pool;
    assert_eq!(pool.max_connections, 8);
    // #652: unset per-tenant share derives to half the pool (4 of 8),
    // so one tenant cannot exhaust the shared backend pool.
    assert_eq!(pool.max_connections_per_tenant, None);
    assert_eq!(pool.effective_max_connections_per_tenant(), 4);
    assert_eq!(pool.acquire_timeout_ms, 5_000);
    assert_eq!(pool.idle_timeout_ms, 30_000);
    assert_eq!(pool.max_lifetime_ms, 1_800_000);
    assert!(pool.reset_on_return);

    parse(
        "",
        &pool_toml(
            "maxConnections = 1024\nacquireTimeoutMs = 100\nidleTimeoutMs = 100\n\
             maxLifetimeMs = 2592000000\nresetOnReturn = false",
        ),
    )
    .validate()
    .unwrap();
}

#[test]
fn hyperdrive_pool_rejects_out_of_range_values() {
    for (body, field) in [
        ("maxConnections = 0", "hyperdrive.pool.maxConnections"),
        ("maxConnections = 1025", "hyperdrive.pool.maxConnections"),
        (
            "maxConnectionsPerTenant = 0",
            "hyperdrive.pool.maxConnectionsPerTenant",
        ),
        (
            "maxConnectionsPerTenant = 1025",
            "hyperdrive.pool.maxConnectionsPerTenant",
        ),
        // A share above the pool itself would silently re-enable
        // single-tenant exhaustion: fail closed instead.
        (
            "maxConnections = 4\nmaxConnectionsPerTenant = 5",
            "hyperdrive.pool.maxConnectionsPerTenant",
        ),
        ("acquireTimeoutMs = 0", "hyperdrive.pool.acquireTimeoutMs"),
        ("acquireTimeoutMs = 99", "hyperdrive.pool.acquireTimeoutMs"),
        (
            "acquireTimeoutMs = 300001",
            "hyperdrive.pool.acquireTimeoutMs",
        ),
        ("idleTimeoutMs = 0", "hyperdrive.pool.idleTimeoutMs"),
        ("maxLifetimeMs = 0", "hyperdrive.pool.maxLifetimeMs"),
        ("maxLifetimeMs = 999", "hyperdrive.pool.maxLifetimeMs"),
        (
            "maxLifetimeMs = 2592000001",
            "hyperdrive.pool.maxLifetimeMs",
        ),
    ] {
        let e = err("", &pool_toml(body));
        assert!(e.contains(field), "{body}: {e}");
    }
    // Negative values are not representable: the config fails to parse
    // rather than wrapping around.
    for body in [
        "maxConnections = -1",
        "acquireTimeoutMs = -5",
        "maxLifetimeMs = -1",
    ] {
        assert!(
            toml::from_str::<of_provider::config::ProviderConfig>(&pool_toml(body)).is_err(),
            "{body} must not parse"
        );
    }
}

#[test]
fn hyperdrive_pool_rejects_unknown_keys_and_orphan_sections() {
    // Unknown pool key (e.g. a transaction-pooling knob that does not
    // exist) fails closed at parse time.
    for body in [
        "maxSessions = 8",
        "minConnections = 1",
        "connectionTimeoutMs = 100",
    ] {
        assert!(
            toml::from_str::<of_provider::config::ProviderConfig>(&pool_toml(body)).is_err(),
            "{body} must not parse"
        );
    }
    // `[hyperdrive]` with no pool table is a configuration error, not a
    // silent no-op.
    let orphan = "[pg]\ncredentialsFile = \"/tmp/c.json\"\n[pgProxy]\nlisten = \"127.0.0.1:19543\"\n[hyperdrive]\n";
    assert!(toml::from_str::<of_provider::config::ProviderConfig>(orphan).is_err());
}

#[test]
fn per_tenant_shares_are_validated_and_derive_to_half_when_unset() {
    // Explicit pool shares up to the pool itself validate.
    parse(
        "",
        &pool_toml("maxConnections = 8\nmaxConnectionsPerTenant = 2"),
    )
    .validate()
    .unwrap();
    parse(
        "",
        &pool_toml("maxConnections = 8\nmaxConnectionsPerTenant = 8"),
    )
    .validate()
    .unwrap();

    // `[pgProxy]` session caps (#652): unset per-tenant share derives
    // to half of `maxSessions` (128 of the 256 default).
    let proxy_toml = |body: &str| {
        format!(
            "[pg]\ncredentialsFile = \"/tmp/pg-credentials.json\"\n\n\
             [pgProxy]\nlisten = \"127.0.0.1:19543\"\n{body}"
        )
    };
    let cfg = parse("", &proxy_toml(""));
    cfg.validate().unwrap();
    let px = cfg.pg_proxy.expect("pgProxy configured");
    assert_eq!(px.max_sessions_per_tenant, None);
    assert_eq!(px.effective_max_sessions_per_tenant(), 128);

    let cfg = parse(
        "",
        &proxy_toml("maxSessions = 16\nmaxSessionsPerBinding = 4\nmaxSessionsPerTenant = 6"),
    );
    cfg.validate().unwrap();
    assert_eq!(
        cfg.pg_proxy
            .expect("pgProxy configured")
            .effective_max_sessions_per_tenant(),
        6
    );

    for (body, field) in [
        ("maxSessionsPerTenant = 0", "pgProxy.maxSessionsPerTenant"),
        (
            "maxSessions = 4\nmaxSessionsPerTenant = 5",
            "pgProxy.maxSessionsPerTenant",
        ),
        ("maxSessions = 0", "pgProxy.maxSessions"),
        ("maxSessionsPerBinding = 0", "pgProxy.maxSessionsPerBinding"),
    ] {
        let e = err("", &proxy_toml(body));
        assert!(e.contains(field), "{body}: {e}");
    }
}

#[test]
fn pg_tenant_gateway_endpoint_is_optional_but_validated() {
    let pg = |gateway: &str| {
        format!("[pg]\ncredentialsFile = \"/tmp/c.json\"\ntenantGatewayEndpoint = \"{gateway}\"")
    };
    for ok in [
        "http://pg-gateway.ns.svc:8080",
        "http://127.0.0.1:8080",
        "https://pg.example.com",
    ] {
        parse("", &pg(ok)).validate().unwrap();
    }
    for bad in [
        "pg.example.com",
        "ftp://pg.example.com",
        "http://user:pass@pg.example.com",
        "http://pg.example.com/?q=1",
        "http://pg.example.com/#fragment",
    ] {
        let e = err("", &pg(bad));
        assert!(e.contains("pg.tenantGatewayEndpoint"), "{bad}: {e}");
    }
}

#[test]
fn hyperdrive_pool_requires_the_proxy_and_its_credentials() {
    let no_proxy =
        "[pg]\ncredentialsFile = \"/tmp/c.json\"\n[hyperdrive.pool]\nmaxConnections = 4\n";
    let cfg = parse("", no_proxy);
    let e = cfg.validate().unwrap_err().to_string();
    assert!(e.contains("hyperdrive requires pgProxy"), "{e}");

    let no_pg = "[pgProxy]\nlisten = \"127.0.0.1:19543\"\n[hyperdrive.pool]\nmaxConnections = 4\n";
    let e = parse("", no_pg).validate().unwrap_err().to_string();
    assert!(e.contains("pgProxy requires pg"), "{e}");
}
