//! D1 migration execution against the real signed of-sql engine path.

use std::time::{Duration, Instant};

use cell_controller::d1ops::{D1Op, D1OpKind, D1OpsExecutor, D1SqlConfig};
use of_sql::engine::{EngineRegistry, ResultsFormat, SqlStmt, TxnCtx};
use of_sql::service::ServiceAuth;
use of_sql::wire::{self, AppState};

const SECRET: &[u8] = b"d1-migrations-test-secret-0123456789abcdef";
const SUCCESS_DB: &str = "01jqqm3b4y6zq8f0v2w5x7k9af";
const FAILURE_DB: &str = "01jqqm3b4y6zq8f0v2w5x7k9ag";

async fn start_executor(
    tmp: &tempfile::TempDir,
) -> (D1OpsExecutor, std::sync::Arc<EngineRegistry>) {
    let secret_file = tmp.path().join("service.secret");
    of_securefs::atomic_write(&secret_file, SECRET, 0o600).unwrap();

    let mut state = AppState::new(tmp.path().join("dbs"), [7u8; 32]);
    state.auth = Some(ServiceAuth::new(SECRET.to_vec()));
    let registry = state.registry.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = wire::app(state);
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let exec = D1OpsExecutor::new(&D1SqlConfig {
        endpoint: format!("http://{addr}"),
        auth_secret_file: secret_file.to_string_lossy().into(),
        timeout_secs: 5,
        promote_endpoint: None,
        auto_failover: Vec::new(),
    })
    .unwrap();
    (exec, registry)
}

fn migration_op(seq: i64, db: &str, name: &str, sql: &str) -> D1Op {
    D1Op {
        id: format!("op-{seq}"),
        seq,
        chan: 0,
        kind: D1OpKind::MigrationsApply,
        database_id: db.to_string(),
        payload: serde_json::json!({
            "migrations": [{ "name": name, "sql": sql }]
        }),
        tenant_id: None,
        expires_at: None,
    }
}

fn sql(sql: &str) -> SqlStmt {
    SqlStmt {
        sql: sql.into(),
        params: None,
    }
}

fn query(registry: &EngineRegistry, db: &str, statement: &str) -> serde_json::Value {
    let engine = registry
        .get_until(
            of_sql::paths::ResourceKind::D1,
            db,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    let ctx = TxnCtx {
        epoch: 1,
        deadline: Instant::now() + Duration::from_secs(5),
        dedup: None,
        query_source: of_sql::qstats::QuerySource::Internal,
    };
    let results = engine
        .query_batch_sync(&[sql(statement)], &ctx, ResultsFormat::ArrayOfObjects)
        .unwrap();
    results[0].results.clone()
}

#[tokio::test]
async fn multi_statement_migration_succeeds_and_applies_filename_once() {
    let tmp = tempfile::tempdir().unwrap();
    let (exec, registry) = start_executor(&tmp).await;
    let name = "001_multi.sql";
    let ack = exec
        .execute(&migration_op(
            1,
            SUCCESS_DB,
            name,
            "CREATE TABLE first_table(a);\nCREATE TABLE second_table(a);",
        ))
        .await;

    assert_eq!(ack.status, "DONE", "{:?}", ack.error);
    assert_eq!(
        ack.result.as_ref().and_then(|r| r.get("applied")),
        Some(&serde_json::json!([name])),
        "migration filename must be reported exactly once"
    );
    let tables = query(
        &registry,
        SUCCESS_DB,
        "SELECT name FROM sqlite_master WHERE name IN ('first_table', 'second_table') ORDER BY name",
    );
    assert_eq!(
        tables,
        serde_json::json!([{ "name": "first_table" }, { "name": "second_table" }])
    );
}

#[tokio::test]
async fn multi_statement_migration_failure_rolls_back_and_applies_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (exec, registry) = start_executor(&tmp).await;
    let ack = exec
        .execute(&migration_op(
            1,
            FAILURE_DB,
            "002_partial.sql",
            "CREATE TABLE partial_table(a);\nINSERT INTO definitely_missing_table VALUES(1);",
        ))
        .await;

    assert_eq!(ack.status, "FAILED");
    assert_eq!(
        ack.result.as_ref().and_then(|r| r.get("applied")),
        Some(&serde_json::json!([])),
        "failed migration must not report any applied filename"
    );
    let tables = query(
        &registry,
        FAILURE_DB,
        "SELECT name FROM sqlite_master WHERE name = 'partial_table'",
    );
    assert_eq!(
        tables,
        serde_json::json!([]),
        "first statement must roll back with the failing migration"
    );
}
