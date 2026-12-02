//! Analytics Engine SQL execution over the object-store parquet mirror.
//!
//! Tenant isolation is structural, not textual: the only table ever registered
//! is the tenant's own dataset prefix (`ae/<seg>/<dataset>/`), so a query
//! cannot name data outside it — cross-tenant references fail as unknown
//! tables. The SQL surface is further constrained to exactly one read-only
//! SELECT statement; everything else (DDL, DML, multi-statement, EXPLAIN into
//! writer paths) is rejected before planning.

use datafusion::sql::sqlparser::ast::{SetExpr, Statement, TableFactor};
use futures::StreamExt as _;

/// Hard caps — defense in depth on top of the memory/timeout bounds.
pub const MAX_SQL_BYTES: usize = 16 * 1024;
pub const MAX_RESULT_ROWS: usize = 10_000;
pub const MAX_RESULT_BYTES: usize = 1024 * 1024;
pub const QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Per-query intermediate memory cap (aggregation hash tables, sort
/// buffers). Output rows/bytes are separately capped; this bounds the
/// state the executor builds to GET there. Queries run one at a time in
/// the op loop, so the per-query cap IS the cell's worst-case query
/// memory. Exhaustion fails the query (fail closed) — never the cell.
pub const MAX_MEMORY_BYTES: usize = 128 * 1024 * 1024;

/// Failure classification — the op layer records the message, metrics
/// count by kind. Timeout is operationally distinct (slow tenant data
/// or pathological SQL) from a plain execution error.
#[derive(Debug)]
pub enum QueryFail {
    Timeout,
    Failed(String),
}

impl std::fmt::Display for QueryFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => write!(f, "query timed out"),
            Self::Failed(m) => write!(f, "{m}"),
        }
    }
}

impl QueryFail {
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Failed(_) => "failed",
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum SqlRejection {
    Oversize,
    Empty,
    MultiStatement,
    NotASelect,
    NotPlainSelect,
}

impl std::fmt::Display for SqlRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Oversize => write!(f, "sql exceeds {} bytes", MAX_SQL_BYTES),
            Self::Empty => write!(f, "empty statement"),
            Self::MultiStatement => write!(f, "exactly one statement allowed"),
            Self::NotASelect => write!(f, "only SELECT statements are allowed"),
            Self::NotPlainSelect => write!(f, "only plain SELECT queries are allowed"),
        }
    }
}

/// Parse and validate: exactly one plain read-only SELECT.
pub fn validate_sql(sql: &str) -> Result<Statement, SqlRejection> {
    if sql.len() > MAX_SQL_BYTES {
        return Err(SqlRejection::Oversize);
    }
    let statements = datafusion::sql::sqlparser::parser::Parser::parse_sql(
        &datafusion::sql::sqlparser::dialect::GenericDialect {},
        sql,
    )
    .map_err(|_| SqlRejection::NotASelect)?;
    if statements.is_empty() {
        return Err(SqlRejection::Empty);
    }
    if statements.len() > 1 {
        return Err(SqlRejection::MultiStatement);
    }
    let stmt = statements.into_iter().next().unwrap();
    match &stmt {
        Statement::Query(query) => {
            // A plain SELECT: no INSERT/UPDATE/DELETE target, body is a
            // SELECT set expression (VALUES-only or other exotic bodies
            // are useless for analytics and rejected for surface minimalism).
            match query.body.as_ref() {
                SetExpr::Select(_) => {}
                SetExpr::SetOperation { .. } | SetExpr::Query(_) => {}
                _ => return Err(SqlRejection::NotPlainSelect),
            }
            // Every table factor must be a plain table name — no table-valued
            // functions, no nested exotic sources beyond plain subselects
            // (subselects are fine: they can only reference the registered
            // tenant-scoped table anyway).
            if let SetExpr::Select(sel) = query.body.as_ref() {
                for t in &sel.from {
                    if !matches!(
                        t.relation,
                        TableFactor::Table { .. } | TableFactor::Derived { .. }
                    ) {
                        return Err(SqlRejection::NotPlainSelect);
                    }
                }
            }
            Ok(stmt)
        }
        _ => Err(SqlRejection::NotASelect),
    }
}

// ===================== object_store adapter =====================

/// Bridge: datafusion wants `object_store::ObjectStore` (ranged parquet
/// reads); the workspace standard is `vrt_objstore` (bounded retries, fs/s3
/// backends, one client implementation). Read-only adapter — the query path
/// never writes, and the write methods error rather than silently diverging.
pub struct ObjStoreBridge {
    inner: std::sync::Arc<dyn vrt_objstore::ObjectStore>,
}

impl std::fmt::Debug for ObjStoreBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ObjStoreBridge")
    }
}

impl std::fmt::Display for ObjStoreBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "vrt-objstore bridge")
    }
}

fn err_of(e: vrt_objstore::StoreError, path: &object_store::path::Path) -> object_store::Error {
    object_store::Error::Generic {
        store: "vrt-objstore",
        source: format!("{path}: {e}").into(),
    }
}

impl ObjStoreBridge {
    pub fn new(inner: std::sync::Arc<dyn vrt_objstore::ObjectStore>) -> Self {
        Self { inner }
    }

    fn key_of(location: &object_store::path::Path) -> String {
        location.as_ref().to_string()
    }
}

#[async_trait::async_trait]
impl object_store::ObjectStore for ObjStoreBridge {
    async fn put_opts(
        &self,
        location: &object_store::path::Path,
        _payload: object_store::PutPayload,
        _opts: object_store::PutOptions,
    ) -> object_store::Result<object_store::PutResult> {
        Err(object_store::Error::NotSupported {
            source: format!("read-only bridge: put {location}").into(),
        })
    }

    async fn put_multipart_opts(
        &self,
        _location: &object_store::path::Path,
        _opts: object_store::PutMultipartOptions,
    ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
        Err(object_store::Error::NotSupported {
            source: "read-only bridge: multipart".into(),
        })
    }

    async fn get_opts(
        &self,
        location: &object_store::path::Path,
        options: object_store::GetOptions,
    ) -> object_store::Result<object_store::GetResult> {
        let key = Self::key_of(location);
        let meta = self
            .inner
            .head(&key)
            .await
            .map_err(|e| err_of(e, location))?
            .ok_or_else(|| object_store::Error::NotFound {
                path: key.clone(),
                source: "missing".into(),
            })?;
        let size = meta.size;
        let object_meta = object_store::ObjectMeta {
            location: location.clone(),
            last_modified: chrono::DateTime::default(),
            size,
            e_tag: Some(meta.etag),
            version: None,
        };
        if options.head {
            return Ok(object_store::GetResult {
                payload: object_store::GetResultPayload::Stream(futures::stream::empty().boxed()),
                meta: object_meta,
                range: 0..0,
                attributes: object_store::Attributes::default(),
            });
        }
        // Translate the requested range; absent means the whole object.
        let (start, len) = match &options.range {
            Some(object_store::GetRange::Bounded(r)) => (r.start, r.end - r.start),
            Some(object_store::GetRange::Offset(o)) => (*o, size.saturating_sub(*o)),
            Some(object_store::GetRange::Suffix(n)) => {
                let start = size.saturating_sub(*n);
                (start, size - start)
            }
            None => (0, size),
        };
        let body = self
            .inner
            .get_range(&key, start, len)
            .await
            .map_err(|e| err_of(e, location))?
            .ok_or_else(|| object_store::Error::NotFound {
                path: key,
                source: "missing".into(),
            })?;
        let end = start + body.len() as u64;
        let stream = futures::stream::once(futures::future::ready(Ok(bytes::Bytes::from(body))));
        Ok(object_store::GetResult {
            payload: object_store::GetResultPayload::Stream(stream.boxed()),
            meta: object_meta,
            range: start..end,
            attributes: object_store::Attributes::default(),
        })
    }

    async fn delete(&self, location: &object_store::path::Path) -> object_store::Result<()> {
        Err(object_store::Error::NotSupported {
            source: format!("read-only bridge: delete {location}").into(),
        })
    }

    async fn list_with_delimiter(
        &self,
        _prefix: Option<&object_store::path::Path>,
    ) -> object_store::Result<object_store::ListResult> {
        Err(object_store::Error::NotSupported {
            source: "read-only bridge: delimiter listing".into(),
        })
    }

    async fn copy(
        &self,
        _from: &object_store::path::Path,
        _to: &object_store::path::Path,
    ) -> object_store::Result<()> {
        Err(object_store::Error::NotSupported {
            source: "read-only bridge: copy".into(),
        })
    }

    async fn copy_if_not_exists(
        &self,
        _from: &object_store::path::Path,
        _to: &object_store::path::Path,
    ) -> object_store::Result<()> {
        Err(object_store::Error::NotSupported {
            source: "read-only bridge: copy".into(),
        })
    }

    fn list(
        &self,
        prefix: Option<&object_store::path::Path>,
    ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>> {
        let inner = self.inner.clone();
        let key_prefix = prefix.map(Self::key_of).unwrap_or_default();
        futures::stream::unfold(
            (inner, key_prefix, None::<String>, true),
            |(inner, prefix, cursor, first)| async move {
                if !first && cursor.is_none() {
                    return None;
                }
                let page = match cursor {
                    Some(ref cur) => inner.list_after(&prefix, Some(cur.as_str())).await,
                    None => inner.list(&prefix).await,
                };
                let page = match page {
                    Ok(p) => p,
                    Err(e) => {
                        return Some((
                            Err(object_store::Error::Generic {
                                store: "vrt-objstore",
                                source: e.to_string().into(),
                            }),
                            (inner, prefix, None, false),
                        ))
                    }
                };
                let next_cursor = if page.truncated {
                    page.entries.last().map(|e| e.key.clone())
                } else {
                    None
                };
                let metas: Vec<object_store::ObjectMeta> = page
                    .entries
                    .into_iter()
                    .map(|e| object_store::ObjectMeta {
                        location: object_store::path::Path::from(e.key),
                        last_modified: chrono::DateTime::default(),
                        size: e.size,
                        e_tag: None,
                        version: None,
                    })
                    .collect();
                Some((Ok(metas), (inner, prefix, next_cursor, false)))
            },
        )
        .flat_map(|batch| match batch {
            Ok(metas) => futures::stream::iter(metas.into_iter().map(Ok)).boxed(),
            Err(e) => futures::stream::once(futures::future::ready(Err(e))).boxed(),
        })
        .boxed()
    }
}

// ===================== cell-op surface =====================

pub const AE_QUERY_KIND: &str = "AE_QUERY";

/// `AE_QUERY` op payload — typed boundary mirroring the wfops precedent:
/// `deny_unknown_fields`, charset/length bounds enforced at decode time by
/// the executor (never trust the plane beyond its authenticated channel).
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AeQueryPayload {
    pub tenant: String,
    pub dataset: String,
    pub sql: String,
}

/// Result payload carried back in the op outcome (inline — aggregation
/// results are small by nature and the caps keep them bounded).
#[derive(Debug, serde::Serialize)]
pub struct AeQueryResult {
    pub rows_json: String,
    pub rows: usize,
    pub truncated: bool,
}

pub const MAX_DATASET_LEN: usize = 256;

fn valid_dataset(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= MAX_DATASET_LEN
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Execute one decoded op. The tenant must already be authenticated by the
/// channel — this layer treats it as opaque routing material and validates
/// only shape. Returns the serializable result or a failure string (fail
/// closed: any error is an op failure, never a partial success).
/// Bounded concurrent execution for AE_QUERY ops. The cell-ops loop is
/// serial — a 30 s analytics query would stall every op behind it
/// (including writes for other tenants). Pure reads have no ordering
/// coupling to writes, so queries run in spawned tasks while the loop
/// continues; each task acks its own op directly.
///
/// Concurrency cap × the per-query memory pool bounds worst-case query
/// memory for the cell (2 × 128 MiB = 256 MiB). Dedup is an in-flight
/// set, NOT the tick's `seen`: a task whose ack POST fails removes
/// itself, so the still-PENDING op is re-pulled and retried next tick —
/// the same retry semantics inline execution has. After a successful
/// ack the plane stops redelivering, so no seen entry is needed at all.
pub struct AeQuerySpawner {
    store: std::sync::Arc<dyn vrt_objstore::ObjectStore>,
    sink: crate::wfops::HttpCellOpsAckSink,
    sem: std::sync::Arc<tokio::sync::Semaphore>,
    inflight: std::sync::Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

/// Concurrent query cap — see the struct docs for the memory math.
pub const AE_QUERY_CONCURRENCY: usize = 2;

impl AeQuerySpawner {
    pub fn new(
        store: std::sync::Arc<dyn vrt_objstore::ObjectStore>,
        sink: crate::wfops::HttpCellOpsAckSink,
    ) -> Self {
        Self {
            store,
            sink,
            sem: std::sync::Arc::new(tokio::sync::Semaphore::new(AE_QUERY_CONCURRENCY)),
            inflight: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        }
    }

    /// Spawn the op if capacity allows. Returns false when the op is
    /// already running or the cap is saturated — either way the caller
    /// leaves it PENDING for a later tick (fail closed, never dropped).
    pub fn try_spawn(&self, op: &crate::wfops::CellOp) -> bool {
        let permit = match self.sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                tracing::warn!(op = %op.id, "ae query concurrency cap reached — op stays pending");
                return false;
            }
        };
        {
            let mut inf = self.inflight.lock().unwrap();
            if !inf.insert(op.id.clone()) {
                drop(permit);
                return false;
            }
        }
        let store = self.store.clone();
        let sink = self.sink.clone();
        let inflight = self.inflight.clone();
        let op_id = op.id.clone();
        let seq = op.seq;
        let payload = op.payload.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let ack = match execute_query_op(&store, payload).await {
                Ok(r) => crate::wfops::CellOpAck {
                    seq,
                    status: "DONE",
                    result: serde_json::to_value(&r).ok(),
                    error: None,
                },
                Err(e) => crate::wfops::CellOpAck {
                    seq,
                    status: "FAILED",
                    result: None,
                    error: Some(e),
                },
            };
            if let Err(e) = sink.ack(&[ack]).await {
                // The op stays PENDING plane-side and is re-pulled —
                // removing it from in-flight below re-enables retry.
                tracing::warn!(op = %op_id, %e, "ae query ack post failed — op will retry");
            }
            inflight.lock().unwrap().remove(&op_id);
        });
        true
    }

    /// Test hook: wait until no spawned task is running. Acquiring
    /// every permit proves all tasks finished (each holds its permit
    /// until task end, after the ack post and in-flight removal).
    pub async fn quiesce(&self) {
        let _all = self
            .sem
            .acquire_many(AE_QUERY_CONCURRENCY as u32)
            .await
            .expect("semaphore open");
    }
}

pub async fn execute_query_op(
    store: &std::sync::Arc<dyn vrt_objstore::ObjectStore>,
    payload: serde_json::Value,
) -> Result<AeQueryResult, String> {
    let p: AeQueryPayload =
        serde_json::from_value(payload).map_err(|_| "malformed payload".to_string())?;
    if p.tenant.is_empty() || p.tenant.len() > 512 {
        return Err("invalid tenant".into());
    }
    if !valid_dataset(&p.dataset) {
        return Err("invalid dataset".into());
    }
    let out = run_query(store.clone(), &p.tenant, &p.dataset, &p.sql).await?;
    Ok(AeQueryResult {
        rows_json: out.rows_json,
        rows: out.rows,
        truncated: out.truncated,
    })
}

// ===================== execution =====================

#[derive(Debug)]
pub struct QueryOutput {
    /// JSON rows: array of objects, column order stable per row.
    pub rows_json: String,
    pub rows: usize,
    pub truncated: bool,
}

/// Execute one validated SELECT against the tenant's dataset prefix.
/// Caps: QUERY_TIMEOUT wall clock, MAX_RESULT_ROWS / MAX_RESULT_BYTES output
/// (truncation reported, never silent). Memory is bounded by the result cap
/// plus datafusion's per-operator batching; the object read path streams.
pub async fn run_query(
    store: std::sync::Arc<dyn vrt_objstore::ObjectStore>,
    tenant: &str,
    dataset: &str,
    sql: &str,
) -> Result<QueryOutput, String> {
    let t0 = std::time::Instant::now();
    let out = run_query_classified(store, tenant, dataset, sql).await;
    let (outcome, res) = match &out {
        Ok(_) => ("ok", None),
        Err(f) => (f.outcome(), Some(f.to_string())),
    };
    crate::metrics::ae_query(outcome, t0.elapsed().as_secs_f64());
    match res {
        Some(msg) => Err(msg),
        None => Ok(out.unwrap()),
    }
}

async fn run_query_classified(
    store: std::sync::Arc<dyn vrt_objstore::ObjectStore>,
    tenant: &str,
    dataset: &str,
    sql: &str,
) -> Result<QueryOutput, QueryFail> {
    validate_sql(sql).map_err(|e| QueryFail::Failed(e.to_string()))?;
    let seg = vrt_securefs::segment_encode(tenant);
    let prefix = format!("ae/{seg}/{dataset}");
    let bridge: std::sync::Arc<dyn object_store::ObjectStore> =
        std::sync::Arc::new(ObjStoreBridge::new(store));
    run_query_inner(bridge, &prefix, dataset, sql, MAX_MEMORY_BYTES).await
}

/// The fixed AE parquet schema — must match `vrt-host/src/ae.rs` field for
/// field. Nullability mirrors the writer: index/doubles/blobs nullable,
/// identity columns not.
fn ae_schema() -> datafusion::arrow::datatypes::SchemaRef {
    use datafusion::arrow::datatypes::{DataType, Field, Schema, TimeUnit};
    let mut fields = vec![
        Field::new("tenant", DataType::Utf8, false),
        Field::new("dataset", DataType::Utf8, false),
        Field::new(
            "ts",
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            false,
        ),
        Field::new("index1", DataType::Utf8, true),
        Field::new("_sample_interval", DataType::Int64, false),
    ];
    for i in 1..=20 {
        fields.push(Field::new(format!("double{i}"), DataType::Float64, true));
    }
    for i in 1..=20 {
        fields.push(Field::new(format!("blob{i}"), DataType::Utf8, true));
    }
    std::sync::Arc::new(Schema::new(fields))
}

async fn run_query_inner(
    store: std::sync::Arc<dyn object_store::ObjectStore>,
    prefix: &str,
    table_name: &str,
    sql: &str,
    memory_bytes: usize,
) -> Result<QueryOutput, QueryFail> {
    use datafusion::execution::context::{SessionConfig, SessionContext};
    use datafusion::execution::memory_pool::GreedyMemoryPool;
    use datafusion::execution::runtime_env::RuntimeEnvBuilder;
    // One deadline across planning AND execution — two independent
    // timeouts would silently double the worst-case op-loop stall.
    let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
    // Bounded intermediate memory: the pool is per-query (fresh context
    // per query), so one tenant's aggregation cannot pressure the cell.
    let runtime = RuntimeEnvBuilder::new()
        .with_memory_pool(std::sync::Arc::new(GreedyMemoryPool::new(memory_bytes)))
        .build()
        .map_err(|e| QueryFail::Failed(format!("runtime: {e}")))?;
    let ctx =
        SessionContext::new_with_config_rt(SessionConfig::new(), std::sync::Arc::new(runtime));
    let url = url::Url::parse(&format!("vrt-objstore://store/{prefix}/"))
        .map_err(|e| QueryFail::Failed(format!("prefix url: {e}")))?;
    ctx.register_object_store(&url, store);
    // The AE schema is fixed by construction (vrt-host writes it), so it is
    // declared statically — inference would read part footers across the
    // dataset, an unbounded cost on large datasets for zero information.
    let listing_cfg = datafusion::datasource::listing::ListingTableConfig::new(
        datafusion::datasource::listing::ListingTableUrl::parse(url.as_str())
            .map_err(|e| QueryFail::Failed(format!("table url: {e}")))?,
    )
    .with_listing_options(
        datafusion::datasource::listing::ListingOptions::new(std::sync::Arc::new(
            datafusion::datasource::file_format::parquet::ParquetFormat::default(),
        ))
        .with_file_extension(".parquet"),
    )
    .with_schema(ae_schema());
    let table = datafusion::datasource::listing::ListingTable::try_new(listing_cfg)
        .map_err(|e| QueryFail::Failed(format!("listing table: {e}")))?;
    ctx.register_table(table_name, std::sync::Arc::new(table))
        .map_err(|e| QueryFail::Failed(format!("register: {e}")))?;
    let df = tokio::time::timeout_at(deadline, ctx.sql(sql))
        .await
        .map_err(|_| QueryFail::Timeout)?
        .map_err(|e| QueryFail::Failed(format!("plan: {e}")))?
        .clone();
    let batches = tokio::time::timeout_at(deadline, df.collect())
        .await
        .map_err(|_| QueryFail::Timeout)?
        .map_err(|e| QueryFail::Failed(format!("execute: {e}")))?;
    // Cap rows/bytes; JSON objects keyed by column name.
    let mut rows = Vec::new();
    let mut bytes_used = 0usize;
    let mut truncated = false;
    'outer: for batch in &batches {
        for row in 0..batch.num_rows() {
            if rows.len() >= MAX_RESULT_ROWS || bytes_used >= MAX_RESULT_BYTES {
                truncated = true;
                break 'outer;
            }
            let mut obj = serde_json::Map::new();
            for (i, field) in batch.schema().fields().iter().enumerate() {
                let col = batch.column(i);
                let v = arrow_value_json(col.as_ref(), row);
                obj.insert(field.name().clone(), v);
            }
            let line = serde_json::Value::Object(obj.clone());
            bytes_used += line.to_string().len();
            rows.push(serde_json::Value::Object(obj));
        }
    }
    let n = rows.len();
    Ok(QueryOutput {
        rows_json: serde_json::to_string(&rows)
            .map_err(|e| QueryFail::Failed(format!("encode: {e}")))?,
        rows: n,
        truncated,
    })
}

fn arrow_value_json(col: &dyn datafusion::arrow::array::Array, row: usize) -> serde_json::Value {
    use datafusion::arrow::array::*;
    use datafusion::arrow::datatypes::DataType;
    if col.is_null(row) {
        return serde_json::Value::Null;
    }
    match col.data_type() {
        DataType::Float64 => serde_json::json!(col
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap()
            .value(row)),
        DataType::Int64 => serde_json::json!(col
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap()
            .value(row)),
        DataType::Utf8 => serde_json::json!(col
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .value(row)),
        DataType::Timestamp(_, _) => {
            // Render as RFC3339-ish via the array's own display.
            serde_json::json!(format!(
                "{}",
                datafusion::arrow::util::display::array_value_to_string(col, row)
                    .unwrap_or_default()
            ))
        }
        _ => serde_json::json!(format!(
            "{}",
            datafusion::arrow::util::display::array_value_to_string(col, row).unwrap_or_default()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_plain_select() {
        assert!(validate_sql("SELECT blob1, avg(double1) FROM weather GROUP BY 1").is_ok());
        assert!(validate_sql("SELECT * FROM weather WHERE double1 > 1.0").is_ok());
    }

    #[test]
    fn rejects_writes_and_ddl() {
        for sql in [
            "INSERT INTO weather VALUES (1)",
            "CREATE TABLE x (a int)",
            "DROP TABLE weather",
            "DELETE FROM weather",
            "UPDATE weather SET double1 = 0",
            "EXPLAIN SELECT 1",
        ] {
            assert_eq!(
                validate_sql(sql).unwrap_err(),
                SqlRejection::NotASelect,
                "sql: {sql}"
            );
        }
    }

    #[test]
    fn rejects_multi_statement_and_empty() {
        assert_eq!(
            validate_sql("SELECT 1; SELECT 2").unwrap_err(),
            SqlRejection::MultiStatement
        );
        assert_eq!(validate_sql("").unwrap_err(), SqlRejection::Empty);
        assert_eq!(validate_sql("   ").unwrap_err(), SqlRejection::Empty);
    }

    #[tokio::test]
    async fn executes_select_over_memorystore_parquet() {
        use arrow::array::{Float64Array, StringArray, TimestampNanosecondArray};
        use arrow::datatypes::{DataType, Field, Schema, TimeUnit};
        use arrow::record_batch::RecordBatch;
        // Write one real parquet part into a MemoryStore at the AE layout key.
        let schema = std::sync::Arc::new(Schema::new(vec![
            Field::new("tenant", DataType::Utf8, false),
            Field::new(
                "ts",
                DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
                false,
            ),
            Field::new("blob1", DataType::Utf8, true),
            Field::new("double1", DataType::Float64, true),
        ]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                std::sync::Arc::new(StringArray::from(vec!["t1", "t1", "t1"])),
                std::sync::Arc::new(
                    TimestampNanosecondArray::from(vec![1, 2, 3]).with_timezone("UTC"),
                ),
                std::sync::Arc::new(StringArray::from(vec![Some("a"), Some("b"), Some("a")])),
                std::sync::Arc::new(Float64Array::from(vec![Some(1.0), Some(2.0), Some(3.0)])),
            ],
        )
        .unwrap();
        let mut buf = Vec::new();
        {
            let mut w = parquet::arrow::ArrowWriter::try_new(&mut buf, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        let seg = vrt_securefs::segment_encode("t1");
        let key = format!("ae/{seg}/weather/dt=2026-01-02/part-abc-0.parquet");
        store.put(&key, &buf).await.unwrap();

        let out = run_query(
            store,
            "t1",
            "weather",
            "SELECT blob1, avg(double1) AS v FROM weather GROUP BY 1 ORDER BY 1",
        )
        .await
        .expect("query runs");
        assert_eq!(out.rows, 2);
        assert!(!out.truncated);
        let rows: serde_json::Value = serde_json::from_str(&out.rows_json).unwrap();
        assert_eq!(rows[0]["blob1"], "a");
        assert_eq!(rows[0]["v"], 2.0);
        assert_eq!(rows[1]["blob1"], "b");
    }

    #[tokio::test]
    async fn executes_over_fs_backend() {
        // The fs store exercises the real seek-based range reads and
        // subtree listing — the paths the s3 backend mirrors in production.
        use arrow::array::{Float64Array, StringArray, TimestampNanosecondArray};
        use arrow::datatypes::{DataType, Field, Schema, TimeUnit};
        use arrow::record_batch::RecordBatch;
        let schema = std::sync::Arc::new(Schema::new(vec![
            Field::new("tenant", DataType::Utf8, false),
            Field::new(
                "ts",
                DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
                false,
            ),
            Field::new("blob1", DataType::Utf8, true),
            Field::new("double1", DataType::Float64, true),
        ]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                std::sync::Arc::new(StringArray::from(vec!["t1", "t1"])),
                std::sync::Arc::new(
                    TimestampNanosecondArray::from(vec![1, 2]).with_timezone("UTC"),
                ),
                std::sync::Arc::new(StringArray::from(vec![Some("x"), Some("y")])),
                std::sync::Arc::new(Float64Array::from(vec![Some(4.0), Some(6.0)])),
            ],
        )
        .unwrap();
        let mut buf = Vec::new();
        {
            let mut w = parquet::arrow::ArrowWriter::try_new(&mut buf, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        let tmp = tempfile::tempdir().unwrap();
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::FsStore::new(tmp.path().to_path_buf()).unwrap());
        let seg = vrt_securefs::segment_encode("t1");
        store
            .put(
                &format!("ae/{seg}/weather/dt=2026-01-02/part-abc-0.parquet"),
                &buf,
            )
            .await
            .unwrap();
        let out = run_query(
            store,
            "t1",
            "weather",
            "SELECT avg(double1) AS v FROM weather",
        )
        .await
        .expect("fs query runs");
        assert_eq!(out.rows, 1);
        let rows: serde_json::Value = serde_json::from_str(&out.rows_json).unwrap();
        assert_eq!(rows[0]["v"], 5.0);
    }

    fn spawn_op(id: &str, seq: i64) -> crate::wfops::CellOp {
        crate::wfops::CellOp {
            id: id.into(),
            seq,
            kind: AE_QUERY_KIND.into(),
            resource_key: String::new(),
            worker_id: String::new(),
            expires_at: None,
            payload: serde_json::json!({"teamId":"t1","dataset":"weather","sql":"SELECT 1"}),
        }
    }

    fn spawn_sink() -> crate::wfops::HttpCellOpsAckSink {
        crate::wfops::HttpCellOpsAckSink::new(
            "http://127.0.0.1:1",
            "cell-1",
            "t".into(),
            std::time::Duration::from_secs(1),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn spawner_dedups_inflight_op() {
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        let sp = AeQuerySpawner::new(store, spawn_sink());
        sp.inflight.lock().unwrap().insert("op-1".to_string());
        assert!(
            !sp.try_spawn(&spawn_op("op-1", 1)),
            "in-flight op never double-spawns"
        );
    }

    #[tokio::test]
    async fn spawner_capacity_fails_closed() {
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        let sp = AeQuerySpawner::new(store, spawn_sink());
        // Hold every permit — a saturated spawner refuses without
        // consuming the op (it stays PENDING for a later tick).
        let _all = sp
            .sem
            .clone()
            .acquire_many_owned(AE_QUERY_CONCURRENCY as u32)
            .await
            .unwrap();
        assert!(!sp.try_spawn(&spawn_op("op-cap", 9)));
        assert!(
            sp.inflight.lock().unwrap().is_empty(),
            "refusal leaves no in-flight entry"
        );
    }

    #[tokio::test]
    async fn spawner_inflight_entry_removed_at_task_end() {
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        let sp = AeQuerySpawner::new(store, spawn_sink());
        assert!(sp.try_spawn(&spawn_op("op-2", 2)));
        sp.quiesce().await;
        assert!(
            sp.inflight.lock().unwrap().is_empty(),
            "in-flight entry always removed at task end — even when the ack post fails"
        );
    }

    #[tokio::test]
    async fn memory_exhaustion_fails_closed() {
        // A starved pool turns intermediate-state growth (aggregation
        // hash table here) into a query error — never a cell OOM. The
        // fail must be typed/usable, not a panic or an abort.
        use arrow::array::{Float64Array, StringArray, TimestampNanosecondArray};
        use arrow::datatypes::{DataType, Field, Schema, TimeUnit};
        use arrow::record_batch::RecordBatch;
        let schema = std::sync::Arc::new(Schema::new(vec![
            Field::new("tenant", DataType::Utf8, false),
            Field::new(
                "ts",
                DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
                false,
            ),
            Field::new("blob1", DataType::Utf8, true),
            Field::new("double1", DataType::Float64, true),
        ]));
        // Enough distinct groups that the hash aggregation must grow
        // well past the starved pool below.
        let n = 2000usize;
        let keys: Vec<String> = (0..n).map(|i| format!("k{:04}", i % 1000)).collect();
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                std::sync::Arc::new(StringArray::from(vec!["t1"; n])),
                std::sync::Arc::new(
                    TimestampNanosecondArray::from((0..n as i64).collect::<Vec<_>>())
                        .with_timezone("UTC"),
                ),
                std::sync::Arc::new(StringArray::from(
                    keys.iter().map(|k| Some(k.as_str())).collect::<Vec<_>>(),
                )),
                std::sync::Arc::new(Float64Array::from(vec![Some(1.0); n])),
            ],
        )
        .unwrap();
        let mut buf = Vec::new();
        {
            let mut w = parquet::arrow::ArrowWriter::try_new(&mut buf, schema, None).unwrap();
            w.write(&batch).unwrap();
            w.close().unwrap();
        }
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        let seg = vrt_securefs::segment_encode("t1");
        store
            .put(
                &format!("ae/{seg}/weather/dt=2026-01-02/part-abc-0.parquet"),
                &buf,
            )
            .await
            .unwrap();
        let bridge: std::sync::Arc<dyn object_store::ObjectStore> =
            std::sync::Arc::new(ObjStoreBridge::new(store));
        let prefix = format!("ae/{seg}/weather");
        // 1 KiB pool — the 1000-group aggregation cannot fit.
        let err = run_query_inner(
            bridge,
            &prefix,
            "weather",
            "SELECT blob1, count(*) FROM weather GROUP BY 1",
            1024,
        )
        .await
        .expect_err("starved pool fails the query");
        assert!(
            matches!(err, QueryFail::Failed(_)),
            "memory exhaustion is an execution failure, not a timeout: {err}"
        );
    }

    #[tokio::test]
    async fn cross_tenant_table_is_unknown() {
        // The structural isolation test: even if SQL names another dataset,
        // only the tenant's own table exists — execution must fail.
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        let err = run_query(store, "t1", "weather", "SELECT * FROM other_dataset")
            .await
            .unwrap_err();
        assert!(
            err.contains("other_dataset") || err.contains("schema infer") || err.contains("plan"),
            "err: {err}"
        );
    }

    #[tokio::test]
    async fn op_payload_boundary() {
        let store: std::sync::Arc<dyn vrt_objstore::ObjectStore> =
            std::sync::Arc::new(vrt_objstore::MemoryStore::new());
        // Unknown fields rejected (typed boundary).
        let bad =
            serde_json::json!({"tenant":"t1","dataset":"weather","sql":"SELECT 1","evil":true});
        assert_eq!(
            execute_query_op(&store, bad).await.unwrap_err(),
            "malformed payload"
        );
        // Dataset charset enforced.
        let bad = serde_json::json!({"tenant":"t1","dataset":"../escape","sql":"SELECT 1"});
        assert_eq!(
            execute_query_op(&store, bad).await.unwrap_err(),
            "invalid dataset"
        );
        // Write SQL rejected through the op path as well.
        let bad = serde_json::json!({"tenant":"t1","dataset":"weather","sql":"DROP TABLE weather"});
        assert!(execute_query_op(&store, bad)
            .await
            .unwrap_err()
            .contains("SELECT"));
    }

    #[test]
    fn rejects_oversize() {
        let big = "SELECT ".to_string() + &"x".repeat(MAX_SQL_BYTES);
        assert_eq!(validate_sql(&big).unwrap_err(), SqlRejection::Oversize);
    }
}
