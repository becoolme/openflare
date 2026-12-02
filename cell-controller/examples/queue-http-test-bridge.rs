// E2E harness: production queue executor and real SQLite HTTP service.
// One cell operation per stdin line, one terminal acknowledgement per stdout line.
use std::io::{BufRead, Write};
use std::sync::Arc;
#[tokio::main]
async fn main() {
    let root = tempfile::TempDir::new().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = vrt_sql::wire::AppState::new(root.path().join("dbs"), [7; 32]);
    let sweeper =
        vrt_sql::queue::spawn_http_dlq_sweeper(state.registry.clone(), root.path().join("dbs"));
    let app = vrt_sql::wire::app(state);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let executor = Arc::new(cell_controller::queueops::QueueOpsExecutor::new(
        cell_controller::queue_dispatch::QueueSqlClient::new(
            &format!("http://{addr}"),
            vec![7; 32],
            std::time::Duration::from_secs(5),
        )
        .unwrap(),
    ));
    let (input, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            if input.send(line.unwrap()).is_err() {
                break;
            }
        }
    });
    while let Some(line) = receiver.recv().await {
        let op = serde_json::from_str::<cell_controller::execset::CellOp>(&line).unwrap();
        println!(
            "{}",
            serde_json::to_string(&executor.execute(&op).await).unwrap()
        );
        std::io::stdout().flush().unwrap();
    }
    sweeper.abort();
    server.abort();
}
