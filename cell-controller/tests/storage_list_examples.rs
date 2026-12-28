use cell_controller::execset::CellOp;
use cell_controller::kvops::KvOpsExecutor;
use cell_controller::r2ops::R2OpsExecutor;
use serde_json::Value;
use std::sync::Arc;

fn op(kind: &str, resource_key: &str, payload: Value) -> CellOp {
    CellOp {
        id: format!("op-{kind}"),
        seq: 1,
        kind: kind.into(),
        worker_id: String::new(),
        resource_key: resource_key.into(),
        payload,
        tenant_id: None,
        expires_at: None,
    }
}

fn with_scope(case: &Value, scope: &Value) -> Value {
    let mut payload = case["payload"].as_object().unwrap().clone();
    for (key, value) in scope.as_object().unwrap() {
        payload.insert(key.clone(), value.clone());
    }
    Value::Object(payload)
}

fn check(case: &Value, ack: &cell_controller::execset::CellOpAck, label: &str) {
    let id = case["id"].as_str().unwrap();
    let expected = &case["cell"];
    assert_eq!(
        ack.status,
        expected["status"].as_str().unwrap(),
        "{label} {id}: {ack:?}"
    );
    match expected["error"].as_str() {
        Some(error) => assert_eq!(ack.error.as_deref(), Some(error), "{label} {id}"),
        None => assert_eq!(ack.error, None, "{label} {id}"),
    }
}

#[tokio::test]
async fn shared_storage_list_examples_match_cell_executors() {
    let source = match std::env::var_os("OPENFLARE_STORAGE_LIST_EXAMPLES") {
        Some(path) => std::fs::read_to_string(path).expect("fixture readable"),
        None => include_str!("../../fixtures/storage-list.json").to_owned(),
    };
    let root: Value = serde_json::from_str(&source).expect("fixture JSON");
    for family in ["kv", "r2"] {
        assert!(!root[family].as_array().unwrap().is_empty());
    }
    let kv = KvOpsExecutor::new(Arc::new(of_provider::kv::memory::MemoryKvProvider::new()));
    for case in root["kv"].as_array().unwrap() {
        let payload = with_scope(case, &root["scopes"]["kv"]);
        let ack = kv.execute(&op("KV_LIST", "ofkv_testns123", payload)).await;
        check(case, &ack, "KV_LIST");
    }

    let r2 = R2OpsExecutor::new(Arc::new(of_provider::r2::MemoryR2Provider::new()));
    for case in root["r2"].as_array().unwrap() {
        let payload = with_scope(case, &root["scopes"]["r2"]);
        let ack = r2
            .execute(&op("R2_LIST", "of-0123456789abcdef", payload))
            .await;
        check(case, &ack, "R2_LIST");
    }
}
