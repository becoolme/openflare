//! Mechanism B probe: evaluate generated pg TCP credential payloads through
//! the real cell-controller render-inputs schema/validation. Not a production
//! binary; used by scripts/contract/connection-string-diff.mjs.

use cell_controller::render_inputs::RenderInputsPayload;

fn main() {
    let input = std::env::args().nth(1).expect("input json path");
    let output = std::env::args().nth(2).expect("output json path");
    let cases: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(input).expect("read input"))
            .expect("input json");
    let mut rows = Vec::new();
    for case in cases.as_array().expect("array input") {
        let id = case["id"].as_str().expect("case id");
        let row = if let Some(tcp) = case.get("runtimeTcp").filter(|v| !v.is_null()) {
            let doc = serde_json::json!({
                "fingerprint": "fp",
                "tenants": {
                    "team-contract": {
                        "pg": {
                            "vrtpgcred:probe": {
                                "token": "",
                                "endpoint": "",
                                "tcp": tcp,
                            }
                        }
                    }
                }
            });
            match serde_json::from_value::<RenderInputsPayload>(doc) {
                Err(error) => {
                    serde_json::json!({"id": id, "accepted": false, "stage": "serde", "error": error.to_string()})
                }
                Ok(payload) => match payload.validate() {
                    Err(error) => {
                        serde_json::json!({"id": id, "accepted": false, "stage": "validate", "error": error})
                    }
                    Ok(()) => serde_json::json!({"id": id, "accepted": true}),
                },
            }
        } else {
            serde_json::json!({"id": id, "accepted": null, "stage": "not-applicable-control-boundary"})
        };
        rows.push(row);
    }
    std::fs::write(
        output,
        format!("{}\n", serde_json::to_string_pretty(&rows).unwrap()),
    )
    .expect("write output");
}
