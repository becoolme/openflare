//! Executes the generated approved-snapshot serde parser corpus. The corpus
//! is data, but every case is really deserialized here; this is not a static
//! source-anchor check.
use snapshot_protocol::compute_desired::BindingDesired;

#[derive(serde::Deserialize)]
struct Corpus {
    cases: Vec<Case>,
    missing: Vec<serde_json::Value>,
}

#[derive(serde::Deserialize)]
struct Case {
    id: String,
    input: serde_json::Value,
    expect: String,
}

#[test]
fn approved_serde_parser_corpus_matches_binding_desired() {
    let corpus: Corpus = serde_json::from_str(include_str!(
        "../../contract/generated/rust-serde-parser-cases.json"
    ))
    .expect("parser corpus is valid json");
    assert!(
        corpus.missing.is_empty(),
        "unconstructible bindings: {:?}",
        corpus.missing
    );
    assert!(
        corpus.cases.len() > 100,
        "corpus must cover the binding surface"
    );
    for case in corpus.cases {
        let parsed = serde_json::from_value::<BindingDesired>(case.input.clone());
        match case.expect.as_str() {
            "accept" => assert!(
                parsed.is_ok(),
                "{}: expected acceptance, got {:?}; input {}",
                case.id,
                parsed.err(),
                case.input
            ),
            "reject" => assert!(
                parsed.is_err(),
                "{}: expected rejection but input parsed: {}",
                case.id,
                case.input
            ),
            other => panic!("{}: unknown expectation {other}", case.id),
        }
    }
}
