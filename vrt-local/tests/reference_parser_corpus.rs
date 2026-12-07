//! Mechanism B: evaluate the shared reference corpus through OpenFlare's real
//! parser implementations. `scripts/contract/reference-parser-diff.mjs`
//! evaluates the same entries through the upstream reference packages.

use vrt_local::devvars;
use vrt_local::glob::glob_match;
use vrt_local::minimatch::Minimatch;

fn corpus() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../contract/reference-parser-corpus.v1.json"
    ))
    .unwrap()
}

#[test]
fn glob_to_regexp_corpus_matches_rust_parser() {
    let doc = corpus();
    for case in doc["globToRegexp"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        assert_eq!(
            glob_match(
                case["pattern"].as_str().unwrap(),
                case["path"].as_str().unwrap()
            ),
            case["expect"].as_bool().unwrap(),
            "{id}"
        );
    }
}

#[test]
fn minimatch_corpus_matches_rust_parser() {
    let doc = corpus();
    for case in doc["minimatch"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let pattern = Minimatch::compile(case["pattern"].as_str().unwrap()).unwrap();
        assert_eq!(
            pattern.is_match(case["path"].as_str().unwrap()),
            case["expect"].as_bool().unwrap(),
            "{id}"
        );
    }
}

#[test]
fn dotenv_corpus_matches_devvars_parser() {
    let doc = corpus();
    for case in doc["dotenv"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let parsed = devvars::parse(case["input"].as_str().unwrap()).unwrap();
        let expect = case["expect"].as_object().unwrap();
        assert_eq!(parsed.len(), expect.len(), "{id} key count");
        for (key, value) in expect {
            assert_eq!(parsed[key], value.as_str().unwrap(), "{id}.{key}");
        }
    }
}
