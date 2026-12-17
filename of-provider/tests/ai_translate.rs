//! Unit coverage for the ai adapter's pure translation layer
//! (`of_provider::ai`): task detection, model mapping, CF→OpenAI
//! payload shaping, OpenAI→CF response translation, and the SSE
//! stream transform. The wire dispatch itself is covered in
//! server_http.rs style suites; the shim pass-through under real
//! workerd in of-host/tests/bindings_workerd.rs.

use of_provider::ai::*;
use serde_json::{json, Map, Value};
use std::time::Duration;

fn inputs(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

// ---- parse_run ----

#[test]
fn parse_run_extracts_model_and_inputs() {
    let body = json!({"inputs": {"messages": []}, "options": {}});
    let run = parse_run(
        "@cf/meta/llama-3.1-8b-instruct",
        body.to_string().as_bytes(),
    )
    .unwrap();
    assert_eq!(run.model, "@cf/meta/llama-3.1-8b-instruct");
    assert!(run.inputs.contains_key("messages"));
}

#[test]
fn parse_run_strips_gateway_prefix_from_model() {
    // AI Gateway routing prefixes (`openai/@cf/...`) strip to the
    // catalog id before mapping.
    let body = json!({"inputs": {"messages": []}});
    let run = parse_run("openai:@cf/x", body.to_string().as_bytes()).unwrap();
    assert_eq!(run.model, "@cf/x");
}

#[test]
fn parse_run_rejects_missing_model_and_bad_body() {
    let body = json!({"inputs": {}});
    assert!(parse_run("", body.to_string().as_bytes()).is_err());
    assert!(parse_run("@cf/x", b"not json").is_err());
    assert!(parse_run("@cf/x", b"{}").is_err());
    assert!(parse_run("@cf/x", json!({"inputs": 3}).to_string().as_bytes()).is_err());
}

// ---- detect_task ----

#[test]
fn detect_task_chat_and_embeddings() {
    assert_eq!(
        detect_task(&inputs(
            json!({"messages": [{"role": "user", "content": "hi"}]})
        ))
        .unwrap(),
        AiTask::Chat
    );
    assert_eq!(
        detect_task(&inputs(json!({"prompt": "legacy"}))).unwrap(),
        AiTask::Chat
    );
    assert_eq!(
        detect_task(&inputs(json!({"text": "one"}))).unwrap(),
        AiTask::Embeddings
    );
    assert_eq!(
        detect_task(&inputs(json!({"text": ["a", "b"]}))).unwrap(),
        AiTask::Embeddings
    );
}

#[test]
fn detect_task_rejects_unsupported_shapes() {
    // vision/audio inputs and empty objects fail closed.
    assert!(detect_task(&inputs(json!({"image": [1, 2, 3]}))).is_err());
    assert!(detect_task(&inputs(json!({"audio": "aa"}))).is_err());
    assert!(detect_task(&inputs(json!({}))).is_err());
    // text array with non-strings is not an embeddings input.
    assert!(detect_task(&inputs(json!({"text": [1]}))).is_err());
}

// ---- resolve_model ----

#[test]
fn resolve_model_exact_wildcard_passthrough() {
    let mut map = std::collections::BTreeMap::new();
    map.insert("@cf/meta/llama".to_string(), "meta-llama/llama".to_string());
    assert_eq!(resolve_model(&map, "@cf/meta/llama"), "meta-llama/llama");
    // unmapped passes through verbatim
    assert_eq!(resolve_model(&map, "@cf/other"), "@cf/other");
    map.insert("*".to_string(), "fallback-model".to_string());
    assert_eq!(resolve_model(&map, "@cf/other"), "fallback-model");
    // exact wins over wildcard
    assert_eq!(resolve_model(&map, "@cf/meta/llama"), "meta-llama/llama");
}

// ---- build_chat_payload ----

#[test]
fn chat_payload_passes_knobs_and_injects_model() {
    let (payload, stream) = build_chat_payload(
        &inputs(json!({
            "messages": [{"role": "user", "content": "hi"}],
            "max_tokens": 32,
            "temperature": 0.5,
        })),
        "upstream-model",
        true,
    )
    .unwrap();
    assert_eq!(payload["model"], "upstream-model");
    assert_eq!(payload["max_tokens"], 32);
    assert!(!stream);
    assert!(!payload.contains_key("stream_options"));
}

#[test]
fn chat_payload_stream_injects_usage_once() {
    let (payload, stream) =
        build_chat_payload(&inputs(json!({"messages": [], "stream": true})), "m", true).unwrap();
    assert!(stream);
    assert_eq!(payload["stream_options"], json!({"include_usage": true}));

    // caller-supplied stream_options are never overwritten
    let (payload, _) = build_chat_payload(
        &inputs(json!({"messages": [], "stream": true, "stream_options": {"x": 1}})),
        "m",
        true,
    )
    .unwrap();
    assert_eq!(payload["stream_options"], json!({"x": 1}));

    // include_usage disabled → nothing injected
    let (payload, _) =
        build_chat_payload(&inputs(json!({"messages": [], "stream": true})), "m", false).unwrap();
    assert!(!payload.contains_key("stream_options"));
}

#[test]
fn chat_payload_folds_legacy_prompt_and_drops_denylist() {
    let (payload, _) = build_chat_payload(
        &inputs(json!({"prompt": "hello", "lora": "x", "raw_prompt": true, "guidance": 1})),
        "m",
        true,
    )
    .unwrap();
    assert_eq!(
        payload["messages"],
        json!([{"role": "user", "content": "hello"}])
    );
    assert!(!payload.contains_key("lora"));
    assert!(!payload.contains_key("raw_prompt"));
    assert!(!payload.contains_key("guidance"));
    assert!(!payload.contains_key("prompt"));
}

// ---- build_embeddings_payload ----

#[test]
fn embeddings_payload_shapes_input() {
    let payload = build_embeddings_payload(&inputs(json!({"text": ["a", "b"]})), "m").unwrap();
    assert_eq!(payload["input"], json!(["a", "b"]));
    assert_eq!(payload["model"], "m");
    assert!(build_embeddings_payload(&inputs(json!({"text": []})), "m").is_err());
}

// ---- translate_chat_json ----

#[test]
fn chat_json_translates_response_and_usage() {
    let upstream = json!({
        "choices": [{"message": {"role": "assistant", "content": "hi there"}}],
        "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5}
    });
    let out = translate_chat_json(&upstream).unwrap();
    assert_eq!(out["response"], "hi there");
    assert_eq!(out["usage"]["total_tokens"], 5);
}

#[test]
fn chat_json_passes_tool_calls_verbatim() {
    let calls =
        json!([{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]);
    let upstream = json!({
        "choices": [{"message": {"role": "assistant", "content": null, "tool_calls": calls}}],
    });
    let out = translate_chat_json(&upstream).unwrap();
    assert_eq!(out["tool_calls"], calls);
}

#[test]
fn chat_json_rejects_malformed_upstream() {
    assert!(translate_chat_json(&json!({})).is_err());
    assert!(translate_chat_json(&json!({"choices": []})).is_err());
    assert!(translate_chat_json(&json!({"choices": [{}]})).is_err());
    // content-less messages (pure tool-call replies) yield response:null
    let out = translate_chat_json(&json!({"choices": [{"message": {}}]})).unwrap();
    assert_eq!(out["response"], Value::Null);
}

// ---- translate_embeddings_json ----

#[test]
fn embeddings_json_translates_shape_and_data() {
    let upstream = json!({
        "data": [
            {"embedding": [0.1, 0.2], "index": 0},
            {"embedding": [0.3, 0.4], "index": 1}
        ]
    });
    let out = translate_embeddings_json(&upstream).unwrap();
    assert_eq!(out["shape"], json!([2, 2]));
    assert_eq!(out["data"], json!([[0.1, 0.2], [0.3, 0.4]]));
}

#[test]
fn embeddings_json_rejects_ragged_or_malformed() {
    assert!(translate_embeddings_json(&json!({})).is_err());
    assert!(translate_embeddings_json(&json!({"data": [{}]})).is_err());
    let ragged = json!({"data": [{"embedding": [0.1]}, {"embedding": [0.1, 0.2]}]});
    assert!(translate_embeddings_json(&ragged).is_err());
    // empty data is lenient — a consistent zero-row CF shape
    let out = translate_embeddings_json(&json!({"data": []})).unwrap();
    assert_eq!(out["shape"], json!([0, 0]));
}

// ---- SSE transform ----

#[test]
fn sse_data_translates_content_deltas() {
    let mut out = Vec::new();
    let done = translate_sse_data(r#"{"choices":[{"delta":{"content":"hel"}}]}"#, &mut out);
    assert!(!done);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "data: {\"response\":\"hel\"}\n\n"
    );
}

#[test]
fn sse_data_done_terminates() {
    let mut out = Vec::new();
    assert!(translate_sse_data("[DONE]", &mut out));
    assert_eq!(String::from_utf8(out).unwrap(), "data: [DONE]\n\n");
}

#[test]
fn sse_data_usage_final_chunk_survives() {
    let mut out = Vec::new();
    translate_sse_data(
        r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}"#,
        &mut out,
    );
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("\"usage\":{"), "{text}");
    assert!(text.starts_with("data: "), "{text}");
}

#[test]
fn sse_data_skips_garbage_and_empty_deltas() {
    let mut out = Vec::new();
    translate_sse_data("not json", &mut out);
    translate_sse_data(r#"{"choices":[{"delta":{"role":"assistant"}}]}"#, &mut out);
    translate_sse_data(r#"{"choices":[{"delta":{"content":""}}]}"#, &mut out);
    assert!(out.is_empty());
}

#[test]
fn sse_data_tool_call_deltas_pass_through() {
    let mut out = Vec::new();
    translate_sse_data(
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"f"}}]}}]}"#,
        &mut out,
    );
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("\"tool_calls\":"), "{text}");
}

#[tokio::test]
async fn sse_translate_stream_end_to_end() {
    use futures_core::Stream;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct VecStream {
        chunks: std::collections::VecDeque<Result<bytes::Bytes, AiStreamError>>,
    }
    impl Stream for VecStream {
        type Item = Result<bytes::Bytes, AiStreamError>;
        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.chunks.pop_front())
        }
    }

    // Chunked mid-line on purpose: the transform must reassemble SSE
    // lines across arbitrary byte boundaries.
    let raw: [&str; 3] = [
        "data: {\"choices\":[{\"delta\":{\"content\":\"he",
        "llo\"}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\n",
        ": keepalive\n\ndata: [DONE]\n\n",
    ];
    let chunks: std::collections::VecDeque<Result<bytes::Bytes, AiStreamError>> =
        raw.into_iter().map(|s| Ok(bytes::Bytes::from(s))).collect();
    let upstream: ByteStream = Box::pin(VecStream { chunks });
    let mut out = sse_translate(upstream, Duration::from_secs(5));
    let mut collected = Vec::new();
    while let Some(item) = std::future::poll_fn(|cx| out.as_mut().poll_next(cx)).await {
        collected.extend_from_slice(&item.unwrap());
    }
    let text = String::from_utf8(collected).unwrap();
    assert!(
        text.contains("data: {\"response\":\"hello\"}\n\n"),
        "{text}"
    );
    assert!(
        text.contains("data: {\"response\":\" world\"}\n\n"),
        "{text}"
    );
    assert!(text.contains(": keepalive\n"), "{text}");
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");
}

/// Regression (#868): when every upstream line yields no translated
/// output (dropped `event:` fields, unparseable data, empty deltas),
/// the producer used to never attempt a send and thus never observe
/// the downstream drop — it kept consuming upstream until upstream
/// ended. Dropping the downstream stream must stop upstream polling.
#[tokio::test]
async fn sse_translate_stops_consuming_upstream_after_downstream_drop_on_no_output_lines() {
    use futures_core::Stream;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct EndlessNoOutput {
        polls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        // Yield Pending on alternate polls: a stream that is always
        // Ready would spin the producer without ever yielding to the
        // (current-thread) executor, starving the test task that drops
        // the downstream side. Real network streams go Pending between
        // chunks.
        yielded: bool,
    }
    impl Stream for EndlessNoOutput {
        type Item = Result<bytes::Bytes, AiStreamError>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.yielded {
                self.yielded = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.yielded = true;
            // `event:` lines are dropped by the translator, so `out`
            // stays empty and no send is ever attempted.
            Poll::Ready(Some(Ok(bytes::Bytes::from_static(b"event: ping\n"))))
        }
    }

    let polls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let upstream: ByteStream = Box::pin(EndlessNoOutput {
        polls: polls.clone(),
        yielded: false,
    });
    let out = sse_translate(upstream, Duration::from_secs(5));
    // Let the producer consume some no-output lines, then drop the
    // downstream side (tenant disconnect).
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        polls.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "producer should be consuming upstream before the drop"
    );
    drop(out);

    // Once the drop is observed, upstream polling must stop (at most a
    // couple of in-flight polls may land after the snapshot).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let settled = polls.load(std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let later = polls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        later < settled + 10,
        "producer kept consuming upstream after downstream drop: {settled} -> {later}"
    );
}

// ---- catalog ----

#[test]
fn models_catalog_lists_mapped_and_wildcard() {
    let mut map = std::collections::BTreeMap::new();
    map.insert("@cf/a".to_string(), "up/a".to_string());
    let catalog = models_catalog(&map);
    let text = catalog.to_string();
    assert!(text.contains("@cf/a"), "{text}");
}
