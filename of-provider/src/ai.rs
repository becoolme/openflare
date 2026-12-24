//! AI inference data plane: facade-ai -> provider -> upstream adapter.
//!
//! Like send_email, there is no OF storage behind this binding — the
//! provider relays `env.<name>.run(model, inputs)` to a configured
//! upstream (`[ai] backend = log|openai|openrouter|cf-ai-gateway|
//! openai-compatible`). Every upstream speaks the OpenAI-compatible
//! REST surface (`POST {endpoint}/chat/completions` and `/embeddings`);
//! the difference between backends is endpoint/api-key-env defaults.
//! Model ids map through `[ai.models]` (alias -> upstream id), then a
//! `*` wildcard, then pass through verbatim — so direct upstream model
//! ids always work.
//!
//! Inbound wire (from the upstream `cloudflare-internal:ai-api` shim):
//!   POST /run?version=3            body {inputs, options}
//!   POST /ai-gateway/run?version=3 (same handling — gateway semantics
//!                                  belong to the configured upstream)
//!   GET  /ai-api/models/search     catalog synthesized from [ai.models]
//! The model id rides the `cf-consn-model-id` header (an optional
//! user-supplied `prefix:` prefix is stripped before mapping).
//!
//! Outbound wire (back to the shim) is the CF inference surface, NOT an
//! envelope: non-stream chat -> `{"response": ...}`; streaming chat ->
//! `text/event-stream` of `data: {"response": ...}` events ending in
//! `data: [DONE]`; embeddings -> `{"shape": [n, dims], "data": [[...]]}`.
//! Failures are non-200 `{errors: [{code, message}]}` — the shape the
//! shim's `_parseError` raises as `InferenceUpstreamError`.
//!
//! Streaming is real streaming: upstream bytes are translated event by
//! event as they arrive (one bounded channel of backlog), never
//! buffered whole — a long generation reaches the tenant token by
//! token. v1 task coverage (docs/bindings/ai.md): text generation
//! (`messages` or `prompt`, streaming or not) and text embeddings
//! (`text`); every other input shape is a typed unsupported-task
//! error, never a guess.

use serde_json::{json, Map, Value};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// Provider ingress body cap for one `/run` call. LLM prompts are
/// text; 8 MiB accepts every realistic context and bounds the rest.
pub const AI_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Non-streaming upstream reply cap — chat completions and embeddings
/// payloads stay far below this.
pub const AI_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Upstream error text passthrough cap — the upstream's own error body
/// is truncated before it is quoted into ours.
pub const AI_UPSTREAM_ERROR_TEXT_MAX: usize = 2048;

// ---- typed error (numeric codes for the shim's `{errors:[...]}`) ----

/// Backend/validation failure carrying the wire code; the dispatch
/// maps it to the non-200 `{errors: [{code, message}]}` surface.
#[derive(Clone, Debug)]
pub struct AiError {
    pub status: u16,
    pub code: u32,
    pub message: String,
}

impl AiError {
    pub fn new(status: u16, code: u32, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    /// Bad route/body/input shape — the caller's fault.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(400, 5001, message)
    }
    /// Input shape maps to no v1 task (audio/image/translation/...).
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(400, 5002, message)
    }
    /// `[ai]` config absent — authorized but undeliverable.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(503, 5000, message)
    }
    /// Upstream rejection or invalid upstream reply.
    pub fn upstream(message: impl Into<String>) -> Self {
        Self::new(502, 5003, message)
    }
    /// Upstream connect/read deadline.
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(504, 5004, message)
    }
}

/// The `{errors: [{code, message}]}` body the shim parses.
pub fn error_body(err: &AiError) -> String {
    json!({"errors": [{"code": err.code, "message": err.message}]}).to_string()
}

// ---- inbound wire ----

/// `/run` request — the inputs object plus the resolved model id.
pub struct RunInput {
    /// Model id from `cf-consn-model-id` (prefix stripped).
    pub model: String,
    /// The `inputs` object verbatim.
    pub inputs: Map<String, Value>,
}

/// Strip the user-supplied `prefix:` prefix the shim prepends to the
/// model id when `options.prefix` is set (documented deviation: the
/// prefix namespacing is a CF-catalog concern; upstream routing here
/// uses the bare id).
pub fn strip_model_prefix(model_id: &str) -> &str {
    match model_id.split_once(':') {
        Some((_, tail)) if tail.starts_with('@') => tail,
        _ => model_id,
    }
}

/// Parse the inbound body + model header into a [`RunInput`].
pub fn parse_run(model_header: &str, body: &[u8]) -> Result<RunInput, AiError> {
    let model = strip_model_prefix(model_header).trim();
    if model.is_empty() || model.len() > 256 || model.bytes().any(|b| b < 0x20) {
        return Err(AiError::validation("missing or invalid cf-consn-model-id"));
    }
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AiError::validation("run body is not valid JSON"))?;
    let obj = v
        .as_object()
        .ok_or_else(|| AiError::validation("run body must be an object"))?;
    let inputs = obj
        .get("inputs")
        .and_then(|i| i.as_object())
        .ok_or_else(|| AiError::validation("run body must carry an inputs object"))?;
    if inputs.len() > 64 {
        return Err(AiError::validation("inputs object has too many keys"));
    }
    Ok(RunInput {
        model: model.to_string(),
        inputs: inputs.clone(),
    })
}

// ---- task detection and upstream payload shaping ----

/// v1 inference task, detected from the input shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AiTask {
    /// `messages` present, or legacy `prompt` completion-style input.
    Chat,
    /// `text` present (string or array of strings) — embeddings.
    Embeddings,
}

/// Input keys that never forward to the upstream: CF-catalog concepts
/// an OpenAI-compatible endpoint cannot interpret.
const INPUT_DENYLIST: [&str; 4] = ["prompt", "lora", "raw_prompt", "guidance"];

/// Classify the inputs object into a v1 task.
pub fn detect_task(inputs: &Map<String, Value>) -> Result<AiTask, AiError> {
    if inputs.get("messages").is_some_and(|m| m.is_array()) {
        return Ok(AiTask::Chat);
    }
    if inputs.get("prompt").is_some_and(|p| p.is_string()) {
        return Ok(AiTask::Chat);
    }
    match inputs.get("text") {
        Some(t) if t.is_string() => return Ok(AiTask::Embeddings),
        Some(Value::Array(items)) if items.iter().all(|i| i.is_string()) => {
            return Ok(AiTask::Embeddings);
        }
        _ => {}
    }
    Err(AiError::unsupported(
        "input shape maps to no supported task (v1: text-generation via \
         `messages`/`prompt`, text-embeddings via `text`)",
    ))
}

/// Resolve the upstream model id: exact `[ai.models]` alias match,
/// then the `*` wildcard, then pass-through verbatim.
pub fn resolve_model<'a>(
    map: &'a std::collections::BTreeMap<String, String>,
    model: &'a str,
) -> &'a str {
    if let Some(target) = map.get(model) {
        return target;
    }
    if let Some(target) = map.get("*") {
        return target;
    }
    model
}

/// Build the upstream `/chat/completions` payload from CF inputs:
/// scalar/knob keys pass through minus the denylist; a legacy `prompt`
/// input folds into a single user message. Returns (payload, stream).
pub fn build_chat_payload(
    inputs: &Map<String, Value>,
    upstream_model: &str,
    include_usage: bool,
) -> Result<(Map<String, Value>, bool), AiError> {
    let mut out = Map::new();
    for (k, v) in inputs {
        if INPUT_DENYLIST.contains(&k.as_str()) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    if !out.contains_key("messages") {
        let prompt = inputs
            .get("prompt")
            .and_then(|p| p.as_str())
            .ok_or_else(|| AiError::validation("chat input needs messages or prompt"))?;
        out.insert(
            "messages".into(),
            json!([{"role": "user", "content": prompt}]),
        );
    }
    let stream = out.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    if stream && include_usage && !out.contains_key("stream_options") {
        out.insert("stream_options".into(), json!({"include_usage": true}));
    }
    out.insert("model".into(), Value::from(upstream_model));
    Ok((out, stream))
}

/// Build the upstream `/embeddings` payload: `text` becomes `input`;
/// `dimensions`/`encoding_format`/`user` pass through when present.
pub fn build_embeddings_payload(
    inputs: &Map<String, Value>,
    upstream_model: &str,
) -> Result<Map<String, Value>, AiError> {
    let text = inputs
        .get("text")
        .cloned()
        .ok_or_else(|| AiError::validation("embeddings input needs text"))?;
    if let Value::Array(ref items) = text {
        if items.is_empty() || items.len() > 2048 {
            return Err(AiError::validation(
                "embeddings text array must hold 1..=2048 entries",
            ));
        }
    }
    let mut out = Map::new();
    out.insert("input".into(), text);
    for key in ["dimensions", "encoding_format", "user"] {
        if let Some(v) = inputs.get(key) {
            out.insert(key.into(), v.clone());
        }
    }
    out.insert("model".into(), Value::from(upstream_model));
    Ok(out)
}

// ---- response translation ----

/// Non-streaming chat: OpenAI `{choices: [{message}], usage?}` → CF
/// `{"response": <content>, usage?}`; `tool_calls` pass through
/// verbatim when the model emits them (additive, forward-compatible).
pub fn translate_chat_json(upstream: &Value) -> Result<Value, AiError> {
    let choice = upstream
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .ok_or_else(|| AiError::upstream("upstream reply has no choices"))?;
    let message = choice
        .get("message")
        .ok_or_else(|| AiError::upstream("upstream reply choice has no message"))?;
    let mut out = Map::new();
    out.insert(
        "response".into(),
        message.get("content").cloned().unwrap_or(Value::Null),
    );
    if let Some(tool_calls) = message.get("tool_calls") {
        if !tool_calls.is_null() {
            out.insert("tool_calls".into(), tool_calls.clone());
        }
    }
    if let Some(usage) = upstream.get("usage") {
        if !usage.is_null() {
            out.insert("usage".into(), usage.clone());
        }
    }
    Ok(Value::Object(out))
}

/// Embeddings: OpenAI `{data: [{embedding, index}]}` sorted by index →
/// CF `{"shape": [n, dims], "data": [[...]]}`.
pub fn translate_embeddings_json(upstream: &Value) -> Result<Value, AiError> {
    let data = upstream
        .get("data")
        .and_then(|d| d.as_array())
        .ok_or_else(|| AiError::upstream("upstream embeddings reply has no data"))?;
    if data.len() > 2048 {
        return Err(AiError::upstream("upstream embeddings reply is too large"));
    }
    let mut rows: Vec<(u64, Vec<Value>)> = Vec::with_capacity(data.len());
    for entry in data {
        let index = entry
            .get("index")
            .and_then(|i| i.as_u64())
            .unwrap_or(rows.len() as u64);
        let embedding = entry
            .get("embedding")
            .and_then(|e| e.as_array())
            .ok_or_else(|| AiError::upstream("upstream embedding row is not an array"))?;
        rows.push((index, embedding.clone()));
    }
    rows.sort_by_key(|(index, _)| *index);
    let dims = rows.first().map(|(_, r)| r.len()).unwrap_or(0);
    if rows.iter().any(|(_, r)| r.len() != dims) {
        return Err(AiError::upstream(
            "upstream embedding rows disagree on dimensions",
        ));
    }
    let vectors: Vec<Value> = rows.into_iter().map(|(_, r)| Value::Array(r)).collect();
    Ok(json!({"shape": [vectors.len(), dims], "data": vectors}))
}

// ---- SSE stream translation ----

/// Stream terminal error — the upstream SSE died mid-flight. Carries
/// no detail because the SSE surface has no error channel; the cause
/// is logged provider-side.
#[derive(Debug)]
pub struct AiStreamError;
impl std::fmt::Display for AiStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ai upstream stream error")
    }
}
impl std::error::Error for AiStreamError {}

/// Byte stream item — `Err` ends the downstream response early.
pub type ByteStream =
    Pin<Box<dyn futures_core::Stream<Item = Result<bytes::Bytes, AiStreamError>> + Send>>;

/// Await the next item of a pinned stream — the `StreamExt::next`
/// combinator without the futures-util dependency.
async fn stream_next(stream: &mut ByteStream) -> Option<Result<bytes::Bytes, AiStreamError>> {
    std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await
}

/// Translate one upstream SSE `data:` payload into CF-shaped output
/// events appended to `out`. Returns true when the payload terminates
/// the stream (`[DONE]`). Public for the translation unit suite — the
/// stream driver (`sse_translate`) is the only production caller.
pub fn translate_sse_data(payload: &str, out: &mut Vec<u8>) -> bool {
    if payload == "[DONE]" {
        out.extend_from_slice(b"data: [DONE]\n\n");
        return true;
    }
    let Ok(chunk) = serde_json::from_str::<Value>(payload) else {
        // Unparseable upstream event — skip rather than poison the
        // downstream stream with bytes the shim cannot read either.
        return false;
    };
    // Usage-only final chunk (stream_options.include_usage): CF emits
    // `{"response": null, "usage": {...}}` in the same position.
    if let Some(usage) = chunk.get("usage") {
        if !usage.is_null() {
            let empty_choices = chunk
                .get("choices")
                .and_then(|c| c.as_array())
                .is_none_or(|c| c.is_empty());
            if empty_choices {
                let line = json!({"response": Value::Null, "usage": usage});
                out.extend_from_slice(format!("data: {line}\n\n").as_bytes());
                return false;
            }
        }
    }
    let Some(choices) = chunk.get("choices").and_then(|c| c.as_array()) else {
        return false;
    };
    for choice in choices {
        let Some(delta) = choice.get("delta") else {
            continue;
        };
        if let Some(content) = delta.get("content").and_then(|c| c.as_str()) {
            if !content.is_empty() {
                let line = json!({"response": content});
                out.extend_from_slice(format!("data: {line}\n\n").as_bytes());
            }
        }
        if let Some(tool_calls) = delta.get("tool_calls") {
            if tool_calls.is_array() {
                let line = json!({"tool_calls": tool_calls});
                out.extend_from_slice(format!("data: {line}\n\n").as_bytes());
            }
        }
    }
    false
}

/// Transform an upstream OpenAI-compatible SSE byte stream into the CF
/// Workers AI stream shape, event by event as bytes arrive. One
/// producer task owns the translation state; the bounded channel keeps
/// at most a few events of backlog (backpressure reaches the upstream
/// socket). `idle` bounds one upstream read — a stalled stream dies
/// instead of holding the tenant permit forever; downstream drop
/// cancels the task through the closed channel.
pub fn sse_translate(mut upstream: ByteStream, idle: Duration) -> ByteStream {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, AiStreamError>>(4);
    tokio::spawn(async move {
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut terminated = false;
        while !terminated {
            // Downstream drop cancels upstream even when recent lines
            // produced no output to send (the send below is the only
            // other closed-channel observation, and it is skipped
            // whenever `out` stays empty).
            if tx.is_closed() {
                return;
            }
            let item = match tokio::time::timeout(idle, stream_next(&mut upstream)).await {
                Ok(item) => item,
                Err(_) => {
                    tracing::warn!("ai upstream sse idle timeout — terminating stream");
                    break;
                }
            };
            let chunk = match item {
                Some(Ok(bytes)) => bytes,
                // Transport error mid-stream or clean end — either way
                // the translated output stops here.
                Some(Err(_)) => break,
                None => break,
            };
            buf.extend_from_slice(&chunk);
            // SSE frames are line-delimited; events end at blank lines.
            // Process every complete line; keep the partial tail.
            let mut out = Vec::new();
            let mut start = 0;
            for (i, b) in buf.iter().enumerate() {
                if *b != b'\n' {
                    continue;
                }
                let line = &buf[start..i];
                start = i + 1;
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if line.is_empty() {
                    continue;
                } else if let Some(payload) = line.strip_prefix(b"data:") {
                    let payload = payload.strip_prefix(b" ").unwrap_or(payload);
                    if translate_sse_data(&String::from_utf8_lossy(payload), &mut out) {
                        terminated = true;
                    }
                } else if line.starts_with(b":") {
                    // Keepalive comments forward verbatim so a quiet
                    // upstream still looks alive to the tenant.
                    out.extend_from_slice(line);
                    out.push(b'\n');
                }
                // `event:`/`id:`/`retry:` fields carry no meaning on
                // the CF shape and are dropped.
            }
            buf.drain(..start);
            if buf.len() > AI_SSE_LINE_MAX_BYTES {
                tracing::warn!("ai upstream sse line overrun — terminating stream");
                break;
            }
            if tx.is_closed() {
                // Downstream went away — cancel upstream.
                return;
            }
            if !out.is_empty() && tx.send(Ok(bytes::Bytes::from(out))).await.is_err() {
                // Downstream went away — cancel upstream.
                return;
            }
        }
        drop(tx);
    });
    Box::pin(ReceiverStream { rx })
}

/// SSE frames are line-delimited JSON; a single event line beyond this
/// is a protocol violation, not a payload.
pub const AI_SSE_LINE_MAX_BYTES: usize = 1024 * 1024;

/// Receiver adapter: the mpsc receiver as a `Stream` — the producer
/// task owns all translation state, so this stays trivial.
struct ReceiverStream {
    rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, AiStreamError>>,
}

impl futures_core::Stream for ReceiverStream {
    type Item = Result<bytes::Bytes, AiStreamError>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

/// One-shot stream yielding a single prepared chunk then EOF — the
/// dev backend's SSE answer (futures-core has no `iter` combinator).
struct OnceStream {
    chunk: Option<bytes::Bytes>,
}

impl futures_core::Stream for OnceStream {
    type Item = Result<bytes::Bytes, AiStreamError>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::task::Poll::Ready(self.chunk.take().map(Ok))
    }
}

/// reqwest `bytes_stream` adapter mapping transport errors to the
/// unit-error wire (the dispatch logs; the byte-level detail cannot
/// cross the SSE surface anyway).
struct ReqwestStream {
    inner: Pin<Box<dyn futures_core::Stream<Item = Result<bytes::Bytes, reqwest::Error>> + Send>>,
}

impl futures_core::Stream for ReqwestStream {
    type Item = Result<bytes::Bytes, AiStreamError>;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(bytes))) => std::task::Poll::Ready(Some(Ok(bytes))),
            std::task::Poll::Ready(Some(Err(e))) => {
                tracing::warn!(error = %e, "ai upstream sse transport error");
                std::task::Poll::Ready(Some(Err(AiStreamError)))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

// ---- backends ----

/// One upstream invocation result: either a complete JSON document or
/// the live upstream SSE byte stream (OpenAI-shaped — translation to
/// the CF shape happens in the shared layer).
pub enum UpstreamResult {
    /// Buffered JSON reply.
    Json(Value),
    /// Live upstream SSE byte stream (pre-translation).
    Sse(ByteStream),
}

/// One upstream implementation, configured per provider instance via
/// `[ai]` — per-binding routing can layer on later without changing
/// this trait (email precedent).
#[async_trait::async_trait]
pub trait AiBackend: Send + Sync {
    /// POST `payload` to `{endpoint}/{path}`; non-2xx becomes a typed
    /// [`AiError`] quoting the upstream body (truncated).
    async fn invoke(&self, path: &str, payload: &Value) -> Result<UpstreamResult, AiError>;
}

/// Dev adapter: deterministic local answers, never leaves the process.
/// Streams a real SSE shape for streaming chat so `of dev` exercises
/// the streaming path end to end.
pub struct LogBackend;

#[async_trait::async_trait]
impl AiBackend for LogBackend {
    async fn invoke(&self, path: &str, payload: &Value) -> Result<UpstreamResult, AiError> {
        let model = payload.get("model").and_then(|m| m.as_str()).unwrap_or("");
        match path {
            "chat/completions" => {
                let stream = payload
                    .get("stream")
                    .and_then(|s| s.as_bool())
                    .unwrap_or(false);
                let user_text = payload
                    .get("messages")
                    .and_then(|m| m.as_array())
                    .and_then(|a| a.last())
                    .and_then(|m| m.get("content"))
                    .map(|c| match c {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                let answer = format!("log backend echo ({model}): {user_text}");
                tracing::info!(model, "ai backend=log: captured chat (no upstream)");
                if stream {
                    // OpenAI-shaped SSE — the shared translation layer
                    // turns it into the CF shape like any upstream's.
                    let mut body = String::new();
                    let mut index = 0u32;
                    for piece in answer.split_inclusive(' ') {
                        let chunk = json!({
                            "id": "chatcmpl-log", "object": "chat.completion.chunk",
                            "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": null}]
                        });
                        body.push_str(&format!("data: {chunk}\n\n"));
                        index += 1;
                    }
                    let _ = index;
                    let usage = json!({
                        "id": "chatcmpl-log", "object": "chat.completion.chunk", "choices": [],
                        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                    });
                    body.push_str(&format!("data: {usage}\n\n"));
                    body.push_str("data: [DONE]\n\n");
                    return Ok(UpstreamResult::Sse(Box::pin(OnceStream {
                        chunk: Some(bytes::Bytes::from(body)),
                    })));
                }
                Ok(UpstreamResult::Json(json!({
                    "id": "chatcmpl-log",
                    "object": "chat.completion",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": answer},
                        "finish_reason": "stop"
                    }],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                })))
            }
            "embeddings" => {
                let n = match payload.get("input") {
                    Some(Value::Array(a)) => a.len(),
                    _ => 1,
                };
                tracing::info!(model, rows = n, "ai backend=log: captured embeddings");
                let data: Vec<Value> = (0..n)
                    .map(|i| {
                        json!({"index": i, "object": "embedding", "embedding": [0.0, 0.0, 0.0]})
                    })
                    .collect();
                Ok(UpstreamResult::Json(
                    json!({"object": "list", "data": data}),
                ))
            }
            _ => Err(AiError::upstream("log backend: unknown path")),
        }
    }
}

/// OpenAI-compatible HTTPS adapter — covers OpenRouter, Cloudflare AI
/// Gateway (`/openai` or any provider suffix), OpenAI itself and every
/// compatible endpoint; the only difference is configuration.
pub struct OpenAiCompatBackend {
    client: reqwest::Client,
    endpoint: String,
    api_key: Option<String>,
    /// Overall bound for a buffered exchange: time-to-response-headers
    /// plus the body read. Streaming replies are exempt from the body
    /// half and run under the per-read idle timeout in [`sse_translate`].
    headers_timeout: Duration,
    /// Largest upstream body accepted in the buffered path.
    max_response_bytes: usize,
}

impl OpenAiCompatBackend {
    pub fn new(
        endpoint: String,
        api_key: Option<String>,
        headers_timeout: Duration,
    ) -> Result<Self, AiError> {
        // NOTE: no client-level total timeout — it would cover body
        // streaming and kill long generations. Deadlines apply at the
        // send() await (headers plus the buffered body read) and
        // per-read in the SSE pump.
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| AiError::unavailable(format!("ai upstream client: {e}")))?;
        Ok(Self {
            client,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            api_key,
            headers_timeout,
            max_response_bytes: AI_MAX_RESPONSE_BYTES,
        })
    }
}

#[async_trait::async_trait]
impl AiBackend for OpenAiCompatBackend {
    async fn invoke(&self, path: &str, payload: &Value) -> Result<UpstreamResult, AiError> {
        let url = format!("{}/{}", self.endpoint, path);
        let mut req = self.client.post(&url);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }
        // One budget covers the buffered exchange: `headers_timeout`
        // bounds time-to-headers, and whatever remains bounds the body
        // read. Without the body half, an upstream that sends headers
        // and then stalls would pin both dispatch permits until the
        // facade (or the tenant) gives up.
        let started = tokio::time::Instant::now();
        let resp = match tokio::time::timeout(self.headers_timeout, req.json(payload).send()).await
        {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => return Err(AiError::upstream(format!("ai upstream unreachable: {e}"))),
            Err(_) => return Err(AiError::timeout("ai upstream response headers timeout")),
        };
        let remaining = self.headers_timeout.saturating_sub(started.elapsed());
        let status = resp.status();
        if !status.is_success() {
            // A stalled error body must not hold the request open: drop
            // it and surface the status-only message instead.
            let text = tokio::time::timeout(
                remaining,
                read_upstream_text(resp, AI_UPSTREAM_ERROR_TEXT_MAX),
            )
            .await
            .unwrap_or_default();
            let message = if text.is_empty() {
                format!("ai upstream rejected the request (HTTP {status})")
            } else {
                format!("ai upstream HTTP {status}: {text}")
            };
            // 429 keeps its status (retryable signal); other upstream
            // failures surface as bad gateway with the upstream status
            // quoted in the message.
            let out_status = if status.as_u16() == 429 { 429 } else { 502 };
            return Err(AiError::new(out_status, 5003, message));
        }
        let is_sse = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"));
        if is_sse {
            return Ok(UpstreamResult::Sse(Box::pin(ReqwestStream {
                inner: Box::pin(resp.bytes_stream()),
            })));
        }
        let bytes = match tokio::time::timeout(
            remaining,
            read_upstream_capped(resp, self.max_response_bytes),
        )
        .await
        {
            Ok(result) => result?,
            Err(_) => return Err(AiError::timeout("ai upstream response body timeout")),
        };
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| AiError::upstream("upstream reply is not valid JSON"))?;
        Ok(UpstreamResult::Json(value))
    }
}

/// Read an upstream error body as bounded lossy text.
async fn read_upstream_text(resp: reqwest::Response, cap: usize) -> String {
    match read_upstream_capped(resp, cap).await {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        Err(_) => String::new(),
    }
}

/// Read an upstream body with a hard cap (chunked, so a lying
/// content-length cannot grow the buffer).
async fn read_upstream_capped(
    mut resp: reqwest::Response,
    cap: usize,
) -> Result<bytes::Bytes, AiError> {
    if resp.content_length().is_some_and(|n| n as usize > cap) {
        return Err(AiError::upstream("upstream reply too large"));
    }
    let mut out = bytes::BytesMut::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AiError::upstream(format!("upstream read failed: {e}")))?
    {
        if out.len() + chunk.len() > cap {
            return Err(AiError::upstream("upstream reply too large"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out.freeze())
}

// ---- adapter construction ----

/// Build the configured backend from `[ai]` config. Secrets are env-var
/// NAMES, never inline values (email precedent): named cloud backends
/// (openai/openrouter/cf-ai-gateway) require the key at startup;
/// `openai-compatible` honors it when set and sends no auth header when
/// not (local inference servers). Startup fails closed on a bad config
/// rather than booting a silently broken route.
pub fn adapter_from_config(
    cfg: &crate::config::AiConfig,
) -> Result<(Arc<dyn AiBackend>, Duration), String> {
    let headers_timeout = Duration::from_millis(cfg.timeout_ms);
    let idle = Duration::from_millis(cfg.sse_idle_timeout_ms);
    if cfg.timeout_ms == 0 || cfg.timeout_ms > 600_000 {
        return Err("ai timeoutMs must be within 1..=600000".into());
    }
    if cfg.sse_idle_timeout_ms == 0 || cfg.sse_idle_timeout_ms > 600_000 {
        return Err("ai sseIdleTimeoutMs must be within 1..=600000".into());
    }
    for (alias, target) in &cfg.models {
        for (what, value) in [("model alias", alias), ("upstream model", target)] {
            if value.is_empty()
                || value.len() > 256
                || value.bytes().any(|b| b <= 0x20 || b == 0x7f)
            {
                return Err(format!("ai models: invalid {what} `{value}`"));
            }
        }
    }
    let env_secret =
        |name: &str| -> Option<String> { std::env::var(name).ok().filter(|v| !v.is_empty()) };
    let backend: Arc<dyn AiBackend> = match cfg.backend.as_str() {
        "log" => {
            if cfg.endpoint.is_some() {
                return Err("ai backend=log takes no endpoint".into());
            }
            Arc::new(LogBackend)
        }
        named @ ("openai" | "openrouter" | "cf-ai-gateway" | "openai-compatible") => {
            let default_endpoint = match named {
                "openai" => Some("https://api.openai.com/v1"),
                "openrouter" => Some("https://openrouter.ai/api/v1"),
                _ => None,
            };
            let endpoint = match cfg
                .endpoint
                .clone()
                .or_else(|| default_endpoint.map(str::to_string))
            {
                Some(e) => e,
                None => {
                    return Err(format!(
                        "ai backend={named} requires `endpoint` (the OpenAI-compatible base URL)"
                    ))
                }
            };
            if !endpoint.starts_with("https://") && !endpoint.starts_with("http://") {
                return Err("ai endpoint must be an http(s) URL".into());
            }
            let key = env_secret(&cfg.api_key_env);
            if key.is_none() && named != "openai-compatible" {
                return Err(format!(
                    "ai backend={named}: env {} unset or empty",
                    cfg.api_key_env
                ));
            }
            Arc::new(
                OpenAiCompatBackend::new(endpoint, key, headers_timeout).map_err(|e| e.message)?,
            )
        }
        other => {
            return Err(format!(
            "ai backend `{other}` invalid (log|openai|openrouter|cf-ai-gateway|openai-compatible)"
        ))
        }
    };
    Ok((backend, idle))
}

// ---- dispatch ----

/// Provider-side AI service state: the configured upstream adapter
/// plus the signed-state-independent knobs the dispatch needs.
pub struct AiService {
    /// Upstream adapter (`[ai]` config).
    pub backend: Arc<dyn AiBackend>,
    /// `[ai.models]` alias map (`*` = wildcard).
    pub model_map: std::collections::BTreeMap<String, String>,
    /// Inject `stream_options.include_usage` on streaming chat.
    pub include_usage: bool,
    /// Per-read idle bound on the upstream SSE pump.
    pub sse_idle: Duration,
}

/// One fully translated inference outcome ready for the wire.
pub enum AiOutcome {
    /// JSON body (`application/json`).
    Json(Value),
    /// CF-shaped SSE byte stream (`text/event-stream`).
    Sse(ByteStream),
}

/// Execute one `/run` call against the backend: detect the task, map
/// the model, build the upstream payload, invoke, translate.
pub async fn run(
    backend: &Arc<dyn AiBackend>,
    model_map: &std::collections::BTreeMap<String, String>,
    include_usage: bool,
    sse_idle: Duration,
    input: &RunInput,
) -> Result<AiOutcome, AiError> {
    let upstream_model = resolve_model(model_map, &input.model);
    match detect_task(&input.inputs)? {
        AiTask::Chat => {
            let (payload, stream) =
                build_chat_payload(&input.inputs, upstream_model, include_usage)?;
            match backend
                .invoke("chat/completions", &Value::Object(payload))
                .await?
            {
                UpstreamResult::Json(value) if !stream => {
                    Ok(AiOutcome::Json(translate_chat_json(&value)?))
                }
                UpstreamResult::Sse(bytes) if stream => {
                    Ok(AiOutcome::Sse(sse_translate(bytes, sse_idle)))
                }
                UpstreamResult::Json(_) => Err(AiError::upstream(
                    "upstream answered a streaming request with JSON",
                )),
                UpstreamResult::Sse(_) => Err(AiError::upstream(
                    "upstream answered a non-streaming request with SSE",
                )),
            }
        }
        AiTask::Embeddings => {
            let payload = build_embeddings_payload(&input.inputs, upstream_model)?;
            match backend
                .invoke("embeddings", &Value::Object(payload))
                .await?
            {
                UpstreamResult::Json(value) => {
                    Ok(AiOutcome::Json(translate_embeddings_json(&value)?))
                }
                UpstreamResult::Sse(_) => {
                    Err(AiError::upstream("upstream embeddings reply was SSE"))
                }
            }
        }
    }
}

/// The `[ai.models]` catalog surfaced on `GET /ai-api/models/search` —
/// one entry per configured alias plus the upstream target it maps to.
pub fn models_catalog(model_map: &std::collections::BTreeMap<String, String>) -> Value {
    let mut entries: Vec<Value> = model_map
        .iter()
        .filter(|(alias, _)| alias.as_str() != "*")
        .map(|(alias, target)| {
            let task = if alias.contains("embed") || alias.contains("bge") || alias.contains("e5") {
                "text-embeddings"
            } else {
                "text-generation"
            };
            json!({
                "id": alias,
                "source": 1,
                "name": alias,
                "description": format!("mapped to upstream model {target}"),
                "task": {"id": task, "name": task, "description": ""},
                "tags": [],
                "properties": [],
            })
        })
        .collect();
    entries.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    json!({"result": entries})
}
