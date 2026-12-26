//! The AI Gateway module through the real proxy, against local fake
//! providers (no external call is made): OpenAI-format passthrough with
//! streamed usage, Anthropic and Gemini translation, Ollama, refusals of
//! what cannot be translated, fallback only before anything billable
//! happened, cancellation when the client goes away, budgets under
//! concurrency and across a restart, key files, address checks, and the
//! module switch.

#![cfg(feature = "ai-gateway")]

mod common;

use bytes::Bytes;
use common::*;
use http::{Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ployrix_gateway::Gateway;
use ployrix_gateway::ai_gateway::usage::{GroupBy, Query, Window};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

/// The key of the test consumer `acme` (id `0123456789abcdef`).
const KEY: &str =
    "pgk_0123456789abcdef_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
/// The provider key the fakes expect (a test value, written per test).
const PROVIDER_KEY: &str = "sk-test-provider-key";

fn hash(key: &str) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    format!(
        "sha256:{}",
        d.as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

/// How a fake answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    /// Answers every call with this status.
    Status(u16),
    /// OpenAI format without a usage object.
    NoUsage,
    /// Streams one chunk, then breaks the connection.
    StreamBreak,
    /// Streams one chunk, then waits forever.
    StreamHang,
    /// Waits this long before answering.
    Slow(u64),
    /// A non-streamed answer whose body starts and then stops coming.
    BodyHang,
    /// A non-streamed answer larger than 2 KiB.
    Big,
}

/// One call a fake received.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    body: Value,
    headers: http::HeaderMap,
}

#[derive(Debug)]
struct FakeState {
    mode: Mutex<Mode>,
    seen: Mutex<Vec<Seen>>,
    /// A streamed answer's body was dropped (its connection closed).
    dropped: Arc<AtomicBool>,
    /// Senders kept open by `StreamHang`.
    held: Mutex<Vec<mpsc::Sender<Result<Bytes, std::io::Error>>>>,
}

/// A fake provider on 127.0.0.1 answering in OpenAI, Anthropic or Gemini
/// format by path.
struct Fake {
    addr: SocketAddr,
    state: Arc<FakeState>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    async fn start(mode: Mode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let state = Arc::new(FakeState {
            mode: Mutex::new(mode),
            seen: Mutex::new(Vec::new()),
            dropped: Arc::new(AtomicBool::new(false)),
            held: Mutex::new(Vec::new()),
        });
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    return;
                };
                let st = st.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| answer(req, st.clone()));
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        Self { addr, state, task }
    }

    fn calls(&self) -> usize {
        self.state.seen.lock().expect("lock").len()
    }

    fn last(&self) -> Seen {
        self.state
            .seen
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .expect("a call")
    }

    fn set(&self, m: Mode) {
        *self.state.mode.lock().expect("lock") = m;
    }

    fn url(&self, prefix: &str) -> String {
        format!("http://{}{prefix}", self.addr)
    }
}

/// A streamed body fed by a channel; notes when it is dropped.
struct ChanBody {
    rx: mpsc::Receiver<Result<Bytes, std::io::Error>>,
    dropped: Arc<AtomicBool>,
}

impl http_body::Body for ChanBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        self.rx.poll_recv(cx).map(|o| o.map(|r| r.map(Frame::data)))
    }
}

impl Drop for ChanBody {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

type FakeBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn full_body(v: &Value) -> FakeBody {
    Full::new(Bytes::from(v.to_string()))
        .map_err(|never| match never {})
        .boxed()
}

fn sse(events: Vec<String>) -> Vec<Bytes> {
    events
        .into_iter()
        .map(|e| Bytes::from(format!("data: {e}\n\n")))
        .collect()
}

async fn answer(
    req: Request<Incoming>,
    st: Arc<FakeState>,
) -> Result<Response<FakeBody>, Infallible> {
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_default();
    let headers = req.headers().clone();
    let bytes = req
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    st.seen.lock().expect("lock").push(Seen {
        path: path.clone(),
        body: body.clone(),
        headers,
    });
    let mode = *st.mode.lock().expect("lock");
    if let Mode::Status(s) = mode {
        // Auth and limit answers echo the key, as real providers do.
        let message = match s {
            401 | 403 | 429 => format!("Incorrect API key provided: {PROVIDER_KEY}"),
            _ => "fake failure".to_owned(),
        };
        let mut r = Response::new(full_body(&json!({"error": {"message": message}})));
        *r.status_mut() = StatusCode::from_u16(s).expect("status");
        if s == 429 {
            r.headers_mut()
                .insert("retry-after", http::HeaderValue::from_static("7"));
        }
        return Ok(r);
    }
    if let Mode::Slow(ms) = mode {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    let stream = body["stream"] == true || path.contains(":streamGenerateContent");
    let ok = |v: Value| Ok(Response::new(full_body(&v)));
    if path.ends_with("/models") {
        if path.starts_with("/gem") {
            return ok(json!({"models": [{"name": "models/gemini-x"}]}));
        }
        return ok(json!({"object": "list", "data": [{"id": "m-1"}, {"id": "m-2"}]}));
    }
    let chunks: Vec<Bytes> = if path.ends_with("/chat/completions") {
        let chunk = |delta: Value, finish: Value| {
            json!({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": body["model"],
                   "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
            .to_string()
        };
        if !stream && mode == Mode::BodyHang {
            let (tx, rx) = mpsc::channel(1);
            let _ = tx.send(Ok(Bytes::from_static(b"{\"id\": \"c1\", "))).await;
            st.held.lock().expect("lock").push(tx);
            return Ok(Response::new(
                ChanBody {
                    rx,
                    dropped: st.dropped.clone(),
                }
                .boxed(),
            ));
        }
        if !stream && mode == Mode::Big {
            return ok(
                json!({"id": "c1", "object": "chat.completion", "created": 1,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "x".repeat(2048)},
                             "finish_reason": "stop"}]}),
            );
        }
        if !stream {
            let mut v = json!({"id": "c1", "object": "chat.completion", "created": 1, "model": body["model"],
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello"}, "finish_reason": "stop"}]});
            if mode != Mode::NoUsage {
                v["usage"] = json!({"prompt_tokens": 11, "completion_tokens": 2, "total_tokens": 13,
                                    "prompt_tokens_details": {"cached_tokens": 4}});
            }
            return ok(v);
        }
        let mut e = vec![
            chunk(json!({"role": "assistant", "content": "Hel"}), Value::Null),
            chunk(json!({"content": "lo"}), Value::Null),
            chunk(json!({}), json!("stop")),
        ];
        if body["stream_options"]["include_usage"] == true && mode != Mode::NoUsage {
            e.push(json!({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": body["model"],
                          "choices": [], "usage": {"prompt_tokens": 11, "completion_tokens": 2, "total_tokens": 13}})
                .to_string());
        }
        e.push("[DONE]".into());
        sse(e)
    } else if path.ends_with("/embeddings") {
        return ok(json!({"object": "list", "model": body["model"],
            "data": [{"object": "embedding", "index": 0, "embedding": [0.1, 0.2]}],
            "usage": {"prompt_tokens": 3, "total_tokens": 3}}));
    } else if path.ends_with("/messages") {
        if !stream {
            return ok(
                json!({"id": "msg_1", "type": "message", "role": "assistant", "model": body["model"],
                "content": [{"type": "text", "text": "Hello"}], "stop_reason": "end_turn",
                "usage": {"input_tokens": 12, "output_tokens": 3}}),
            );
        }
        let mut out = Vec::new();
        for v in [
            json!({"type": "message_start", "message": {"id": "msg_1", "model": body["model"], "usage": {"input_tokens": 12, "output_tokens": 1}}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hel"}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "lo"}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 3}}),
            json!({"type": "message_stop"}),
        ] {
            out.push(Bytes::from(format!(
                "event: {}\ndata: {v}\n\n",
                v["type"].as_str().unwrap_or("")
            )));
        }
        out
    } else if path.contains(":generateContent") || path.contains(":streamGenerateContent") {
        let usage = json!({"promptTokenCount": 7, "candidatesTokenCount": 2, "totalTokenCount": 9});
        if !stream {
            return ok(
                json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Hello"}]},
                "finishReason": "STOP"}], "usageMetadata": usage, "modelVersion": "gemini-x", "responseId": "r1"}),
            );
        }
        sse(vec![
            json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Hel"}]}}], "responseId": "r1"}).to_string(),
            json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "lo"}]}, "finishReason": "STOP"}],
                   "usageMetadata": usage}).to_string(),
        ])
    } else if path.contains(":batchEmbedContents") {
        return ok(json!({"embeddings": [{"values": [0.5, 0.25]}]}));
    } else {
        let mut r = Response::new(full_body(&json!({"error": "unknown path"})));
        *r.status_mut() = StatusCode::NOT_FOUND;
        return Ok(r);
    };
    let (tx, rx) = mpsc::channel(16);
    let body = ChanBody {
        rx,
        dropped: st.dropped.clone(),
    };
    match mode {
        Mode::StreamBreak | Mode::StreamHang => {
            let first = chunks.into_iter().next().unwrap_or_default();
            let _ = tx.send(Ok(first)).await;
            if mode == Mode::StreamBreak {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = tx.send(Err(std::io::Error::other("cut"))).await;
                });
            } else {
                st.held.lock().expect("lock").push(tx);
            }
        }
        _ => {
            tokio::spawn(async move {
                for c in chunks {
                    if tx.send(Ok(c)).await.is_err() {
                        return;
                    }
                }
            });
        }
    }
    let mut r = Response::new(body.boxed());
    r.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/event-stream"),
    );
    Ok(r)
}

/// A provider key file with mode 0600.
fn key_file(dir: &TempDir) -> String {
    let p = dir.path().join("provider.key");
    std::fs::write(&p, format!("{PROVIDER_KEY}\n")).expect("write key");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    p.to_string_lossy().into_owned()
}

fn provider(id: &str, kind: &str, base_url: &str, key: Option<&str>) -> Value {
    let mut p = json!({"id": id, "kind": kind, "base_url": base_url,
                       "allow_private_addresses": true, "first_byte_timeout_ms": 5000,
                       "idle_timeout_ms": 5000});
    if let Some(k) = key {
        p["api_key_file"] = json!(k);
    }
    p
}

fn doc(ai: Value, upstream: Option<SocketAddr>) -> Value {
    let mut routes = vec![
        json!({"id": "ai", "tenant": "t", "listeners": ["web"], "hosts": ["ai.test"],
        "middlewares": {"api_key": {}}, "action": {"type": "ai"}}),
    ];
    let mut d = json!({
        "version": 1,
        "listeners": [{"name": "web", "address": "127.0.0.1:0", "protocol": "http"}],
        "api_gateway": {"consumers": [{"id": "acme", "name": "Acme",
            "api_keys": [{"id": "0123456789abcdef", "hash": hash(KEY)}]}]},
        "ai_gateway": ai,
    });
    if let Some(up) = upstream {
        routes.push(
            json!({"id": "plain", "tenant": "t", "listeners": ["web"], "hosts": ["plain.test"],
            "action": {"type": "forward", "upstream": "u"}}),
        );
        d["upstreams"] =
            json!([{"id": "u", "tenant": "t", "targets": [{"address": up.to_string()}]}]);
    }
    d["routes"] = json!(routes);
    d
}

fn model(name: &str, caps: &[&str], targets: Vec<(&str, &str)>, fallbacks: &[&str]) -> Value {
    json!({"name": name, "capabilities": caps,
           "targets": targets.into_iter().map(|(p, m)| json!({"provider": p, "model": m})).collect::<Vec<_>>(),
           "fallbacks": fallbacks})
}

async fn start(d: Value) -> (Arc<Gateway>, HttpClient) {
    let gw = Gateway::new(None);
    gw.apply(config(d)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    (gw, c)
}

async fn post(c: &HttpClient, path: &str, body: Value) -> (StatusCode, Value, http::HeaderMap) {
    let (s, b, h) = c
        .send(
            "ai.test",
            http::Method::POST,
            path,
            Bytes::from(body.to_string()),
            &[
                ("authorization", &format!("Bearer {KEY}")),
                ("content-type", "application/json"),
            ],
        )
        .await;
    let v = serde_json::from_str(&b).unwrap_or(Value::String(b));
    (s, v, h)
}

async fn post_raw(c: &HttpClient, body: Value) -> (StatusCode, String, http::HeaderMap) {
    c.send(
        "ai.test",
        http::Method::POST,
        "/v1/chat/completions",
        Bytes::from(body.to_string()),
        &[
            ("authorization", &format!("Bearer {KEY}")),
            ("content-type", "application/json"),
        ],
    )
    .await
}

/// The `data:` payloads of an SSE answer.
fn events(text: &str) -> Vec<String> {
    text.split("\n\n")
        .filter_map(|e| e.strip_prefix("data: "))
        .map(str::to_owned)
        .collect()
}

fn usage(gw: &Gateway, group_by: GroupBy) -> Value {
    gw.ai_shared()
        .runtime()
        .expect("runtime")
        .usage_report(&Query {
            window: Window::Total,
            group_by,
            tenant: None,
            consumer: None,
            limit: 50,
        })
}

fn hello() -> Value {
    json!({"model": "smart", "messages": [{"role": "user", "content": "Say hello"}]})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn openai_passthrough_with_streamed_usage_and_models() {
    let dir = TempDir::new("ai-openai");
    let key = key_file(&dir);
    let f = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("oai", "openai", &f.url("/v1"), Some(&key))],
        "models": [model("smart", &["chat", "streaming"], vec![("oai", "gpt-up")], &[]),
                   model("embed", &["embeddings"], vec![("oai", "emb-up")], &[])],
        "pricing": [{"provider": "oai", "model": "gpt-up", "versions": [
            {"since": 0, "input": "2.00", "output": "10.00", "cached_input": "1.00"}]}]
    });
    let (gw, c) = start(doc(ai, None)).await;

    // Non-streamed: the provider's own answer; the upstream model and an
    // output limit are filled in; the key goes as a bearer token.
    let (s, v, h) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["choices"][0]["message"]["content"], "Hello");
    assert_eq!(v["usage"]["prompt_tokens"], 11);
    assert_eq!(h["x-ployrix-ai-provider"], "oai");
    assert_eq!(h["x-ployrix-ai-model"], "gpt-up");
    assert_eq!(h["x-ployrix-ai-max-tokens"], "4096");
    let seen = f.last();
    assert_eq!(seen.path, "/v1/chat/completions");
    assert_eq!(seen.body["model"], "gpt-up");
    assert_eq!(seen.body["max_completion_tokens"], 4096);
    assert_eq!(
        seen.headers["authorization"],
        format!("Bearer {PROVIDER_KEY}")
    );
    // The caller's own key never reaches the provider.
    assert!(!format!("{:?}", seen.headers).contains(KEY));

    // Streamed without include_usage: the gateway asks for usage, reads
    // it, and leaves the usage chunk out of what the client gets.
    let mut req = hello();
    req["stream"] = json!(true);
    let (s, text, h) = post_raw(&c, req.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["content-type"], "text/event-stream");
    assert_eq!(f.last().body["stream_options"]["include_usage"], true);
    let ev = events(&text);
    assert_eq!(ev.last().map(String::as_str), Some("[DONE]"));
    assert!(!text.contains("\"usage\""), "{text}");
    let content: String = ev
        .iter()
        .filter_map(|e| serde_json::from_str::<Value>(e).ok())
        .filter_map(|v| {
            v["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(content, "Hello");

    // With include_usage the client gets the usage chunk.
    req["stream_options"] = json!({"include_usage": true});
    let (_, text, _) = post_raw(&c, req).await;
    assert!(text.contains("\"completion_tokens\":2"), "{text}");

    // Embeddings and the model list.
    let (s, v, _) = post(
        &c,
        "/v1/embeddings",
        json!({"model": "embed", "input": "hi"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(f.last().body["model"], "emb-up");
    let (s, b, _) = c
        .send(
            "ai.test",
            http::Method::GET,
            "/v1/models",
            Bytes::new(),
            &[("authorization", &format!("Bearer {KEY}"))],
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let names: Vec<String> = serde_json::from_str::<Value>(&b).expect("json")["data"]
        .as_array()
        .expect("list")
        .iter()
        .map(|m| m["id"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(names, ["embed", "smart"]);
    // The capability check: chat on the embeddings model is refused.
    let (s, v, _) = post(
        &c,
        "/v1/chat/completions",
        json!({"model": "embed", "messages": [{"role": "user", "content": "x"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "model_capability");

    // Counted with the provider's numbers (not estimated), priced:
    // 3 chat calls of 11 prompt (4 cached on the first) + 2 completion.
    let u = usage(&gw, GroupBy::Model);
    let smart = u["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .find(|r| r["model"] == "smart")
        .cloned()
        .expect("row");
    assert_eq!(smart["requests"], 3);
    assert_eq!(smart["prompt_tokens"], 33);
    assert_eq!(smart["completion_tokens"], 6);
    assert_eq!(smart["cached_tokens"], 4);
    assert_eq!(smart["estimated_token_requests"], 0);
    // Per million tokens: (7×2 + 4×1 + 2×10) + 2 × (11×2 + 2×10) = 122,
    // so $0.000122.
    assert_eq!(smart["estimated_cost"], "0.000122");
    assert_eq!(
        u["cost_note"],
        "estimates from the configured price tables, not invoices"
    );

    // The connection test lists models (free).
    let p = gw
        .ai_shared()
        .runtime()
        .expect("rt")
        .provider("oai")
        .expect("provider");
    assert_eq!(
        p.list_models(1 << 20).await.expect("models"),
        ["m-1", "m-2"]
    );
    assert_eq!(f.last().path, "/v1/models");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anthropic_is_translated_both_ways() {
    let dir = TempDir::new("ai-anthropic");
    let key = key_file(&dir);
    let f = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("claude", "anthropic", &f.url("/anth"), Some(&key))],
        "models": [model("smart", &["chat", "streaming", "tools"], vec![("claude", "claude-up")], &[])]
    });
    let (gw, c) = start(doc(ai, None)).await;
    let req = json!({"model": "smart", "max_tokens": 50, "stop": ["END"], "temperature": 0.5,
        "messages": [{"role": "system", "content": "Be brief."},
                     {"role": "user", "content": "Weather?"}],
        "tools": [{"type": "function", "function": {"name": "weather",
            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}}]});
    let (s, v, h) = post(&c, "/v1/chat/completions", req.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(h.get("x-ployrix-ai-max-tokens").is_none());
    let seen = f.last();
    assert_eq!(seen.path, "/anth/messages");
    assert_eq!(seen.headers["x-api-key"], PROVIDER_KEY);
    assert_eq!(seen.headers["anthropic-version"], "2023-06-01");
    assert!(seen.headers.get("authorization").is_none());
    let b = &seen.body;
    assert_eq!(b["model"], "claude-up");
    assert_eq!(b["max_tokens"], 50);
    assert_eq!(b["system"], json!([{"type": "text", "text": "Be brief."}]));
    assert_eq!(b["stop_sequences"], json!(["END"]));
    assert_eq!(
        b["messages"],
        json!([{"role": "user", "content": [{"type": "text", "text": "Weather?"}]}])
    );
    assert_eq!(b["tools"][0]["name"], "weather");
    assert_eq!(
        b["tools"][0]["input_schema"]["properties"]["city"]["type"],
        "string"
    );
    assert_eq!(v["object"], "chat.completion");
    assert_eq!(v["choices"][0]["message"]["content"], "Hello");
    assert_eq!(v["choices"][0]["finish_reason"], "stop");
    assert_eq!(v["usage"]["prompt_tokens"], 12);
    assert_eq!(v["usage"]["completion_tokens"], 3);

    // Streamed: Anthropic's events become OpenAI chunks.
    let mut sreq = req.clone();
    sreq["stream"] = json!(true);
    sreq["stream_options"] = json!({"include_usage": true});
    let (s, text, _) = post_raw(&c, sreq).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(f.last().body["stream"], true);
    let ev = events(&text);
    assert_eq!(ev.last().map(String::as_str), Some("[DONE]"));
    let parsed: Vec<Value> = ev
        .iter()
        .filter_map(|e| serde_json::from_str(e).ok())
        .collect();
    let content: String = parsed
        .iter()
        .filter_map(|v| {
            v["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(content, "Hello");
    assert!(
        parsed.iter().any(|v| v["usage"]["completion_tokens"] == 3),
        "{text}"
    );

    // What Anthropic cannot take is refused, listed, and not sent.
    let before = f.calls();
    let mut bad = req;
    bad["logprobs"] = json!(true);
    bad["n"] = json!(2);
    let (s, v, _) = post(&c, "/v1/chat/completions", bad).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["code"], "unsupported_parameter");
    let listed = v["error"]["unsupported"].to_string();
    assert!(
        listed.contains("logprobs") && listed.contains('n'),
        "{listed}"
    );
    assert_eq!(f.calls(), before);
    // Anthropic has no embeddings.
    let u = usage(&gw, GroupBy::Provider);
    assert_eq!(u["rows"][0]["provider"], "claude");
    assert_eq!(u["rows"][0]["requests"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gemini_is_translated_and_ollama_needs_no_key() {
    let dir = TempDir::new("ai-gemini");
    let key = key_file(&dir);
    let g = Fake::start(Mode::Normal).await;
    let o = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("gem", "gemini", &g.url("/gem"), Some(&key)),
                      provider("local", "ollama", &o.url("/v1"), None)],
        "models": [model("smart", &["chat", "streaming"], vec![("gem", "gemini-x")], &[]),
                   model("llama", &["chat"], vec![("local", "llama3.1:8b")], &[]),
                   model("embed", &["embeddings"], vec![("gem", "text-embedding-x")], &[])]
    });
    let (_gw, c) = start(doc(ai, None)).await;
    let req = json!({"model": "smart", "max_tokens": 64, "stop": ["END"],
        "messages": [{"role": "system", "content": "Be brief."}, {"role": "user", "content": "Hi"}]});
    let (s, v, _) = post(&c, "/v1/chat/completions", req.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let seen = g.last();
    assert_eq!(seen.path, "/gem/models/gemini-x:generateContent");
    assert_eq!(seen.headers["x-goog-api-key"], PROVIDER_KEY);
    assert_eq!(
        seen.body["systemInstruction"]["parts"][0]["text"],
        "Be brief."
    );
    assert_eq!(
        seen.body["contents"],
        json!([{"role": "user", "parts": [{"text": "Hi"}]}])
    );
    assert_eq!(seen.body["generationConfig"]["maxOutputTokens"], 64);
    assert_eq!(
        seen.body["generationConfig"]["stopSequences"],
        json!(["END"])
    );
    assert_eq!(v["choices"][0]["message"]["content"], "Hello");
    assert_eq!(v["usage"]["prompt_tokens"], 7);
    assert_eq!(v["usage"]["completion_tokens"], 2);

    let mut sreq = req;
    sreq["stream"] = json!(true);
    let (s, text, _) = post_raw(&c, sreq).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        g.last().path,
        "/gem/models/gemini-x:streamGenerateContent?alt=sse"
    );
    let content: String = events(&text)
        .iter()
        .filter_map(|e| serde_json::from_str::<Value>(e).ok())
        .filter_map(|v| {
            v["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    assert_eq!(content, "Hello");
    assert!(text.ends_with("data: [DONE]\n\n"));

    let (s, v, _) = post(
        &c,
        "/v1/embeddings",
        json!({"model": "embed", "input": ["a"]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        g.last().path,
        "/gem/models/text-embedding-x:batchEmbedContents"
    );
    assert_eq!(v["data"][0]["embedding"], json!([0.5, 0.25]));

    // Ollama: OpenAI format, max_tokens (not max_completion_tokens), no key.
    let (s, _, h) = post(
        &c,
        "/v1/chat/completions",
        json!({"model": "llama", "messages": [{"role": "user", "content": "Hi"}]}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["x-ployrix-ai-provider"], "local");
    let seen = o.last();
    assert_eq!(seen.body["model"], "llama3.1:8b");
    assert_eq!(seen.body["max_tokens"], 4096);
    assert!(seen.body.get("max_completion_tokens").is_none());
    assert!(seen.headers.get("authorization").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fallback_only_before_anything_billable() {
    let dir = TempDir::new("ai-fallback");
    let key = key_file(&dir);
    let a = Fake::start(Mode::Status(500)).await;
    let b = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("a", "openai_compatible", &a.url("/v1"), Some(&key)),
                      provider("b", "openai_compatible", &b.url("/v1"), Some(&key))],
        "models": [model("smart", &["chat", "streaming"], vec![("a", "a-up")], &["backup", "weak"]),
                   model("backup", &["chat", "streaming"], vec![("b", "b-up")], &[]),
                   // Lacks streaming: never a fallback for a streamed call.
                   model("weak", &["chat"], vec![("b", "weak-up")], &[])]
    });
    let (_gw, c) = start(doc(ai, None)).await;

    // 5xx before the first byte: the next candidate, once.
    let (s, _, h) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((a.calls(), b.calls()), (1, 1));
    assert_eq!(h["x-ployrix-ai-provider"], "b");
    assert_eq!(h["x-ployrix-ai-fallback"], "backup");

    // 429 too.
    a.set(Mode::Status(429));
    let (s, _, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((a.calls(), b.calls()), (2, 2));

    // A 4xx is the request's fault: answered, no fallback.
    a.set(Mode::Status(400));
    let (s, v, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["message"], "fake failure");
    assert_eq!((a.calls(), b.calls()), (3, 2));

    // A stream that started and then broke is never resent.
    a.set(Mode::StreamBreak);
    let mut req = hello();
    req["stream"] = json!(true);
    let (s, text, _) = post_raw(&c, req.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(text.contains("provider_stream_failed"), "{text}");
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert_eq!((a.calls(), b.calls()), (4, 2));

    // All candidates down: the streamed call skips `weak` (no streaming).
    a.set(Mode::Status(503));
    b.set(Mode::Status(503));
    let (s, _, _) = post_raw(&c, req).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!((a.calls(), b.calls()), (5, 3));
    let seen_weak = b
        .state
        .seen
        .lock()
        .expect("lock")
        .iter()
        .any(|s| s.body["model"] == "weak-up");
    assert!(!seen_weak);
    // Not streamed: `weak` is tried too.
    let (s, _, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(b.last().body["model"], "weak-up");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_goes_away_closes_the_provider_call() {
    let f = Fake::start(Mode::StreamHang).await;
    let ai = json!({
        "providers": [provider("local", "ollama", &f.url("/v1"), None)],
        "models": [model("smart", &["chat", "streaming"], vec![("local", "m")], &[])]
    });
    let (gw, _) = start(doc(ai, None)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let mut req = hello();
    req["stream"] = json!(true);
    let r = Request::post(format!("http://{addr}/v1/chat/completions"))
        .header("host", "ai.test")
        .header("authorization", format!("Bearer {KEY}"))
        .body(Full::new(Bytes::from(req.to_string())))
        .expect("request");
    let resp = client.request(r).await.expect("answer");
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("first chunk")
        .expect("frame")
        .expect("ok");
    assert!(String::from_utf8_lossy(first.data_ref().expect("data")).contains("Hel"));
    assert!(!f.state.dropped.load(Ordering::SeqCst));
    drop(body);
    drop(client);
    assert!(
        eventually(Duration::from_secs(5), || f
            .state
            .dropped
            .load(Ordering::SeqCst))
        .await,
        "the provider's stream was not closed"
    );
    assert_eq!(f.calls(), 1);
    // Counted as an error with estimated tokens.
    assert!(
        eventually(
            Duration::from_secs(5),
            || usage(&gw, GroupBy::Model)["rows"][0]["errors"] == 1
        )
        .await
    );
    assert_eq!(
        usage(&gw, GroupBy::Model)["rows"][0]["estimated_token_requests"],
        1
    );
}

fn budget_ai(f: &Fake, budget: Value) -> Value {
    budget_ai_p(provider("local", "ollama", &f.url("/v1"), None), budget)
}

/// [`budget_ai`] with a provider of the test's own.
fn budget_ai_p(provider: Value, budget: Value) -> Value {
    json!({
        "providers": [provider],
        "models": [model("smart", &["chat", "streaming"], vec![("local", "m")], &[])],
        // Output: $1000 per million tokens = $0.001 per token; input free.
        "pricing": [{"provider": "local", "model": "m", "versions": [
            {"since": 0, "input": "0", "output": "1000"}]}],
        "budgets": [budget]
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_calls_cannot_overspend_a_budget() {
    let f = Fake::start(Mode::Slow(400)).await;
    // Each call may cost up to $1.00 (1000 tokens); 3.5 fit.
    let ai = budget_ai(
        &f,
        json!({"id": "acme-day", "scope": "consumer", "subject": "acme", "daily_spend": "3.5"}),
    );
    let (gw, c) = start(doc(ai, None)).await;
    let mut req = hello();
    req["max_tokens"] = json!(1000);
    let calls: Vec<_> = (0..10)
        .map(|_| {
            let (c, req) = (c.clone(), req.clone());
            tokio::spawn(async move { post(&c, "/v1/chat/completions", req).await })
        })
        .collect();
    let mut ok = 0;
    let mut refused = 0;
    for t in calls {
        let (s, v, h) = t.await.expect("task");
        match s {
            StatusCode::OK => ok += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                assert_eq!(v["error"]["code"], "budget_exceeded");
                assert_eq!(v["error"]["type"], "insufficient_quota");
                assert_eq!(v["error"]["budget"], "acme-day");
                assert!(h.contains_key("retry-after"));
                refused += 1;
            }
            other => panic!("unexpected {other}: {v}"),
        }
    }
    assert_eq!((ok, refused), (3, 7));
    assert_eq!(f.calls(), 3);
    // Settled to the real use: 3 × 2 tokens × $0.001.
    let r = gw.ai_shared().budget_report(None);
    let day = &r["budgets"][0]["windows"][0];
    assert_eq!(day["spent"], "0.006");
    assert_eq!(r["budgets"][0]["reserved"], "0.00");
    assert_eq!(day["spend_limit"], "3.50");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn budgets_survive_a_restart() {
    let state = TempDir::new("ai-budget-state");
    let f = Fake::start(Mode::Normal).await;
    let mut ai = budget_ai(
        &f,
        json!({"id": "acme-day", "scope": "consumer", "subject": "acme", "daily_spend": "0.0045"}),
    );
    ai["flush_seconds"] = json!(5);
    let d = doc(ai, None);
    let mut req = hello();
    req["max_tokens"] = json!(2);
    {
        let gw = Gateway::new(Some(state.path().to_path_buf()));
        gw.apply(config(d.clone())).await.expect("apply");
        let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
        for _ in 0..2 {
            assert_eq!(
                post(&c, "/v1/chat/completions", req.clone()).await.0,
                StatusCode::OK
            );
        }
        let (s, _, _) = post(&c, "/v1/chat/completions", req.clone()).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
        gw.drain(Duration::from_millis(200)).await;
    }
    let file = state.path().join("ai-budgets.json");
    let mode = std::fs::metadata(&file)
        .expect("state file")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    gw.apply(config(d)).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let (s, _, _) = post(&c, "/v1/chat/completions", req).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(f.calls(), 2);
    let r = gw.ai_shared().budget_report(Some("acme"));
    assert_eq!(r["budgets"][0]["windows"][0]["spent"], "0.004");
}

/// What a call costs is known when it is answered. One that is answered while
/// the gateway ends is counted as well: the budgets were saved before that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_is_answered_while_the_gateway_ends_is_counted() {
    let state = TempDir::new("ai-budget-late");
    let f = Fake::start(Mode::Slow(1_000)).await;
    let mut ai = budget_ai(
        &f,
        json!({"id": "acme-day", "scope": "consumer", "subject": "acme", "daily_spend": "1"}),
    );
    ai["flush_seconds"] = json!(3_600);
    let d = doc(ai, None);
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    gw.apply(config(d.clone())).await.expect("apply");
    let c = HttpClient::new(gw.listener_addr("web").await.expect("addr"));
    let mut req = hello();
    req["max_tokens"] = json!(2);
    let call = tokio::spawn(async move { post(&c, "/v1/chat/completions", req).await.0 });
    for _ in 0..1_000 {
        if f.calls() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(f.calls(), 1);
    assert!(gw.drain(Duration::from_secs(10)).await);
    assert!(gw.close_connections(Duration::from_secs(1)).await);
    assert_eq!(call.await.expect("call"), StatusCode::OK);
    let spent = |gw: &Gateway| {
        let r = gw.ai_shared().budget_report(Some("acme"));
        r["budgets"][0]["windows"][0]["spent"].clone()
    };
    let before = spent(&gw);
    assert_ne!(before, "0");
    drop(gw);
    let gw = Gateway::new(Some(state.path().to_path_buf()));
    gw.apply(config(d)).await.expect("apply");
    assert_eq!(spent(&gw), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_files_and_addresses_are_checked() {
    let dir = TempDir::new("ai-secrets");
    let key = key_file(&dir);
    let f = Fake::start(Mode::Normal).await;
    let ai = |key: &str| {
        json!({
            "providers": [provider("oai", "openai", &f.url("/v1"), Some(key))],
            "models": [model("smart", &["chat"], vec![("oai", "m")], &[])]
        })
    };
    // A key file others can read is not used: nothing is sent.
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let (gw, c) = start(doc(ai(&key), None)).await;
    let (s, v, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["error"]["code"], "provider_unreachable");
    assert!(!v.to_string().contains(PROVIDER_KEY));
    assert_eq!(f.calls(), 0);
    let st = gw.ai_shared().statuses();
    let p = &st["providers"][0];
    assert_eq!(p["has_api_key_file"], true);
    assert!(p.get("api_key_file").is_none());
    assert!(!st.to_string().contains(PROVIDER_KEY));
    assert!(
        p["last_error"]["error"]
            .as_str()
            .unwrap_or("")
            .contains("API key file")
    );
    // A link to a key file is not followed.
    let link = dir.path().join("link.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    std::os::unix::fs::symlink(&key, &link).expect("symlink");
    let (_gw2, c2) = start(doc(ai(&link.to_string_lossy()), None)).await;
    let (s, _, _) = post(&c2, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(f.calls(), 0);

    // Plain http needs the private-address opt-in...
    let mut p = provider("oai", "openai_compatible", &f.url("/v1"), None);
    p["allow_private_addresses"] = json!(false);
    let d = doc(
        json!({"providers": [p], "models": [model("smart", &["chat"], vec![("oai", "m")], &[])]}),
        None,
    );
    let err = Gateway::new(None)
        .apply(config(d))
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("ai_gateway.providers[0].base_url"), "{err}");
    // ...and https to a private address without it is refused before
    // anything is sent.
    let mut p = provider(
        "oai",
        "openai_compatible",
        &format!("https://{}/v1", f.addr),
        None,
    );
    p["allow_private_addresses"] = json!(false);
    let (_gw3, c3) = start(doc(
        json!({"providers": [p],
        "models": [model("smart", &["chat"], vec![("oai", "m")], &[])]}),
        None,
    ))
    .await;
    let (s, _, _) = post(&c3, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert_eq!(f.calls(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_module_switch_and_plain_routes() {
    let up = upstream("app").await;
    let f = Fake::start(Mode::NoUsage).await;
    let ai = json!({
        "providers": [provider("local", "ollama", &f.url("/v1"), None)],
        "models": [model("smart", &["chat"], vec![("local", "m")], &[])]
    });
    let d = doc(ai, Some(up.addr));
    let (gw, c) = start(d.clone()).await;

    // Plain routes are untouched (their auth headers pass through).
    let (s, body, _) = c
        .send(
            "plain.test",
            http::Method::GET,
            "/headers",
            Bytes::new(),
            &[("authorization", "Bearer x")],
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("authorization: Bearer x"));
    // AI routes need a key.
    let (s, _, _) = c
        .send(
            "ai.test",
            http::Method::POST,
            "/v1/chat/completions",
            Bytes::from(hello().to_string()),
            &[],
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(f.calls(), 0);
    // Unknown models, endpoints and methods.
    let (s, v, _) = post(
        &c,
        "/v1/chat/completions",
        json!({"model": "nope", "messages": []}),
    )
    .await;
    assert_eq!(
        (s, v["error"]["code"].clone()),
        (StatusCode::NOT_FOUND, json!("model_not_found"))
    );
    let (s, _, _) = post(&c, "/v1/completions", hello()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, h) = c
        .send(
            "ai.test",
            http::Method::GET,
            "/v1/chat/completions",
            Bytes::new(),
            &[("authorization", &format!("Bearer {KEY}"))],
        )
        .await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(h["allow"], "POST");
    // No usage from the provider: estimated, and said so.
    let (s, _, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::OK);
    let u = usage(&gw, GroupBy::Model);
    assert_eq!(u["rows"][0]["estimated_token_requests"], 1);
    assert_eq!(u["rows"][0]["completion_tokens"], 2); // "Hello": 5 bytes / 4, rounded up

    let report = serde_json::to_value(gw.modules().await).expect("json");
    let m = report["modules"]
        .as_array()
        .expect("list")
        .iter()
        .find(|m| m["id"] == "ai_gateway")
        .cloned()
        .expect("module");
    assert_eq!(m["state"], "enabled");
    assert_eq!(m["health"]["status"], "ok");
    assert_eq!(m["runtime"]["clients"], 1);

    // Disabling the module while the document uses it names the users.
    let mut off = d.clone();
    off["modules"] = json!({"ai_gateway": {"enabled": false}});
    let err = gw.apply(config(off)).await.unwrap_err().to_string();
    assert!(
        err.contains("ai_gateway is disabled but the configuration uses it"),
        "{err}"
    );
    assert!(err.contains("routes[0].action (route 'ai')"), "{err}");
    // So does disabling the API Gateway it depends on.
    let mut off = d.clone();
    off["modules"] = json!({"api_gateway": {"enabled": false}});
    assert!(gw.apply(config(off)).await.is_err());

    // Without users it switches off and nothing of it is left running.
    let mut plain = d;
    plain.as_object_mut().expect("doc").remove("ai_gateway");
    plain["routes"] = json!([plain["routes"][1].clone()]);
    plain["modules"] = json!({"ai_gateway": {"enabled": false}});
    gw.apply(config(plain)).await.expect("apply");
    assert!(gw.ai_shared().runtime().is_none());
    assert_eq!(gw.ai_shared().statuses()["providers"], json!([]));
    let report = serde_json::to_value(gw.modules().await).expect("json");
    let m = report["modules"]
        .as_array()
        .expect("list")
        .iter()
        .find(|m| m["id"] == "ai_gateway")
        .cloned()
        .expect("module");
    assert_eq!(m["state"], "disabled");
    assert_eq!(
        m["runtime"],
        json!({"tasks": 0, "clients": 0, "storage": []})
    );
}

// ------------------------------------------------ security review fixes

/// A daily budget of $1 for `acme`.
fn day_budget() -> Value {
    json!({"id": "acme-day", "scope": "consumer", "subject": "acme", "daily_spend": "1"})
}

/// (spent today, reserved) of the first budget.
fn spent(gw: &Gateway) -> (Value, Value) {
    let r = gw.ai_shared().budget_report(None);
    (
        r["budgets"][0]["windows"][0]["spent"].clone(),
        r["budgets"][0]["reserved"].clone(),
    )
}

/// `hello` with `max_tokens: 5`: at most $0.005 with [`budget_ai`]'s prices.
fn five() -> Value {
    let mut r = hello();
    r["max_tokens"] = json!(5);
    r
}

fn full_reservation() -> (Value, Value) {
    (json!("0.005"), json!("0.00"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_sent_but_not_answered_charges_its_full_reservation() {
    let f = Fake::start(Mode::Slow(3_000)).await;
    let mut p = provider("local", "ollama", &f.url("/v1"), None);
    p["first_byte_timeout_ms"] = json!(1_000);
    let (gw, c) = start(doc(budget_ai_p(p, day_budget()), None)).await;
    let (s, v, _) = post(&c, "/v1/chat/completions", five()).await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT, "{v}");
    assert_eq!(v["error"]["code"], "provider_failed");
    assert_eq!(f.calls(), 1);
    // The provider may have answered and billed: the most it could cost.
    assert_eq!(spent(&gw), full_reservation());
    let row = &usage(&gw, GroupBy::Model)["rows"][0];
    assert_eq!(row["estimated_token_requests"], 1);
    assert_eq!(row["completion_tokens"], 5);
    assert_eq!(row["errors"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_gone_during_a_call_charges_its_full_reservation() {
    let f = Fake::start(Mode::Slow(1_500)).await;
    let (gw, _) = start(doc(budget_ai(&f, day_budget()), None)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let r = Request::post(format!("http://{addr}/v1/chat/completions"))
        .header("host", "ai.test")
        .header("authorization", format!("Bearer {KEY}"))
        .body(Full::new(Bytes::from(five().to_string())))
        .expect("request");
    assert!(
        tokio::time::timeout(Duration::from_millis(400), client.request(r))
            .await
            .is_err(),
        "the fake answers after 1.5 s"
    );
    drop(client);
    assert!(
        eventually(Duration::from_secs(5), || spent(&gw) == full_reservation()).await,
        "{:?}",
        spent(&gw)
    );
    assert_eq!(f.calls(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_answer_body_charges_its_full_reservation() {
    let f = Fake::start(Mode::BodyHang).await;
    let mut p = provider("local", "ollama", &f.url("/v1"), None);
    p["idle_timeout_ms"] = json!(1_000);
    let (gw, c) = start(doc(budget_ai_p(p, day_budget()), None)).await;
    let (s, v, _) = post(&c, "/v1/chat/completions", five()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(v["error"]["code"], "provider_failed");
    assert_eq!(spent(&gw), full_reservation());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_answer_charges_its_full_reservation() {
    let f = Fake::start(Mode::Big).await;
    let mut ai = budget_ai(&f, day_budget());
    ai["limits"] = json!({"max_response_bytes": 1024});
    let (gw, c) = start(doc(ai, None)).await;
    let (s, v, _) = post(&c, "/v1/chat/completions", five()).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
    assert_eq!(spent(&gw), full_reservation());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_stream_charges_its_full_reservation() {
    let f = Fake::start(Mode::StreamHang).await;
    let (gw, _) = start(doc(budget_ai(&f, day_budget()), None)).await;
    let addr = gw.listener_addr("web").await.expect("addr");
    let client = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();
    let mut req = five();
    req["stream"] = json!(true);
    let r = Request::post(format!("http://{addr}/v1/chat/completions"))
        .header("host", "ai.test")
        .header("authorization", format!("Bearer {KEY}"))
        .body(Full::new(Bytes::from(req.to_string())))
        .expect("request");
    let mut body = client.request(r).await.expect("answer").into_body();
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("first chunk")
        .expect("frame")
        .expect("ok");
    assert!(String::from_utf8_lossy(first.data_ref().expect("data")).contains("Hel"));
    drop(body);
    drop(client);
    // Cut by the client after one token: the provider may go on (and
    // bill) up to max_tokens; the full reservation is charged.
    assert!(
        eventually(Duration::from_secs(5), || spent(&gw) == full_reservation()).await,
        "{:?}",
        spent(&gw)
    );
    // Broken by the provider: the same.
    f.set(Mode::StreamBreak);
    let (s, text, _) = post_raw(&HttpClient::new(addr), req).await;
    assert_eq!(s, StatusCode::OK);
    assert!(text.contains("provider_stream_failed"), "{text}");
    assert_eq!(spent(&gw), (json!("0.01"), json!("0.00")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n_and_price_changing_fields_are_refused() {
    let f = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("local", "ollama", &f.url("/v1"), None)],
        "models": [model("smart", &["chat"], vec![("local", "m")], &[]),
                   model("free", &["chat"], vec![("local", "free-up")], &[])],
        "pricing": [{"provider": "local", "model": "m", "versions": [
            {"since": 0, "input": "1", "output": "2"}]}]
    });
    let (_gw, c) = start(doc(ai, None)).await;
    let with = |k: &str, v: Value| {
        let mut r = hello();
        r[k] = v;
        r
    };
    for (k, v) in [
        ("n", json!(2)),
        ("service_tier", json!("priority")),
        ("service_tier", json!("flex")),
        ("modalities", json!(["text", "audio"])),
        ("audio", json!({"voice": "alloy", "format": "wav"})),
        ("prediction", json!({"type": "content", "content": "x"})),
        ("web_search_options", json!({})),
    ] {
        let (s, v2, _) = post(&c, "/v1/chat/completions", with(k, v.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{k}={v}: {v2}");
        assert_eq!(v2["error"]["code"], "unsupported_parameter", "{k}: {v2}");
        assert!(v2["error"]["unsupported"].to_string().contains(k), "{v2}");
    }
    assert_eq!(f.calls(), 0, "nothing refused is sent");
    for (k, v) in [
        ("n", json!(1)),
        ("service_tier", json!("auto")),
        ("service_tier", json!("default")),
        ("modalities", json!(["text"])),
        ("reasoning_effort", json!("high")),
    ] {
        let (s, v2, _) = post(&c, "/v1/chat/completions", with(k, v.clone())).await;
        assert_eq!(s, StatusCode::OK, "{k}={v}: {v2}");
    }
    // Reasoning is priced as output: refused for a model without a price.
    let mut r = with("reasoning_effort", json!("high"));
    r["model"] = json!("free");
    let (s, v, _) = post(&c, "/v1/chat/completions", r).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["unsupported"]
            .to_string()
            .contains("reasoning_effort"),
        "{v}"
    );
    assert_eq!(f.calls(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_tokens_is_sent_once_under_the_providers_name() {
    let dir = TempDir::new("ai-maxtok");
    let key = key_file(&dir);
    let o = Fake::start(Mode::Normal).await;
    let a = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("local", "ollama", &o.url("/v1"), None),
                      provider("oai", "openai", &a.url("/v1"), Some(&key))],
        "models": [{"name": "smart", "capabilities": ["chat"], "max_output_tokens": 100,
                    "targets": [{"provider": "local", "model": "m"}]},
                   model("gpt", &["chat"], vec![("oai", "g")], &[])]
    });
    let (_gw, c) = start(doc(ai, None)).await;
    let req = |fields: Value| {
        let mut r = hello();
        for (k, v) in fields.as_object().expect("object") {
            r[k] = v.clone();
        }
        r
    };
    // Both, equal: one field, the one the server reads.
    let (s, v, h) = post(
        &c,
        "/v1/chat/completions",
        req(json!({"max_tokens": 10, "max_completion_tokens": 10})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(h.get("x-ployrix-ai-max-tokens").is_none());
    let b = o.last().body;
    assert_eq!(b["max_tokens"], 10);
    assert!(b.get("max_completion_tokens").is_none(), "{b}");
    // OpenAI's own name only, translated for a compatible server.
    let (s, _, _) = post(
        &c,
        "/v1/chat/completions",
        req(json!({"max_completion_tokens": 7})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let b = o.last().body;
    assert_eq!(b["max_tokens"], 7);
    assert!(b.get("max_completion_tokens").is_none(), "{b}");
    // Different values: refused, nothing sent.
    let before = o.calls();
    let (s, v, _) = post(
        &c,
        "/v1/chat/completions",
        req(json!({"max_tokens": 10, "max_completion_tokens": 200})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["error"]["param"], "max_tokens");
    // Either one over the model's limit is refused.
    let (s, _, _) = post(
        &c,
        "/v1/chat/completions",
        req(json!({"max_tokens": 200, "max_completion_tokens": null})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(o.calls(), before);
    // OpenAI: max_completion_tokens only.
    let mut r = req(json!({"max_tokens": 9}));
    r["model"] = json!("gpt");
    let (s, _, _) = post(&c, "/v1/chat/completions", r).await;
    assert_eq!(s, StatusCode::OK);
    let b = a.last().body;
    assert_eq!(b["max_completion_tokens"], 9);
    assert!(b.get("max_tokens").is_none(), "{b}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_with_a_larger_limit_is_reserved_for() {
    let a = Fake::start(Mode::Status(500)).await;
    let b = Fake::start(Mode::Normal).await;
    let price = |p: &str, m: &str| json!({"provider": p, "model": m, "versions": [{"since": 0, "input": "0", "output": "1000"}]});
    let ai = |limit: &str| {
        json!({
            "providers": [provider("a", "ollama", &a.url("/v1"), None),
                          provider("b", "ollama", &b.url("/v1"), None)],
            "models": [{"name": "smart", "capabilities": ["chat"], "max_output_tokens": 10,
                        "targets": [{"provider": "a", "model": "a-up"}], "fallbacks": ["big"]},
                       {"name": "big", "capabilities": ["chat"], "max_output_tokens": 1000,
                        "targets": [{"provider": "b", "model": "b-up"}]}],
            "pricing": [price("a", "a-up"), price("b", "b-up")],
            "budgets": [{"id": "acme-day", "scope": "consumer", "subject": "acme",
                         "daily_spend": limit}]
        })
    };
    // The fallback may write 1000 tokens ($1.00): $0.50 is not enough.
    let (_gw, c) = start(doc(ai("0.5"), None)).await;
    let (s, v, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"]["code"], "budget_exceeded");
    assert_eq!((a.calls(), b.calls()), (0, 0));
    let (gw, c) = start(doc(ai("2"), None)).await;
    let (s, _, h) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h["x-ployrix-ai-fallback"], "big");
    assert_eq!(b.last().body["max_tokens"], 1000);
    assert_eq!(spent(&gw).1, json!("0.00"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_auth_and_limit_errors_are_not_echoed() {
    let dir = TempDir::new("ai-auth-errors");
    let key = key_file(&dir);
    let f = Fake::start(Mode::Status(401)).await;
    let ai = json!({
        "providers": [provider("oai", "openai", &f.url("/v1"), Some(&key))],
        "models": [model("smart", &["chat"], vec![("oai", "g")], &[])]
    });
    let (gw, c) = start(doc(ai, None)).await;
    for status in [401, 403] {
        f.set(Mode::Status(status));
        let (s, v, _) = post(&c, "/v1/chat/completions", hello()).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{status}: {v}");
        assert_eq!(v["error"]["code"], "provider_auth_failed");
        assert_eq!(
            v["error"]["message"],
            "the AI provider refused the gateway's credentials"
        );
        assert!(!v.to_string().contains("sk-"), "{v}");
    }
    f.set(Mode::Status(429));
    let (s, v, h) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"]["code"], "provider_rate_limited");
    assert_eq!(h["retry-after"], "7");
    assert!(!v.to_string().contains("sk-"), "{v}");
    // Nor in what the admin API shows.
    assert!(!gw.ai_shared().statuses().to_string().contains("sk-"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidates_are_prepared_only_when_tried() {
    let f = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("p1", "ollama", &f.url("/v1"), None),
                      provider("p2", "ollama", &f.url("/v1"), None),
                      provider("p3", "ollama", &f.url("/v1"), None)],
        "models": [model("smart", &["chat"], vec![("p1", "m"), ("p2", "m"), ("p3", "m")], &[])]
    });
    let (gw, c) = start(doc(ai, None)).await;
    let (s, _, _) = post(&c, "/v1/chat/completions", hello()).await;
    assert_eq!(s, StatusCode::OK);
    let rt = gw.ai_shared().runtime().expect("rt");
    assert_eq!(
        rt.prepared_requests(),
        1,
        "one request body built, not three"
    );
}

/// A server that reads one whole request and closes without answering.
async fn read_then_close() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use tokio::io::AsyncReadExt as _;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let n = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while let Ok(k) = s.read(&mut chunk).await {
                if k == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..k]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some(end) = text.find("\r\n\r\n") {
                    let len = text[..end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= end + 4 + len {
                        n.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
            }
            drop(s);
        }
    });
    (addr, seen)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_read_by_the_provider_is_never_sent_again() {
    let (closer, seen) = read_then_close().await;
    let b = Fake::start(Mode::Normal).await;
    let ai = json!({
        "providers": [provider("closer", "ollama", &format!("http://{closer}/v1"), None),
                      provider("b", "ollama", &b.url("/v1"), None)],
        "models": [model("smart", &["chat"], vec![("closer", "m")], &["backup"]),
                   model("backup", &["chat"], vec![("b", "m")], &[])],
        "pricing": [{"provider": "closer", "model": "m", "versions": [
            {"since": 0, "input": "0", "output": "1000"}]},
                    {"provider": "b", "model": "m", "versions": [
            {"since": 0, "input": "0", "output": "1000"}]}],
        "budgets": [day_budget()]
    });
    let (gw, c) = start(doc(ai, None)).await;
    let (s, v, _) = post(&c, "/v1/chat/completions", five()).await;
    assert_eq!(s, StatusCode::GATEWAY_TIMEOUT, "{v}");
    assert_eq!(v["error"]["code"], "provider_failed");
    assert_eq!(seen.load(Ordering::SeqCst), 1);
    assert_eq!(b.calls(), 0, "a request the provider read is not retried");
    assert_eq!(spent(&gw), full_reservation());
}
