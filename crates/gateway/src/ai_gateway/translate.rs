//! The provider adapters' formats: OpenAI's Chat Completions and
//! Embeddings (what clients speak) to and from Anthropic's Messages API
//! and Google's Gemini API, plus reading usage from OpenAI-format answers.
//!
//! The rule everywhere: a request field that cannot be expressed exactly
//! is listed in [`Unsupported`] (the client gets 400), never dropped or
//! approximated; tool calls keep their names, ids and arguments. The
//! mapping is documented in docs/AI_COMPATIBILITY.md.

use serde_json::{Map, Value, json};

/// Tokens of one call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Prompt tokens, cached ones included.
    pub prompt: u64,
    /// Generated tokens, reasoning included.
    pub completion: u64,
    /// Of `prompt`: read from the provider's prompt cache.
    pub cached: u64,
    /// Of `completion`: reasoning ("thinking") tokens.
    pub reasoning: u64,
    /// The provider reported these numbers (otherwise they are estimates).
    pub reported: bool,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.prompt.saturating_add(self.completion)
    }

    /// OpenAI's `usage` object.
    pub fn to_openai(self) -> Value {
        json!({
            "prompt_tokens": self.prompt,
            "completion_tokens": self.completion,
            "total_tokens": self.total(),
            "prompt_tokens_details": {"cached_tokens": self.cached},
            "completion_tokens_details": {"reasoning_tokens": self.reasoning},
        })
    }
}

/// Estimated tokens of `bytes` bytes of text: one per 4 bytes, rounded up
/// (used only when a provider reports nothing, and labelled as such).
pub fn estimate_tokens(bytes: usize) -> u64 {
    (bytes as u64).div_ceil(4)
}

/// Largest token count taken from a provider's answer: a trillion, far
/// above any real call; larger numbers are capped, never wrapped.
pub const MAX_REPORTED_TOKENS: u64 = 1_000_000_000_000;

/// A token count of an answer (0 when absent, capped).
fn n(v: &Value, ptr: &str) -> u64 {
    v.pointer(ptr)
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .min(MAX_REPORTED_TOKENS)
}

/// Usage from an OpenAI-format `usage` object (chat or embeddings).
pub fn openai_usage(u: &Value) -> Option<Usage> {
    if !u.is_object() {
        return None;
    }
    let prompt = n(u, "/prompt_tokens");
    let completion = n(u, "/completion_tokens");
    Some(Usage {
        prompt,
        completion,
        cached: n(u, "/prompt_tokens_details/cached_tokens").min(prompt),
        reasoning: n(u, "/completion_tokens_details/reasoning_tokens").min(completion),
        reported: true,
    })
}

/// Request fields a provider cannot take, by name (and why).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unsupported(pub Vec<String>);

impl Unsupported {
    fn add(&mut self, what: impl Into<String>) {
        let w = what.into();
        if !self.0.contains(&w) && self.0.len() < 32 {
            self.0.push(w);
        }
    }
}

/// What a chat request needs from a model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Needs {
    pub tools: bool,
    pub vision: bool,
    pub streaming: bool,
    pub json: bool,
}

/// Reads a chat request's needs.
pub fn chat_needs(body: &Map<String, Value>) -> Needs {
    let non_empty = |k: &str| {
        body.get(k)
            .is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
    };
    let vision = body
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|ms| {
            ms.iter().any(|m| {
                m.get("content")
                    .and_then(Value::as_array)
                    .is_some_and(|parts| {
                        parts.iter().any(|p| {
                            matches!(
                                p.get("type").and_then(Value::as_str),
                                Some("image_url" | "input_image")
                            )
                        })
                    })
            })
        });
    Needs {
        tools: non_empty("tools") || non_empty("functions"),
        vision,
        streaming: body.get("stream").and_then(Value::as_bool) == Some(true),
        json: matches!(
            body.get("response_format")
                .and_then(|r| r.get("type"))
                .and_then(Value::as_str),
            Some("json_object" | "json_schema")
        ),
    }
}

/// Whether the client asked for the usage chunk at the end of a stream.
pub fn wants_stream_usage(body: &Map<String, Value>) -> bool {
    body.get("stream_options")
        .and_then(|o| o.get("include_usage"))
        .and_then(Value::as_bool)
        == Some(true)
}

/// The output limit the client set (`max_completion_tokens` or
/// `max_tokens`; both only when they agree): `Err` when one is not a
/// positive whole number or the two differ.
pub fn requested_max_tokens(body: &Map<String, Value>) -> Result<Option<u64>, String> {
    let mut found = None;
    for k in ["max_completion_tokens", "max_tokens"] {
        match body.get(k) {
            None | Some(Value::Null) => {}
            Some(v) => {
                let n = match v.as_u64() {
                    Some(n) if n > 0 => n,
                    _ => return Err(format!("{k} must be a positive whole number")),
                };
                if found.is_some_and(|f| f != n) {
                    return Err(
                        "max_tokens and max_completion_tokens differ; send one of them".into(),
                    );
                }
                found = Some(n);
            }
        }
    }
    Ok(found)
}

/// Fields of an OpenAI-format chat request passed through to a provider
/// that would make it cost more than the reservation assumes (one choice,
/// text in and out, standard tier, no paid tools): refused, as a
/// translating adapter refuses what it cannot carry. `priced`: the
/// candidate has a price, so its reasoning tokens (billed and limited as
/// output tokens) are within the reservation.
pub fn openai_price_fields(body: &Map<String, Value>, priced: bool, out: &mut Unsupported) {
    let set = |k: &str| body.get(k).filter(|v| !v.is_null());
    if set("n").is_some_and(|v| v.as_u64() != Some(1)) {
        out.add("n (only 1)");
    }
    if set("service_tier").is_some_and(|v| !matches!(v.as_str(), Some("auto" | "default"))) {
        out.add("service_tier (only auto or default)");
    }
    if set("modalities").is_some_and(|v| *v != json!(["text"])) {
        out.add("modalities (only [\"text\"])");
    }
    for k in ["audio", "prediction", "web_search_options"] {
        if set(k).is_some() {
            out.add(k);
        }
    }
    if set("reasoning_effort").is_some() && !priced {
        out.add("reasoning_effort (the model has no price; reasoning is priced as output)");
    }
}

/// Bytes of text in the messages (for estimates).
pub fn prompt_text_bytes(body: &Map<String, Value>) -> usize {
    fn text(v: &Value) -> usize {
        match v {
            Value::String(s) => s.len(),
            Value::Array(a) => a.iter().map(text).sum(),
            Value::Object(o) => o
                .iter()
                .filter(|(k, _)| matches!(k.as_str(), "text" | "content" | "arguments"))
                .map(|(_, v)| text(v))
                .sum(),
            _ => 0,
        }
    }
    body.get("messages").map_or(0, text) + body.get("input").map_or(0, text)
}

/// Fields of a request that a translating adapter checks one by one;
/// anything else is unsupported.
fn unknown_fields(body: &Map<String, Value>, known: &[&str], out: &mut Unsupported) {
    for (k, v) in body {
        if !v.is_null() && !known.contains(&k.as_str()) {
            out.add(k.clone());
        }
    }
}

/// Checks the fields every translating adapter treats alike: `n` must be
/// 1, `logprobs` false, `stream_options` only `include_usage`,
/// `response_format` text (or what `json_ok` allows).
fn common_fields(body: &Map<String, Value>, json_ok: bool, out: &mut Unsupported) {
    if let Some(v) = body.get("n").filter(|v| !v.is_null())
        && v.as_u64() != Some(1)
    {
        out.add("n (only 1)");
    }
    if let Some(v) = body.get("logprobs").filter(|v| !v.is_null())
        && v.as_bool() != Some(false)
    {
        out.add("logprobs");
    }
    if let Some(o) = body.get("stream_options").filter(|v| !v.is_null()) {
        match o.as_object() {
            Some(o) if o.keys().all(|k| k == "include_usage") => {}
            _ => out.add("stream_options (only include_usage)"),
        }
    }
    if let Some(rf) = body.get("response_format").filter(|v| !v.is_null()) {
        match rf.get("type").and_then(Value::as_str) {
            Some("text") => {}
            Some("json_object") if json_ok => {}
            _ => out.add("response_format"),
        }
    }
}

/// `stop` as a list of strings.
fn stop_list(v: &Value, out: &mut Unsupported, max: usize) -> Option<Vec<Value>> {
    let list: Vec<Value> = match v {
        Value::Null => return None,
        Value::String(_) => vec![v.clone()],
        Value::Array(a) if a.iter().all(Value::is_string) => a.clone(),
        _ => {
            out.add("stop");
            return None;
        }
    };
    if list.len() > max {
        out.add(format!("stop (at most {max} sequences)"));
        return None;
    }
    Some(list)
}

/// A message's text: a string, or text parts only.
fn plain_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Array(parts) => {
            let mut s = String::new();
            for p in parts {
                if p.get("type").and_then(Value::as_str) != Some("text") {
                    return None;
                }
                s.push_str(p.get("text").and_then(Value::as_str)?);
            }
            Some(s)
        }
        _ => None,
    }
}

/// `data:<mime>;base64,<data>` → (mime, data).
fn data_url(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    let mime = meta.strip_suffix(";base64")?;
    (!mime.is_empty() && !data.is_empty()).then_some((mime, data))
}

/// A tool call's arguments (a JSON object in a string).
fn arguments(call: &Value) -> Option<Value> {
    let s = call.pointer("/function/arguments")?.as_str()?;
    let v: Value = serde_json::from_str(if s.trim().is_empty() { "{}" } else { s }).ok()?;
    v.is_object().then_some(v)
}

/// Only `{"type": "function", "function": {name, description, parameters}}`
/// tools: (name, description, parameters).
fn function_tools(
    body: &Map<String, Value>,
    out: &mut Unsupported,
) -> Vec<(String, Option<String>, Value)> {
    let mut list = Vec::new();
    let Some(tools) = body.get("tools").filter(|v| !v.is_null()) else {
        return list;
    };
    let Some(tools) = tools.as_array() else {
        out.add("tools");
        return list;
    };
    for (i, t) in tools.iter().enumerate() {
        let f = t.get("function");
        let name = f.and_then(|f| f.get("name")).and_then(Value::as_str);
        match (t.get("type").and_then(Value::as_str), name) {
            (Some("function"), Some(name)) => {
                let f = f.and_then(Value::as_object);
                if f.is_some_and(|f| {
                    f.keys().any(|k| {
                        !matches!(k.as_str(), "name" | "description" | "parameters" | "strict")
                    })
                }) {
                    out.add(format!("tools[{i}].function"));
                }
                if f.and_then(|f| f.get("strict"))
                    .is_some_and(|s| s.as_bool() == Some(true))
                {
                    out.add(format!("tools[{i}].function.strict"));
                }
                list.push((
                    name.to_owned(),
                    f.and_then(|f| f.get("description"))
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    f.and_then(|f| f.get("parameters"))
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                ));
            }
            _ => out.add(format!("tools[{i}] (only function tools)")),
        }
    }
    list
}

// ---------------------------------------------------------------- Anthropic

/// A chat request as Anthropic's Messages API body.
pub fn anthropic_chat(
    body: &Map<String, Value>,
    model: &str,
    max_tokens: u64,
) -> Result<Value, Unsupported> {
    let mut out = Unsupported::default();
    unknown_fields(
        body,
        &[
            "model",
            "messages",
            "stream",
            "stream_options",
            "max_tokens",
            "max_completion_tokens",
            "temperature",
            "top_p",
            "stop",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "user",
            "n",
            "logprobs",
            "response_format",
        ],
        &mut out,
    );
    common_fields(body, false, &mut out);
    let mut req = Map::new();
    req.insert("model".into(), json!(model));
    req.insert("max_tokens".into(), json!(max_tokens));
    if let Some(t) = body.get("temperature").filter(|v| !v.is_null()) {
        match t.as_f64() {
            Some(x) if (0.0..=1.0).contains(&x) => {
                req.insert("temperature".into(), t.clone());
            }
            _ => out.add("temperature (Anthropic accepts 0 to 1)"),
        }
    }
    if let Some(t) = body.get("top_p").filter(|v| !v.is_null()) {
        req.insert("top_p".into(), t.clone());
    }
    if let Some(s) = body.get("stop").and_then(|v| stop_list(v, &mut out, 8192)) {
        req.insert("stop_sequences".into(), Value::Array(s));
    }
    if body.get("stream").and_then(Value::as_bool) == Some(true) {
        req.insert("stream".into(), json!(true));
    }
    if let Some(u) = body.get("user").filter(|v| !v.is_null()) {
        match u.as_str() {
            Some(u) => {
                req.insert("metadata".into(), json!({"user_id": u}));
            }
            None => out.add("user"),
        }
    }

    // Messages: system ones first (Anthropic has one system prompt),
    // tool results as user turns.
    let mut system: Vec<Value> = Vec::new();
    let mut messages: Vec<Value> = Vec::new();
    let empty = Vec::new();
    let list = match body.get("messages").and_then(Value::as_array) {
        Some(l) => l,
        None => {
            out.add("messages");
            &empty
        }
    };
    for (i, m) in list.iter().enumerate() {
        let at = format!("messages[{i}]");
        let Some(obj) = m.as_object() else {
            out.add(at);
            continue;
        };
        let role = obj.get("role").and_then(Value::as_str).unwrap_or("");
        let allowed: &[&str] = match role {
            "system" | "developer" => &["role", "content"],
            "user" => &["role", "content"],
            "assistant" => &["role", "content", "tool_calls"],
            "tool" => &["role", "content", "tool_call_id"],
            _ => {
                out.add(format!("{at}.role '{role}'"));
                continue;
            }
        };
        for (k, v) in obj {
            if !v.is_null() && !allowed.contains(&k.as_str()) {
                out.add(format!("{at}.{k}"));
            }
        }
        let content = obj.get("content").unwrap_or(&Value::Null);
        match role {
            "system" | "developer" => {
                if !messages.is_empty() {
                    out.add(format!(
                        "{at} (a system message after the conversation started)"
                    ));
                }
                match plain_text(content) {
                    Some(t) => system.push(json!({"type": "text", "text": t})),
                    None => out.add(format!("{at}.content")),
                }
            }
            "user" => {
                let blocks = anthropic_user_blocks(content, &at, &mut out);
                messages.push(json!({"role": "user", "content": blocks}));
            }
            "assistant" => {
                let mut blocks = Vec::new();
                match content {
                    Value::Null => {}
                    c => match plain_text(c) {
                        Some(t) if !t.is_empty() => blocks.push(json!({"type": "text", "text": t})),
                        Some(_) => {}
                        None => out.add(format!("{at}.content")),
                    },
                }
                if let Some(calls) = obj.get("tool_calls").filter(|v| !v.is_null()) {
                    for (j, c) in calls.as_array().into_iter().flatten().enumerate() {
                        let id = c.get("id").and_then(Value::as_str);
                        let name = c.pointer("/function/name").and_then(Value::as_str);
                        match (c.get("type").and_then(Value::as_str), id, name, arguments(c)) {
                            (Some("function"), Some(id), Some(name), Some(args)) => blocks.push(
                                json!({"type": "tool_use", "id": id, "name": name, "input": args}),
                            ),
                            _ => out.add(format!(
                                "{at}.tool_calls[{j}] (needs id, function name and arguments that are a JSON object)"
                            )),
                        }
                    }
                }
                messages.push(json!({"role": "assistant", "content": blocks}));
            }
            _ => {
                let id = obj.get("tool_call_id").and_then(Value::as_str);
                let (Some(id), Some(text)) = (id, plain_text(content)) else {
                    out.add(format!("{at} (needs tool_call_id and text content)"));
                    continue;
                };
                let block = json!({"type": "tool_result", "tool_use_id": id, "content": text});
                // Results of one assistant turn go into one user turn.
                let merged = messages.last_mut().is_some_and(|last| {
                    let only_results = last["role"] == "user"
                        && last["content"]
                            .as_array()
                            .is_some_and(|b| b.iter().all(|b| b["type"] == "tool_result"));
                    if only_results && let Some(b) = last["content"].as_array_mut() {
                        b.push(block.clone());
                    }
                    only_results
                });
                if !merged {
                    messages.push(json!({"role": "user", "content": [block]}));
                }
            }
        }
    }
    if messages.is_empty() {
        out.add("messages (needs at least one user or assistant message)");
    }
    if !system.is_empty() {
        req.insert("system".into(), Value::Array(system));
    }
    req.insert("messages".into(), Value::Array(messages));

    let tools = function_tools(body, &mut out);
    if !tools.is_empty() {
        req.insert(
            "tools".into(),
            Value::Array(
                tools
                    .into_iter()
                    .map(|(name, description, parameters)| {
                        let mut t = json!({"name": name, "input_schema": parameters});
                        if let Some(d) = description {
                            t["description"] = json!(d);
                        }
                        t
                    })
                    .collect(),
            ),
        );
    }
    let mut choice = match body.get("tool_choice").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(s)) => match s.as_str() {
            "auto" => Some(json!({"type": "auto"})),
            "none" => Some(json!({"type": "none"})),
            "required" => Some(json!({"type": "any"})),
            _ => {
                out.add("tool_choice");
                None
            }
        },
        Some(v) => match (
            v.get("type").and_then(Value::as_str),
            v.pointer("/function/name").and_then(Value::as_str),
        ) {
            (Some("function"), Some(name)) => Some(json!({"type": "tool", "name": name})),
            _ => {
                out.add("tool_choice");
                None
            }
        },
    };
    match body.get("parallel_tool_calls").filter(|v| !v.is_null()) {
        None => {}
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => {
            let c = choice.get_or_insert_with(|| json!({"type": "auto"}));
            if c["type"] != "none" {
                c["disable_parallel_tool_use"] = json!(true);
            }
        }
        Some(_) => out.add("parallel_tool_calls"),
    }
    if let Some(c) = choice {
        req.insert("tool_choice".into(), c);
    }
    if out.0.is_empty() {
        Ok(Value::Object(req))
    } else {
        Err(out)
    }
}

fn anthropic_user_blocks(content: &Value, at: &str, out: &mut Unsupported) -> Vec<Value> {
    match content {
        Value::String(s) => vec![json!({"type": "text", "text": s})],
        Value::Array(parts) => parts
            .iter()
            .enumerate()
            .filter_map(|(j, p)| {
                let pt = format!("{at}.content[{j}]");
                match p.get("type").and_then(Value::as_str) {
                    Some("text") => match p.get("text").and_then(Value::as_str) {
                        Some(t) => Some(json!({"type": "text", "text": t})),
                        None => {
                            out.add(pt);
                            None
                        }
                    },
                    Some("image_url") => {
                        let url = p.pointer("/image_url/url").and_then(Value::as_str);
                        let detail = p.pointer("/image_url/detail").and_then(Value::as_str);
                        if detail.is_some_and(|d| d != "auto") {
                            out.add(format!("{pt}.image_url.detail"));
                        }
                        match url {
                            Some(u) => match data_url(u) {
                                Some((mime, data)) => Some(json!({"type": "image", "source":
                                    {"type": "base64", "media_type": mime, "data": data}})),
                                None if u.starts_with("https://") || u.starts_with("http://") => {
                                    Some(json!({"type": "image", "source": {"type": "url", "url": u}}))
                                }
                                None => {
                                    out.add(format!("{pt}.image_url.url"));
                                    None
                                }
                            },
                            None => {
                                out.add(pt);
                                None
                            }
                        }
                    }
                    _ => {
                        out.add(format!("{pt} (only text and image_url parts)"));
                        None
                    }
                }
            })
            .collect(),
        _ => {
            out.add(format!("{at}.content"));
            Vec::new()
        }
    }
}

fn anthropic_finish(reason: Option<&str>) -> &'static str {
    match reason {
        Some("max_tokens") => "length",
        Some("tool_use") => "tool_calls",
        Some("refusal") => "content_filter",
        _ => "stop",
    }
}

fn anthropic_usage(u: &Value, mut into: Usage) -> Usage {
    let has = |k: &str| u.get(k).and_then(Value::as_u64).is_some();
    if has("input_tokens") || has("cache_read_input_tokens") || has("cache_creation_input_tokens") {
        let read = n(u, "/cache_read_input_tokens");
        into.prompt = n(u, "/input_tokens")
            .saturating_add(read)
            .saturating_add(n(u, "/cache_creation_input_tokens"))
            .min(MAX_REPORTED_TOKENS);
        into.cached = read;
        into.reported = true;
    }
    if has("output_tokens") {
        into.completion = n(u, "/output_tokens");
        into.reported = true;
    }
    into
}

/// An Anthropic message as a chat completion.
pub fn anthropic_response(v: &Value, created: u64) -> Result<(Value, Usage), String> {
    let mut text = String::new();
    let mut calls = Vec::new();
    for b in v
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match b.get("type").and_then(Value::as_str) {
            Some("text") => text.push_str(b.get("text").and_then(Value::as_str).unwrap_or("")),
            Some("tool_use") => calls.push(json!({
                "id": b.get("id").cloned().unwrap_or(Value::Null),
                "type": "function",
                "function": {
                    "name": b.get("name").cloned().unwrap_or(Value::Null),
                    "arguments": serde_json::to_string(b.get("input").unwrap_or(&json!({})))
                        .unwrap_or_else(|_| "{}".into()),
                }
            })),
            other => {
                return Err(format!(
                    "the provider answered with a content block the gateway cannot translate ({})",
                    other.unwrap_or("no type")
                ));
            }
        }
    }
    let usage = anthropic_usage(v.get("usage").unwrap_or(&Value::Null), Usage::default());
    let mut message = json!({"role": "assistant",
        "content": if text.is_empty() && !calls.is_empty() { Value::Null } else { json!(text) },
        "refusal": Value::Null});
    if !calls.is_empty() {
        message["tool_calls"] = Value::Array(calls);
    }
    Ok((
        json!({
            "id": v.get("id").cloned().unwrap_or_else(|| json!("chatcmpl-anthropic")),
            "object": "chat.completion",
            "created": created,
            "model": v.get("model").cloned().unwrap_or(Value::Null),
            "choices": [{"index": 0, "message": message, "logprobs": Value::Null,
                "finish_reason": anthropic_finish(v.get("stop_reason").and_then(Value::as_str))}],
            "usage": usage.to_openai(),
        }),
        usage,
    ))
}

/// Turns a stream of provider events into OpenAI chunks (the `data`
/// payloads, without the `data: ` framing).
pub trait StreamTranslator: Send + Sync {
    /// One provider event: chunks to send, or the stream's error.
    fn feed(&mut self, event: &super::sse::Event) -> Result<Vec<String>, String>;
    /// The provider's stream ended: closing chunks, or an error if it
    /// ended before it was complete.
    fn finish(&mut self) -> Result<Vec<String>, String>;
    /// Usage seen so far.
    fn usage(&self) -> Usage;
    /// Bytes of generated text so far (for an estimate).
    fn generated_bytes(&self) -> usize;
}

#[derive(Debug)]
struct ChunkHead {
    id: String,
    model: Value,
    created: u64,
}

impl ChunkHead {
    fn chunk(&self, delta: Value, finish: Option<&str>) -> String {
        json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created,
            "model": self.model,
            "choices": [{"index": 0, "delta": delta, "logprobs": Value::Null,
                         "finish_reason": finish}],
        })
        .to_string()
    }

    fn usage_chunk(&self, u: Usage) -> String {
        json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created,
            "model": self.model, "choices": [], "usage": u.to_openai(),
        })
        .to_string()
    }
}

/// Anthropic's stream events → chunks.
#[derive(Debug)]
pub struct AnthropicStream {
    head: ChunkHead,
    include_usage: bool,
    usage: Usage,
    /// Anthropic block index → tool call ordinal.
    tools: Vec<(u64, usize)>,
    finish: Option<&'static str>,
    done: bool,
    bytes: usize,
}

impl AnthropicStream {
    pub fn new(created: u64, include_usage: bool) -> Self {
        Self {
            head: ChunkHead {
                id: "chatcmpl-anthropic".into(),
                model: Value::Null,
                created,
            },
            include_usage,
            usage: Usage::default(),
            tools: Vec::new(),
            finish: None,
            done: false,
            bytes: 0,
        }
    }
}

impl StreamTranslator for AnthropicStream {
    fn feed(&mut self, event: &super::sse::Event) -> Result<Vec<String>, String> {
        let v: Value = serde_json::from_str(&event.data)
            .map_err(|_| "the provider sent an event that is not JSON".to_owned())?;
        let mut out = Vec::new();
        match v.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                let m = &v["message"];
                if let Some(id) = m.get("id").and_then(Value::as_str) {
                    self.head.id = id.to_owned();
                }
                self.head.model = m.get("model").cloned().unwrap_or(Value::Null);
                self.usage = anthropic_usage(m.get("usage").unwrap_or(&Value::Null), self.usage);
                out.push(
                    self.head
                        .chunk(json!({"role": "assistant", "content": ""}), None),
                );
            }
            Some("content_block_start") => {
                let b = &v["content_block"];
                let index = n(&v, "/index");
                match b.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        let t = b.get("text").and_then(Value::as_str).unwrap_or("");
                        if !t.is_empty() {
                            self.bytes = self.bytes.saturating_add(t.len());
                            out.push(self.head.chunk(json!({"content": t}), None));
                        }
                    }
                    Some("tool_use") => {
                        let ordinal = self.tools.len();
                        self.tools.push((index, ordinal));
                        out.push(self.head.chunk(
                            json!({"tool_calls": [{"index": ordinal, "id": b["id"], "type": "function",
                                "function": {"name": b["name"], "arguments": ""}}]}),
                            None,
                        ));
                    }
                    other => {
                        return Err(format!(
                            "the provider streamed a content block the gateway cannot translate ({})",
                            other.unwrap_or("no type")
                        ));
                    }
                }
            }
            Some("content_block_delta") => {
                let index = n(&v, "/index");
                let d = &v["delta"];
                match d.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        let t = d.get("text").and_then(Value::as_str).unwrap_or("");
                        self.bytes = self.bytes.saturating_add(t.len());
                        out.push(self.head.chunk(json!({"content": t}), None));
                    }
                    Some("input_json_delta") => {
                        let part = d.get("partial_json").and_then(Value::as_str).unwrap_or("");
                        self.bytes = self.bytes.saturating_add(part.len());
                        let Some((_, ordinal)) = self.tools.iter().find(|(i, _)| *i == index)
                        else {
                            return Err(
                                "the provider streamed tool input for an unknown block".into()
                            );
                        };
                        out.push(self.head.chunk(
                            json!({"tool_calls": [{"index": ordinal, "function": {"arguments": part}}]}),
                            None,
                        ));
                    }
                    other => {
                        return Err(format!(
                            "the provider streamed a delta the gateway cannot translate ({})",
                            other.unwrap_or("no type")
                        ));
                    }
                }
            }
            Some("message_delta") => {
                if let Some(r) = v.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.finish = Some(anthropic_finish(Some(r)));
                }
                self.usage = anthropic_usage(v.get("usage").unwrap_or(&Value::Null), self.usage);
            }
            Some("message_stop") => {
                self.done = true;
                out.push(
                    self.head
                        .chunk(json!({}), Some(self.finish.unwrap_or("stop"))),
                );
                if self.include_usage {
                    out.push(self.head.usage_chunk(self.usage));
                }
            }
            Some("error") => {
                return Err(v
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("the provider reported an error")
                    .chars()
                    .take(512)
                    .collect());
            }
            // `ping` and events added later.
            _ => {}
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Vec<String>, String> {
        if self.done {
            Ok(Vec::new())
        } else {
            Err("the provider's stream ended before the message was complete".into())
        }
    }

    fn usage(&self) -> Usage {
        self.usage
    }

    fn generated_bytes(&self) -> usize {
        self.bytes
    }
}

// ------------------------------------------------------------------ Gemini

/// A chat request as a Gemini `generateContent` body.
pub fn gemini_chat(body: &Map<String, Value>, max_tokens: u64) -> Result<Value, Unsupported> {
    let mut out = Unsupported::default();
    unknown_fields(
        body,
        &[
            "model",
            "messages",
            "stream",
            "stream_options",
            "max_tokens",
            "max_completion_tokens",
            "temperature",
            "top_p",
            "stop",
            "tools",
            "tool_choice",
            "parallel_tool_calls",
            "n",
            "logprobs",
            "response_format",
            "presence_penalty",
            "frequency_penalty",
            "seed",
        ],
        &mut out,
    );
    common_fields(body, true, &mut out);
    let mut gen_cfg = Map::new();
    gen_cfg.insert("maxOutputTokens".into(), json!(max_tokens));
    for (from, to) in [
        ("temperature", "temperature"),
        ("top_p", "topP"),
        ("presence_penalty", "presencePenalty"),
        ("frequency_penalty", "frequencyPenalty"),
        ("seed", "seed"),
    ] {
        if let Some(v) = body.get(from).filter(|v| !v.is_null()) {
            if v.is_number() {
                gen_cfg.insert(to.into(), v.clone());
            } else {
                out.add(from);
            }
        }
    }
    if let Some(s) = body.get("stop").and_then(|v| stop_list(v, &mut out, 5)) {
        gen_cfg.insert("stopSequences".into(), Value::Array(s));
    }
    if body
        .get("response_format")
        .and_then(|r| r.get("type"))
        .and_then(Value::as_str)
        == Some("json_object")
    {
        gen_cfg.insert("responseMimeType".into(), json!("application/json"));
    }
    if body
        .get("parallel_tool_calls")
        .is_some_and(|v| !v.is_null() && v.as_bool() != Some(true))
    {
        out.add("parallel_tool_calls (Gemini cannot turn parallel calls off)");
    }

    let mut system: Vec<Value> = Vec::new();
    let mut contents: Vec<Value> = Vec::new();
    // Tool call id → function name, for the results.
    let mut call_names: Vec<(String, String)> = Vec::new();
    let empty = Vec::new();
    let list = match body.get("messages").and_then(Value::as_array) {
        Some(l) => l,
        None => {
            out.add("messages");
            &empty
        }
    };
    for (i, m) in list.iter().enumerate() {
        let at = format!("messages[{i}]");
        let Some(obj) = m.as_object() else {
            out.add(at);
            continue;
        };
        let role = obj.get("role").and_then(Value::as_str).unwrap_or("");
        let allowed: &[&str] = match role {
            "system" | "developer" | "user" => &["role", "content"],
            "assistant" => &["role", "content", "tool_calls"],
            "tool" => &["role", "content", "tool_call_id"],
            _ => {
                out.add(format!("{at}.role '{role}'"));
                continue;
            }
        };
        for (k, v) in obj {
            if !v.is_null() && !allowed.contains(&k.as_str()) {
                out.add(format!("{at}.{k}"));
            }
        }
        let content = obj.get("content").unwrap_or(&Value::Null);
        match role {
            "system" | "developer" => {
                if !contents.is_empty() {
                    out.add(format!(
                        "{at} (a system message after the conversation started)"
                    ));
                }
                match plain_text(content) {
                    Some(t) => system.push(json!({"text": t})),
                    None => out.add(format!("{at}.content")),
                }
            }
            "user" => {
                let parts = match content {
                    Value::String(s) => vec![json!({"text": s})],
                    Value::Array(parts) => parts
                        .iter()
                        .enumerate()
                        .filter_map(|(j, p)| {
                            let pt = format!("{at}.content[{j}]");
                            match p.get("type").and_then(Value::as_str) {
                                Some("text") => match p.get("text").and_then(Value::as_str) {
                                    Some(t) => Some(json!({"text": t})),
                                    None => {
                                        out.add(pt);
                                        None
                                    }
                                },
                                Some("image_url") => {
                                    if p.pointer("/image_url/detail")
                                        .and_then(Value::as_str)
                                        .is_some_and(|d| d != "auto")
                                    {
                                        out.add(format!("{pt}.image_url.detail"));
                                    }
                                    match p
                                        .pointer("/image_url/url")
                                        .and_then(Value::as_str)
                                        .and_then(data_url)
                                    {
                                        Some((mime, data)) => Some(
                                            json!({"inline_data": {"mime_type": mime, "data": data}}),
                                        ),
                                        None => {
                                            out.add(format!(
                                                "{pt}.image_url.url (Gemini takes data: URLs only)"
                                            ));
                                            None
                                        }
                                    }
                                }
                                _ => {
                                    out.add(format!("{pt} (only text and image_url parts)"));
                                    None
                                }
                            }
                        })
                        .collect(),
                    _ => {
                        out.add(format!("{at}.content"));
                        Vec::new()
                    }
                };
                contents.push(json!({"role": "user", "parts": parts}));
            }
            "assistant" => {
                let mut parts = Vec::new();
                match content {
                    Value::Null => {}
                    c => match plain_text(c) {
                        Some(t) if !t.is_empty() => parts.push(json!({"text": t})),
                        Some(_) => {}
                        None => out.add(format!("{at}.content")),
                    },
                }
                if let Some(calls) = obj.get("tool_calls").filter(|v| !v.is_null()) {
                    for (j, c) in calls.as_array().into_iter().flatten().enumerate() {
                        let id = c.get("id").and_then(Value::as_str);
                        let name = c.pointer("/function/name").and_then(Value::as_str);
                        match (c.get("type").and_then(Value::as_str), id, name, arguments(c)) {
                            (Some("function"), Some(id), Some(name), Some(args)) => {
                                call_names.push((id.to_owned(), name.to_owned()));
                                parts.push(json!({"functionCall": {"name": name, "args": args}}));
                            }
                            _ => out.add(format!(
                                "{at}.tool_calls[{j}] (needs id, function name and arguments that are a JSON object)"
                            )),
                        }
                    }
                }
                contents.push(json!({"role": "model", "parts": parts}));
            }
            _ => {
                let id = obj.get("tool_call_id").and_then(Value::as_str);
                let name = id.and_then(|id| {
                    call_names
                        .iter()
                        .find(|(c, _)| c == id)
                        .map(|(_, n)| n.clone())
                });
                let (Some(name), Some(text)) = (name, plain_text(content)) else {
                    out.add(format!(
                        "{at} (needs the tool_call_id of an earlier tool call and text content)"
                    ));
                    continue;
                };
                let response = match serde_json::from_str::<Value>(&text) {
                    Ok(v @ Value::Object(_)) => v,
                    _ => json!({"content": text}),
                };
                let part = json!({"functionResponse": {"name": name, "response": response}});
                let merged = contents.last_mut().is_some_and(|last| {
                    let only = last["role"] == "user"
                        && last["parts"]
                            .as_array()
                            .is_some_and(|p| p.iter().all(|p| p.get("functionResponse").is_some()));
                    if only && let Some(p) = last["parts"].as_array_mut() {
                        p.push(part.clone());
                    }
                    only
                });
                if !merged {
                    contents.push(json!({"role": "user", "parts": [part]}));
                }
            }
        }
    }
    if contents.is_empty() {
        out.add("messages (needs at least one user or assistant message)");
    }
    let mut req = Map::new();
    req.insert("contents".into(), Value::Array(contents));
    if !system.is_empty() {
        req.insert("systemInstruction".into(), json!({"parts": system}));
    }
    req.insert("generationConfig".into(), Value::Object(gen_cfg));
    let tools = function_tools(body, &mut out);
    if !tools.is_empty() {
        let decls: Vec<Value> = tools
            .into_iter()
            .map(|(name, description, parameters)| {
                let mut d = json!({"name": name, "parametersJsonSchema": parameters});
                if let Some(desc) = description {
                    d["description"] = json!(desc);
                }
                d
            })
            .collect();
        req.insert("tools".into(), json!([{"functionDeclarations": decls}]));
    }
    match body.get("tool_choice").filter(|v| !v.is_null()) {
        None => {}
        Some(Value::String(s)) => {
            let mode = match s.as_str() {
                "auto" => Some("AUTO"),
                "none" => Some("NONE"),
                "required" => Some("ANY"),
                _ => None,
            };
            match mode {
                Some(m) => {
                    req.insert(
                        "toolConfig".into(),
                        json!({"functionCallingConfig": {"mode": m}}),
                    );
                }
                None => out.add("tool_choice"),
            }
        }
        Some(v) => match (
            v.get("type").and_then(Value::as_str),
            v.pointer("/function/name").and_then(Value::as_str),
        ) {
            (Some("function"), Some(name)) => {
                req.insert(
                    "toolConfig".into(),
                    json!({"functionCallingConfig": {"mode": "ANY", "allowedFunctionNames": [name]}}),
                );
            }
            _ => out.add("tool_choice"),
        },
    }
    if out.0.is_empty() {
        Ok(Value::Object(req))
    } else {
        Err(out)
    }
}

fn gemini_finish(reason: Option<&str>, tool_calls: bool) -> &'static str {
    match reason {
        Some("MAX_TOKENS") => "length",
        Some(
            "SAFETY" | "RECITATION" | "BLOCKLIST" | "PROHIBITED_CONTENT" | "SPII" | "IMAGE_SAFETY",
        ) => "content_filter",
        _ if tool_calls => "tool_calls",
        _ => "stop",
    }
}

fn gemini_usage(v: &Value, into: Usage) -> Usage {
    let Some(u) = v.get("usageMetadata").filter(|u| u.is_object()) else {
        return into;
    };
    let candidates = n(u, "/candidatesTokenCount");
    let thoughts = n(u, "/thoughtsTokenCount");
    let prompt = n(u, "/promptTokenCount");
    Usage {
        prompt,
        completion: candidates.saturating_add(thoughts).min(MAX_REPORTED_TOKENS),
        cached: n(u, "/cachedContentTokenCount").min(prompt),
        reasoning: thoughts,
        reported: true,
    }
}

/// The parts of a Gemini candidate: (text, tool calls).
fn gemini_parts(candidate: &Value, next_call: &mut usize) -> Result<(String, Vec<Value>), String> {
    let mut text = String::new();
    let mut calls = Vec::new();
    for p in candidate
        .pointer("/content/parts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(t) = p.get("text").and_then(Value::as_str) {
            if p.get("thought").and_then(Value::as_bool) == Some(true) {
                return Err(
                    "the provider answered with thought summaries the gateway cannot translate"
                        .into(),
                );
            }
            text.push_str(t);
        } else if let Some(c) = p.get("functionCall") {
            let id = c
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("call_{next_call}"), str::to_owned);
            calls.push(json!({
                "index": *next_call, "id": id, "type": "function",
                "function": {"name": c.get("name").cloned().unwrap_or(Value::Null),
                    "arguments": serde_json::to_string(c.get("args").unwrap_or(&json!({})))
                        .unwrap_or_else(|_| "{}".into())},
            }));
            *next_call += 1;
        } else if p.get("thoughtSignature").is_some() && p.as_object().is_some_and(|o| o.len() == 1)
        {
            // A bare signature carries no content.
        } else {
            return Err("the provider answered with a part the gateway cannot translate".into());
        }
    }
    Ok((text, calls))
}

/// A Gemini answer as a chat completion.
pub fn gemini_response(v: &Value, model: &str, created: u64) -> Result<(Value, Usage), String> {
    let usage = gemini_usage(v, Usage::default());
    let candidate = v.pointer("/candidates/0").cloned().unwrap_or(Value::Null);
    let mut next = 0;
    let (text, calls) = gemini_parts(&candidate, &mut next)?;
    let blocked = candidate.is_null() && v.pointer("/promptFeedback/blockReason").is_some();
    let finish = if blocked {
        "content_filter"
    } else {
        gemini_finish(
            candidate.get("finishReason").and_then(Value::as_str),
            !calls.is_empty(),
        )
    };
    let mut message = json!({"role": "assistant",
        "content": if text.is_empty() && !calls.is_empty() { Value::Null } else { json!(text) },
        "refusal": Value::Null});
    if !calls.is_empty() {
        let calls: Vec<Value> = calls
            .into_iter()
            .map(|mut c| {
                if let Some(o) = c.as_object_mut() {
                    o.remove("index");
                }
                c
            })
            .collect();
        message["tool_calls"] = Value::Array(calls);
    }
    Ok((
        json!({
            "id": v.get("responseId").cloned().unwrap_or_else(|| json!("chatcmpl-gemini")),
            "object": "chat.completion",
            "created": created,
            "model": v.get("modelVersion").cloned().unwrap_or_else(|| json!(model)),
            "choices": [{"index": 0, "message": message, "logprobs": Value::Null,
                         "finish_reason": finish}],
            "usage": usage.to_openai(),
        }),
        usage,
    ))
}

/// Gemini's streamed answers → chunks.
#[derive(Debug)]
pub struct GeminiStream {
    head: ChunkHead,
    include_usage: bool,
    usage: Usage,
    started: bool,
    next_call: usize,
    finish: Option<&'static str>,
    any_calls: bool,
    bytes: usize,
}

impl GeminiStream {
    pub fn new(model: &str, created: u64, include_usage: bool) -> Self {
        Self {
            head: ChunkHead {
                id: "chatcmpl-gemini".into(),
                model: json!(model),
                created,
            },
            include_usage,
            usage: Usage::default(),
            started: false,
            next_call: 0,
            finish: None,
            any_calls: false,
            bytes: 0,
        }
    }
}

impl StreamTranslator for GeminiStream {
    fn feed(&mut self, event: &super::sse::Event) -> Result<Vec<String>, String> {
        let v: Value = serde_json::from_str(&event.data)
            .map_err(|_| "the provider sent an event that is not JSON".to_owned())?;
        if let Some(e) = v.get("error") {
            return Err(e
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("the provider reported an error")
                .chars()
                .take(512)
                .collect());
        }
        let mut out = Vec::new();
        if !self.started {
            self.started = true;
            if let Some(id) = v.get("responseId").and_then(Value::as_str) {
                self.head.id = id.to_owned();
            }
            if let Some(m) = v.get("modelVersion") {
                self.head.model = m.clone();
            }
            out.push(
                self.head
                    .chunk(json!({"role": "assistant", "content": ""}), None),
            );
        }
        self.usage = gemini_usage(&v, self.usage);
        let candidate = v.pointer("/candidates/0").cloned().unwrap_or(Value::Null);
        let (text, calls) = gemini_parts(&candidate, &mut self.next_call)?;
        if !text.is_empty() {
            self.bytes = self.bytes.saturating_add(text.len());
            out.push(self.head.chunk(json!({"content": text}), None));
        }
        if !calls.is_empty() {
            self.any_calls = true;
            for c in &calls {
                self.bytes = self.bytes.saturating_add(
                    c.pointer("/function/arguments")
                        .and_then(Value::as_str)
                        .map_or(0, str::len),
                );
            }
            out.push(self.head.chunk(json!({"tool_calls": calls}), None));
        }
        if let Some(r) = candidate.get("finishReason").and_then(Value::as_str) {
            self.finish = Some(gemini_finish(Some(r), self.any_calls));
        } else if candidate.is_null() && v.pointer("/promptFeedback/blockReason").is_some() {
            self.finish = Some("content_filter");
        }
        Ok(out)
    }

    fn finish(&mut self) -> Result<Vec<String>, String> {
        let Some(finish) = self.finish else {
            return Err("the provider's stream ended without a finish reason".into());
        };
        let finish = if self.any_calls && finish == "stop" {
            "tool_calls"
        } else {
            finish
        };
        let mut out = vec![self.head.chunk(json!({}), Some(finish))];
        if self.include_usage {
            out.push(self.head.usage_chunk(self.usage));
        }
        Ok(out)
    }

    fn usage(&self) -> Usage {
        self.usage
    }

    fn generated_bytes(&self) -> usize {
        self.bytes
    }
}

/// An embeddings request as a Gemini `batchEmbedContents` body.
pub fn gemini_embeddings(body: &Map<String, Value>, model: &str) -> Result<Value, Unsupported> {
    let mut out = Unsupported::default();
    unknown_fields(
        body,
        &["model", "input", "encoding_format", "dimensions"],
        &mut out,
    );
    if body
        .get("encoding_format")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some("float"))
    {
        out.add("encoding_format (only float)");
    }
    let inputs: Vec<&str> = match body.get("input") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) if !a.is_empty() && a.iter().all(Value::is_string) => {
            a.iter().filter_map(Value::as_str).collect()
        }
        _ => {
            out.add("input (a string or a list of strings)");
            Vec::new()
        }
    };
    if inputs.len() > 100 {
        out.add("input (at most 100 strings per request for Gemini)");
    }
    let dims = body.get("dimensions").and_then(Value::as_u64);
    let requests: Vec<Value> = inputs
        .iter()
        .map(|t| {
            let mut r =
                json!({"model": format!("models/{model}"), "content": {"parts": [{"text": t}]}});
            if let Some(d) = dims {
                r["outputDimensionality"] = json!(d);
            }
            r
        })
        .collect();
    if out.0.is_empty() {
        Ok(json!({"requests": requests}))
    } else {
        Err(out)
    }
}

/// A Gemini `batchEmbedContents` answer as OpenAI's embeddings list. Gemini
/// reports no usage here: the prompt tokens are estimated from `input`.
pub fn gemini_embeddings_response(
    v: &Value,
    model: &str,
    input_bytes: usize,
) -> Result<(Value, Usage), String> {
    let list = v
        .get("embeddings")
        .and_then(Value::as_array)
        .ok_or("the provider's answer has no embeddings")?;
    let data: Vec<Value> = list
        .iter()
        .enumerate()
        .map(|(i, e)| json!({"object": "embedding", "index": i, "embedding": e.get("values").cloned().unwrap_or(json!([]))}))
        .collect();
    let usage = Usage {
        prompt: estimate_tokens(input_bytes),
        ..Usage::default()
    };
    Ok((
        json!({"object": "list", "data": data, "model": model,
               "usage": {"prompt_tokens": usage.prompt, "total_tokens": usage.prompt}}),
        usage,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().expect("object").clone()
    }

    #[test]
    fn anthropic_requests_are_translated_field_by_field() {
        let body = obj(json!({
            "model": "smart",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "user", "content": [{"type": "text", "text": "Look:"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]},
                {"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "function",
                    "function": {"name": "weather", "arguments": "{\"city\":\"Oslo\"}"}}]},
                {"role": "tool", "tool_call_id": "call_1", "content": "cold"},
                {"role": "user", "content": "thanks"}
            ],
            "max_tokens": 100, "temperature": 0.5, "stop": "END", "user": "u-1",
            "tools": [{"type": "function", "function": {"name": "weather", "description": "w",
                "parameters": {"type": "object", "properties": {"city": {"type": "string"}}}}}],
            "tool_choice": "required", "parallel_tool_calls": false, "stream": true,
            "stream_options": {"include_usage": true}
        }));
        let r = anthropic_chat(&body, "claude-x", 100).expect("translates");
        assert_eq!(r["model"], "claude-x");
        assert_eq!(r["max_tokens"], 100);
        assert_eq!(r["system"], json!([{"type": "text", "text": "Be brief."}]));
        assert_eq!(r["stop_sequences"], json!(["END"]));
        assert_eq!(r["metadata"], json!({"user_id": "u-1"}));
        assert_eq!(r["stream"], true);
        assert_eq!(
            r["tool_choice"],
            json!({"type": "any", "disable_parallel_tool_use": true})
        );
        assert_eq!(
            r["tools"][0]["input_schema"]["properties"]["city"]["type"],
            "string"
        );
        let m = r["messages"].as_array().expect("messages");
        assert_eq!(m.len(), 4);
        assert_eq!(
            m[0]["content"][1]["source"],
            json!({"type": "base64", "media_type": "image/png", "data": "AAAA"})
        );
        assert_eq!(
            m[1]["content"][0],
            json!({"type": "tool_use", "id": "call_1", "name": "weather", "input": {"city": "Oslo"}})
        );
        assert_eq!(
            m[2]["content"][0],
            json!({"type": "tool_result", "tool_use_id": "call_1", "content": "cold"})
        );
        assert_eq!(m[3]["role"], "user");
    }

    #[test]
    fn what_anthropic_cannot_take_is_listed_not_dropped() {
        let body = obj(json!({
            "model": "smart", "messages": [{"role": "user", "content": "hi"},
                {"role": "system", "content": "late"},
                {"role": "assistant", "content": "x", "tool_calls": [{"id": "c", "type": "function",
                    "function": {"name": "f", "arguments": "[1,2]"}}]}],
            "seed": 1, "presence_penalty": 0.5, "n": 2, "temperature": 1.5, "logit_bias": {"1": 2},
            "response_format": {"type": "json_object"}, "logprobs": true
        }));
        let e = anthropic_chat(&body, "m", 10).expect_err("refused");
        for want in [
            "seed",
            "presence_penalty",
            "logit_bias",
            "n (only 1)",
            "logprobs",
            "response_format",
            "temperature (Anthropic accepts 0 to 1)",
            "messages[1] (a system message after the conversation started)",
        ] {
            assert!(e.0.iter().any(|x| x == want), "{want}: {:?}", e.0);
        }
        assert!(
            e.0.iter()
                .any(|x| x.starts_with("messages[2].tool_calls[0]")),
            "{:?}",
            e.0
        );
        // Null values are absent values.
        let ok = obj(
            json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "seed": null}),
        );
        assert!(anthropic_chat(&ok, "m", 10).is_ok());
    }

    #[test]
    fn anthropic_answers_become_chat_completions() {
        let v = json!({"id": "msg_1", "model": "claude-x", "stop_reason": "tool_use",
            "content": [{"type": "text", "text": "Checking."},
                        {"type": "tool_use", "id": "toolu_1", "name": "weather", "input": {"city": "Oslo"}}],
            "usage": {"input_tokens": 10, "cache_read_input_tokens": 5, "output_tokens": 7}});
        let (c, u) = anthropic_response(&v, 1).expect("ok");
        assert_eq!(
            u,
            Usage {
                prompt: 15,
                completion: 7,
                cached: 5,
                reasoning: 0,
                reported: true
            }
        );
        assert_eq!(c["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(c["choices"][0]["message"]["content"], "Checking.");
        let call = &c["choices"][0]["message"]["tool_calls"][0];
        assert_eq!(call["id"], "toolu_1");
        assert_eq!(
            serde_json::from_str::<Value>(call["function"]["arguments"].as_str().expect("s"))
                .expect("json"),
            json!({"city": "Oslo"})
        );
        assert_eq!(c["usage"]["total_tokens"], 22);
        let bad = json!({"content": [{"type": "server_tool_use"}]});
        assert!(anthropic_response(&bad, 1).is_err());
    }

    #[test]
    fn anthropic_streams_become_chunks() {
        use super::super::sse::Event;
        let ev = |d: Value| Event {
            event: String::new(),
            data: d.to_string(),
        };
        let mut s = AnthropicStream::new(1, true);
        let mut all = Vec::new();
        for e in [
            json!({"type": "message_start", "message": {"id": "msg_1", "model": "claude-x", "usage": {"input_tokens": 12, "output_tokens": 1}}}),
            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "Hel"}}),
            json!({"type": "ping"}),
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "lo"}}),
            json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_9", "name": "f", "input": {}}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"a\":"}}),
            json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "1}"}}),
            json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}}),
            json!({"type": "message_stop"}),
        ] {
            all.extend(s.feed(&ev(e)).expect("feeds"));
        }
        assert!(s.finish().expect("complete").is_empty());
        let chunks: Vec<Value> = all
            .iter()
            .map(|c| serde_json::from_str(c).expect("json"))
            .collect();
        assert_eq!(chunks[0]["choices"][0]["delta"]["role"], "assistant");
        let text: String = chunks
            .iter()
            .filter_map(|c| c["choices"][0]["delta"]["content"].as_str())
            .collect();
        assert_eq!(text, "Hello");
        let args: String = chunks
            .iter()
            .filter_map(|c| {
                c["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"].as_str()
            })
            .collect();
        assert_eq!(args, "{\"a\":1}");
        let fin = &chunks[chunks.len() - 2];
        assert_eq!(fin["choices"][0]["finish_reason"], "tool_calls");
        let usage = chunks.last().expect("usage chunk");
        assert_eq!(usage["choices"], json!([]));
        assert_eq!(usage["usage"]["prompt_tokens"], 12);
        assert_eq!(usage["usage"]["completion_tokens"], 9);
        // A stream that stops early is an error, not a quiet end.
        let mut s = AnthropicStream::new(1, false);
        s.feed(&ev(json!({"type": "message_start", "message": {}})))
            .expect("ok");
        assert!(s.finish().is_err());
    }

    #[test]
    fn gemini_requests_and_answers() {
        let body = obj(json!({
            "model": "g", "messages": [
                {"role": "developer", "content": "sys"},
                {"role": "user", "content": "weather?"},
                {"role": "assistant", "tool_calls": [{"id": "c1", "type": "function",
                    "function": {"name": "weather", "arguments": "{\"city\":\"Oslo\"}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "{\"temp\":-3}"},
                {"role": "tool", "tool_call_id": "c1", "content": "plain"}],
            "temperature": 1.5, "seed": 3, "stop": ["x"], "response_format": {"type": "json_object"},
            "tools": [{"type": "function", "function": {"name": "weather", "parameters": {"type": "object"}}}],
            "tool_choice": {"type": "function", "function": {"name": "weather"}}
        }));
        let r = gemini_chat(&body, 50).expect("translates");
        assert_eq!(r["systemInstruction"], json!({"parts": [{"text": "sys"}]}));
        assert_eq!(r["generationConfig"]["maxOutputTokens"], 50);
        assert_eq!(r["generationConfig"]["temperature"], 1.5);
        assert_eq!(
            r["generationConfig"]["responseMimeType"],
            "application/json"
        );
        assert_eq!(
            r["contents"][1],
            json!({"role": "model", "parts": [{"functionCall": {"name": "weather", "args": {"city": "Oslo"}}}]})
        );
        assert_eq!(
            r["contents"][2]["parts"][0]["functionResponse"]["response"],
            json!({"temp": -3})
        );
        assert_eq!(
            r["contents"][2]["parts"][1]["functionResponse"]["response"],
            json!({"content": "plain"})
        );
        assert_eq!(
            r["toolConfig"]["functionCallingConfig"],
            json!({"mode": "ANY", "allowedFunctionNames": ["weather"]})
        );
        assert_eq!(
            r["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"],
            json!({"type": "object"})
        );

        let bad = obj(
            json!({"model": "g", "messages": [{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "https://x.test/a.png"}}]},
            {"role": "tool", "tool_call_id": "nope", "content": "x"}],
            "user": "u", "response_format": {"type": "json_schema", "json_schema": {}},
            "parallel_tool_calls": false}),
        );
        let e = gemini_chat(&bad, 5).expect_err("refused");
        for want in [
            "user",
            "response_format",
            "parallel_tool_calls (Gemini cannot turn parallel calls off)",
        ] {
            assert!(e.0.iter().any(|x| x == want), "{want}: {:?}", e.0);
        }
        assert!(
            e.0.iter()
                .any(|x| x.starts_with("messages[0].content[0].image_url.url")),
            "{:?}",
            e.0
        );
        assert!(
            e.0.iter()
                .any(|x| x.starts_with("messages[1] (needs the tool_call_id")),
            "{:?}",
            e.0
        );

        let answer = json!({"candidates": [{"content": {"parts": [{"text": "Hi"},
            {"functionCall": {"name": "f", "args": {"a": 1}}}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 4, "candidatesTokenCount": 3, "thoughtsTokenCount": 2,
                              "cachedContentTokenCount": 1}, "modelVersion": "gemini-x"});
        let (c, u) = gemini_response(&answer, "g", 1).expect("ok");
        assert_eq!(
            u,
            Usage {
                prompt: 4,
                completion: 5,
                cached: 1,
                reasoning: 2,
                reported: true
            }
        );
        assert_eq!(c["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(c["choices"][0]["message"]["tool_calls"][0]["id"], "call_0");
        assert!(
            c["choices"][0]["message"]["tool_calls"][0]
                .get("index")
                .is_none()
        );
        assert_eq!(c["model"], "gemini-x");
    }

    #[test]
    fn needs_and_limits_are_read_from_the_request() {
        let b = obj(
            json!({"messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "x"}}]}],
            "tools": [{"type": "function"}], "stream": true, "response_format": {"type": "json_schema"},
            "max_tokens": 10, "stream_options": {"include_usage": true}}),
        );
        assert_eq!(
            chat_needs(&b),
            Needs {
                tools: true,
                vision: true,
                streaming: true,
                json: true
            }
        );
        assert_eq!(requested_max_tokens(&b), Ok(Some(10)));
        assert!(wants_stream_usage(&b));
        assert!(requested_max_tokens(&obj(json!({"max_completion_tokens": -1}))).is_err());
        assert_eq!(requested_max_tokens(&obj(json!({}))), Ok(None));
        assert_eq!(chat_needs(&obj(json!({"tools": []}))), Needs::default());
        assert_eq!(estimate_tokens(9), 3);
    }

    #[test]
    fn absurd_usage_numbers_are_capped_not_wrapped() {
        let max = u64::MAX;
        let u = anthropic_usage(
            &json!({"input_tokens": max, "cache_read_input_tokens": max,
                    "cache_creation_input_tokens": max, "output_tokens": max}),
            Usage::default(),
        );
        assert!(
            u.prompt <= 1_000_000_000_000 && u.completion <= 1_000_000_000_000,
            "{u:?}"
        );
        assert!(u.cached <= u.prompt);
        let g = gemini_usage(
            &json!({"usageMetadata": {"promptTokenCount": max, "candidatesTokenCount": max,
                    "thoughtsTokenCount": max, "cachedContentTokenCount": max}}),
            Usage::default(),
        );
        assert!(g.completion <= 1_000_000_000_000, "{g:?}");
        assert!(g.reasoning <= g.completion);
        let o = openai_usage(&json!({"prompt_tokens": max, "completion_tokens": max})).expect("u");
        assert!(
            o.prompt <= 1_000_000_000_000 && o.completion <= 1_000_000_000_000,
            "{o:?}"
        );
        assert!(o.total() <= 2_000_000_000_000);
    }

    #[test]
    fn gemini_text_parts_without_text_are_refused() {
        let b = obj(
            json!({"model": "g", "messages": [{"role": "user", "content": [
            {"type": "text"}, {"type": "text", "text": "hi"}]}]}),
        );
        let e = gemini_chat(&b, 5).expect_err("refused, not dropped");
        assert!(
            e.0.iter().any(|x| x == "messages[0].content[0]"),
            "{:?}",
            e.0
        );
    }

    #[test]
    fn both_output_limits_must_agree() {
        let both = |a: Value, b: Value| {
            requested_max_tokens(&obj(json!({"max_tokens": a, "max_completion_tokens": b})))
        };
        assert_eq!(both(json!(5), json!(5)), Ok(Some(5)));
        assert_eq!(both(Value::Null, json!(6)), Ok(Some(6)));
        assert!(both(json!(5), json!(6)).is_err());
        assert!(both(json!(0), json!(6)).is_err(), "each one is checked");
        assert!(both(json!("5"), json!(5)).is_err());
    }

    #[test]
    fn gemini_embeddings_are_translated() {
        let b = obj(json!({"model": "e", "input": ["a", "bb"], "dimensions": 8}));
        let r = gemini_embeddings(&b, "text-embedding-004").expect("ok");
        assert_eq!(r["requests"][1]["content"]["parts"][0]["text"], "bb");
        assert_eq!(r["requests"][0]["model"], "models/text-embedding-004");
        assert_eq!(r["requests"][0]["outputDimensionality"], 8);
        assert!(gemini_embeddings(&obj(json!({"input": [[1, 2]]})), "m").is_err());
        assert!(
            gemini_embeddings(
                &obj(json!({"input": "x", "encoding_format": "base64"})),
                "m"
            )
            .is_err()
        );
        let (v, u) =
            gemini_embeddings_response(&json!({"embeddings": [{"values": [0.5]}]}), "e", 8)
                .expect("ok");
        assert_eq!(v["data"][0]["embedding"], json!([0.5]));
        assert!(!u.reported);
        assert_eq!(u.prompt, 2);
    }
}
