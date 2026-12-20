# AI Gateway compatibility

Preview: the AI Gateway is not in the beta binaries and images. Build it in with
`cargo build --release --features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway`.

What the AI Gateway (ADR G0012, CONFIGURATION.md "11c. `ai_gateway`") does with each
part of an OpenAI request for each provider kind. The rule everywhere: a field is
either carried over with the same meaning, or the request is refused with `400`,
`code: unsupported_parameter` and the fields listed in `error.unsupported`. Nothing
is silently dropped or changed, and tool calls are never rewritten.

When a model has several candidates (targets and fallbacks), each is checked on its
own: a candidate that cannot take the request is skipped, and the 400 comes only
when none can.

## Endpoints

| Endpoint (below the route's path, with or without `/v1`) | OpenAI, OpenAI-compatible, Ollama | Anthropic | Gemini |
|---|---|---|---|
| `POST /chat/completions` | passed through (`model` replaced) | translated to `POST /messages` | translated to `POST /models/{m}:generateContent` (`:streamGenerateContent?alt=sse` when streaming) |
| `POST /embeddings` | passed through | refused (no embeddings API) | translated to `POST /models/{m}:batchEmbedContents` (at most 100 inputs) |
| `GET /models`, `GET /models/{name}` | answered by the gateway from the route's models | same | same |

Not served in this phase: the Responses API, legacy `/completions`, audio, images,
files, batches, assistants, moderation, and the providers' native paths.

## Chat completions: request fields

| OpenAI field | OpenAI / compatible / Ollama | Anthropic Messages | Gemini generateContent |
|---|---|---|---|
| `model` | replaced by the target's upstream model | same | in the path |
| `messages` (`system`, `developer`) | as sent | top-level `system` text blocks (text only) | `systemInstruction` (text only) |
| `messages` (`user`, `assistant`) text | as sent | `messages[].content` text blocks | `contents[].parts[].text` (`assistant` → `model`) |
| `image_url` parts | as sent | `data:` URLs → base64 image blocks; https URLs → URL image source | `data:` URLs → `inlineData`; other URLs refused |
| `tools` (type `function`) | as sent | `tools[]` with `input_schema` (`strict: true` refused) | `functionDeclarations` with `parametersJsonSchema` |
| assistant `tool_calls` / `tool` messages | as sent | `tool_use` / `tool_result` blocks, ids kept | `functionCall` / `functionResponse` (a non-object result as `{"content": ...}`) |
| `tool_choice` `auto` / `none` / `required` / named | as sent | `auto` / `none` / `any` / `tool` | function calling mode `AUTO` / `NONE` / `ANY` (+ allowed name) |
| `parallel_tool_calls: false` | as sent | `disable_parallel_tool_use` | refused (no equivalent) |
| `max_tokens`, `max_completion_tokens` | either or both (both only with the same value, else 400 `invalid_value`, `param: max_tokens`); sent upstream as exactly one field in the name the server reads: `max_completion_tokens` for `openai`, `max_tokens` otherwise. When absent the model's `max_output_tokens` is sent and `x-ployrix-ai-max-tokens` says so | `max_tokens` (required there; the model's limit when absent) | `generationConfig.maxOutputTokens` |
| `temperature` | as sent | 0 to 1 only, otherwise refused | `generationConfig.temperature` |
| `top_p` | as sent | `top_p` | `topP` |
| `stop` (string or list) | as sent | `stop_sequences` | `stopSequences` (at most 5) |
| `presence_penalty`, `frequency_penalty`, `seed` | as sent | refused | `presencePenalty`, `frequencyPenalty`, `seed` |
| `response_format` `text` | as sent | accepted | accepted |
| `response_format` `json_object` | as sent | refused | `responseMimeType: application/json` |
| `response_format` `json_schema` | as sent | refused | refused |
| `stream` | as sent | `stream: true`, events translated | stream endpoint, events translated |
| `stream_options.include_usage` | always sent as `true` upstream; the usage chunk is removed again when the client did not ask for it | usage chunk built from `message_start`/`message_delta` when asked | usage chunk from `usageMetadata` when asked |
| `n` | only 1 (more choices multiply the cost past the reservation) | only 1 | only 1 |
| `service_tier` | only `auto` or `default` (other tiers change the price) | refused | refused |
| `modalities` | only `["text"]` | refused | refused |
| `audio`, `prediction`, `web_search_options` | refused (priced apart from tokens, or past the reservation) | refused | refused |
| `reasoning_effort` | as sent when the candidate has a price (reasoning tokens are billed as output and limited by the output limit the gateway always sends); refused for an unpriced candidate | refused | refused |
| `logprobs`, `top_logprobs` | as sent | refused | refused |
| `user` | as sent | `metadata.user_id` | refused |
| any other field | as sent | refused | refused |

Gemini: a `text` part without a `text` string is refused (`messages[i].content[j]`),
as for Anthropic, never dropped.

## Answers

| | OpenAI / compatible / Ollama | Anthropic | Gemini |
|---|---|---|---|
| Body | the provider's bytes | `chat.completion` built from `content` blocks (text, `tool_use`) | `chat.completion` from the first candidate (text, `functionCall`; thought parts are not shown) |
| `finish_reason` | provider's | `end_turn`/`stop_sequence` → `stop`, `max_tokens` → `length`, `tool_use` → `tool_calls`, `refusal` → `content_filter` | `STOP` → `stop` (or `tool_calls`), `MAX_TOKENS` → `length`, safety reasons → `content_filter` |
| Usage | `usage` incl. `prompt_tokens_details.cached_tokens`, `completion_tokens_details.reasoning_tokens` | `input_tokens` (+ cache read/creation) and `output_tokens` | `promptTokenCount`, `cachedContentTokenCount`, `candidatesTokenCount`, `thoughtsTokenCount` |
| Unknown content blocks (e.g. server tools) | n/a | `502 untranslatable_answer`, never dropped | same |
| Error answers | 401/403: `502 provider_auth_failed`, "the AI provider refused the gateway's credentials"; 429 (last candidate): `429 provider_rate_limited` with the provider's `Retry-After`; 5xx: `502 provider_error` naming the provider and status. The provider's text is never shown for these (it may name the gateway's key or account). Other 4xx: the provider's message, at most 1,000 characters, with words that look like keys (`sk-…`, `AIza…`, after `Bearer`) replaced by `[redacted]` | same | same |

Embeddings from Gemini carry no usage: their tokens are estimated (1 token per 4
bytes of input) and counted as estimated.

## Headers the gateway adds

`x-ployrix-ai-provider` (the provider id that answered), `x-ployrix-ai-model` (the
upstream model), `x-ployrix-ai-fallback` (the fallback model, when one answered),
`x-ployrix-ai-max-tokens` (the output limit added when the client set none).

## Provider authentication

| Kind | Header | Key file |
|---|---|---|
| `openai`, `openai_compatible` | `Authorization: Bearer` | required for `openai`, optional otherwise |
| `ollama` | none unless a key file is set (then Bearer) | optional |
| `anthropic` | `x-api-key` and `anthropic-version: 2023-06-01` | required |
| `gemini` | `x-goog-api-key` | required |

The caller's own key or token is never sent to a provider.
