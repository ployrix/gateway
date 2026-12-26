# ADR-G0007: OpenTelemetry trace export behind a feature

**Status:** accepted, 2026-12-10

## Context
With several gateway nodes and Kubernetes, a request's path through the gateway and its upstream should show in the operator's tracing system. OpenTelemetry was moved to this later step so that the exporter could be sized first.

Options:
- **The official SDK with the OTLP/HTTP protobuf exporter**, traces only, no default features. Its default HTTP client is a blocking reqwest; the gateway supplies its own instead.
- **tracing-opentelemetry**: a span for every `tracing` span, more allocations on the request path for spans nobody exports.
- **Hand-written OTLP/JSON**: smaller, but the encoding and its evolution would be ours.

## Decision
- Feature `otel`, **off by default**: `opentelemetry` and `opentelemetry_sdk` (feature `trace` only), `opentelemetry-otlp` (`http-proto`, `trace`), `opentelemetry-http` without defaults. No reqwest and no tonic.
- The exporter's HTTP client is the gateway's hyper client (hyper-rustls, platform verifier). The batch processor exports from its own thread with `block_on`, so each request is spawned on the tokio runtime and its handle awaited.
- One server span per request, started before routing and ended when the response head is ready, so the span is closer to time-to-first-byte than to the full transfer. It is a child of the client's `traceparent`, and the client's sampled flag decides for traces it started; new traces follow `--otlp-sample`. The upstream gets this span as its parent; `tracestate` is kept.
- The queue is bounded (4,096 spans, batches of 512). When the collector is slow, spans are dropped and requests never wait.

## Measurements (2026-12-10, macOS arm64, release profile)
| Features | Bytes | Added |
|---|---|---|
| default set | 5,922,352 | |
| default set + otel | 6,170,864 | +248,512 (+4.2 %) |

## Consequences
- A client that sends a sampled `traceparent` gets its requests recorded. The bounded queue limits what that costs; a deployment that must not accept outside sampling decisions should strip `traceparent` in front of the gateway (a header-stripping option can follow if needed).
- Metrics and logs stay on Prometheus and the access log; only traces go to OTLP.

## Revision (2026-12-24)
The released programs and images have `otel`. Nothing is exported until `--otlp-endpoint` names a collector.
