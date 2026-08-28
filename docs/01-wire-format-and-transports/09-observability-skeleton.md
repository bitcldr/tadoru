# Observability Skeleton

## What

Structured logging (tracing) and a metrics registry from the first commit, with a
Prometheus text endpoint on a dev port. Full observability (query log, OTLP export,
dashboards) arrives in phase 03; this file is the minimal skeleton everything hangs on.

## Why

Phases 01-02 are where the performance model forms; without metrics we would be
guessing. Retrofitting spans into async code is much more painful than starting with
them - a span that follows a query across `.await` points must exist before there
are many `.await` points.

## Spec

Our conventions (no RFC):

- **System log** is for humans: startup, config changes, errors, warnings. Default
  level `info`, per-module override via `RUST_LOG`.
- **Never log query contents at info** - at 100k qps that is a self-inflicted DoS.
  Query-level detail lives at `trace` and, properly, in the phase 03 query log.
- Metric names follow Prometheus conventions: `ariadne_<subsystem>_<name>_<unit>`,
  counters end in `_total`.

### Phase 01 metric set

| Metric | Type | Labels |
|---|---|---|
| `ariadne_queries_total` | counter | transport, opcode |
| `ariadne_responses_total` | counter | transport, rcode |
| `ariadne_query_duration_seconds` | histogram | transport |
| `ariadne_malformed_packets_total` | counter | transport |
| `ariadne_truncated_responses_total` | counter | - |
| `ariadne_tcp_connections_open` | gauge | - |
| `ariadne_buffer_pool_size` | gauge | worker |

## Design

- `tracing` + `tracing-subscriber` (env-filter, compact console format now; JSON
  file appender arrives phase 03).
- Each query gets a span: `span!(Level::TRACE, "query", %client, transport)` created
  by the transport, entered across the pipeline - the async-context learning piece.
- Metrics via the `metrics` facade crate + `metrics-exporter-prometheus`; the
  exporter serves `/metrics` on a localhost dev port (real API server takes over in
  phase 03). The facade keeps `pipeline`/`server` free of exporter choice.
- Histogram buckets tuned for DNS: 50us to 5s, log-spaced - the defaults are built
  for web requests and would flatten everything interesting into one bucket.
- Hot-path discipline: metrics are pre-registered handles (`Counter` clones), never
  name-lookup per query.

## Tasks

- [ ] tracing-subscriber init in main; RUST_LOG support.
- [ ] Query span from both transports through the pipeline.
- [ ] metrics registry, the table above, Prometheus endpoint on 127.0.0.1:9153.
- [ ] DNS-tuned histogram buckets.
- [ ] `curl :9153/metrics` shows sane numbers under a dig loop (manual check in
      exit criteria review).

## References

- [tracing docs](https://docs.rs/tracing)
- [metrics crate](https://docs.rs/metrics)
- [Prometheus naming best practices](https://prometheus.io/docs/practices/naming/)
