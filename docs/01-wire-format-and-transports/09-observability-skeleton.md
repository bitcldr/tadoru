# Observability Skeleton

Tracked in [#10](https://github.com/bitcldr/tadoru/issues/10).

## What

Structured logging (tracing) and a metrics registry from the first commit, with
a Prometheus text endpoint on a dev port. Full observability (query log, OTLP
export, dashboards) arrives in phase 03; this file is the minimal skeleton
everything hangs on.

## Why

Phases 01-02 are where the performance model forms; without metrics we would be
guessing. Retrofitting spans into async code is much more painful than starting
with them - a span that follows a query across `.await` points must exist before
there are many `.await` points.

## Spec

Our conventions (no RFC):

- **System log** is for humans: startup, config changes, errors, warnings.
  Default level `info`, per-module override via `TADORU_LOG`, in the syntax of
  `RUST_LOG`. The server reads `TADORU_LOG` alone, because `RUST_LOG` is read
  by many Rust programs of a host (changed 2026-10-17).
- **Never log query contents at info** - at 100k qps that is a self-inflicted
  DoS. Query-level detail lives at `trace` and, properly, in the phase 03 query
  log.
- Metric names follow Prometheus conventions:
  `dns_<subsystem>_<name>_<unit>`, counters end in `_total`. The prefix names the
  domain rather than this program, as `http_requests_total` does. Prometheus reads
  many exporters into one namespace, so a bare `queries_total` merges with anything
  else that counts queries, and the graph is then wrong rather than missing.

### Phase 01 metric set

| Metric                              | Type      | Labels            |
| ----------------------------------- | --------- | ----------------- |
| `dns_queries_total`             | counter   | transport, opcode |
| `dns_responses_total`           | counter   | transport, rcode  |
| `dns_query_duration_seconds`    | histogram | transport         |
| `dns_malformed_packets_total`   | counter   | transport         |
| `dns_truncated_responses_total` | counter   | -                 |
| `dns_tcp_connections_open`      | gauge     | -                 |
| `dns_tcp_connections_refused_total` | counter | -             |

## Design

- `tracing` + `tracing-subscriber` (env-filter). The log goes to standard output in
  one of two forms, chosen at the start by `TADORU_LOG_FORMAT`: `text`, the
  default, for a person, or `json`, one object per line. The JSON form uses
  `flatten_event(true)`, so the message and the fields of an event are keys of the
  object beside `timestamp`, `level` and `target`, rather than nested under a
  `fields` key. A value that is neither gives `text` and one warning that names the
  value and the two choices. The subscriber is installed with `try_init`, which
  also bridges the `log` crate, so the records of rustls, notify and mio reach the
  log. There is no file appender: the journal or the container runtime keeps the
  log, and a collector reads the JSON from there.
- Each query gets a span: `span!(Level::TRACE, "query", %client, transport)`
  created by the transport, entered across the pipeline - the async-context
  learning piece.
- Metrics via the `metrics` facade crate + `metrics-exporter-prometheus`; the
  exporter serves `/metrics` on a localhost dev port (real API server takes over
  in phase 03). The facade keeps `pipeline`/`server` free of exporter choice.
- Histogram buckets tuned for DNS: 50us to 5s, log-spaced - the defaults are
  built for web requests and would flatten everything interesting into one
  bucket.
- Hot-path discipline: metrics are pre-registered handles (`Counter` clones),
  never name-lookup per query.

### What changed while building this

`dns_buffer_pool_size` is gone. There is no pool. Each UDP worker keeps one
receive buffer and one send buffer for its lifetime, so the number is a constant
and a gauge reporting it says nothing. `dns_tcp_connections_refused_total`
replaces it, because a server at its connection limit is something an operator
has to be able to see.

The counters carrying a response code or an opcode look them up by name on each
query, which the hot-path rule above wants to avoid. The labels vary per query,
so a pre-made handle needs one per combination. That is worth doing when the
benchmark in phase 04 shows the cost, and not before.

Each of those labels is also a fresh `String` per query, because the value is written
with `to_string`. There are eight opcodes and a couple of dozen response codes, so one
static string per value does it. Review read that as a defect. It is the same decision:
the values are known, the work is small, and what says whether it matters is the
benchmark rather than an argument. The task below carries it.

A span and the event inside it are filtered apart. The span is created in
`server` and the event in `pipeline`, so `TADORU_LOG=pipeline=trace` alone loses
the client and the transport. Use `TADORU_LOG=server=trace,pipeline=trace` to see
a query with its full context.

## Tasks

- [x] tracing-subscriber in main, with `TADORU_LOG` support (`RUST_LOG` until 2026-10-17).
- [x] JSON log output, chosen by `TADORU_LOG_FORMAT` (`text` or `json`).
- [x] A query span from both transports, carried across await points into the
      pipeline. The span holds the client and the transport, and one trace event
      in the routing stage names the question.
- [x] The metric set, with names in one module so a typo cannot create a second
      metric that looks like the first. A test holds the names to the convention.
- [x] DNS-tuned histogram buckets, from 50 microseconds to 5 seconds.
- [x] Prometheus endpoint on 127.0.0.1:9153. Checked by hand: after three
      answers, one NXDOMAIN, one TCP query, and one bad packet, every counter
      showed the right number and the connection gauge returned to zero. Three of
      the four answers landed under 50 microseconds, which the default buckets of
      an exporter put in a single bar.
- [ ] One static label per response code and per opcode, rather than a `String` built for
      each query. Every value is known at compile time. It waits on the same measurement the
      paragraph above names, and review asked for the task to exist rather than the argument to
      be re-made.
- [ ] Metrics for the UDP worker: datagrams received and dropped per worker, and
      the kernel's own drop counter from `/proc/net/udp` on Linux. Needs the
      per-worker identity that phase 04 benchmarking wants anyway.

## References

- [tracing docs](https://docs.rs/tracing)
- [metrics crate](https://docs.rs/metrics)
- [Prometheus naming best practices](https://prometheus.io/docs/practices/naming/)
