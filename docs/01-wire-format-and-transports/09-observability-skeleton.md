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
  Default level `info`. `log_level` in `node.toml` names one level for every
  part, except that the HTTP and QUIC libraries stay at `info` (ADR-348). `TADORU_LOG` wins where it is set, and it also takes a level for each
  module, in the syntax of `RUST_LOG`. The server reads `TADORU_LOG` alone,
  because `RUST_LOG` is read by many Rust programs of a host (changed
  2026-10-17, ADR-083, and `log_level` added in ADR-084).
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
  one of two forms, chosen by `log_format` in `node.toml` or, where it is set,
  by `TADORU_LOG_FORMAT`: `text`, the default, for a person, or `json`, one
  object per line. The JSON form uses
  `flatten_event(true)`, so the message and the fields of an event are keys of the
  object beside `timestamp`, `level` and `target`, rather than nested under a
  `fields` key. A value of the variable that is neither is ignored, with one warning that
  names the value and the two choices, and then the file chooses; a word of
  the file that is neither is a refusal. The subscriber is installed with `try_init`, which
  also bridges the `log` crate, so the records of rustls, notify and mio reach the
  log. There is no file appender: the journal or the container runtime keeps the
  log, and a collector reads the JSON from there.
- **Superseded in part by ADR-339:** the log also writes to a ring of recent lines in memory,
  which `GET /api/logs` reads. Where `log_file_days` is above 0, it also writes one file a day in
  `STATE_ROOT/logs/`. Each sink that can wait has a queue of its own, so a stalled standard output
  stops neither. The next bullet is amended too: the thread `log-out` writes standard output, and
  the warning, the drops and the stop follow ADR-339 (`11-console-parity/04-logs-and-stats.md`).
- Both forms write into one bounded queue, `logging::Pipe` (`tadoru/src/logging/pipe.rs`,
  ADR-326), and the thread `log` alone writes standard output, through a descriptor of its own
  with no buffer. A thread that logs formats its event, reserves its bytes, and hands them over
  with `try_send`, so it never waits. A full queue drops the new line whole and counts it.
  The thread of the log writes one warning with the count once the queue has room, through the
  log and outside the queue.
  A stop drains the queue for 2 seconds, and a second signal for 500 milliseconds. A thread that
  cannot start fails the start.
- The log starts before the first revision, so it reads `log_level` and
  `log_format` from `node.toml` on disk first (`logging::on_disk`): the format of the
  config root, then of the active generation, then the default, and the louder level of
  the two files, so that an edit to `error` cannot hide its own refusal. Both
  `node.toml` files go through `Node::read_regular`, the reader of the reconcile, so a
  pipe or a link named `node.toml` cannot hold the start. The roots are resolved before it, and nothing there logs (ADR-085). The filter sits behind a
  `tracing_subscriber::reload` handle (`tadoru/src/logging.rs`), and each commit gives
  it `log_level` and `log_format` of the revision. A value that did not change
  touches nothing. Both forms stay installed in one layer, which gives every span to both
  and writes each event in the form that a flag names, read once for the event: the
  JSON form panics at an event inside a span that the text form opened, so the layers
  are never swapped, and two layers with a filter each could write an event twice or
  not at all while the flag flips. A variable that is set wins, and the log says once
  that the file changed nothing. The file takes one level for every target but the HTTP and QUIC libraries, which stay at `info`, and a
  level for each target stays with `TADORU_LOG` (ADR-084, ADR-348).
- Each query gets a span: `span!(Level::TRACE, "query", %client, transport)`
  created by the transport, entered across the pipeline - the async-context
  learning piece.
- Metrics via the `metrics` facade crate + `metrics-exporter-prometheus`; the
  exporter serves `/metrics` on a localhost dev port (real API server takes over
  in phase 03). The facade keeps `pipeline`/`server` free of exporter choice.
- The binary registers descriptions after it installs the exporter. Each metric that appears
  includes a `# HELP` line with its meaning. Descriptions live in
  `tadoru/src/metric_descriptions.rs`, beside the exporter setup. Registration creates no samples,
  so an unused metric stays absent. Tests compare the catalogue with the metric names and
  render counter, gauge, histogram and summary samples through the exporter.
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
- [x] `log_level` and `log_format` in `node.toml`, changed by a revision with no restart. A
      variable that is set wins. `manual/configuration.md`, `manual/observability.md` and
      `manual/install.md` say so, and `manual/api.md` is generated again.
- [x] The first line of a start follows `log_format` of `node.toml` on disk, the config root first
      and the active generation next, and the louder `log_level` of the two, rather than starting as
      text at `info`. `tadoru/tests/log_start.rs` holds it through the binary.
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
- [x] Register a description for each metric and test the exported `# HELP` lines.
      Keep unused metrics absent, and update `manual/observability.md`.
- [ ] One static label per response code and per opcode, rather than a `String` built for
      each query. Every value is known at compile time. It waits on the same measurement the
      paragraph above names, and review asked for the task to exist rather than the argument to
      be re-made.
- [x] Metrics for the UDP worker: datagrams received and dropped per worker, and
      the kernel's own drop counter from `/proc/net/udp` on Linux. The worker is named
      by the `address` of its listener and its `worker` number, which
      `05-udp-transport.md` describes ("Metrics of a worker"). The names are
      `dns_udp_datagrams_received_total`, `dns_udp_datagrams_dropped_total` and
      `dns_udp_kernel_drops_total`.

## References

- [tracing docs](https://docs.rs/tracing)
- [metrics crate](https://docs.rs/metrics)
- [Prometheus naming best practices](https://prometheus.io/docs/practices/naming/)
