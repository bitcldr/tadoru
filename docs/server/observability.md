# Logs and metrics

The server writes its log to standard output, and it serves Prometheus metrics at
`http://127.0.0.1:9153/metrics`. The log says what happened and why, one event to a line. The
metrics say how much happened, as numbers that a dashboard or an alert reads. The query log is a
third record, of each question a client asked, and [The query log](query-log.md) covers it.

## Where the log goes

The log goes to standard output, so whatever started the server keeps it:

| How the server runs                                 | Where to read the log                               |
| --------------------------------------------------- | --------------------------------------------------- |
| The systemd unit of [Install and run](install.md)   | `journalctl -u tadoru`, and `journalctl -fu tadoru` to follow it |
| The compose file in `packaging/`                    | `docker compose logs tadoru`, run in `packaging/`   |
| A container started by hand                         | `docker logs` and the name of the container         |
| A checkout, with `cargo run`                        | The terminal                                        |

By default the server keeps no log file of its own, and it rotates nothing. Rotation and retention
belong to the journal or to the container runtime. `log_file_days` in `node.toml` turns on a file
for each day in the [state root](glossary.md#state-root), as [The log file](#the-log-file) says.

No line holds a password or a private key. The setup token of the first start goes to a terminal
alone, and never to the journal or to `docker logs`.

Each line is best effort, at every level, at the start, at the stop and for errors. A line first
waits in a queue of 16 384 lines and 8 MiB, the pipe. One thread, `log`, takes each line from the
pipe. It hands the line to a second queue of 16 384 lines and 8 MiB. A second thread, `log-out`,
writes that queue to standard output.

The thread `log` also keeps the recent lines of the log in memory. It keeps them in a ring of 10,000
lines or 4 MiB, whichever comes first, and a restart empties it. A line longer than 64 KiB is kept
there as its first 64 KiB, with the mark `[cut at 64 KiB]` at its end. The two queues and the ring
take up to about 25 MiB of memory: 20 MiB of lines, and about 5 MiB of slots, entries and headers.

A reader that stops reading, such as a paused terminal or a stuck log collector, holds `log-out`
alone. The thread `log` and the pipe go on, the server goes on answering, and a stop still ends.
Where the queue of standard output is full, a new line is dropped whole for standard output, and is
not written later. When that queue has room again, the log says how many lines it dropped, with the
line `the log dropped lines, because standard output did not take them`.

A stop waits, for 2 seconds at most, until standard output took each line still in its queue when
the stop came. A full queue does not keep the stop out. A second signal ends the stop half a second
after it at most, where that comes first, and then the exit status is 1. Lines that still wait then
are lost, and no counter counts them. The users and the changes of the configuration are not log
lines. The accounts and the command [ledger](glossary.md#ledger), both in `state.sqlite`, keep them whatever happens to the
log.

Standard error is outside the queue. A panic message and the last error of a start that fails go
to it through a thread of their own, `errors`. That thread waits 1 second at most for it. A reader that
stops reading standard error then costs a thread that panics one second at most. A start that
fails still ends with status 1. Where standard error does not take a message within its second,
the message waits while the process lives, and the exit loses it.

Nine messages at most are held at once. A message past them is dropped. The next message that is
made says how many were dropped before it, on a line of its own. A message longer than 64 KiB is
cut, and ends with `[the message was cut at 64 KiB]`.

The message has the form of Rust: the thread, its id, the place in the code and the reason. With
`RUST_BACKTRACE=1` it also holds the short backtrace, which starts at the code that panicked. A
panic inside a task names the task too, as `in the task 42`. The line of the log that says the task
ended, `the task 42 panicked; its message is on standard error`, names the same number. The commands
other than the server write standard error at once, as before.

### What a line never holds

A line holds no text from outside the code of the server that no check bounded. The server keeps
the recent lines in memory, in the ring, and an operator reads them through the API:

- A refusal of a file names the file, the setting, the line and the rule, and not the value.
  `tadoru config validate` of the file gives the whole reason.
- A URL shows its scheme and its host alone, such as `https://lists.example`, never its path, its
  query or a user and a password.
- A problem of an ACME authority names its step and its type, never its detail.
- A failed TLS handshake names the kind of the failure, such as `the name does not match`. It never
  names a name that the certificate of the peer presents.
- A task that panicked or stopped is named by its id, as `the task 42 panicked; its message is on
  standard error`. The message of the panic goes to standard error alone, as the paragraph above
  says.
- A failed login names a name only where an account has that name, and says `an unknown name`
  otherwise. It never holds a password.
- A line of the DNS client of the API names the outcome of each attempt. It holds the problem of
  an attempt only where the server wrote that text itself. The reason of a failed TLS handshake,
  the type of an HTTP reply and the text of a broken rule of HTTP/2 stay out. The answer of the
  route holds them. Three things come only where `store_names` was on as the query started and is on
  as the line is written: the name of the question, the host name of the target and the problems of
  the attempts. The outcome of the line is that of the network part. The conversion of the reply can
  still answer `too-large`, `malformed` or `timeout`.
- The ring takes the lines of the server alone. A line of a library, such as rustls, hyper or
  quinn, never reaches the ring, at any level.
- A span of a library exists only where `TADORU_LOG` names that library, or names a span. A
  `log_level` or a `TADORU_LOG` of `debug` or `trace` alone makes no span of a library. So each
  line of the server reaches the ring at those levels too. Where a span of a library exists, a line
  of the server inside it stays out of the ring. Standard output keeps such lines, because the
  operator of the machine asked for them there, and they can hold what a peer sent.

An error that stops the start goes to standard error whole, as the message of a panic does. It never
goes to standard output or the ring.

## Read the recent lines

An operator or an admin reads the lines of the ring with `GET /api/logs`, and so does an account with the
[right](accounts.md#groups-and-rights) `view` on `logs`. Every other account gets `403`. On
the socket the route needs a token or a session too. The lines hold the names of accounts, the
addresses of clients and the paths of files.

- The ring holds what the log writes, at the levels that `log_level` and `TADORU_LOG` let through.
  It holds none of the four lines that `log_resolution_errors = false` drops
  ([Drop the lines about a failed resolution](#drop-the-lines-about-a-failed-resolution)).
- `level`, `since` and `until` filter the lines. `before` reads a page of the past, and `after`
  reads the lines that came since the last poll.
- `source` keeps the lines of one part of the server: the lines whose target is the source, or a
  target under it at `::`. So `tadoru` keeps `tadoru::listeners`, and not `tadoru_core`.
- `text` keeps the lines that hold the text. It searches the whole line as the log wrote it, with
  its time, its level and its target. The letters A to Z match in either case.
- `reset: true` says that the server started again since the cursor, and the page holds the
  newest lines. `gap` counts the lines that left the ring between the cursor and its oldest line.
- Two reads run at once for the whole server. A third gets `429 logs-busy`, with
  `Retry-After: 1`.
- A page holds up to 1000 lines. It stops at the first line that takes its JSON to 1 MiB or past
  it. So it can hold that line more, about 1.38 MiB at most.
- A page that the client does not take within 30 seconds of its build loses its bytes. Its
  connection closes gracefully: on HTTP/2 the other streams of that connection finish within 10
  seconds, and then it ends. The deadline bounds how long the server keeps the page, from its
  build. A client that reads less than about 47 KiB a second can lose a page of 1.38 MiB. It asks
  for fewer lines with `limit`.
- With `store_names` off, a line at `info` or `warn` names no query. At `debug` and `trace` the log
  names queries whatever `store_names` says, and the route shows what the log wrote.

[API Reference](api.md) gives each parameter and the fields of the answer.

## Read what a report of a bug needs

`GET /api/debug-report` gives the version, the counters and the places of the warnings and errors in
one answer. The API socket alone serves it, to an operator, to an admin, to an account with the
[right](accounts.md#groups-and-rights) `view` on `logs`, and to root or the user of the server with no credential.

```bash
sudo curl -s --unix-socket /run/tadoru/api.sock http://localhost/api/debug-report
```

- `counters.text` is what `/metrics` serves, and no connection to `metrics_listen` is necessary. It
  is absent where `metrics_listen` is off since the start, or where its address did not bind.
- `log_places` groups the warnings and the errors of the ring by the line of the source that logged
  them, with a count and the first and the last time. It holds no text of a line. In a build by
  `cargo install --git`, no place has a file, and one place holds all the lines of one part.
- `?log_text=true` adds `log_lines`: the text of the warnings and errors of the ring, the oldest first,
  at most 1 MiB of the newest. `log_lines_left_out` counts the others. The text can hold names of
  accounts, names and addresses of clients and of other servers, such as a forwarder, names of zones
  and of their records, names that clients asked for, paths, and a secret that stands in a wrong
  setting. No line of another level is there, and `GET /api/logs` still needs a credential.
- `log_since_ms` is the time of the first line that the ring holds. The places count no line that
  came before it. Where the clock went back, a place can have an earlier time.
- An answer has 30 seconds. Where bytes of it still wait for the client then, the server drops them
  and closes the connection. An answer that fits in the buffers of the socket does not wait.
- One read runs at a time for the whole server. A second gets `429 debug-report-busy`, with
  `Retry-After: 1`.

## The log file

Set `log_file_days` in `node.toml` to a number of days, from 1 to 365. The server then writes the
log to a file for each day as well: `STATE/logs/tadoru-YYYY-MM-DD.log`. The day is the day in UTC.
Where `log_local_time` is on, it is the day in the time zone of the machine (see
[Write the time in the zone of the machine](#write-the-time-in-the-zone-of-the-machine)).
`log_file_mib`, 256 MiB by default, is the most room that the files take in all. A
[revision](glossary.md#revision) applies both at once, with no restart.

- The directory is at mode 0700, and each file at mode 0600. A file holds the same lines as
  standard output, the lines of the libraries too, in the form of `log_format`.
- When the file turns on, it first gets the lines that the ring of recent lines held since the
  start, oldest first, and then each new line. Then one line says what the file got: `the log file
  starts with the lines that the ring held since the start`, at `INFO`. Where some of those lines
  are missing, the line is at `WARN` and says how many:
  - `unavailable` for the lines that the ring no longer held.
  - `excluded` for those that the queue of the file had no room for.
  - `failed` for those that the file did not take.

  This line obeys the level of the log, so `log_level = "error"` hides it. It is best effort: new
  lines can come before it, and a full queue can drop it.
- The ring keeps no line of a library, so the first lines of the file hold only the lines of the
  server itself. A line longer than 64 KiB is in them as its first 64 KiB, with the mark `[cut at 64
  KiB]`.
- `log_file_days = 0` turns the file off. The files stay as they are. A later revision that turns
  the file on again in the same run first writes the lines that the ring still holds from the time
  the file was off. It writes no line twice.
- The day of a line is the day at which the thread of the file takes it. So a line of an event just
  before midnight can be in the file of the next day.
- The server deletes the oldest file other than that of the day where the files would pass
  `log_file_mib`. Where the file of the day alone is past it, the file takes no line for the rest of
  the day, and the older files stay.
- The cap counts only the files with the name of a day that are regular files of the server with one
  link. Any other entry of `logs/` is left as it is, out of the count, with one warning. Such an
  entry is a link, or a file of another user with the name of a day.
- The cap can delete the files of earlier days of this run, but never the file of the day.
- A file of an earlier day goes after `log_file_days` days, counted back from the newest file or
  from today, whichever is earlier. A file that this run wrote stays until `log_file_days` times 24
  hours passed since its last line, also where the clock moved.
- Before each line, the server checks that the file system of the state root keeps a floor of free
  room: 5% of it, or 256 MiB, whichever is smaller. Under the floor, the file takes no line for a
  minute, so the log never takes the room that the configuration and the databases need. This
  check reserves no room. Another program that writes to the same file system can still fill it.
- A panic message and the last error of a start that fails go to standard error alone, and are
  never in the file.
- The file is best effort, as the rest of the log. The server syncs nothing, so a loss of power can
  lose the lines of the last seconds. The queue of the file holds 4 096 lines and 4 MiB. So the log
  takes about 34 MiB of memory at most with the file on.

`dns_log_dropped_total` counts each line that the file does not take, as `file_full`,
`file_write_failed` or `file_queue_full`.
[The log file takes no line](troubleshooting.md#the-log-file-takes-no-line) has the warnings and
what to do.

## What a line looks like

Each line holds five parts: the time, the level, the part of the server that wrote it, the message,
and the fields of the event. The time is in UTC, or in the zone of the machine (see below):

```
2026-10-17T03:04:05.123456Z  INFO tadoru: storage roots config=/etc/tadoru state=/var/lib/tadoru runtime=/run/tadoru
```

The part before the colon is the target. It is the crate that wrote the line, or `resolution` for the
four lines about a fault of one answer. Examples are `tadoru`, `pipeline` and `resolver`. A module
can follow the crate, as in `resolver::iterate`. The fields are `name=value` pairs after the
message. A field holds the details, so a message stays the same text from one event to the next, and
you can search for it.

The levels are, from the most to the least serious:

| Level   | What it means                                                                           |
| ------- | --------------------------------------------------------------------------------------- |
| `ERROR` | Something failed and the server carries on without it, such as a metrics port that is taken |
| `WARN`  | Something went wrong that a person can act on, such as a blocklist source that does not answer |
| `INFO`  | A thing the server did once, such as a start, a new revision or a stop                  |
| `DEBUG` | The detail of one event, such as a forwarded suffix that answered nothing               |
| `TRACE` | Every step, for one investigation at a time                                             |

The text form has no color codes, on a terminal and in the journal or `docker logs` alike. So a line
reads the same wherever it lands, and a search or a parser sees no escape bytes. `NO_COLOR` changes
nothing, because the server never writes color.

## Write the log as JSON

The server writes text lines by default. The setting `log_format` in `node.toml` chooses the
form: `"text"` or `"json"`. A new value takes effect with the revision that holds it, and the
server needs no restart. A value that is neither is refused, as any other bad value in the file is.
The names are in lower case.

```toml
log_format = "json"
```

The environment variable `TADORU_LOG_FORMAT` chooses the same form and wins over the file. The
server reads the variable once at the start, so a new value needs a restart. Where the variable is
set, a revision that changes `log_format` changes nothing. The log says so once in a `WARN` line,
where the level in force shows warnings. A value of the variable that is neither `text` nor `json`
is ignored. The server logs one `WARN` line at the start that names the value and the two choices.
Then the file chooses.

With `json` each line is one JSON object. The message and each field of the event are keys of the
object, beside `level` and `target`. The key `timestamp` is in UTC, or in the zone of the machine
where `log_local_time` is on:

```json
{"timestamp":"2026-10-17T03:04:05.123456Z","level":"INFO","message":"storage roots","config":"/etc/tadoru","state":"/var/lib/tadoru","runtime":"/run/tadoru","target":"tadoru"}
```

Where `log_level` is `"trace"`, or `TADORU_LOG` turns on `trace` for `server`, a line that is
written inside a query carries two more keys, `span` and `spans`. They hold the client and the
transport of the query. The span of a query exists at `trace` level only, so at other levels these
keys are absent.

The first line of a start is already in the form that `log_format` names. The server reads the
`node.toml` of the [config root](glossary.md#config-root) before it writes that line. Where that
file is missing or does not read, it reads the file of the configuration that ran last, and then it
uses the defaults. A file that reads but that the start then refuses gives the first lines its form.
The first revision moves the log to the form of the configuration that runs. The log then says that
the format changed.

Where the deployment and not the file decides, such as a container image, set
`TADORU_LOG_FORMAT` the way the server is run:

```bash
# The systemd unit. This opens an override file for the unit in an editor.
sudo systemctl edit tadoru
```

```ini
[Service]
Environment=TADORU_LOG_FORMAT=json
```

```bash
sudo systemctl restart tadoru
```

```yaml
# The compose file: add this under the tadoru service, then run `docker compose up -d`.
environment:
  TADORU_LOG_FORMAT: json
```

```bash
# A checkout.
TADORU_LOG_FORMAT=json cargo run --release -- --data-dir ./data --runtime-dir ./data/run
```

The journal stores a JSON line as text, as it stores any other line. `journalctl -u tadoru` shows
the object whole, and it does not split the keys into fields of its own. A collector, such as
Vector, Promtail or Fluent Bit, makes the keys searchable. It reads the journal or `docker logs` and
parses each line as JSON. `journalctl -u tadoru -o cat | jq .` reads them by hand.

## Drop the lines about a failed resolution

Four lines report a fault of one answer. Each carries the target `resolution` in place of the path
of its module. Three are about an alias chain:

- An answer whose chain is longer than the server tests.
- An answer with two aliases of one name.
- An answer whose alias owns other data.

The fourth is a reply that changed the case of the question. A line names the question only where
`store_names` is on, and only for the question of the client and the steps of its walk.

On a server that answers many clients, one bad name can write many such lines. Set
`log_resolution_errors = false` in `node.toml` and the log drops the four, before any form writes
them and before the ring holds them. A revision applies the setting at once, with no restart.

The lines about the server itself stay:

- A route that strips the signatures of the root.
- A source address that a query cannot take.
- A forwarder that stays down.
- A root or anchors that cannot be fetched.

Three lines about one resolution stay too. They are security events or facts about a server:

- An answer that failed DNSSEC validation.
- The two refusals of rebinding.
- A name server that answered for a zone it does not hold.

The environment variable `TADORU_LOG` wins over the setting, as it does for `log_level`. Where it is
set, a revision that changes the setting, in either direction, changes nothing. The log says so in a
`WARN` line for each change. The line also comes where the variable already drops the four lines. To
drop the lines under `TADORU_LOG`, add the directive: `TADORU_LOG=info,resolution=off`.

A level for the module, such as `TADORU_LOG=pipeline=debug` or the `pipeline=debug` of
`TADORU_LOG=info,pipeline=debug`, no longer covers these four lines.
They follow `resolution=...`, such as `TADORU_LOG=info,resolution=warn`.

The server applies the setting at the first revision after the start. So a line of this kind that
the start itself writes before then is kept.

## Write the time in the zone of the machine

By default each line carries the time in UTC, with a `Z`. Set `log_local_time = true` in `node.toml`
and each line carries the time in the time zone of the machine, with its offset, in both forms:

```
2026-11-06T17:02:03.123456+01:00  INFO tadoru: storage roots config=/etc/tadoru state=/var/lib/tadoru runtime=/run/tadoru
```

A revision applies the setting at once, with no restart.

- The offset is the one that the machine has at that moment. The server looks it up every 10 seconds
  and at each revision that turns the setting on. So across the change of the clock for summer, a
  line can carry the old offset for up to 10 seconds. The time of such a line and its offset still
  name the right moment.
- The server reads the zone once, from `TZ` or from `/etc/localtime`. A change of the zone of the
  machine, to another place, shows after a restart. The change of the clock for summer does not need
  one.
- The day of a log file follows the same zone, so the file of a day ends at local midnight. With the
  setting changed, the file of the day can change at once, to the day in the other zone. While the
  setting is on, the cap and the removal of old files keep two files. These are the file of the day
  in UTC and the file of the local day. So the change deletes no file of a day that still runs in
  UTC.
- A machine with no zone gives UTC. The server finds it in one of two ways. Either `TZ` is unset
  and there is no `/etc/localtime`, or `TZ` names a file that is not there and is no rule of POSIX.
  `TZ` follows the rules of the C library. A leading `:` is dropped. Where `TZDIR` is set, it is the
  only place of the zone files. With no zone the lines carry `+00:00`. One `WARN` line says
  that the machine has no zone that the server can read. A revision that turns the setting on says it
  again. The server asks only at that revision, so a zone file that goes away later changes nothing
  until a restart.
- `GET /api/logs` is not changed. Its `at_ms` and its filters stay in UTC whatever the setting. Only
  the text of a line shows the local time.

## Choose what is logged

The setting `log_level` in `node.toml` chooses what is logged. The default is `"info"`, which shows
`INFO`, `WARN` and `ERROR` lines from every part of the server. The other levels are `"error"`,
`"warn"`, `"debug"` and `"trace"`. A new value takes effect with the revision that holds it, and
the server needs no restart. The log says when the level changes, in an `INFO` line. A change to a
quieter level says it before the change takes effect, where the old level shows `INFO` lines.

The first lines of a start use the louder of two levels. One is the level in the file. The other
is the level of the configuration that ran last. So a refusal of an edit that asks for `"error"` still shows, where the
configuration that ran last shows warnings. A warning about `TADORU_LOG`, `TADORU_LOG_FORMAT` or
`RUST_LOG` raises the first lines to `warn` as well, so the warning shows. The quieter level then
takes effect with the first revision.

```toml
log_level = "debug"
```

The environment variable `TADORU_LOG` chooses what is logged too, and it wins over the file. The
server reads the variable once at the start, so a new value needs a restart. Where the variable is
set, a revision that changes `log_level` changes nothing. The log says so once in a `WARN` line,
where the level in force shows warnings. A value that does not read is ignored. The server logs one
`WARN` line at the start that names the value. Then the file chooses.

The server does not read `RUST_LOG`, which many programs written in Rust read. So a value meant for
another program of the host changes nothing here. Where `RUST_LOG` is set and `TADORU_LOG` is not,
the server logs one warning at the start that says so.

The HTTP and QUIC libraries stay at `INFO` where the level for every part is louder. This holds for
`log_level` and for `TADORU_LOG` alike: at `"debug"` and `"trace"`, the log leaves out their debug
and trace lines. Those lines dump each frame and each packet, and they hide the lines of the
server. The names are `h2`, `h3`, `hyper`, `quinn`, `rustls`, `tokio_rustls` and `tower`. A name
covers each target that starts with it: `quinn` covers `quinn_proto` and `quinn_udp`, `hyper` covers
`hyper_util`, and `tower` covers `tower_http`. Their `WARN` and `ERROR` lines still show. The rule
leaves out `mio` and `notify`, which are not HTTP or QUIC libraries.

To get the lines of a library back, name it in `TADORU_LOG`, such as `TADORU_LOG=debug,h2=debug`.
A name also brings back its family: `quinn=debug` brings back `quinn_proto`, and `quinn_proto=debug`
brings back `quinn` as well. Only a name of the library does it. A level for one span, such as
`[request]=trace`, does not. `log_level` has no such name, so it cannot bring a library back.

`log_level` takes one level for everything else. `TADORU_LOG` takes one level for everything, a level
per target, or both, in the syntax of `RUST_LOG`. A comma separates the parts, and the most specific
part wins:

| `TADORU_LOG`                        | What it logs                                                      |
| ----------------------------------- | ----------------------------------------------------------------- |
| `info`                              | The default                                                       |
| `warn`                              | Only what went wrong                                              |
| `info,pipeline=debug`               | The default, and every detail of the query path                   |
| `debug,h2=debug`                    | Every detail of the server, and the frames of `h2` too            |
| `info,resolver=debug`               | The default, and the detail of each upstream question and walk    |
| `info,server=trace,pipeline=trace`  | Each query, from its transport through to its answer              |

`pipeline=trace` alone leaves out the client and the transport of a query, because the
listener writes those. Name `server` with it to see both halves.

The targets are the crates of the server:

| Target              | What it writes about                                                   |
| ------------------- | ---------------------------------------------------------------------- |
| `tadoru`            | The start, the stop, the tasks that run beside the query path, and the metrics endpoint |
| `server`            | The listeners: UDP, TCP, DNS over TLS, HTTPS and QUIC                  |
| `pipeline`          | The query path: the cache, blocking, local zones, forwarding and recursion |
| `resolver`          | Questions to upstreams, [the walk](glossary.md#walk) from the root, and DNSSEC validation  |
| `resolution`        | Four lines about a fault of one answer, written by `pipeline` and `resolver`: [Drop the lines about a failed resolution](#drop-the-lines-about-a-failed-resolution) |
| `cache`             | The answer cache and its snapshot                                      |
| `config`            | Revisions, the watcher of the config root, and the journals of the zones |
| `zone`              | Reading and changing zone files                                        |
| `blocklist_sources` | Fetching and reading blocklist sources                                 |
| `blocklist`         | Compiling blocklists                                                   |
| `acme`              | Certificates from an ACME authority                                    |
| `api`               | The HTTP API, accounts and the setup token                             |
| `state`             | The query log and the files under the state root                       |

A level per target is a tool for one investigation. Set `TADORU_LOG` the way the server is run:

```bash
# The systemd unit. This opens an override file for the unit in an editor.
sudo systemctl edit tadoru
```

```ini
[Service]
Environment=TADORU_LOG=info,resolver=debug
```

```bash
sudo systemctl restart tadoru
```

```yaml
# The compose file: add this under the tadoru service, then run `docker compose up -d`.
environment:
  TADORU_LOG: info,resolver=debug
```

```bash
# A checkout.
TADORU_LOG=info,resolver=debug cargo run --release -- --data-dir ./data --runtime-dir ./data/run
```

A level of `debug` or `trace` for `pipeline`, `server` or `resolver` writes lines for each query.
On a busy server that is a lot of disk in the journal. Turn it on for one investigation, and set it
back after.

The log follows `store_names` where it can. Two lines name the question only where `store_names` is
on: the warning `a server's reply changed the case of the question` and the debug line `a shortened
name failed`. Without it each line says the same and leaves the name out. The warning names the question
only for the client's own question and the steps of its walk. A question that the server asks for
itself never names it. Examples are a check of signatures, the address of a name server, a probe or
the priming.

At `trace` the log names every query, whatever `store_names` says, and so do its ring and its file.
The zone name of a refused zone transfer is logged at `debug`. Where names must stay out of the log,
keep `resolver` and `pipeline` below `debug`, and keep `log_level` below `trace`.

## A copy of the audit on another machine

The server writes one line for each entry of the audit, at the level `INFO` with the target `audit`. So a machine that
collects the log has a copy of the audit. A person who controls this machine can change the audit in the state root,
and also a log file here. They cannot change the lines that already left. Send the log to another machine where this
matters to you.

- A line comes a few seconds after the entry. An act, such as a flush of the cache, gets its line when it ends. If its
  end is not known after 10 minutes, its line says `outcome="started"`.
- `outcome="unknown"` is for an override of the signing that ended, where nothing says how it ended.
- `ledger` and `entry` name the entry, and `GET /api/audit/{ledger}/{row}` gives it whole.
- A line holds the names of the accounts and their addresses. For a change of the configuration it names the files and
  the settings, and never a value. Where a change failed, the audit has the reason and the line does not.
- The changes of records and keys that the server made for a machine or for itself get no line.
- The page of the logs in the console, `GET /api/logs` and the debug bundle leave these lines out, because an operator
  reads those and an administrator alone reads the whole audit.
- An entry that the server writes while no server runs, or in the last seconds before a stop, gets no line. This holds
  for a command such as `tadoru config apply` with the server stopped. The audit has the entry.
- The log drops lines where its reader is too slow, and says so
  ([Lines to look for](#lines-to-look-for)). So the copy can have a gap, and the audit has every entry.
- More than 4,096 entries of one kind within two seconds do not all get a line. A `WARN` line with the same target says so.

A `log_level` of `"warn"` or `"error"` drops these lines. A `TADORU_LOG` that names targets alone drops them too. To
keep them, add `audit=info` to it, as in `TADORU_LOG=warn,audit=info`. To drop them, add `audit=off`.

## Lines to look for

Most of the time the log holds a few `INFO` lines at the start and one for each new revision. A
`WARN` or an `ERROR` line names something to look at. [Troubleshooting](troubleshooting.md)
explains a refusal, and the message of a refusal is the same text there as here.

These lines say that a part of the server is not working, while the rest goes on answering:

| Line                                                                                   | What to do                                                    |
| -------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| `could not serve /metrics`                                                              | Another program holds the port of `metrics_listen`. Free it, or name another address |
| `the log dropped lines, because standard output did not take them`                     | The reader of standard output was slow or stopped. `stdout_full`, `queue_full`, `too_large` and `write_failed` count the lines lost since the last such line. `stdout_full` is a reader that did not keep up. `queue_full` now means that the thread `log` fell behind, not the reader. Look at the journal or the log collector |
| `RUST_LOG is set, and this server reads TADORU_LOG instead, so RUST_LOG changes nothing` | Set `TADORU_LOG` with the same value, and restart the server |
| `TADORU_LOG does not read as a level or a list of directives, so log_level in node.toml chooses what is logged` | The value of `TADORU_LOG` is not a level or a list of targets. The line does not quote it, because an environment can hold anything. Correct it, and restart the server |
| `TADORU_LOG_FORMAT is not a format, so log_format in node.toml chooses how the log is written. The formats are "text" and "json"` | Set `TADORU_LOG_FORMAT` to `text` or `json`, and restart the server |
| `TADORU_LOG is set, so log_level = "..." in node.toml changes nothing` | The variable wins over the file. The line also appears where the file repeats the value of the variable. Otherwise take the variable out of the environment of the server, and restart it |
| `TADORU_LOG is set, so log_resolution_errors = ... in node.toml changes nothing` | The variable wins over the file, in both directions, so the four lines of the target `resolution` stay or go as the variable says. The line also appears where the variable already drops them. To drop them, add `resolution=off` to the variable, such as `TADORU_LOG=info,resolution=off`, or take the variable out of the environment of the server, and restart it |
| `TADORU_LOG_FORMAT is set, so log_format = "..." in node.toml changes nothing` | The variable wins over the file. The line also appears where the file repeats the value of the variable. Otherwise take the variable out of the environment of the server, and restart it |
| `telemetry is off at this start, so no query and no statistic is recorded. DNS answers` | The start of the query log refused, and `reason` says why. `telemetry.off` of the health says it too. Fix what it names, and restart the server |
| `the query log could not start, so nothing is recorded`                                  | The thread of the start of the query log did not run, and `error` says why. Restart the server |
| `the query log writes nothing more until a restart`                                     | A step of the log failed, and no try clears it. `why` names it. Look at the disk of the state root, and restart the server. Until then the health says `query log writes stopped` |
| `a segment of the query log with no valid frame is set aside`                           | No frame of the segment reads. `segment` names it, and `to` names its new path under `set-aside/`. The rest of the log goes on, and `telemetry.set_aside` of the health lists the file |
| `the query log writes behind: the oldest row that no sync covers is older than two flushes` | The syncs of the disk are slow, so rows wait. `age_s` says the age of the oldest row in seconds. Look at `dns_querylog_sync_seconds` and at the disk of the state root |
| `the blocklist refresh task stopped, and no source will be fetched again`               | Restart the server. The lists it holds keep serving until then |
| `a blocklist source could not be reached, so it keeps the content it had`               | Look at the source URL from this machine. Alert on `dns_blocklist_check_age_seconds`, as [Reading a list now, and taking one this server refused](blocking.md#reading-a-list-now-and-taking-one-this-server-refused) says |
| `no root server answered the priming query`                                              | Look at the outbound network of the machine on port 53        |
| `the cache snapshot could not be written`                                               | Look at the free space of the state root. The next stop tries again |
| `the TLS certificate did not reload, and the old one keeps serving`                     | Look at the certificate files that `node.toml` names          |
| `an ACME order failed`                                                                  | [A certificate from ACME](encrypted-dns.md#a-certificate-from-acme) has the steps of an order   |
| `the clock reads earlier than this build, so no signature can be judged and signed names outside the grace names fail` | Set the clock, or start the time client. [The time client](install.md#the-time-client) explains the grace names |
| `reads of the accounts ran past their budget, so their requests answered 503 accounts-busy` | `place`, `thread` and `read` count the late reads since the last such line, which comes once a minute at most. Read [The API answers accounts-busy](troubleshooting.md#the-api-answers-accounts-busy) |
| `cannot watch the configuration directory; falling back to the timer`                   | A change to a file takes effect at the next pass, at most 30 seconds later |
| `a record is too large for a zone transfer`                                             | A record of the zone fits no message, so each transfer of the zone ends with SERVFAIL. Make the record smaller. The line names its owner and its type |
| `a write of the serial witness failed, so the change of a zone is refused`              | Look at the disk of the state root. The `error` says what failed. [A zone that the serial witness stops](troubleshooting.md#a-zone-that-the-serial-witness-stops) has the rest |
| `a zone has used most of its serial space`                                              | The serial of the zone has less than an eighth of its room left. [A history near its end](troubleshooting.md#a-history-near-its-end) says what to do |
| `a query of the DNS client failed`                                                      | A task of the DNS client panicked or was cancelled. The line names the task by its id, and the message of a panic is on standard error. That query gets no answer from the task. Another query can run once every socket of the failed query has closed |
| `a socket of a query of the DNS client is still open, so the DNS client stays busy`     | A socket of a query outlived its deadline by 10 seconds. The DNS client takes no other query until the socket closes, and a restart ends it |
| `the TSIG key file does not read, so the server holds no TSIG key`                      | The server holds no key, so each signed request gets BADKEY and each rule by key allows nobody. `fault` and `tsig_keys` of the health report name the word. Fix the file, as [TSIG keys](tsig.md#a-key) says |
| `a change of the TSIG keys was not written`                                             | The keys of before stand. `error` names the step that failed. Make the change again |
| `a change of the TSIG keys ended in a state that is not known, so no TSIG key serves`   | Read `GET /api/tsig-keys`, and make the change again. The next change reads the disk again |
| `a change of the TSIG keys is in place, and the sync after it failed, so a crash can still lose it` | The change serves. After a crash, read `GET /api/tsig-keys`, and make the change again where it is gone |
| `a change of the TSIG keys ended without its answer`                                    | Read `GET /api/tsig-keys` to see whether the change took |
| `a change of a TSIG key ended before it was logged`                                     | Read `GET /api/tsig-keys` to see whether the change took |
| `the task of the routes of the TSIG keys did not stop cleanly`                          | It comes at a stop. Where a panic caused it, standard error holds the panic. The next start reads the key file again |
| `could not sign a message of a zone transfer`                                           | The transfer ends. Over TCP its connection closes. Over QUIC only its stream resets, and the connection stays |
| `a signed zone cannot prove an answer, so the query gets SERVFAIL`                       | A record set of the zone has no signature, its chain of denial has a gap, or two parts of one answer hold two versions of one set. The line comes once a minute at most. It names the zone, and `error` says what is missing. With `store_names` on it names the question too. A query with DO clear still gets its answer. `dns_zone_proof_failed_total` counts each such answer |
| `could not sign an answer`, `could not write the TC answer of a signed request`         | The query gets no answer. `error` says why |

This line says that somebody guesses at an account:

| Line                                                                                           | What to do |
| ---------------------------------------------------------------------------------------------- | ---------- |
| `the failed logins at one account reached the threshold of an hour, from every address together` | The account that `account` names had 100 failed logins in an hour, likely from many addresses. A login of it now waits, from an address that has not logged in to it in the last 30 days. Read [An account that many addresses guess at](troubleshooting.md#an-account-that-many-addresses-guess-at) |

This line says that a peer of a TSIG key fails its checks:

| Line                         | What to do |
| ---------------------------- | ---------- |
| `refused a signed request`   | A request signed by a key that this server holds failed a check other than the form of its record. `key`, `client` and `error` say which, and `count` gives the refusals of the key since its last line, which comes once a minute at most. Compare the secret and the clock of the peer, as [TSIG keys](tsig.md#what-a-signed-request-gets) says. A FORMERR, and a name that the server does not hold, log at `debug` |
| `a peer answered without a valid signature` | A peer of a NOTIFY or a secondary answered without the signature of the key. [A secondary whose primaries fail the TSIG check](troubleshooting.md#a-secondary-whose-primaries-fail-the-tsig-check) says what `reason` means |

## The metrics endpoint

The endpoint serves every metric in the Prometheus text format. It listens on the loopback address
by default, because the numbers describe the inside of the server:

```bash
curl -s http://127.0.0.1:9153/metrics | grep '^dns_'
```

Each metric includes a `# HELP` line that describes what it measures. The `# TYPE` line names its
type, such as a counter or a gauge. For example:

```text
# HELP dns_queries_total Parsed DNS queries, by transport and opcode.
# TYPE dns_queries_total counter
dns_queries_total{transport="udp",opcode="QUERY"} 1
```

Descriptions do not create samples. A metric appears only after the server records its first
value, so an unused metric stays absent from the output.

`metrics_listen` in `node.toml` names the address, and an empty string turns the endpoint off.
[`node.toml`: what this machine does](configuration.md#nodetoml-what-this-machine-does) has the setting. The server installs the endpoint once in the life
of the process:

- An address that a running server did not serve yet takes effect at once.
- A move to another address, and turning the endpoint off, take effect at the next start. The log
  says so with a `WARN` line.
- An address that the server cannot bind does not stop the server. The server logs
  `could not serve /metrics`, and goes on answering DNS without the endpoint.

The endpoint asks for no password, and it carries no client address and no name that a client
asked. Some labels name things of your configuration: the address of an upstream, the name of a
blocklist source, and the name of a client group. A group name is hidden as `(hidden)` while
`store_clients` is off. If you name an address that other machines reach, make sure that only the
machine of your Prometheus reaches it. Use a firewall or a private network.

## Read the metrics with Prometheus

A scrape job for one server:

```yaml
scrape_configs:
  - job_name: tadoru
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9153"]
```

A Prometheus on another machine needs `metrics_listen` set to an address that machine reaches, such
as `192.168.1.10:9153`.

Every counter starts at zero, and a restart sets it back to zero. Read a
counter with `rate()` or `increase()`, which handle the reset. A counter that has not counted yet is
not on the page: a metric appears the first time the server records it. `dns_log_dropped_total`
is the exception, on the page from the start at 0 for each reason. A gauge says a value now,
and you read it as it is.

These queries answer the usual questions:

| Question                                       | Query                                                                         |
| ---------------------------------------------- | ----------------------------------------------------------------------------- |
| How many queries a second, by transport        | `sum by (transport) (rate(dns_queries_total[5m]))`                            |
| What share of answers is SERVFAIL              | `sum(rate(dns_responses_total{rcode="SERVFAIL"}[5m])) / sum(rate(dns_responses_total[5m]))` |
| How long the slowest 5 in 100 answers take     | `histogram_quantile(0.95, sum by (le) (rate(dns_query_duration_seconds_bucket[5m])))` |
| What share of lookups the cache answers        | `rate(dns_cache_hits_total[5m]) / (rate(dns_cache_hits_total[5m]) + rate(dns_cache_misses_total[5m]))` |
| How many answers blocking stops, by group      | `sum by (group) (rate(dns_blocked_total[5m]))`                                |
| Which upstream is slow                         | `max by (upstream) (dns_upstream_duration_seconds{quantile="0.95"})` |
| Whether an edit took effect                    | `dns_config_running_revision`                                                 |

The histogram of `dns_query_duration_seconds` has bucket edges from 50 microseconds to 5 seconds,
so a cached answer and a slow walk fall in different buckets. The histogram of
`dns_zone_witness_sync_seconds` has edges from 0.5 milliseconds to 5 seconds, and the one of
`dns_zonemd_verification_seconds` from 1 millisecond to 30 seconds. The one of
`dns_querylog_sync_seconds` has edges from 1 millisecond to 10 seconds.

These alerts catch what goes wrong most often:

| Alert when                                                         | Because                                                        |
| ------------------------------------------------------------------ | -------------------------------------------------------------- |
| `dns_blocklist_check_age_seconds > 172800`                         | A source has not been read for two days, with the default refresh of 24 hours, and its list grows old |
| `dns_tls_certificate_expiry_seconds - time() < 7 * 86400`          | The certificate of DNS over TLS expires within a week          |
| `time() - dns_cache_snapshot_last_write_timestamp_seconds > 7200`  | The cache snapshot, written every 15 minutes by default, has not been written for two hours. That is most often a full disk |
| `rate(dns_querylog_dropped_total{reason!="log_off"}[15m]) > 0`     | The query log loses rows. The label `reason` says why. `queue_full` is load or a slow disk: the line `the query log writes behind: the oldest row that no sync covers is older than two flushes` names a slow disk. `write_failed` comes with a warning or an error of the target `state`, such as `the query log writes nothing more until a restart`. `store_full` is a log with no room. Read [The query log answers query-log-starting](troubleshooting.md#the-query-log-answers-query-log-starting) |
| `increase(dns_querylog_dropped_total{reason="log_off"}[15m]) > 0`  | The query log is off. Its start refused, and `telemetry.off` of the health and the line `telemetry is off at this start` say why, its start did not run, or its intake ended in a panic, whose message goes to standard error only. A row that came after the log stopped counts here too |
| `increase(dns_querylog_dropped_total{reason="store_full"}[15m]) > 0` | The query log writes no row for want of room, on the disk or in memory. `telemetry.full` of the health says why |
| `rate(dns_auth_reads_late_total[5m]) > 0`                         | Reads of the accounts wait past their budget, and their requests answer 503 `accounts-busy`. The label `stage` says where they waited. Read [The API answers accounts-busy](troubleshooting.md#the-api-answers-accounts-busy) |
| `increase(dns_log_dropped_total{reason="stdout_full"}[15m]) > 0`  | The log loses lines, because standard output does not take them as fast as the log writes them. Look at what reads it: the journal, the log driver of the container, or a paused terminal. Before this reason came, such a line counted as `queue_full`, so move an alert on `queue_full` for a stalled reader to this one |
| `increase(dns_log_dropped_total{reason="queue_full"}[15m]) > 0`   | The thread `log` does not take the lines as fast as the server makes them, which is a machine short of processor time, or a log at `trace` under load. A stalled standard output does not count here |
| `increase(dns_log_dropped_total{reason="too_large"}[15m]) > 0`    | A line was larger than 8 MiB, and the log dropped it whole |
| `increase(dns_log_dropped_total{reason="write_failed"}[15m]) > 0` | Standard output refused a write, such as a pipe whose reader closed it |
| `increase(dns_log_dropped_total{reason="writer_gone"}[15m]) > 0`  | A thread of the log ended in a panic, and its lines are lost until a restart. The panic message is on standard error |
| `increase(dns_log_dropped_total{reason="file_write_failed"}[15m]) > 0` | The log file did not take lines: a write failed, or the file of the day was refused, such as a link or a file of another user at its name. The warnings of the log name the file and the reason. Standard output and the ring still have the lines |
| `increase(dns_log_dropped_total{reason="file_full"}[15m]) > 0`    | The log files reached `log_file_mib` with only the file of the day left, or the file system of the state root is under its floor of free room. A file at its cap counts each line for the rest of its day, so keep this alert apart from the others: raise `log_file_mib`, lower `log_file_days`, or free room on the disk |
| `increase(dns_log_dropped_total{reason="file_queue_full"}[15m]) > 0` | The disk under the log files takes the lines slower than the log makes them, and the queue of the log file, 4096 lines or 4 MiB, ran out of room. Standard output and the ring still have the lines |
| `increase(dns_log_dropped_total{reason="ring_busy"}[15m]) > 0`    | A read of the recent lines held the ring while the lines that wait for it ran out of their room: 256 lines, or what remains of the 4 MiB of the ring, which is about 4 lines of 64 KiB when the ring is full. The ring lost those lines. Standard output gets each of them on its own try, which can fail too, as `stdout_full` or `write_failed`. No warning line says so |
| `rate(dns_upstream_mismatched_replies_total[5m]) > 0`              | Replies that match no query arrive, which can be a spoofing attempt |
| `dns_blocking_disabled == 1` for more than an hour                 | Somebody turned the switch off and did not turn it back on     |
| `dns_blocking_setting_disabled == 1`                               | The setting `enabled` of `blocking.toml` turns blocking off for every client. Alert on it beside the switch, because either one turns blocking off |
| `rate(dns_listener_errors_total[5m]) > 0`                          | A listener fails to read or accept, which is most often a machine out of file descriptors |
| `rate(dns_udp_kernel_drops_total[5m]) > 0`                         | The kernel drops queries because a UDP socket is full, so clients see timeouts that no log line explains. Linux only |

[Reading a list now, and taking one this server refused](blocking.md#reading-a-list-now-and-taking-one-this-server-refused) says more about the blocklist numbers.
[Encrypted DNS](encrypted-dns.md) says more about the numbers of the encrypted transports.

## How each upstream does now

`GET /api/stats/upstreams` shows how each upstream did in the last hour. It needs no Prometheus, no
`metrics_listen` and no query log. A `viewer` reads it too:

```bash
curl -s --unix-socket $S -H "$A" http://localhost/api/stats/upstreams
```

[Management API](api.md) sets `$S` and `$A`. The answer has one row for each upstream of
`forwarders` and of each `[[forward]]`. `upstream` and `protocol` are labels of the metrics. `route`
is a label of `dns_upstream_rests_total` and `dns_upstream_suspects_total` alone.
`dns_upstream_chosen_total` and `dns_upstream_duration_seconds` have no `route`, so they add up an
upstream that is in two routes.

- `asked` counts the attempts, and it is the sum of `answered`, `failed` and `dropped`. An attempt
  with a known result counts, also where a bound on the queries stops the retry after it.
- `p50` and `p95` are bands of time. Half of the usable replies took no longer than `p50`, and 95 in
  100 took no longer than `p95`. A failed attempt has no time, so read `failed` beside them.
- `state` is `in-use`, `suspect` or `resting`. The server asks a resting upstream after the others,
  so `failed` can stay at 0 while that upstream is down.
- `walk` counts every server that a recursive server asked, all together, because it asks thousands
  of them. It has no state, and it is absent where the server forwards. More on it is below.
- `since` is where the counts start. The server keeps them in memory, so a restart empties them. A
  reload keeps the counts of an upstream that stays in its route with nothing about it changed. A
  new address, protocol, server name, path or proxy starts its counts again.

With `forwarder_concurrency = 2`, the server asks two upstreams at once and drops the slower one
where the first answer is good. A dropped attempt has no time. So where `dropped` is high,
the upstream is slower than its `p50` and `p95` say.

A few answers make both bands jump. `answered` says how many answers they stand for.

In `walk`, one attempt is one exchange with one server, also where it takes more than one query.
Where a server changes the case of the name and no other server of its zone gives an answer, it is
asked again over TCP, and that is one more attempt. Where it is the only server to ask, the TCP
query is part of the same attempt.

A network error after the question left counts as failed, and one before it does not count. A wait
that the deadline of a question cut short does not count. In a race, an attempt that ended counts by
how it ended. One that was sent, and that the server stopped while it waited, counts as dropped.

The questions for the list of the root servers do not count, so where no root server answers,
`asked` can stay at 0 while clients get SERVFAIL. The walks of stub zones do not count, but the
lookup of the address of a stub server on the walk from the root does. The probes of the server and
their lookups of an address do not count. The DS and DNSKEY lookups that a probe needs, and that the
cache does not hold, can count in `walk` or in the row of a forwarder.

## Every metric

A counter only goes up, and its name ends in `_total`. A gauge says a value now. A histogram counts
how long something took, in buckets, and Prometheus reads it as `_bucket`, `_sum` and `_count`.
`dns_query_duration_seconds`, `dns_zone_witness_sync_seconds`, `dns_zonemd_verification_seconds` and
`dns_querylog_sync_seconds` are the four histograms. A summary
also measures how long something took, but the server works out its quantiles itself. It comes as
series with a `quantile` label, from 0 to 1, beside `_sum` and `_count`, and it has no `_bucket`
series. `dns_upstream_duration_seconds` is the one summary. Its quantiles cover about the last
minute, and its `_sum` and `_count` cover the time since the start. After a minute with no
usable answer from an upstream, the quantiles of that upstream read 0. That means no usable answer,
not a fast one. A reply with a failure code, such as SERVFAIL, is not usable. A summary of one
server cannot be added to the summary of another. A time is in seconds, and a point in time is a
Unix time in seconds.

### Queries and answers

| Metric                           | Type      | Labels                | What it counts                                                  |
| -------------------------------- | --------- | --------------------- | --------------------------------------------------------------- |
| `dns_queries_total`              | counter   | `transport`, `opcode` | Queries that parsed. `transport` is `udp`, `tcp`, `tls`, `https`, `quic` or `h3` |
| `dns_responses_total`            | counter   | `transport`, `rcode`  | Answers written, by response code                               |
| `dns_query_duration_seconds`     | histogram | `transport`           | The time from a query arriving to its answer being written      |
| `dns_malformed_packets_total`    | counter   | `transport`           | Packets that do not read. A query gets no answer, and an update gets the header alone |
| `dns_truncated_responses_total`  | counter   |                       | Answers too large for UDP, sent with the TC bit                 |
| `dns_refused_total`              | counter   | `reason`              | Queries the server refuses to serve: `recursion` for a client outside `allow_recursion`, `zone` for a client outside `query_from`, `rebinding` for an answer that points at a private address, `transfer` for a zone transfer refused, or answered NOTAUTH, `proxy_datagram` for an unsigned dynamic update or a NOTIFY over UDP behind a PROXY header, and `notify` for a NOTIFY refused over an encrypted transport or from a sender that the zone does not take |
| `dns_zone_proof_failed_total`    | counter   | `reason`              | Answers of a signed zone to a query with DO that went out as SERVFAIL, because the zone could not prove them: `no-signature` for a record set with no signature, `not-signed` for a zone with no chain of denial, `gap` for a chain with no record for the answer, `outside` for a name that is not in the zone, `hash-met` for a name that does not exist and has the NSEC3 hash of a name of the zone, `two-versions` for an answer whose parts hold two versions of one set, and `other`. Each one is a fault of the signed form of the zone, so the counter stays at 0 |
| `dns_transfers_total`            | counter   | `kind`, `outcome`, `transport` | Zone transfers, by `axfr` or `ixfr`, by `sent` whole, `cut` before their last message, `busy` past a limit, or `failed` at a stopped zone, and by `transport`: `tcp`, `tls` or `quic`. An IXFR over TCP answered with the SOA alone counts as `ixfr` and `sent` too |
| `dns_transfers_in_flight`        | gauge     |                       | Zone transfers that stream now |
| `dns_transfer_bytes_total`       | counter   |                       | The octets of every message of every zone transfer |
| `dns_ixfr_answers_total`         | counter   | `transport`, `kind`, `reason` | IXFR answers, over `tcp`, `udp`, `tls` or `quic`, by the form that the server chose: `ixfr-incremental` for the changes alone, `ixfr-whole` for the whole zone, `ixfr-current` for the SOA where the secondary holds the serial, and `ixfr-over-tcp` for the answer over UDP that sends the secondary to TCP. `reason` says why the whole zone goes, or is `none`. A refusal or a failure is no answer here, and a count does not mean that the stream ended |
| `dns_zone_differences`           | gauge     |                       | The changes of the zones that the server keeps in memory to answer IXFR |
| `dns_zone_differences_bytes`     | gauge     |                       | The memory of those changes, which stays under 64 MiB |
| `dns_zone_differences_emptied_total` | counter | `reason`            | Each time the kept changes of a zone started again with none: `start`, `served-nothing`, `move`, `apex`, `whole-zone-time`, `bound`, `budget`, `refused` or `digest` |
| `dns_notify_rounds_total`        | counter   | `outcome`             | NOTIFY sent to a secondary that ended: `answered`, `notimp`, `refused`, `unanswered`, `unreachable`, `failed`, `dropped` past the refresh time of the zone, or `cancelled` where a revision took the zone or the secondary out. `failed` also counts a round that sent nothing, because its zone names a `notify_key` that the server does not hold. `unanswered` also counts a signed round whose replies all failed their TSIG check |
| `dns_notify_messages_total`      | counter   |                       | NOTIFY datagrams that went out, each copy counted |
| `dns_notify_waiting`             | gauge     |                       | NOTIFY that wait for their turn or run now |
| `dns_notify_received_total`      | counter   | `result`              | NOTIFY that this server got for a secondary zone, each once: `accepted` where the zone took it, `refused` where a rule, the transport, a TSIG error or a missing refresh stopped it, and `malformed` where it does not read or breaks the rules of RFC 1996. A refused NOTIFY over UDP gets no answer, so this is its only record, but for a signed TSIG error (BADTIME, BADTRUNC), which goes out and is a row of the query log |
| `dns_tsig_requests_total`        | counter   | `outcome`             | Each request with a TSIG record, once, by its outcome. `valid` is a request where every check passed. `malformed`, `badkey`, `badsig`, `badtime` and `badtrunc` name the check that refused it. `replayed` and `book_full` come from the book of replays of transfers and updates. `dropped` is a refusal over UDP that came out longer than its request, which gets no answer. `forwarded` is an update of a key that the server does not hold, which a secondary sent on to a primary. Such an update that went nowhere counts `badkey`, a resend of it included. `replayed` comes from the check of the replay book alone. So a resend of a held update that sends the same octets again counts `replayed`, and gets no answer while its first copy is on its way. A resend with a new signature passes that check and counts `valid`. It gets no answer either, and `dns_update_forwards_total` counts it `duplicate` |
| `dns_tsig_keys`                  | gauge     |                       | The TSIG keys that the server holds, set at each change of the key file. A key file that does not read shows 0 |
| `dns_tsig_replies_total`        | counter   | `outcome`             | Each reply to a request that the server signed with a TSIG key, whose record it checked: a NOTIFY, the check of the serial of a secondary, and a zone transfer into a secondary. `valid` is a reply whose check passed. `unsigned` is a reply with no record, `badtime` a reply signed outside its fudge of the clock here, `error` a TSIG error that the peer sent, such as BADKEY, and `badsig` any other fault. Only `valid` ends a NOTIFY round or a check. A reply to a NOTIFY or to a check with another ID or question is not counted, and nor is a reply cut short. A message of a zone transfer with another ID counts as `badsig`. A zone transfer counts once for each connection: the fault of a message, or the result for the whole transfer once its last message came or a message was refused. A transfer cut short, or past its limit of octets, counts nothing |
| `dns_rate_limited_total`         | counter   | `limit`, `scope`      | Queries a rate limit stopped. `scope` is `address`, `prefix` or `network`, the IPv6 /48 of the open connections, or `server` where all clients outside `allow_recursion` together reached `rate_stranger_answers_per_second`. Over UDP a client of `allow_recursion` gets no answer, and a client outside it gets an empty answer with the TC bit, or no answer for a signed update, a signed NOTIFY and a TSIG error, so this is the only record |
| `dns_capacity_refused_total`     | counter   |                       | Queries answered SERVFAIL because the server already ran as many resolutions as it allows |
| `dns_resolutions_in_flight`      | gauge     |                       | Resolutions that run now                                        |
| `dns_forward_failures_total`     | counter   | `reason`              | Questions the forwarders did not answer, which the client got as a failure |
| `dns_forward_races_total`        | counter   | `outcome`             | Forwarded questions where two upstreams were asked at once, in a race of forwarders: `first` where the first usable reply to come in passed the checks, `later` where it failed them and a later one passed, `none` where no reply passed. A SERVFAIL, a REFUSED or a timeout is no usable reply |
| `dns_recursion_failures_total`   | counter   | `reason`              | Questions the walk from the root did not answer                 |
| `dns_extended_errors_total`      | counter   | `code`                | Extended DNS Errors sent, by the number of the code             |
| `dns_ecs_received_total`         | counter   |                       | Queries that carried an EDNS Client Subnet option               |
| `dns_ecs_ignored_total`          | counter   |                       | EDNS Client Subnet options that the server read and did not use |
| `dns_designation_answers_total`  | counter   | `transport`           | Answers at `_dns.resolver.arpa` that name the encrypted endpoints of this server |
| `dns_listener_errors_total`      | counter   | `transport`           | Reads and accepts of a listener that failed                     |

The label `transport` names DNS over HTTPS on HTTP/3 `h3`. That is apart from `https`, which is DNS
over HTTPS on HTTP/2 or HTTP/1.1 and the local socket. Older versions counted HTTP/3 under `https`.
So a dashboard that sums `transport="https"` counts less from the upgrade on: add `h3` to it.

A zone transfer that reaches its last message logs `sent a zone transfer` at the level `info`. The
line holds the zone, its serial, the client, the transport, the records, the messages, the octets
and the seconds. The transport is `tcp`, `tls` or `quic`. Where the client showed a certificate,
`client_key` holds the pin of its key. A transfer that ends early logs `cut a zone transfer` with
its reason and the transport. While a rule names a pin, the log says when the configurations of
DoT and DoQ start or stop asking for client certificates:
[Zone transfers](encrypted-dns.md#zone-transfers) of Encrypted DNS lists the four lines.
[A transfer that stops part way](troubleshooting.md#a-transfer-that-stops-part-way) says what each
reason means. `dns_transfers_total` counts a transfer of a stopped zone as `failed`, and one past a
limit as `busy`.

An IXFR adds `from`, the serial of the secondary, to the line. The line then has one of two forms:
`kind` as `ixfr-incremental` and the count of `differences`, or `kind` as `ixfr-whole` and its
`reason`. An IXFR answered with the SOA alone logs `answered an IXFR with the SOA` at the level
`debug`, once the SOA went out. An SOA too large for the client over UDP goes as TC with no record,
and logs nothing.

After `tadoru zone witness reset`, `accept` or `raise`, or a new TSIG key of a secondary that moved
its witness back, an apex serves inside its whole-zone time, at the start or later. The first time
it does, the server logs `an apex sends whole zones after a new history` once for that apex. The
line is at the level `info`, with the end of the time and the old serials. A zone that is stopped or
turned off serves nothing, so it logs the line once it serves. Where no serial can pass the old
serials, `way_out` names `tadoru zone witness raise` with `--old-serials`.

The records of a cut and `dns_transfer_bytes_total` count each message as the transfer queues it.
So a cut counts up to 10 messages that never reached the client.

A message of a signed transfer counts with the room of its TSIG record in
`dns_transfer_bytes_total`, in the `octets` of `sent a zone transfer`, and in the octets of the
hour of its client.
[TSIG keys](tsig.md#logs-and-metrics) lists each line of the log that is about TSIG.

A NOTIFY to a secondary ([NOTIFY](zones.md#notify)) logs `notified a secondary`. The level is `info`
at the first answer of that secondary after a start or after a failure, and `debug` after that.
A secondary that does not take it gets one warning while it stays in that state. So one that is
down for a day writes one line. `dns_notify_rounds_total` counts every NOTIFY, also those the log
names at `debug`, and a stop counts none of those that it cuts. `dns_notify_waiting` reads 0 once
the sending of NOTIFY ends.

### The UDP workers

A listener on one address runs several workers, and each has a socket of its own. These metrics
count per worker. The label `address` is the address of the listener, and `worker` is the number
of the worker among those of that address, from 0.

| Metric                             | Type    | Labels                          | What it counts                                                   |
| ---------------------------------- | ------- | ------------------------------- | ---------------------------------------------------------------- |
| `dns_udp_datagrams_received_total` | counter | `address`, `worker`             | Datagrams the worker read from its socket                        |
| `dns_udp_datagrams_dropped_total`  | counter | `address`, `worker`, `reason`   | Datagrams the worker read and dropped: `oversized` for one past 4096 bytes, `proxy_header` for one whose PROXY header was refused, `silent` for one the server answered with silence, and `forged` for one whose source was an IPv4 address in IPv6 form |
| `dns_udp_kernel_drops_total`       | counter | `address`, `worker`             | Datagrams the kernel dropped for the socket of the worker before the worker saw them, nearly always because its receive queue was full |
| `dns_udp_socket_buffer_bytes`      | gauge   | `address`, `direction`          | The size of the `receive` or the `send` buffer of the UDP sockets of each DNS listener, in bytes, as the kernel gave it after a bind or a revision: half the raw value that Linux reports, in the terms of `udp_receive_buffer_kib` and `udp_send_buffer_kib`. Under the setting, the cap of the kernel is lower. An address that a revision removes keeps its last value until a restart |

A `silent` datagram is most often one that does not read, or one from a client over a rate limit.
`dns_malformed_packets_total` and `dns_rate_limited_total` say which. A datagram that the kernel
dropped never reaches a worker, so it is in the third metric alone. The server reads that number
from `/proc/net/udp` every ten seconds. So it trails the kernel by up to ten seconds. **Only Linux
has it.** On another system the metric has no series, which means unknown, not zero.

When the number rises, most often the queue of a socket filled faster than the worker read it. The
first thing to check is whether the host is short of CPU. The kernel also counts here a datagram
with a bad checksum, and one that a socket filter refused. A listener that ends loses what the
kernel dropped since the last read, up to ten seconds. One example is a new revision that removes
its address.

### Connections and encrypted transports

| Metric                                | Type    | Labels              | What it counts                                                |
| ------------------------------------- | ------- | ------------------- | ------------------------------------------------------------- |
| `dns_tcp_connections_open`            | gauge   | `transport`         | TCP connections open now: `tcp`, `tls` for DNS over TLS, or `https` for DNS over HTTPS and the plain HTTP listeners, the challenge of ACME on `acme_http_listen` included |
| `dns_tcp_connections_refused_total`   | counter |                     | TCP connections refused because the listener was at its limit of 1000, or because clients outside its recursion list held their 750 of it |
| `dns_tcp_timeouts_total`              | counter | `transport`, `kind` | Connections a timeout ended: `idle` for one that sent no query within `tcp_idle_timeout_seconds` (30 seconds for DNS over TLS), `read` for a message whose body did not arrive within `tcp_read_timeout_seconds`, and `write` for a peer that stopped reading, so an answer could not leave within `tcp_write_timeout_seconds`. Each is 10 seconds by default. A peer that closes its side counts nowhere |
| `dns_tls_handshake_failures_total`    | counter | `reason`            | DNS over TLS handshakes that did not finish: `timeout`, `protocol`, `eof` or `no_certificate` |
| `dns_tls_sessions_evicted_total`      | counter | `transport`, `reason` | TLS sessions of DNS over TLS (`tls`) or DNS over HTTPS (`https`) that the store dropped before their 12 hours ended: `capacity_new` for a new session of a full store, `capacity_resumed` for a resumed one, `address` for a new session of an address that held 32, `address_resumed` for a resumed one of an address that held 32 resumed ones, `prefix` and `prefix_resumed` the same for a `/24` or `/56` that held 256. A client that comes back after its session went pays one full handshake. A restart and a new certificate drop sessions without a count |
| `dns_tls_sessions_stored`             | gauge   | `transport`, `part` | TLS sessions that the store of DNS over TLS (`tls`) or DNS over HTTPS (`https`) holds: `new` for sessions that nobody resumed yet, `resumed` for the others. It shows the certificate that serves, from its first handshake on, and 0 while no certificate serves |
| `dns_tls_certificate_expiry_seconds`  | gauge   |                     | When the certificate of DNS over TLS expires                  |
| `dns_https_responses_total`           | counter | `status`, `version` | Answers of the DNS over HTTPS listeners, by HTTP status and by HTTP version |
| `dns_quic_connections_open`           | gauge   | `protocol`          | QUIC connections served now: `doq` or `h3`                    |
| `dns_quic_connections_held`           | gauge   |                     | QUIC connections of DoQ and DoH3 that hold a place of the 1000 that every DoQ and DoH3 address shares now: open, in their handshake, closed and not yet gone, which takes three probe timeouts after the close, or still held by a task of the server. It can read more than `dns_quic_connections_open` |
| `dns_quic_connections_refused_total`  | counter | `reason`            | QUIC connections refused: `budget` where the DoQ and DoH3 listeners together hold 1000 connections, closed ones not yet gone included, `strangers` where clients outside `encrypted_allow_recursion` hold 750 of them, `client` for a client at its cap or an IPv6 /48 that holds 250, and `untracked` for every attempt once the server cannot see when a connection is gone, which a log line at `ERROR` reports |
| `dns_quic_retries_total`              | counter |                     | QUIC connections asked to prove their address first, because the client was at its cap, or because 64 attempts weighed on the listeners: handshakes in progress, and attempts from addresses not yet proven that hold no place of their client |
| `dns_quic_ticket_key_failures_total`  | counter |                     | New ticket keys of DoQ and DoH3, which share them, that the server could not make. Until one is made, connections get no ticket to resume |
| `dns_quic_handshake_failures_total`   | counter | `reason`            | QUIC handshakes that did not finish: `timeout` or `protocol`  |
| `dns_quic_protocol_errors_total`      | counter | `reason`            | Broken rules of DNS over QUIC, each of which closes its connection |
| `dns_padded_responses_total`          | counter | `transport`         | Encrypted answers sent with padding                           |
| `dns_proxy_headers_total`             | counter | `version`           | PROXY protocol headers read: `1`, `2`, or `local` for one that named no client |
| `dns_proxy_header_failures_total`     | counter | `reason`            | PROXY protocol headers refused                                |
| `dns_forged_peers_total`              | counter | `transport`         | Datagrams, connections and QUIC paths dropped because their source was an IPv4 address in IPv6 form, which no real client has here |

### Upstreams and forwarding

| Metric                                   | Type      | Labels                 | What it counts                                           |
| ---------------------------------------- | --------- | ---------------------- | -------------------------------------------------------- |
| `dns_upstream_queries_total`             | counter   | `protocol`             | Questions asked of an upstream, one for each attempt. In a race, the attempt dropped when the other won counts once too |
| `dns_upstream_answers_total`             | counter   | `protocol`             | Answers taken from an upstream                           |
| `dns_upstream_failures_total`            | counter   | `protocol`, `reason`   | Attempts that failed, such as a timeout or a certificate that did not check. `proxy` is an attempt through the outbound proxy that the proxy refused or could not carry, which never goes direct |
| `dns_upstream_rejections_total`          | counter   | `rcode`                | Replies whose code says the upstream failed, so the next upstream was asked |
| `dns_upstream_retries_total`             | counter   |                        | Retries after a first attempt failed. The second upstream of the first pair of a race is no retry |
| `dns_upstream_mismatched_replies_total`  | counter   |                        | Replies that did not match the query sent, which can be a spoofing attempt |
| `dns_upstream_tcp_fallbacks_total`       | counter   |                        | Answers truncated over UDP and asked again over TCP      |
| `dns_upstream_edns_fallbacks_total`      | counter   | `protocol`             | Questions asked again without EDNS, because the upstream did not take it |
| `dns_upstream_edns_marks_total`          | counter   | `protocol`             | Servers that refused EDNS and answered without it, so they are asked without it for five minutes |
| `dns_upstream_payload_fallbacks_total`   | counter   |                        | Starts of the fallback to 1232 bytes: a UDP query that offered more than 1232 got no answer, so the later UDP queries of its question offer at most 1232. Once per question, a probe of an upstream at rest included. It counts a question that fails after it, and one that sends nothing more |
| `dns_upstream_payload_marks_total`       | counter   |                        | Servers remembered for one minute as losing large UDP answers: a UDP query that offered more than 1232 waited its whole timeout with no answer, so that server is offered at most 1232. Once per new memory, again after it ends or the table drops it. It proves no loss of fragments and no answer saved |
| `dns_upstream_duration_seconds`          | summary   | `upstream`, `protocol`, `quantile` | How long each upstream took to answer. `upstream` is an address and a port, or a name and a port, such as `dns.example:853`, for a forwarder with no addresses that a SOCKS5 proxy reaches by its name |
| `dns_upstream_chosen_total`              | counter   | `upstream`, `protocol` | Attempts against each upstream: a usable reply, a failure, a reply that the server refuses, such as a referral, or an attempt dropped in a race. An attempt that a shortage of the server stopped, a plain connection that failed before the question left, and the probes of the server are not counted |
| `dns_upstream_rests_total`               | counter   | `route`, `upstream`, `protocol` | Rests of an upstream, started or made longer each time a probe of the server's own got no answer |
| `dns_upstream_suspects_total`            | counter   | `route`, `upstream`, `protocol` | Upstreams that answered nothing three times in a row, so the server asked a question of its own |
| `dns_upstream_handshakes_total`          | counter   | `protocol`, `resumed`  | Handshakes with an encrypted upstream, and whether each resumed an earlier session |
| `dns_upstream_connections_open`          | gauge     | `protocol`             | Connections to encrypted and `tcp://` upstreams open now |
| `dns_address_bound_total`                | counter   | `step`                 | Queries a server address did not receive, because it had all three of one question over that transport. `step` says which: `initial`, `stream` (after a truncated reply), `plain` (without EDNS), `case`, `resend` or `subnet` |
| `dns_coalesced_queries_total`            | counter   |                        | Queries that joined the same question already in flight  |
| `dns_coalesced_answers_total`            | counter   |                        | Times a client read the shared answer of a question in flight, the client that started it included. A lookup of the server itself, a prefetch, and a client that found the answer in the cache do not count |
| `dns_coalesced_abandoned_total`          | counter   |                        | Shared answers that a client waited for and no client read, such as when every waiting client gave up first |
| `dns_inflight_questions`                 | gauge     |                        | Different questions in flight now                        |
| `dns_inflight_refused_total`             | counter   |                        | Questions refused because too many were in flight        |

### The DNS client

| Metric                      | Type    | Labels                  | What it counts                                           |
| --------------------------- | ------- | ----------------------- | -------------------------------------------------------- |
| `dns_client_attempts_total` | counter | `transport`, `outcome`  | Attempts of the DNS client of the API, one for each exchange, the retry over TCP after a truncated reply included. `transport` is `udp`, `tcp`, `tls`, `https`, `quic` or `h3`. `outcome` is `answered`, `timeout`, `unreachable`, `refused`, `tls`, `http`, `malformed` or `local`. A target that the rule refuses before any attempt counts nothing |

### The walk from the root

These count the work of the recursive mode, which asks the authoritative servers itself.

| Metric                               | Type    | Labels | What it counts                                                       |
| ------------------------------------ | ------- | ------ | -------------------------------------------------------------------- |
| `dns_priming_attempts_total`         | counter |        | Times the server read the list of root servers                       |
| `dns_priming_failures_total`         | counter |        | Times no root server answered that read                              |
| `dns_minimised_queries_total`        | counter |        | Questions sent with a shortened name, which tells a server less      |
| `dns_minimisation_fallbacks_total`   | counter |        | Times a shortened name failed and the whole name was sent once       |
| `dns_hedged_queries_total`           | counter |        | Questions also sent to a second server because the first was slow    |
| `dns_below_root_queries_total`       | counter | `purpose` | Queries that the walk sent for a zone below the root, as the query log counts them: `answer` for the question, `lookup` for the address of a name server, `chain` for a DNSSEC key or DS set. More below the table |
| `dns_lame_answers_total`             | counter |        | Answers from a server that does not hold the zone it was asked about |
| `dns_unwalkable_answers_total`       | counter | `fault` | Answers from a name server whose alias chain cannot be walked: `ambiguous` for two links at one name that the walk cannot choose between, such as two CNAMEs below a DNAME, `crowded` for a name that is an alias and owns other data. The next server of the zone is asked |
| `dns_all_lame_total`                 | counter |        | Times every server of a zone answered that way                       |
| `dns_throttled_addresses_total`      | counter |        | Server addresses put to rest for a minute after three silent replies |
| `dns_case_mismatches_total`          | counter |        | Replies whose question came back in another letter case than sent    |
| `dns_unrandomised_retries_total`     | counter |        | Questions sent again in their first letter case after a server changed it |
| `dns_ecs_sent_total`                 | counter |        | Questions sent with an EDNS Client Subnet option                     |
| `dns_ecs_mismatches_total`           | counter |        | Replies whose EDNS Client Subnet option did not match the question, dropped |
| `dns_ecs_unsupported_total`          | counter |        | Server addresses marked for a day as not taking the option          |

`dns_below_root_queries_total` counts the queries of each step of the path of a resolution, as the
query log does. So a truncated reply that the server asked again over TCP counts 2. An exchange
counts each try that it charged, also a try that failed before it left. An exchange that sent
nothing and heard nothing counts nothing. A query counts when its exchange ends, with a reply or at
its timeout. A walk that the deadline of its client cuts short loses the count of a query still in
flight.

The counter reads the zone that a query is for, not the address that it goes to. A query for the
root zone, a reply of the [local copy of the root](#a-local-copy-of-the-root) and a question to a
forwarder do not count here. A query for a zone below the root counts, also where its server
shares an address with a root server, which a server of `arpa` or `root-servers.net` can do.

The server's own questions count too. The probe of a negative trust anchor counts its question as
`answer` and its keys as `chain`. The fetch of the root keys asks for the root zone, so it counts
nothing. A DS set or a key that the check of an answer asks of the walk of a stub zone counts as
`answer`.

### The cache

| Metric                                            | Type    | Labels               | What it counts                                         |
| ------------------------------------------------- | ------- | -------------------- | ------------------------------------------------------ |
| `dns_cache_hits_total`                            | counter |                      | Lookups answered from the cache                        |
| `dns_cache_misses_total`                          | counter |                      | Lookups that found nothing usable, an expired entry included |
| `dns_cache_negative_hits_total`                   | counter | `kind`               | Lookups answered by a negative entry: `nxdomain`, `nodata` or `failed` |
| `dns_cache_failures_total`                        | counter |                      | Failed resolutions held for a short time, so the server does not ask again at once |
| `dns_cache_entries`                               | gauge   |                      | Names held now                                         |
| `dns_cache_accounted_bytes`                       | gauge   |                      | The memory the entries take, without the overhead of the allocator |
| `dns_cache_evictions_total`                       | counter |                      | Names dropped to stay inside the memory bound. A steady climb says the cache is too small |
| `dns_cache_refused_total`                         | counter | `reason`             | Answers served and not stored: `too_large` or `not_wanted` |
| `dns_cache_stale_served_total`                    | counter | `reason`             | Answers served after their lifetime ended, while a refresh ran or failed |
| `dns_cache_refreshes_total`                       | counter | `trigger`, `outcome` | Refreshes of an entry: `refreshed`, `failed` or `refused` |
| `dns_cache_prefetch_skipped_total`                | counter | `trigger`, `reason`  | Refreshes ahead of time that did not start, because a budget or the table of questions was full, or a refresh of that question was running already |
| `dns_cache_prefetch_late_total`                   | counter |                      | Misses that a refresh ahead of time saves, while that refresh is on |
| `dns_cache_synthesized_total`                     | counter | `kind`               | Negative answers made from signed proofs held before: `nxdomain`, `nodata` or `wildcard` |
| `dns_cache_span_bytes`                            | gauge   |                      | The memory those proofs take                           |
| `dns_cache_flushes_total`                         | counter | `reach`              | Flushes of the cache: `name`, `below` or `all`         |
| `dns_cache_flushed_total`                         | counter | `store`              | What each flush removed, by the store it removed from  |
| `dns_cache_snapshot_writes_total`                 | counter | `outcome`            | Writes of the cache snapshot: `written` or `failed`    |
| `dns_cache_snapshot_bytes`                        | gauge   |                      | The size of the last snapshot written                  |
| `dns_cache_snapshot_last_write_timestamp_seconds` | gauge   |                      | When the last snapshot write that worked happened      |
| `dns_cache_snapshot_refused_total`                | counter | `reason`             | Snapshots that a start refuses to load, such as one written under another configuration |
| `dns_cache_restored_total`                        | counter | `result`             | What a start did with each entry of the snapshot       |

### Blocking

| Metric                            | Type    | Labels              | What it counts                                         |
| --------------------------------- | ------- | ------------------- | ------------------------------------------------------ |
| `dns_blocked_total`               | counter | `group`, `source`   | Answers blocked, by client group and by the source that held the rule. `source` is `(entries)` for a name you wrote and `(regex)` for a pattern |
| `dns_blocklist_rules`             | gauge   | `source`, `action`  | Rules of its action that a source serves now. `action` is `block` or `allow`, and the series of the other action reads 0 |
| `dns_blocklist_bytes`             | gauge   | `source`            | The memory the compiled list of a source takes         |
| `dns_blocklist_check_age_seconds` | gauge   | `source`            | How long since a read of the source last worked        |
| `dns_blocklist_passes_total`      | counter | `source`, `outcome` | Reads of a source, by how each one ended               |
| `dns_blocking_disabled`           | gauge   |                     | 1 while the switch in memory is off, and 0 while it is on |
| `dns_blocking_setting_disabled`   | gauge   |                     | 1 while the setting `enabled` of `blocking.toml` is false, and 0 while it is true. Written at each revision |

`dns_blocklist_rules` counts the rules of the action of a source: the block rules of a list that
blocks, which is every list today. The `@@` lines of a list that blocks are not in it. A list that
the server serves has two series, one per action, and the series of the other action reads 0. A
list that the configuration names reads 0 for the other action from the first sample, before any
read of it. So when the action of a list changes, its old count reads 0 within ten seconds.

A list keeps its last count in two cases:

- A list that you take out of the file.
- A list whose settings changed, while the set compiled under the new settings is not ready yet.

The value stays until the next read of the list. For a list that you took out, it stays until the
server restarts. So a sum over the lists can count rules that no longer serve. The health line says
which lists serve.

### DNSSEC and the clock

| Metric                               | Type    | Labels                | What it counts                                                    |
| ------------------------------------ | ------- | --------------------- | ----------------------------------------------------------------- |
| `dns_dnssec_validations_total`       | counter | `state`               | Answers judged: `secure`, `insecure`, `bogus`, `indeterminate` or `unchecked` |
| `dns_dnssec_bogus_total`             | counter | `fault`               | Answers that failed validation, by what failed                    |
| `dns_dnssec_chain_questions_total`   | counter | `type`, `route`       | Questions the validation asked for itself: `ds`, `dnskey` or `soa` |
| `dns_dnssec_proofs_total`            | counter | `record`, `outcome`   | Proofs that a signed name does not exist, by their kind and result |
| `dns_dnssec_crypto_calls_total`      | counter | `algorithm`, `result` | Signatures checked, by algorithm and by `valid` or `invalid`      |
| `dns_dnssec_crypto_limits_total`     | counter | `limit`               | Times a bound on the work of validation was reached               |
| `dns_dnssec_nsec3_calls_total`       | counter |                       | Hashes computed for NSEC3 proofs                                  |
| `dns_dnssec_clock_graced_total`      | counter |                       | Answers given without validation while the clock is not trusted   |
| `dns_dnssec_clock_refused_total`     | counter |                       | SERVFAIL answers that the clock caused                            |
| `dns_clock_state`                    | gauge   | `state`               | 1 on the current verdict about the clock, and 0 on the others     |
| `dns_nta_active`                     | gauge   |                       | Negative trust anchors that act now                               |
| `dns_nta_probes_total`               | counter | `outcome`             | Checks of whether a negative trust anchor is still needed         |
| `dns_nta_answers_total`              | counter |                       | Answers under a negative trust anchor                             |
| `dns_trust_anchor_keys`              | gauge   | `state`               | The root keys the server holds, by their state                    |
| `dns_trust_anchor_refreshes_total`   | counter | `outcome`             | Refreshes of the root keys                                        |

### Zones, updates and certificates

| Metric                            | Type    | Labels   | What it counts                                                    |
| --------------------------------- | ------- | -------- | ----------------------------------------------------------------- |
| `dns_updates_total`               | counter | `result` | Dynamic updates: `applied`, `unchanged`, `refused` or `failed`, `forwarded` for an update that a secondary sent on to a primary, whatever came back, and `unknown` for an update of a signed zone that got no answer, because the server does not know the result of a change of that zone. What becomes of the update later does not count again |
| `dns_update_forwards_total`       | counter | `outcome` | Signed updates that a secondary forwarded or tried to: `answered` where a primary gave the answer, `unknown` where the update may have reached a primary and no answer came, `unsent` where nothing went out, `full` past the 64 forwards at once, `duplicate` for a resend of a client whose update is on its way, which gets no answer, and `looped` for another copy of an update on its way |
| `dns_aname_refreshes_total`       | counter | `result` | Lookups that keep the addresses of an ANAME record fresh: `ok`, `failed` or `skipped` |
| `dns_aname_sets`                  | gauge   | `state`  | ANAME owners by the state of their addresses: `fresh`, `stale` or `missing` |
| `dns_journal_transactions`        | gauge   | `zone`   | Transactions of the journal of each zone past its base: what the next start replays, and what the limits of a checkpoint count. `zone` is the zone id, the name of its directory under `zones/` |
| `dns_record_changes_pruned_total` | counter | `kind`   | Rows that the prunes of the record changes deleted: `window` for keys past their 24 hours, `audit` for commands of the audit past their age or its bound |
| `dns_record_changes_prune_failures_total` | counter | `kind` | Batches of those prunes that failed before they committed, so they deleted nothing: `window` or `audit` |
| `dns_ledger_rows_pruned_total`    | counter |          | Finished commands of the ledger that its prune deleted: dynamic updates, ACME records, sweeps of aging, [serial witness](glossary.md#serial-witness) moves and expiry sweeps that made no revision, more than 7 days and 1 hour after a batch stamped them |
| `dns_ledger_rows_stamped_total`   | counter |          | Finished commands of the ledger that a batch stamped, which starts their 7 days and 1 hour |
| `dns_ledger_rows_capped_total`    | counter |          | Stamps that an earlier run of the server left ahead of the clock of this one, which a batch brought back to it |
| `dns_ledger_prune_failures_total` | counter |          | Batches of the prune of the ledger that failed before they committed, so they changed nothing |
| `dns_ledger_prune_start_hold`     | gauge   |          | The state of the start hold of the prune of the ledger at its last batch: 1 in the first 7 days and 1 hour after a start, while the prune deletes nothing, and 0 after it. Each batch sets it, also a batch that fails |
| `dns_acme_orders_total`           | counter | `result` | Certificate orders that ended: `issued`, `failed` or `rate_limited` |
| `dns_acme_next_attempt_seconds`   | gauge   |          | When the next certificate order or renewal check is planned       |
| `dns_zone_clock_held`             | gauge   |          | 1 while the [zone clock](glossary.md#zone-clock) is held, and 0 otherwise. No record expires while it holds |
| `dns_records_expired_total`       | counter | `zone`   | Records that expiry sweeps removed from each zone, since the start of the server. `zone` is the zone id |
| `dns_record_expiry_blocked`       | gauge   | `zone`, `reason` | 1 for the reason that holds a record of the zone past its expiry time, and 0 for a reason that held it before: `gate`, `clock`, `outage`, `state`, `rule`, `cross-file` or `failed` |

`dns_zone_clock_held` is set at the start of the server, at each tick of the zone clock once a
minute, and at each resume. So a metrics endpoint that a later revision turns on reads it within a
minute. An open outage of a stopped server alone reads 0.

`dns_record_expiry_blocked` is set each time the server looks at the zones with `record_expiry`.
It looks after each change of the zones, each event of the zone clock, each sweep, and at the time
of the next record. So a metrics endpoint that a later revision turns on reads it at the next look.

A zone has a series at 1 only while a record of it is past its expiry time and still in the zone.
`reason` says the first reason that holds it, as `GET /api/zones/{id}` does. The reason `state`
stands for every state of the zone that the sweep passes over, so the series of a zone stay seven at
most. A clean stop of the server sets each series to 0. A zone that a revision deletes reads 0
until the server stops, because the exporter removes no series by name. The counter
`dns_records_expired_total` counts from the start of the server, and starts again at a restart.

`dns_journal_transactions` is sampled every ten seconds. Its label is the zone id, such as
`home-arpa`, and not the name of the zone. A count that grows says that a zone takes updates and no
checkpoint, and the next start replays that many. A frozen zone takes no checkpoint until its thaw,
so its count grows with its updates by design. A zone with no journal reads 0. A count that the
server cannot know keeps its last value, or has no series yet. Four cases are such:

- A journal that does not read.
- A journal damaged before its end or written for another zone.
- A journal missing for a moment while it is replaced.
- A zone that the running revision lists with no anchor.

A zone that a revision deletes reads 0 until the server stops, because the exporter removes no
series by name.

The prunes of the record changes run at each tick of the checkpoints, once a minute, and once at a
start. A batch counts its rows after its commit. A batch that fails before it commits counts once as
a failure.

While a kind fails, the server logs one warning an hour for it: `the prune of the record changes
(window) failed, and the next tick tries again`, with the error. A batch that commits starts the
hour again. A batch that stops with an error of the program logs `the prunes of a tick stopped, and
the next tick tries again`. Read the error to know what to do:

- For `window`, the error is of the disk or of the lock of the ledger.
- For `audit`, the prune reads the journals of the running revision to know which commands a
  journal still needs. It keeps every command until it can. Each kind of error has its own way out:
  - The record of the running revision does not read. The error says `the record of revision N
    does not read` and names no zone. The record lives in the state root with the generation. So
    restore the state root from a backup, or roll back to a revision whose record reads.
  - A journal of a zone does not read. The error names the zone. `tadoru zone list` and the
    health report name it too. A checkpoint repairs it, and so does `tadoru zone journal cut` or
    `remake` with the server stopped.

  Until then the audit keeps every command, and its bound holds through the starts.

The prune of the ledger runs in the same ticks and shares their budget. A command of a dynamic
update, of ACME or of aging that made no revision stays in the ledger. So a repeat of its id
gets its first answer.

A batch stamps each such command after it finishes, from a clock of the server process. It deletes a
command once that clock is more than 7 days and 1 hour past the stamp, at most 100 commands a batch.
The clock starts at the first batch after a start, and no command goes in the first 7 days and 1
hour. `dns_ledger_prune_start_hold` reads 1 from the start until then, and 0 after it. The gauge is
the state of the hold at the last batch. Each batch sets it from that clock, also a batch that
fails.

The hold is not a failure. A batch counts its rows after its commit. A batch that fails counts once
in `dns_ledger_prune_failures_total`. While the batches fail, the server logs one warning an hour:
`the prune of the ledger failed, and the next tick tries again`, with the error. A batch that
commits starts the hour again, also when it changed no row.
[A ledger that keeps growing](troubleshooting.md#a-ledger-that-keeps-growing) says what to do.

### The signatures of your zones

A zone with `enabled = true` in `[signing]` gets new signatures from a task of the server. The task
makes them when half of `signature_days` is over. [This release signs no
zone](configuration.md#signing-signing), so the counts of the zones are 0 in it.

| Metric                            | Type    | Labels   | What it counts                                                    |
| --------------------------------- | ------- | -------- | ----------------------------------------------------------------- |
| `dns_zone_signing_zones`          | gauge   | `state`  | The zones that the server is to sign, by state: `fresh`, `failing`, `ended`, `future` or `unserved` |
| `dns_zone_signing_first_end_timestamp_seconds` | gauge | | When the first signature of all these zones ends, as Unix time in seconds |
| `dns_zone_signing_task_running`   | gauge   |          | 1 while the task runs, and 0 after its end |
| `dns_zone_signing_renewals_total` | counter | `result` | Tries of the task to give a zone new signatures: `new`, `same` where the old ones stay, or why it made none: `clock`, `no-key`, `key-unreadable`, `key-changed`, `no-room`, `disk`, `not-settled`, `busy`, `file-lost` or `other` |

A zone is in one state at a time:

- `fresh`: its signatures hold, and the next ones are not late.
- `failing`: it has no new signatures 1 hour after they were due. The old ones still hold. With less
  than 3 days left, a zone is in this state as soon as it is late.
- `ended`: a signature of it ended, so a resolver that validates refuses its answers.
- `future`: a signature of it begins later than now, so the clock of the server is behind, or it was
  ahead.
- `unserved`: it serves no signed version, because it is stopped or waits for its first signature.

The task sets these gauges at each look. It looks at least once an hour, after each try, and after
each change of a zone. No label names a zone. The log names it, with the reason:
`a zone has no new signatures yet, and a later try follows`. The health report names it too:
[A zone that answers SERVFAIL, or takes no
update](troubleshooting.md#a-zone-that-answers-servfail-or-takes-no-update) gives each state and
what to do.

Alert on these conditions:

```text
dns_zone_signing_task_running == 0
dns_zone_signing_zones{state=~"failing|ended|future"} > 0
(dns_zone_signing_first_end_timestamp_seconds > 0) - time() < 5 * 86400
```

- The first one says that no zone gets new signatures until a restart of the server. The gauge
  `dns_zone_signing_zones` then keeps its last values, so do not read it.
- The third one also works after the end of the task. Keep the part `> 0`. The gauge has no value
  before the first signed version. It reads 0 when no signed version is left, because the exporter
  removes no series.

### The serial witness

The serial witness, the part `serials` of `state.sqlite`, holds the first and the last serial that the
apex of each zone served. [The serial](zones.md#the-serial) says what it does.

| Metric                            | Type    | Labels             | What it counts                                                    |
| --------------------------------- | ------- | ------------------ | ----------------------------------------------------------------- |
| `dns_zone_serial_moves_total`     | counter | `reason`           | Moves of the serial of a zone past the serial that its apex served: `behind`, `same-serial-other-records`, `undefined` or `digest-version`. A catalog zone that moves its serial as its records change is not counted: it logs `a catalog zone moved its serial past the serial it served, as its records changed` at the level `info` |
| `dns_zone_witness_stops`          | gauge   | `reason`           | The zones that the witness stops now, by the first word of the reason of the stop: `witness-bound`, `witness-fenced`, `witness-history-lost`, `freeze-uncertain` or `witness` |
| `dns_zone_witness_failures_total` | counter |                    | Writes of the witness that failed. A write that the store refuses counts, and so does a write that fails after its commit |
| `dns_zone_witness_sync_seconds`   | histogram |                  | How long each write of the witness took, its sync included        |
| `dns_zone_witness_rows`           | gauge   |                    | The rows of the witness at its last read or write. A row stays after its zone goes |

Each move counts with its line, `moved the serial of a zone past the serial it served`. A move is
not a fault: the server keeps the serial of a zone ahead of what its secondaries hold. Many moves
of `same-serial-other-records` say that somebody edits the records and keeps the serial.

`dns_zone_witness_stops` is set at each change of the state of the zones, with all five reasons, 0
included. It counts a zone of yours whose stop the health report shows with a reason of the witness.
That reason starts with one of the five words, or holds `The serial witness stops it too:` and then
one of them. A zone that `zone.toml` turns off is not counted, because it serves nothing whatever
the witness holds. A value above 0 says that a zone answers SERVFAIL.
[A zone that the serial witness stops](troubleshooting.md#a-zone-that-the-serial-witness-stops)
gives the way out of each reason.

Alert on it, and on a rise of `dns_zone_witness_failures_total`: a write that fails refuses the
change of a zone. A sync that takes long makes every change of a zone slow, because each change
writes the witness first. Look at the disk of the state root then.

### Secondary zones

A secondary zone takes its records from its primaries. Its refresh task checks the serial of each
primary, and transfers the zone in where the serial moved ahead.

| Metric                                | Type    | Labels            | What it counts                                       |
| ------------------------------------- | ------- | ----------------- | ---------------------------------------------------- |
| `dns_secondary_tries_total`           | counter | `outcome`         | Each try of the refresh task that ended: `loaded` where a new copy loaded, `current` where a primary holds the serial of the copy, and `failed` where every primary failed |
| `dns_secondary_transfers_total`       | counter | `kind`, `transport`, `outcome` | Each transfer in, by `ixfr` or `axfr`, by `tcp`, `tls` or `quic`, and by how it ended. The outcomes are below |
| `dns_secondary_transfer_octets_total` | counter |                   | The octets of the messages of each transfer in, without the length of two octets before each message |
| `dns_secondary_zones`                 | gauge   | `state`           | The secondary zones of the revision in force, by state. The states are below |

A try counts once when it ends, also a try of a zone that a revision took away while it ran. A try
that ended in a panic counts `failed`. A stop of the server cancels the tries that run, and counts
none of them.

Each transfer counts once. A try that asks for IXFR and then for AXFR, because the primary refused
IXFR or its changes did not apply, counts two transfers. A try that ends at its check of the serial
counts no transfer. The outcomes of `dns_secondary_transfers_total`:

- `ok`: the copy loaded, or the transfer found the copy current.
- `refused`: the primary answered with an error code, such as REFUSED or NOTAUTH.
- `timeout`: a wait ran out. This is a pause of 30 seconds before a message, the end of the time
  of the transfer, a connect over plain DNS that did not end in time, or a build of the copy past the time of
  its try. A copy that could not be saved before the end of the time of its try counts here too.
- `stream`: the primary sent a stream that this server refused, such as a record outside the
  zone, a stream past a bound, or a stream that ended early. A connection over plain DNS that
  the primary refused or reset counts here too.
- `tls`: a link over TLS or QUIC failed for a reason that starts with `tls-`: a connect that was
  refused or did not end in time, the handshake, the certificate, a pin of `primary_pins`, the
  ALPN or the client certificate. A fault of QUIC itself counts `stream`.
- `build`: the copy did not build, the changes of an IXFR did not apply to the copy, or the
  ZONEMD check refused the copy.
- `witness`: the primary serves a serial behind the copy, or it changed the zone and kept its
  serial. [The serial](zones.md#the-serial) says why this server refuses both.
- `local`: a fault or a change of this server. The zone left, the zone is off, or the server
  stops. While the copy came, a revision took the zone away, changed it, or changed its
  `zonemd`. The revision in force or a held zone did not read, or the set of zones with the copy
  broke a rule across the files of the configuration. A write of the copy failed. The source
  addresses of `outbound_addresses` name no address of the family of the primary, every socket
  of the client is in use, or the source names an address that this machine does not hold, or a
  port in use. A query that did not write counts here too.

The label `transport` is `tcp` for each transfer over plain DNS, `tls` for a link over TLS and
`quic` for a link over QUIC. Each series of `dns_secondary_transfers_total` now splits by
`transport`. A selector on `kind` and `outcome` alone matches every transport, so a panel or an
alert with no `sum` shows one line per transport, and `sum by (kind, outcome)` gives the numbers of
before. A secondary with `tls://` or `quic://` primaries shows `tls` or `quic` for its links, and
the outcome `tls` where a link failed.
The reason of a failed link, such as `tls-pin` or `tls-certificate`, is in the detail of the last
try of the zone and in the log of the refresh task.

`dns_secondary_transfer_octets_total` counts each message that came in, also the messages of a
stream that this server refused.

The states of `dns_secondary_zones`:

- `unloaded`: the zone holds no copy, and answers SERVFAIL.
- `fresh`: a load or a check worked, inside the refresh time of the copy.
- `due`: the refresh time passed, and a try waits for a place or runs.
- `retrying`: the last try failed, and the next one waits for the retry time.
- `expired`: the copy passed its expiry, and the zone answers SERVFAIL.
- `pending`: the refresh task does not follow the zone yet, as for a moment after a revision.
- `off`: `zone.toml` turns the zone off.

Each state is on the page, at 0 where no zone is in it, so the states add up to the secondary
zones of the revision. A state changes at the next turn of the task, which wakes at each time that
a zone comes due. The gauge reads 0 once the task ends.

### Catalog zones

A secondary catalog zone makes and removes member zones from the list that its primary publishes
([A secondary catalog zone](zones.md#a-secondary-catalog-zone)). The refresh task plans each catalog
zone in rounds, and each plan that changes the members is a sync.

| Metric                    | Type    | Labels    | What it counts                                                           |
| ------------------------- | ------- | --------- | ------------------------------------------------------------------------ |
| `dns_catalog_syncs_total` | counter | `outcome` | Each plan of a round that ended in an outcome. The outcomes are below    |
| `dns_catalog_zones`       | gauge   | `state`   | The secondary catalog zones of the revision, by the state of their last plan |
| `dns_catalog_refused`     | gauge   | `reason`  | The members that the last plan of each secondary catalog zone refused, summed by reason |
| `dns_catalog_members`     | gauge   |           | The member zones of every secondary catalog zone, on or off               |

The outcomes of `dns_catalog_syncs_total`:

- `applied`: the sync made its revision.
- `unchanged`: the plan adds, removes and changes nothing.
- `held`: the plan waits for you, because it removes at least 3 members and more than half of
  them, or because the members changed by another way.
- `paced`: the plan waits for a bound of the day, or until the task reads the syncs of the day
  again.
- `failed`: the sync was refused, and nothing of it runs. The next try waits for its backoff.
- `unknown`: the sync ended in a way that does not say whether its revision runs.

Each round plans every catalog zone outside its gap of 60 seconds. So a plan that waits counts again
at each round that plans it: `held` until you release it, `paced` until its bound frees, and
`unchanged` while nothing changes. A round counts nothing for a catalog zone inside its gap or its
backoff, or with no plan, as when it is broken, expired, stopped, off, unloaded or past
`max_members`. A sync that counted `unknown` and did make its revision never counts `applied`: the
next round finds its members in force, and counts `unchanged`.

The states of `dns_catalog_zones` are the states of `catalog.state` in `GET /api/zones/{id}`, which
[What the read shows](zones.md#a-secondary-catalog-zone) lists: `valid`, `broken`, `expired`,
`unloaded`, `stopped`, `off`, `over-limit`, `held`, `paced`, `failed`, and `pending` until the
first plan. The reasons of `dns_catalog_refused` are the reasons of `catalog.refused`: `reserved`,
`out-of-scope`, `not-taken`, `clash`, `below-zone`, `below-forward`, `above-forward`,
`above-stub`, `below-dname`, `id-taken` and `witness-budget`. The read of the zone keeps the first
100 refusals, and the gauge counts every refusal of the last plan.

Each state and each reason is on the page, at 0 where no catalog zone counts, and the three gauges
read 0 once the task ends. No label names a zone. A secondary catalog zone and each of its members
are secondary zones too, so each also counts in `dns_secondary_zones`.

### ZONEMD

A secondary zone checks each copy that a transfer brings against the ZONEMD record of its apex,
where its setting `zonemd` is not `off`, and each saved copy at a start. [ZONEMD](https://datatracker.ietf.org/doc/html/rfc8976)
is a digest of the zone that its publisher adds.

| Metric                            | Type      | Labels    | What it counts                                                    |
| --------------------------------- | --------- | --------- | ----------------------------------------------------------------- |
| `dns_zonemd_verifications_total`  | counter   | `outcome` | Each check of a copy: `verified`, `absent` where the apex holds no ZONEMD record, `unsupported` where each of its ZONEMD records uses a pair that this server cannot check, and `refused` |
| `dns_zonemd_refusals_total`       | counter   | `reason`  | Each copy that its check refused: `digest`, `serial`, `length`, `twice`, `malformed`, `soa`, and `absent` or `unsupported` where `zonemd` is `require`. The DNSSEC check gives `keys`, `signature`, `missing`, `unproved`, `clock` and `budget`, and `parent-unknown` where the parent of the zone proved nothing |
| `dns_zonemd_verification_seconds` | histogram |           | How long each check took that computed the digest of a copy       |

Each check counts, also one that ends after the time of its try. A refused copy does not load, and
the zone serves the copy that it had. The check logs `the ZONEMD
verification of a copy failed` at the level `warn`, with the zone, the serial, the primary, the
reason and the transfer. It logs that once in a row for each reason. A copy whose ZONEMD records use
only pairs that this server cannot check loads, and logs `a copy holds only ZONEMD records that this
server cannot verify` once for each serial. `loaded a copy of a zone` holds `zonemd`: `verified
sha384`, `verified sha512`, `absent`, `unsupported` or `off`. It also holds `transport`, how the
primary gave the copy. This build takes copies over plain DNS alone, so it is `tcp`.
Its field `denial` names the chain that proves which names do not exist in a signed copy: `nsec`,
`nsec3`, or `none` for a copy with no signature.

The checks of a start count in the same metrics. Two lines at the level `warn` come from a start:

- `the saved copy of a zone fails its ZONEMD verification`: a copy that loaded with a digest that
  matched no longer matches, so the disk changed it. It holds the zone, the file, `expected` and
  `observed`, the pairs of scheme and algorithm as `1/1` or `none`, the reason, the detail, and
  `moved_aside`.
  The copy goes to `secondary.zone.damaged`, the zone starts with no copy, and a try starts at
  once. `moved_aside=false` means that the move did not finish, and a line `the copy of a secondary
  zone could not be moved aside` names the error: the copy can then stand at either name, and it
  does not serve.
- `a saved copy of a zone that no build verified fails its ZONEMD verification`: a copy with no mark
  of a check that passed, such as one that loaded under `off`, fails. It holds the zone, the file,
  the mark, the reason and the detail. The copy serves, and a try starts at once.

### A local copy of the root

A local root is a copy of the root zone that the walk reads in place of the root servers
([RFC 8806](https://datatracker.ietf.org/doc/html/rfc8806)). Its tries and its transfers count in
the metrics of [secondary zones](#secondary-zones), and its ZONEMD checks in those of
[ZONEMD](#zonemd). On a server with no local root, the counters below do not move, and the
gauges read 0.

| Metric                             | Type    | Labels   | What it counts                                         |
| ---------------------------------- | ------- | -------- | ------------------------------------------------------ |
| `dns_local_root_answers_total`     | counter |          | Each reply that the walk took from the copy            |
| `dns_local_root_fallbacks_total`   | counter | `reason` | Each question of the root zone that went to the root servers while the local root is on and not idle. The reasons are below |
| `dns_local_root_withdrawals_total` | counter |          | Each copy that the walk withdrew, because a set that the root signs failed from it |
| `dns_local_root_in_use`            | gauge   |          | 1 while the walk reads the copy, else 0. It reads 0 once the refresh task ends, also where the walk still reads the copy until its expiry or the end of its signatures |
| `dns_local_root_serial`            | gauge   |          | The serial of the copy in force, and 0 where no copy is in force. RFC 8806 section 3 asks for a way to see that the serial moves |

The reasons of `dns_local_root_fallbacks_total`:

- `unloaded`: no copy is in force yet.
- `expired`: the expiry of the copy passed, or the signatures of its apex ended.
- `withdrawn`: a set that the root signs failed from the copy, and no new copy loaded since.
- `no-anchor`: the trust anchors hold no key.
- `clock`: the clock gate does not trust the clock yet.
- `useless`: the copy gave a reply that says nothing. This is a defect of the copy.

A question that the walk asks again after a reply, past the copy, counts no fallback. A zone that
is off, or idle because the resolver forwards or does not validate, counts none either.

While the copy is in force, a question that the copy answers alone moves neither
`dns_local_root_fallbacks_total` nor `dns_below_root_queries_total`.

The refresh task sets the two gauges at each change that it sees. It looks at each of its turns.
A withdraw of the walk, or the first failure of a copy that left force, starts a turn at once. Any
other change, such as the expiry of the copy, the end of the grace window of the clock gate or a
change of the trust anchors, shows at the next turn. A turn comes at least every 5 minutes. Both
gauges read 0 once the task ends, also where the walk still reads the copy until its expiry or the
end of its signatures.

Log lines of a local root, beside the lines of a secondary zone:

| Level | Message | Fields |
| ----- | ------- | ------ |
| info  | `the local root is in use` | `serial`, `source`. Once when the walk starts to read the copy, and once for each new serial |
| warn  | `the local root is not in use, and the walk asks the root servers` | `reason`, one of the reasons above except `useless`. Once at each change |
| info  | `the local root is idle` | `reason`: `forwarding` or `not-validating` |
| warn  | `a reply of the local root failed validation` | `name`, `type`, `fault`, `serial`. The walk withdraws the copy |
| info  | `a reply of a copy of the local root that left force failed validation` | `name`, `type`, `fault`, `serial`. The copy had already left force by a new copy or a revision, so the copy in force stays. The failure starts the flush of the cache and an attempt to delete the cache snapshot, as a withdraw does. The line can come before they end |
| warn  | `the serial of the local root is old` | `serial`, `days`. The date that the serial of the copy in force names is more than 2 days back. Once for each new pair of the serial and its age, so once a day while the copy stays old, and again after a restart. The line changes nothing of the use of the copy |
| warn  | `a copy of the root did not pass its checks` | `source`, `serial`, `step`, `reason`. The step is `shape`, `root_nsec3`, `apex`, `zonemd` or `witness`. A copy at a serial behind the one that the server holds, or at the same serial with other records, logs the step `witness` |

A start logs no warning before the first copy loads. A local root that becomes usable with no copy,
after it was off or idle, warns `unloaded` once.

To watch the refresh, as RFC 8806 section 3 asks, alert on two things. The first is
`dns_local_root_in_use` at 0 on a server whose local root is on and not idle, or
`local_root.not_in_use` in the health report, which says why. The second is a serial that does not
move: the root changes its serial every day, even where nothing else changes, so a copy that keeps
its serial does not refresh. The health report says so in `local_root.serial_old`, where the date
that the serial names is more than 2 days back, by a clock that the server trusts, and the log line
above says it too. A rule of Prometheus for the second, which holds only where a sample of two days
before is there, so a server that started a short time ago does not fire it:

```yaml
- alert: LocalRootStale
  expr: dns_local_root_serial > 0 and dns_local_root_serial == dns_local_root_serial offset 2d
```

### The query log and the configuration

| Metric                         | Type    | Labels | What it counts                                                  |
| ------------------------------ | ------- | ------ | --------------------------------------------------------------- |
| `dns_querylog_rows_total`      | counter |        | Rows written to the query log                                   |
| `dns_querylog_dropped_total`   | counter | `reason` | Rows lost: `queue_full` for a full queue, `write_failed` for a row that a failed write lost or that came after the writes stopped, and `log_off` for a query log that is not running. That is a log whose start refused, with the line `telemetry is off at this start`, a log whose start did not run, with the line `the query log could not start, so nothing is recorded`, an intake that ended in a panic, whose message goes to standard error only, or a row that came after the log stopped. A writer that ended in a panic loses the later rows as `queue_full`, and those of its queue at the stop as `write_failed`. `store_full` counts a row that the log had no room for, on the disk or in memory, and `telemetry.full` of the health says why |
| `dns_querylog_bytes`           | gauge   |        | The disk space that the query log takes: the charge of its files under `log/` and `set-aside/`: its segments, the files set aside, and the files that a prune deleted while a read still holds them |
| `dns_querylog_segments`        | gauge   |        | The segment files of the query log |
| `dns_querylog_frames_total`    | counter | `kind` | Frames that the writer appended to the segments of the query log and a sync covered, by their kind: `head`, `rows`, `counts`, `gap`, `run`, and `hourly_lists` for the top lists of an hour that closed. The head of a new segment counts at the next sync of the writer, so a scrape between the two can show the new segment in `dns_querylog_segments` before its head counts here. Not counted: the frames that a start writes, its head, its start frame and the gaps after a crash, and the gaps that the writer writes after a panic |
| `dns_querylog_sync_seconds`    | histogram |      | The time of each sync of the frames that the writer appended to the open segment of the query log, a repair after a failed sync included. The sync of the head of a new segment and the syncs of a seal are not timed. A slow disk shows here first |
| `dns_querylog_damaged_frames_total` | counter |        | Frames of the query log that an index names and that do not read: each once in a run, and again at each sighting once the run keeps 16,384 pieces of evidence |
| `dns_log_dropped_total`        | counter | `reason` | Log lines lost while the server ran: `stdout_full` for a full queue of standard output, `queue_full` for a full pipe, which the thread `log` did not empty in time, `too_large` for a line larger than the pipe, `write_failed` for a line that standard output refused, `writer_gone` for the lines of a thread of the log, `log`, `log-out` or `log-file`, that ended in a panic, `ring_busy` for a line that the ring of recent lines had no room for while a read held it, `file_full` for a line that the log file did not take because of its cap or the floor of free room, `file_write_failed` for a line whose write to the log file failed or whose file of the day was refused, and `file_queue_full` for a line that the queue of the log file had no room for. A line lost in the pipe counts once. A line that the thread `log` took, and that both standard output and the ring then lost, counts once for each. Each reason is on the page from the start, at 0. It counts while standard output is blocked, and while a level hides the warning of a loss. Lines that still wait at the exit are not counted |
| `dns_config_running_revision`  | gauge   |        | The revision of the configuration that the server answers under |
| `dns_auth_log_cut_pending`     | gauge   |        | 1 while the write-ahead log of `state.sqlite` holds frames that the last cut of the server could not take, and 0 after a cut. A reader of the file, such as a `tadoru accounts` command, or a failure such as a full disk, holds the cut. The server retries every minute, and the log line gives the reason |
| `dns_auth_reads_late_total`    | counter | `stage` | Reads of the accounts that did not end within the 3 seconds that a request gives them, so the request answered 503 `accounts-busy`. `stage` says where the read was: `place` while it waited for one of the 16 places of the reads, `thread` while it waited for a thread, `read` while the store did not answer |

### The doors of the API

These count the addresses of `api_listen` and of `console_listen`. `door` is `api` or `console`.
The socket `api.sock` counts in none of them.

A connection over HTTP/3 of `console_http3` counts in `dns_api_connections_open` and
`dns_api_tls_handshake_failures_total` under `console`, with the reasons `timeout` and `protocol`.
The four metrics of QUIC count the UDP [doors](glossary.md#door) alone.

| Metric                                 | Type    | Labels           | What it counts                                              |
| -------------------------------------- | ------- | ---------------- | ----------------------------------------------------------- |
| `dns_api_connections_open`             | gauge   | `door`           | Connections open now, the ones still in their TLS handshake included |
| `dns_api_tls_handshake_failures_total` | counter | `door`, `reason` | TLS handshakes that did not finish: `timeout`, `protocol`, `eof`, `no_certificate`, or `challenge` for a client that asked for an ACME check, which a door does not answer |
| `dns_api_attempts_refused_total`       | counter | `door`, `class`  | Answers of 429 after too many failed attempts: `login` for passwords and setup tokens, `credential` for API tokens and session cookies |
| `dns_api_bodies_waiting_total`         | counter | `door`           | Answers of 503 `busy`, because the request bodies in flight filled their budget |
| `dns_api_accounts_guessed_total`       | counter | none             | Each time the failed logins at one account, over every address, reached 100 in a sliding hour. One account counts once an hour at most, so this counts crossings, not accounts |
| `dns_api_forged_peers_total`           | counter | `door`           | Connections closed at once because their source was an IPv4 address in IPv6 form, which no real client has here |
| `dns_api_quic_handshakes`              | gauge   |                  | QUIC handshakes in progress on the UDP doors of `console_http3` |
| `dns_api_quic_connections_held`        | gauge   |                  | QUIC connections that hold a place of the 256 of the UDP doors: open, in their handshake, or closed and not yet gone, which takes three probe timeouts after the close. It can read more than `dns_api_connections_open` |
| `dns_api_quic_retries_total`           | counter |                  | Attempts on the UDP doors that had to prove their address first with a Retry, because the client was at its cap, or because 64 attempts weighed on the doors: handshakes in progress, and attempts from addresses not yet proven that hold no place of a client |
| `dns_api_quic_refused_total`           | counter | `reason`         | Attempts and requests that the UDP doors refused: `budget` for the 256 connections of all the doors, closed ones not yet gone included, `client` for the cap of one client, `requests` for the 1024 requests of all the doors, and `untracked` for every attempt once the server could not see when a connection is gone, which a log line at `ERROR` reports |

A failed login writes an `INFO` line with the door, the client address and the name, cut to 64
characters. The first refusal of a name or an address in its minute writes a `WARN` line. No line
carries a password, a token or a cookie.

### The process

This metric has the name that Prometheus clients give it, with no `dns_` at the start, so a
dashboard made for another process reads it as it is. The server samples it every 10 seconds, on
Linux only. On another system the series does not show.

| Metric                          | Type  | Labels | What it counts                                              |
| ------------------------------- | ----- | ------ | ----------------------------------------------------------- |
| `process_resident_memory_bytes` | gauge |        | The resident memory of the process: what the machine pays for it now |

The resident size includes the memory that the allocator keeps after a free. The accounted sizes,
such as `dns_cache_accounted_bytes` and `dns_blocklist_bytes`, leave it out. A resident size far
above their sum, that grows over days, is most often memory that the allocator keeps, not live data.
