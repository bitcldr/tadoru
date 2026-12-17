# How Tadoru is built

This page says how the parts of Tadoru fit together. It covers the server, the web console, the storage, the management
API, the command line, and the threads that the server runs. Read it to know where a piece of work happens. It also
says why a slow disk or a busy console does not slow down a DNS answer.

The other pages hold the details. This page names each part once and links to the page that describes it.

## The parts

Tadoru is one program, `tadoru`. It runs the server, and it is also the command line. A build with the feature
`console` also carries the web console inside the binary.

```text
  DNS clients              Browser               Script                tadoru <command>
  UDP, TCP, DoT,           (web console)         (API token)           (the same binary)
  DoH, DoQ                       |                    |                        |
      |                   console_listen         api_listen             RUNTIME/api.sock
      |                       (TLS)                (TLS)                  (Unix socket)
      v                          \                    |                       /
+--------------+                  +----------- management API ---------------+
|  transports  |                                (crates/api)
+--------------+                       reads |                  | changes
      |                                      v                  v
      v                            +-----------------+   +-----------------+   +-----------+
+--------------+     reads         |    snapshot     |<--|  one write path |<--|  watcher  |
|   pipeline   |------------------>| (the revision   |   | (crates/config) |   | of config |
+--------------+                   |  that runs)     |   +-----------------+   |   root    |
   |      |                        +-----------------+            |            +-----------+
   |      +--> answer to the client                               v
   |                                                    config root, state root
   v
query log: queue -> intake -> writer -> telemetry/
```

The server has four layers:

1. The transports read the bytes of a query from a socket, and write the bytes of the answer back. They decide nothing
   about DNS.
2. The pipeline decides what a query means and what the answer is. Every transport calls the same pipeline.
3. The configuration manager is the one writer of the config root. It publishes the snapshot that the pipeline reads.
4. The stores keep what the server writes: the state file, the files of the zones, and the query log.

The management API and the command line sit beside these layers. They read the published snapshot, and they send each
change through the one write path. [The crates](crates.md) says which crate holds each part.

## A query, from the socket to the answer

```text
 socket
   |
   v
 transport -------- UDP, TCP, DoT, DoH, DoQ (crates/server), HTTP/3 (crates/http3-quic)
   |  bytes
   v
 +------------------------------ pipeline (crates/pipeline) ------------------------------+
 |                                                                                         |
 |  decode --> policy --> route --> answer -------------------------------> finalize       |
 |               |          |         |                                       |          |
 |          blocklists      |       cache --miss--> forwarder or walk         |          |
 |          of the group    |                       from the root, DNSSEC     |          |
 |                          +--> local zone                                   |          |
 +----------------------------------------------------------------------------|----------+
   |  bytes of the answer                                                      |  row
   v                                                                           v
 transport --> client                                          queue of the query log
```

A query takes this path:

1. A transport takes the query. `crates/server` has one transport for each protocol: UDP, TCP, DNS over TLS, DNS over
   HTTPS and DNS over QUIC. HTTP/3 comes from `crates/http3-quic`.
2. The transport gives the bytes to the pipeline, `crates/pipeline`. The pipeline runs its stages in order, as plain
   code: decode, policy, route, answer and finalize.
3. The policy stage reads the blocking rules of the [group](glossary.md#group) of the [client](glossary.md#client). A
   blocked name gets its blocked answer here.
4. The route stage chooses where the name goes: a local zone, a forwarder, a stub route, or the
   [walk](glossary.md#walk) from the root.
5. The answer stage reads the cache first. On a miss, it asks a forwarder or walks from the root, and it validates
   DNSSEC.
6. The finalize stage writes the answer for the client. It also makes the row of the query log and puts the row in a
   queue.
7. The transport sends the answer.

A query never waits for the query log. The row goes into a bounded queue, and a full queue drops the row and counts it.
[The query log](query-log.md#how-fast-the-log-keeps-up) says how the log keeps up.

The pipeline reads one snapshot of the configuration for the whole query. A change of the configuration publishes a
new snapshot, and the next query reads it. A query that runs keeps the snapshot that it started with.

## The configuration

You change the configuration in three ways. You edit a file in the [config root](glossary.md#config-root), you call
the API, or you run a `tadoru config` command. All three go through the same write path in `crates/config`. Only that
write path writes the config root.

```text
 hand edit in the config root ---> watcher --+
                                              |
 API call that changes something ------------+--> one write path, under one lock
                                              |      1. validate the whole new configuration
 tadoru config apply / edit / rollback -------+      2. save it as revision N in generations/N
                                                     3. record the command in the ledger
                                                     4. publish the new snapshot
                                                            |
                         +----------------------------------+------------------+
                         v                                  v                  v
                     pipeline                         listeners             tasks
               (the next query reads it)       (bind or close addresses)  (zones, cache)
```

The write path does these steps for each change:

1. It validates the whole new configuration, in the form that the server runs.
2. It saves the configuration as the next [revision](glossary.md#revision), a numbered copy under
   `generations/` in the [state root](glossary.md#state-root).
3. It records the command in the [ledger](glossary.md#ledger), the history of changes in `state.sqlite`.
4. It publishes the new snapshot. The pipeline, the listeners and the tasks then run the new revision.

A refused change writes no file that the server runs, and the ledger records the refusal. Most of the configuration
takes effect with no restart. [Configuration](configuration.md) names each setting that waits for a restart.

The [watcher](glossary.md#watcher) is a thread that watches the config root. You save a valid file by hand, and the
watcher sends the file through the write path as a new revision. A change from the API or the command
line goes the other way: the write path writes the new files back into the config root. So the files in the config
root always show the revision that runs.

One lock orders the writers. The API, the watcher, a dynamic update of a zone and a checkpoint of a zone take it in
turn. So two changes never write at the same time.

## The storage

The server writes to three directories:

| Directory                                    | What it holds                                                                                |
| -------------------------------------------- | -------------------------------------------------------------------------------------------- |
| The [config root](glossary.md#config-root)   | The text that you edit: `node.toml`, `server.toml`, `blocking.toml`, `clients.toml`, the zones and your lists |
| The [state root](glossary.md#state-root)     | What the server manages: the revisions, `state.sqlite`, the journals of the zones, the query log, the secrets and the log files |
| The [runtime root](glossary.md#runtime-root) | The sockets, such as `api.sock`, and the query log in memory                                  |

```text
 config root/                         state root/                              runtime root/
 |-- node.toml                        |-- owner.lock      (lock of one owner)    |-- api.sock
 |-- server.toml                      |-- state.sqlite    (one SQLite file)      |-- telemetry-<id>/
 |-- blocking.toml                    |     parts: auth, control (ledger),      (query log in memory,
 |-- clients.toml                     |            record_times, serials,         telemetry_storage
 `-- zones and lists                  |            query_log                      = "memory")
                                      |-- generations/N/  (each revision)
                                      |-- telemetry/      (query log on disk)
                                      |     |-- log/      segments of rows
                                      |     `-- rollups/  month files of hourly counts
                                      |-- zone files      (journals, learned stubs, zone clock)
                                      |-- secrets         (keys, passwords, setup token)
                                      `-- logs/           (log files, with log_file_days above 0)
```

[Install and run](install.md) says where each directory is on each platform. The state root holds these stores:

- `state.sqlite` is one SQLite file with five parts: the accounts, the ledger, the times of the records, the
  [serial witness](glossary.md#serial-witness) and the small state of the query log. It uses write-ahead logging, so a
  reader does not block the writer.
- `telemetry/` is the query log. It is a tree of files and not a database. The rows are in segments under `log/`, and
  the hourly counts are in month files under `rollups/`. The writer appends whole frames, compresses them with zstd,
  and syncs them to the disk at each flush.
- The files of each zone hold the journal of its updates, the servers that a stub zone learned, and the
  [zone clock](glossary.md#zone-clock).
- The secrets, such as the private keys and the passwords for a proxy, are files of their own. A secret never goes in
  a configuration file.

The query log is apart from `state.sqlite`, so a busy or damaged log cannot stop the accounts or the configuration. A
failed query log does not stop DNS. At a start, the server answers DNS while the log opens.

One process at a time owns the state root. It holds a lock of the file `owner.lock` while it runs. At the end of the process,
also after a crash, the operating system frees the lock.

[The databases](databases.md) lists every file and every table. [Backup and restore](backup.md) says what an archive
holds.

## The management API

The management API is HTTP, served by `crates/api` with axum and hyper. It has three kinds of
[door](glossary.md#door), and each door serves the same routes:

| Door             | Where                  | Who uses it                                  | What proves the caller                                    |
| ---------------- | ---------------------- | -------------------------------------------- | --------------------------------------------------------- |
| The socket       | `RUNTIME/api.sock`     | The command line, and a local administrator  | The user ID of the process, from the kernel, or a credential |
| `api_listen`     | A network address, TLS | A script on another host                     | An API token                                              |
| `console_listen` | A network address, TLS | The web console in a browser, and a script   | A session cookie with its forgery token, or an API token  |

```text
 caller --> door --> who is it? --> role allows it? --> handler
                     (uid, token,    (viewer, operator,     |
                      or session)     admin)                 +-- a read:   answers from the published snapshot
                                                             |
                                                             +-- a change: becomes a command
                                                                           --> the one write path
                                                                           --> the answer, or a problem
                                                                               document
```

The socket is the default. It is a file at mode 0660, so only the user and the group of the server reach it, and no
network does. The two network doors are off until you name an address in `node.toml`.
[Console and remote API](console.md) says how to turn them on.

Each route works the same way:

- A read answers from the published snapshot, which is what the server runs now.
- A change becomes a command, and goes through the one write path of the configuration. No handler writes a file of
  the config root. The handlers of the accounts write their own rows in `state.sqlite`.
- A refusal is a problem document, `application/problem+json`, with a type and the setting that it names.

The routes describe themselves. The server builds an OpenAPI document from the code of its handlers, and serves it
at `/api/openapi.json`. [API Reference](api.md) is made from that document, and a test fails where the page and the
document differ. [Accounts](accounts.md) says how the roles, the tokens and the sessions work.

## The web console

The web console is a single-page app: one HTML page and the code that draws each screen in the browser. Its source is
in `console/` of the repository. It uses React, TanStack Router and TanStack Query, and Vite builds it.

The console has no server process and no database of its own. The server owns every rule, every write and every store.
The console only calls the management API.

```text
 build time                                         run time

 console/ (React, Vite)                             browser
     |  pnpm build                                     |  1. GET https://host:5343/
     v                                                 v
 console/out/  --- cargo xtask build-all --->  tadoru binary, feature console
                   (embeds the files)               |  serves the pages on console_listen
                                                    |
 server  --- /api/openapi.json --->  pnpm api:types |  2. POST /api/session   
                                     (the types of  |     <-- session cookie + forgery token
                                      the console)  |  3. GET /api/...     (cookie)
                                                    |  4. PUT /api/...     (cookie + x-csrf-token)
                                                    v
                                              the same routes as every door
```

These steps connect the two:

1. `cargo xtask build-all` builds the console into `console/out/`, and then builds a server with the feature
   `console`. That server carries the files of `console/out/` inside the binary.
2. The server serves the console on each address of `console_listen`, over TLS. Under `/api` that address answers as
   the API does. Every other path is a page or a file of the console.
3. The browser loads the console from that address. The console then calls `/api` on the same address, so the
   browser sends no request to another origin.
4. You log in with an account of the server. The login gives a session cookie and a forgery token. Each change that
   the console sends carries the forgery token in the header `x-csrf-token`.

The console takes its API types from the OpenAPI document of the server. `pnpm api:types` generates them, and nobody
writes them by hand. So a change of a route that the console uses shows as a type error in the console.

Each page goes out with a `Content-Security-Policy` header that lists the hash of each script of the build. A browser
then runs no script that the console did not ship.
[Building and Testing the Console from Its Source](../console/building.md) says how the console builds.

## The command line

`tadoru` with no command runs the server. `tadoru <command>` does one job and exits. A command reaches the state in one
of three ways:

```text
                      tadoru <command>
                             |
          +------------------+---------------------+
          |                  |                     |
   a server runs        no server runs       reads alone, or
          |                  |               writes the database
          v                  v                     |
   RUNTIME/api.sock     take owner.lock            v
   (uid from the        of the state root    config show, regex-test,
    kernel, no token)        |               zone tlsa, dig, accounts
          |                  v
          v             the command does
   the server does      the work itself
   the work through     (restore and rewrite
   its write path        always need this way)
```

1. Through the socket. Where a server runs, most commands that change something send the change to the server over
   `api.sock`. Some examples are `config apply`, `blocklist import`, `zone change` and `secret set`. The server does
   the work through its one write path. The kernel gives the server the user ID of the command, so the command needs no
   token.
2. Under the lock of the state root. Where no server runs, a `config` command or `blocklist import` takes the lock of
   the state root and does the work itself. Some commands always need the server stopped, such as `restore` and
   `rewrite`, because they replace the files that the server reads.
3. On its own. Some commands read alone and need no server, such as `config show`, `regex-test`, `zone tlsa` and
   `dig`. The `accounts` commands write `state.sqlite` directly, and the database orders them with the server.

A command never works around the server. A server can hold the state root while its socket does not answer. The
command then refuses. [The command line](cli.md#which-commands-need-the-server-stopped) lists each command and the way
that it takes.

## The threads

The server runs most of its work as async tasks on one tokio runtime with many threads. Work that blocks, such as a
sync to the disk or a read of a large file, runs on threads of its own. A slow disk then holds only that thread, and
the runtime keeps answering DNS.

```text
 tokio runtime (many threads)                     threads of their own
 +------------------------------------+
 | transports, pipeline, API,         |   row     +------------------+  chunks  +--------------------+
 | outbound requests,                 |---------->| query-log-intake |--------->| query-log-read-0..3|
 | tasks of crates/tasks              |  queue    +------------------+          | (one read each)    |
 +------------------------------------+  4,096         |                        +--------------------+
        |                                items,        | frames
        | log lines                      16 MiB        v
        v                                       +------------------+   sync every 60 s,
 +-------------+    +---------+                 | query-log-writer |-> or at 4,096 rows
 |     log     |--->| log-out |--> stdout       +------------------+   or 4 MiB --> telemetry/
 +-------------+    +---------+
        |
        +--> log-file --> STATE/logs/          config-watcher, signals, errors, log-zone, copy-start
```

| Thread or task             | What it does                                                                                 | Why it is separate                                                    |
| -------------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| The tokio runtime          | The transports, the pipeline, the API, the outbound requests, and the tasks of `crates/tasks` | Many short jobs that wait on the network share a few threads          |
| `query-log-intake`         | Takes the rows from the queue of the query log, and shows them to the reads in chunks       | A query hands its row to a queue and goes on, with no wait            |
| `query-log-writer`         | Appends the frames of rows to the segments. It syncs every 60 seconds, or sooner at 4,096 rows or 4 MiB | A sync can take seconds on a slow disk. It holds only this thread |
| `query-log-read-0` to `-3` | Four threads. Each runs one read of the query log at a time                                  | A read that finds no free thread answers 429 `busy` at once. It never waits behind a stalled disk |
| `query-log-start`          | Opens the query log at a start                                                               | The server answers DNS while the log opens                            |
| `config-watcher`           | Watches the config root, and sends each valid edit through the write path                   | It waits on the file system, and not on the network                   |
| `copy-start`               | At a start, reads, builds and validates the copies of the zones, one thread for each processor | A large zone does not hold the start of the others                  |
| `log` and `log-out`        | Take the lines of the server log from a queue, and write them to standard output            | A reader of the log that stops reading does not hold a query          |
| `log-file`                 | Writes the log files under `STATE/logs/`, with `log_file_days` above 0                      | A slow disk does not hold the log of the other threads                |
| `errors`                   | Writes a panic message and the last error of a failed start to standard error, with a bound on the wait | A stalled standard error does not hold the thread that panics |
| `log-zone`                 | Finds the offset of the local time zone every 10 seconds, with `log_local_time` on          | A line of the log does no lookup of the time zone                    |
| `signals`                  | Waits for `SIGTERM` and `SIGINT`, and starts the stop                                       | A second signal ends the process even where the runtime is busy       |

The tasks of `crates/tasks` run on the tokio runtime for as long as the server runs. They keep the zones, the resolver
and the cache current. They send NOTIFY, refresh the stub and secondary zones, and run the zone clock and the expiry of
records. They also keep the trust anchors, write the snapshots of the cache, and apply the updates of RFC 2136. The
binary starts each task and stops it at the stop.

At a stop, the server writes the snapshot of the cache once more and flushes the query log. It then waits for each
writer of the configuration to finish. [Install and run](install.md#logging-and-stopping) gives the order.

## The limits that protect the answers

Each part that can grow has a fixed bound. So a burst does not grow the memory of the server or slow down an answer:

- The queue of the query log holds 4,096 items and 16 MiB at most. Past that, a row drops and is counted.
- The rows that wait for a sync hold 8 MiB at most.
- Four reads of the query log run at once at most. One more read answers 429 `busy`.
- The cache has a bound on its size, in `crates/cache`.

[The query log](query-log.md) gives the bounds of the log and the memory that they add up to.
[Logs and metrics](observability.md) names the metric that counts each drop.
