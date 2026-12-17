# How Tadoru is built

This page says how the parts of Tadoru fit together. It covers the server, the web console, the storage, the management
API, the command line, and the threads that the server runs. Read it to know where a piece of work happens, and which
work runs apart from the answers to DNS queries.

The other pages hold the details. This page names each part once and links to the page that describes it.

## The parts

Tadoru is one program, `tadoru`. It runs the server, and it is also the command line. A build with the feature
`console` also carries the web console inside the binary.

```mermaid
flowchart TB
    dns["DNS clients<br/>UDP, TCP, DoT, DoH, DoQ"]
    browser["Browser<br/>web console"]
    script["Script<br/>API token"]
    cli["tadoru &lt;command&gt;<br/>the same binary"]

    subgraph server["tadoru server"]
        transports["Transports<br/>crates/server"]
        pipeline["Pipeline<br/>crates/pipeline"]
        api["Management API<br/>crates/api"]
        snapshot[("Snapshot<br/>the revision that runs")]
        write["Configuration manager<br/>crates/config"]
        watcher["Watcher of the config root"]
        stores[("Other stores<br/>accounts, query log,<br/>cache, secrets")]
        qlog["Query log<br/>queue, intake, writer"]
    end

    roots[("Config root<br/>state root")]

    dns --> transports --> pipeline
    pipeline -- reads --> snapshot
    pipeline -- row --> qlog
    browser -- "console_listen, TLS" --> api
    script -- "api_listen, TLS" --> api
    cli -- "RUNTIME/api.sock" --> api
    api -- "configuration reads" --> snapshot
    api -- "configuration changes" --> write
    api -- "other routes" --> stores
    watcher --> write
    write -- publishes --> snapshot
    write --> roots
    qlog --> roots
```

The server has four layers:

1. The transports read the bytes of a query from a socket, and write the bytes of the answer back. They decide nothing
   about DNS.
2. The pipeline decides what a query means and what the answer is. Every transport calls the same pipeline.
3. The configuration manager writes each new revision of the configuration. It publishes the snapshot that the pipeline
   reads.
4. The stores keep what the server writes: the state file, the files of the zones, the query log and the secrets.

The management API and the command line sit beside these layers. A route of the configuration reads the published
snapshot, or sends a change to the configuration manager. The other routes use their own stores.
[The crates](crates.md) says which crate holds each part.

## A query, from the socket to the answer

```mermaid
flowchart TB
    socket(["Socket"]) --> transport["Transport<br/>UDP, TCP, DoT, DoH, DoQ, HTTP/3"]
    transport -- bytes --> admit

    subgraph pipeline["Pipeline, crates/pipeline"]
        admit{"Admission, rate limit<br/>and TSIG"} -- refused --> refuse["Refused, or dropped"]
        admit -- admitted --> decode["Decode"]
        decode --> policy["Policy<br/>recursion access and<br/>blocking of the group"]
        policy -- blocked --> finalize
        policy --> route["Route<br/>local zone, forwarder,<br/>stub route or walk"]
        route --> answer["Answer<br/>cache, or upstream"]
        answer -- "alias to another route" --> route
        answer --> check["Blocking of the names<br/>in the answer"]
        check --> finalize["Finalize"]
    end

    finalize -- "bytes of the answer" --> back["Transport"] --> client(["Client"])
    finalize -- row --> queue[["Queue of the query log"]]
```

A query takes this path:

1. A transport takes the query. `crates/server` has one transport for each protocol: UDP, TCP, DNS over TLS, DNS over
   HTTPS and DNS over QUIC. HTTP/3 comes from `crates/http3-quic`.
2. The transport gives the bytes to the pipeline, `crates/pipeline`. The pipeline first applies admission, the rate
   limit of each client and TSIG. A query that fails one of them is refused or dropped, and a dropped query makes no
   row in the query log.
3. The pipeline decodes the query. The policy stage then applies the recursion access and the blocking rules of the
   [group](glossary.md#group) of the [client](glossary.md#client). A blocked name gets its blocked answer here.
4. The route stage chooses where the name goes: a local zone, a forwarder, a stub route, or the
   [walk](glossary.md#walk) from the root.
5. The answer stage reads the cache first. On a miss, it asks a forwarder or walks from the root, and it validates
   DNSSEC. An alias in the answer can send the next name to another route.
6. Where blocking applies, the pipeline also tests the names inside the answer, such as the targets of a CNAME chain.
7. The finalize stage writes the answer for the client. It also makes the row of the query log and puts the row in a
   queue.
8. The transport sends the answer.

### How the answer stage reads the cache

The cache is in the memory of the server, in `crates/cache`. A read runs on the thread of the query and does no input or
output. It can wait for the lock of its shard while a write to that shard runs. The answer cache has a shard for each
unit of parallelism that the process gets, rounded up to a power of two. `cache_bytes` is the memory that the cache
accounts for, 64 MiB by default, with a floor for each shard.

The diagram shows a recursive question that reaches the cache. Some questions take another path first, and the list
after the diagram names them.

```mermaid
flowchart TB
    q["A recursive question<br/>reaches the cache"] --> key["Make the cache key<br/>name, class, generation,<br/>route, trust epoch"]
    key --> tailored{"A tailored answer for the<br/>network of the client?"}
    tailored -- yes --> hit
    tailored -- no --> plain{"A fresh answer in<br/>the plain cache?"}
    plain -- yes --> hit["Answer from the cache,<br/>with the TTL that is left"]
    hit --> done(["Answer goes out"])
    hit -. "TTL near its end:<br/>refresh in the background" .-> bg["Prefetch"]
    plain -- no --> denial{"Can cached DNSSEC proofs<br/>make the answer?"}
    denial -- yes --> neg["Denial or wildcard answer,<br/>made from the proofs"] --> done
    denial -- no --> oldq{"An old answer within<br/>stale_ttl of its end?"}
    oldq -- yes --> race["Refresh it, and wait<br/>up to stale_max_wait_ms"]
    race -- "fresh answer in time" --> store
    race -- "failure, or too late" --> old["The old answer goes out<br/>with stale_answer_ttl"] --> done
    oldq -- no --> flight["Ask upstream, or join a resolution<br/>of the same request that runs"]
    flight -- answer --> store["Store what can be stored"] --> done
    flight -- failure --> fail["SERVFAIL. Some failures<br/>are held for failure_ttl"] --> done
```

The cache key is the name, the class, the generation of the configuration, the route and the trust epoch of the route.
The record type is not in the key: every type of one name is in one entry, so an answer for one type and a denial of
the whole name cannot disagree. The name compares with no regard to case, so `EXAMPLE.com` and `example.COM` are one
key.

Three parts of the key keep an answer where it belongs:

- The generation is a number. A change of the configuration that alters what a cached answer means makes it go up.
  An entry of an older generation is then a miss, and the server does not walk the cache to delete it.
- The route names the part of the cache that holds the entry. A stub zone and each `[[forward]]` have a part of their
  own. So the answer of a router behind a forward for a name never answers a query on the ordinary route.
- The trust epoch belongs to the store of DNSSEC chains of a route. A new store gives a new epoch. The entries of that
  route are then a miss, and the entries of the other routes stay.

A question that reaches the cache reads it in this order:

1. A tailored answer for the network of the client comes first, where the cache holds one for the name. The server
   stores such an answer for the client subnet of RFC 7871.
2. Then the plain cache. A fresh answer goes out with the TTL that is left.
3. Then the cached DNSSEC proofs, on a route that validates, with a clock that the server trusts. Records that prove
   a span of names does not exist can make a denial or a wildcard answer with no question upstream. A walk can also
   use a cached denial of a name above.
4. On a miss, the server asks upstream. A question of the same request that misses at the same moment joins that
   resolution, and does not start its own. The request is the question with its flags and its client subnet option.
   One resolution can still send more than one question upstream. A query that joins reads the cache again, and asks
   again where the shared answer does not fit it.

Some questions take another path before this order:

- A validating forward or stub can answer with a failure that it holds from an earlier chase, before the cache.
- On a route that does not validate, a query with the DO or CD flag goes past the cache.
- A question with RD clear can read the cache on the ordinary route, but a miss sends no question upstream.

Prefetch keeps a popular answer fresh. It needs `prefetch_trigger_percent` above 0, and an answer whose stored TTL is at
least `prefetch_minimum_ttl`. A hit on such an answer can then start a refresh, where the TTL that is left is under
that share of the whole TTL. The hit goes out at once and does not wait for the refresh. A limit of rate or of room can refuse the refresh. Later
clients get the new answer once the refresh stores it.

An answer past its TTL stays in the plain cache for `stale_ttl`, three days by default (RFC 8767). Where a question
finds such an old answer, the server refreshes it and waits up to `stale_max_wait_ms`. The old answer goes out with the
TTL `stale_answer_ttl` where the refresh fails or comes too late. After a refresh fails, the old answer goes out at once
for `stale_reset_ttl`, with no new try. The tailored answers have no stale window. A question with no old answer waits
for the normal deadline of its resolution. Some failures are held for `failure_ttl`, so the server does not ask again
for each query.

The server stores what it can from an answer upstream. It holds each TTL between `minimum_ttl` and `maximum_ttl`. Then
DNSSEC validation can make the stored lifetime shorter. A record set with a TTL of 0 is not stored, and neither is an
answer to a query that went past the cache.

With `cache_snapshot_minutes` above 0, the server writes the cache to `STATE/cache/snapshot.bin` at that interval, and
tries once more at a clean stop. With `store_names` off, it writes no snapshot. A start reads the snapshot back once the
clock is trusted, where the file reads and matches the configuration and the trust anchors. [Install and run](install.md)
says more. [Configuration](configuration.md) gives the range of each setting, and `tadoru cache show` prints what the
cache holds for one name.

A query never waits for the query log. The row goes into a bounded queue, and a full queue drops the row and counts it.
[The query log](query-log.md#how-fast-the-log-keeps-up) says how the log keeps up.

The pipeline reads one snapshot of the configuration for the whole query. A change of the configuration publishes a
new snapshot, and the next query reads it. A query that runs keeps the snapshot that it started with.

## The configuration

You change the configuration in three ways. You edit a file in the [config root](glossary.md#config-root), you call
the API, or you run a `tadoru config` command. All three go through the same write path in `crates/config`.

```mermaid
flowchart TB
    edit["Hand edit in<br/>the config root"] --> watcher["Watcher"] --> path
    api["API call that changes<br/>the configuration"] --> path
    cli["tadoru config apply,<br/>edit, rollback"] --> path

    subgraph path["One write path, under one lock"]
        direction TB
        r["1. Record the attempt in the ledger,<br/>and give it revision N"] --> v["2. Validate the configuration, and<br/>make sure that each listener can bind"]
        v --> s["3. Stage generations/N,<br/>and mark the row staged"]
        s --> f["4. Point generations/current<br/>at revision N"]
        f --> a["5. Reload the pipeline<br/>and the listeners"]
        a --> p["6. Publish the snapshot"]
        p --> m["7. Mark the row activated"]
        m --> w["8. Write the files back<br/>into the config root"]
    end

    v -- refused --> no["The running revision stays"]
```

The write path does these steps for each change:

1. It records the attempt in the [ledger](glossary.md#ledger), the history of changes in `state.sqlite`, and gives
   the attempt the next [revision](glossary.md#revision) number.
2. It validates the whole new configuration, in the form that the server runs. It also makes sure that each new
   listener can bind, before anything moves.
3. It stages the configuration as `generations/N` in the [state root](glossary.md#state-root), and marks the row of
   the ledger staged.
4. It points `generations/current` at the new revision. From this step, the new revision is the one that the server
   runs.
5. It reloads the pipeline and the listeners.
6. It publishes the new snapshot, which the API and the tasks read.
7. It marks the row of the ledger activated. Between step 4 and this step, the revision serves while its row still
   says staged.
8. It writes the files of the revision back into the config root. A failure here does not fail the change.

A refused change leaves the running revision in place. Where the attempt reached the ledger, the row says that it
failed. A refusal before step 1 leaves no row, and a failure to write the refusal can leave the row staged. Most of the
configuration takes effect with no restart. [Configuration](configuration.md) names each setting that waits for a
restart.

The [watcher](glossary.md#watcher) is a thread that watches the config root. You save a valid file by hand, and the
watcher sends the file through the write path as a new revision. A change from the API or the command line goes the
other way: step 8 writes the new files back into the config root.

The config root is a copy of the running revision that you can edit, and it can differ from what runs. A hand edit
that is refused, or that waits, stays on the disk while the last good revision serves. A failed write back leaves the
copy behind a revision that runs, until the next reconcile. `tadoru config show` reads the revision that runs.

One lock orders the writers. The API, the watcher, a dynamic update of a zone and a checkpoint of a zone take it in
turn. So two changes never write at the same time.

## The storage

The server writes to three directories:

| Directory                                    | What it holds                                                                                |
| -------------------------------------------- | -------------------------------------------------------------------------------------------- |
| The [config root](glossary.md#config-root)   | The text that you edit: `node.toml`, `server.toml`, `blocking.toml`, `clients.toml`, the zones and your lists |
| The [state root](glossary.md#state-root)     | What the server manages: the revisions, `state.sqlite`, the journals of the zones, the query log, the secrets and the log files |
| The [runtime root](glossary.md#runtime-root) | The sockets, such as `api.sock`, and the query log in memory                                  |

```mermaid
flowchart TB
    subgraph config["Config root"]
        direction LR
        c1["node.toml"]
        c2["server.toml"]
        c3["blocking.toml"]
        c4["clients.toml"]
        c5["zones and lists"]
    end

    subgraph state["State root"]
        lock["owner.lock<br/>lock of one owner"]
        sqlite[("state.sqlite<br/>auth, control, record_times,<br/>serials, query_log")]
        gens["generations/N/<br/>each revision"]
        subgraph telemetry["telemetry/, the query log on disk"]
            seg["log/<br/>segments of rows"]
            roll["rollups/<br/>month files of hourly counts"]
        end
        zones["Zone files<br/>journals, learned stubs, zone clock"]
        secrets["Secrets<br/>keys, passwords, setup token"]
        logs["logs/<br/>with log_file_days above 0"]
        lock ~~~ sqlite ~~~ gens
        zones ~~~ secrets ~~~ logs
    end

    subgraph runtime["Runtime root"]
        direction LR
        sock["api.sock"]
        mem["telemetry-&lt;id&gt;/<br/>the query log in memory"]
    end

    config ~~~ state ~~~ runtime
```

[Install and run](install.md) says where each directory is on each platform. The state root holds these stores:

- `state.sqlite` is one SQLite file with five parts: the accounts, the ledger, the times of the records, the
  [serial witness](glossary.md#serial-witness) and the small state of the query log. It uses write-ahead logging, so a
  reader does not block the writer.
- `telemetry/` is the query log. It is a tree of files and not a database. The rows are in segments under `log/`, and
  the hourly counts are in month files under `rollups/`. The writer builds whole frames, compresses them with zstd,
  appends them, and syncs them to the disk at each flush. With `telemetry_storage = "memory"`, the same tree is
  `telemetry-<id>/` in the runtime root.
- The files of each zone hold the journal of its updates, the servers that a stub zone learned, and the
  [zone clock](glossary.md#zone-clock).
- The secrets, such as the private keys and the passwords for a proxy, are files of their own. A secret never goes in
  a configuration file.

The rows and the counts of the query log are outside SQLite, and a query does not wait for its row to reach the disk.
A failed query log does not stop DNS, and at a start the server answers DNS while the log opens. The log still writes
a little to the part `query_log` of `state.sqlite`: it reserves its ids and records its redactions there. Those writes
share the write lock of `state.sqlite` with the accounts and the configuration.

One process at a time owns the state root. It holds a lock of the file `owner.lock` while it runs. At the end of the
process, also after a crash, the operating system frees the lock.

[The databases](databases.md) lists every file and every table. [Backup and restore](backup.md) says what an archive
holds.

## The management API

The management API is HTTP, served by `crates/api` with axum and hyper. It has three kinds of
[door](glossary.md#door), and each door serves the same routes:

| Door             | Where                  | Who uses it                                 | What proves the caller                                                    |
| ---------------- | ---------------------- | ------------------------------------------- | ------------------------------------------------------------------------- |
| The socket       | `RUNTIME/api.sock`     | The command line, and a local administrator | The user ID of the process, where it is root or the user of the server, on the routes that take it. Else a token or a session |
| `api_listen`     | A network address, TLS | A script on another host, or a browser      | An API token, or a session cookie                                         |
| `console_listen` | A network address, TLS | The web console in a browser, and a script  | An API token, or a session cookie                                         |

A session cookie proves the caller by itself. A change made with a cookie must also carry the forgery token of the
session in the header `x-csrf-token`, or it answers 403. A change made with an API token needs no forgery token.

```mermaid
flowchart TB
    caller(["Caller"]) --> door["Door<br/>socket, api_listen, console_listen"]
    door --> open{"An open route?<br/>such as POST /api/session"}
    open -- yes --> login["The route checks what it takes,<br/>such as the password of an account"]
    open -- no --> who{"Who is it?<br/>uid, token or session"}
    who --> csrf{"A change with a cookie:<br/>is x-csrf-token right?"}
    csrf --> role{"Does the role allow it?<br/>viewer, operator, admin"}
    role -- "configuration read" --> snap[("Published snapshot")]
    role -- "configuration change" --> path["One write path"]
    role -- "accounts, query log,<br/>cache, secrets" --> own[("Their own store or task")]
```

The socket is the default. It is a file at mode 0660, so only the user and the group of the server reach it, and no
network does. The two network doors are off until you name an address in `node.toml`.
[Console and remote API](console.md) says how to turn them on.

The routes fall in two groups:

- A route of the configuration reads the published snapshot, which is what the server runs now, or sends a change to
  the one write path. No handler writes a file of the config root.
- The other routes use their own store or task. The accounts read and write their rows in `state.sqlite`. The reads of
  the query log use the store of the log. A flush of the cache and a change of a secret go to the task that owns them.

A refusal is usually a problem document, `application/problem+json`, with a type. A refusal of the configuration can
name the setting and the line. The outer timeout of a request answers a bare 503, as [API Reference](api.md) says.

The routes describe themselves. The server builds an OpenAPI document from the code of its handlers, and serves it
at `/api/openapi.json`. [API Reference](api.md) is made from that document, and a test fails where the page and the
document differ. [Accounts](accounts.md) says how the roles, the tokens and the sessions work.

## The web console

The web console is a single-page app: one HTML page and the code that draws each screen in the browser. Its source is
in `console/` of the repository. It uses React, TanStack Router and TanStack Query, and Vite builds it.

The console has no server process and no database of its own. The server owns every rule, every write and every store.
The console only calls the management API.

```mermaid
sequenceDiagram
    participant Src as console/ (React, Vite)
    participant Bin as tadoru binary
    participant Br as Browser
    Note over Src,Bin: Build time
    Bin-->>Src: pnpm api:fetch copies /api/openapi.json into a fixture
    Src->>Src: pnpm api:types makes the types from the fixture
    Src->>Src: pnpm build into console/out/
    Src->>Bin: cargo xtask build-all embeds console/out/
    Note over Bin,Br: Run time, on console_listen over TLS
    Br->>Bin: GET https://host:5343/
    Bin-->>Br: the pages of the console
    Br->>Bin: POST /api/session with the password
    Bin-->>Br: session cookie and forgery token
    Br->>Bin: GET /api/... with the cookie
    Br->>Bin: PUT /api/... with the cookie and x-csrf-token
```

These steps connect the two:

1. `cargo xtask build-all` builds the console into `console/out/`, and then builds a server with the feature
   `console`. That server carries the files of `console/out/` inside the binary. An absolute path in
   `TADORU_CONSOLE_DIR` names another directory to embed.
2. The server serves the console on each address of `console_listen`, over TLS. Under `/api` that address answers as
   the API does. Every other path is a page or a file of the console.
3. The browser loads the console from that address. The console then calls `/api` on the same address, so the
   browser sends no request to another origin.
4. You log in with an account of the server. The login gives a session cookie and a forgery token. Each change that
   the console sends carries the forgery token in the header `x-csrf-token`.

The console takes its API types from the OpenAPI document of the server, and nobody writes them by hand.
`pnpm api:fetch` copies the document of a running server into a fixture of the console. `pnpm api:types` makes the
types from that fixture. `cargo xtask build-all` does not fetch the document. So after a change of a route, run both
commands again before you check the console against the new routes.
[Building and Testing the Console from Its Source](../console/building.md) says how the console builds.

## The command line

`tadoru` with no command runs the server. `tadoru <command>` does one job and exits. Each command has its own way to
reach the state. For some commands, the way depends on whether a server runs:

```mermaid
flowchart TB
    cmd["tadoru &lt;command&gt;"] --> q{"Which way does<br/>this command take?"}
    q -- "a change of the configuration" --> either{"Does a server<br/>answer on the socket?"}
    either -- yes --> sock["RUNTIME/api.sock<br/>uid from the kernel"]
    either -- no --> lock["Take owner.lock,<br/>and do the work itself"]
    q -- "zone change, blocking,<br/>cache show, health" --> need["Needs the server:<br/>RUNTIME/api.sock"]
    q -- "restore, rewrite,<br/>zone journal cut" --> stopped["Needs the server stopped:<br/>take owner.lock"]
    q -- "accounts" --> auth["Write state.sqlite under<br/>auth.lock, not owner.lock"]
    q -- "config show, regex-test,<br/>zone tlsa, dig" --> alone["Read on its own"]
```

1. A change of the configuration, such as `config apply`, `config edit` or `config rollback`, goes to the server over
   `api.sock` where a server answers. Where none does, the command takes the lock of the state root and does the work
   itself. `blocklist import` works the same way.
2. Some commands need a running server, such as `zone change`, the `blocking` commands, `cache show` and `health`.
   The server does the work.
3. Some commands need the server stopped, such as `restore`, `rewrite` and `zone journal cut`. They take the lock of the
   state root, because they replace or write files that the server holds.
4. The `accounts` commands write `state.sqlite` directly. They take no lock of the state root, but they share
   `auth.lock` with a restore and a rewrite, and refuse while one runs.
5. Some commands read on their own, such as `config show`, `regex-test`, `zone tlsa` and `dig`. `config show` reads the
   revision that runs, with or without a server.

On the socket, the kernel gives the server the user ID of the command, so the command needs no token. A command never
works around the server: where a server holds the state root and its socket does not answer, the command refuses. A
backup of a live state root asks the socket whether a server runs, and then builds the archive itself.
[The command line](cli.md#which-commands-need-the-server-stopped) lists each command and the way that it takes.

## The threads

The server runs most of its work as async tasks on one tokio runtime with many threads. Work that blocks, such as a
sync to the disk or a read of a large file, runs on threads of its own. A slow disk then holds only that thread, and
the runtime keeps answering DNS.

```mermaid
flowchart LR
    subgraph rt["tokio runtime, many threads"]
        work["Transports, pipeline, API,<br/>outbound requests,<br/>tasks of crates/tasks"]
    end

    work -- row --> queue[["Queue<br/>4,096 items, 16 MiB"]]
    queue --> intake["query-log-intake"]
    intake -- chunks --> reads["query-log-read-0 to -3<br/>one read each"]
    intake -- chunks --> writer["query-log-writer<br/>builds the frames"]
    writer -- "sync every 60 s, or at<br/>4,096 rows or 4 MiB" --> disk[("telemetry/, or<br/>telemetry-&lt;id&gt;/ in memory")]

    work -- "log lines" --> log["log"] --> out["log-out"] --> stdout(["standard output"])

    other["log-file, config-watcher, signals,<br/>errors, log-zone, copy-start"]
```

| Thread or task             | What it does                                                                                 | Why it is separate                                                    |
| -------------------------- | -------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| The tokio runtime          | The transports, the pipeline, the API, the outbound requests, and the tasks of `crates/tasks` | Many short jobs that wait on the network share a few threads          |
| `query-log-intake`         | Takes the rows from the queue of the query log, and publishes them in chunks to the reads and the writer | A query hands its row to a queue and goes on, with no wait |
| `query-log-writer`         | Builds frames from the chunks and appends them to the segments. It syncs every 60 seconds, or sooner at 4,096 rows or 4 MiB | A sync can take seconds on a slow disk. It holds only this thread |
| `query-log-read-0` to `-3` | Four threads. Each runs one read of the query log at a time                                  | A read that finds no free thread answers 429 `busy` at once. It does not wait behind a stalled disk |
| `query-log-start`          | Opens the query log at a start                                                               | The server answers DNS while the log opens                            |
| `config-watcher`           | Watches the config root, and sends each valid edit through the write path                   | It waits on the file system, and not on the network                   |
| `copy-start`               | At a start, reads, builds and validates the copies of the zones. The calling thread is one worker, and up to one fewer `copy-start` threads than the parallelism of the process join it | The copies are made in parallel. The start waits for all of them |
| `log` and `log-out`        | Take the lines of the server log from a queue, and write them to standard output            | A reader of the log that stops reading does not hold a query          |
| `log-file`                 | Writes the log files under `STATE/logs/`, with `log_file_days` above 0                      | A slow disk does not hold the log of the other threads                |
| `errors`                   | Writes a panic message and the last error of a failed start to standard error                | The thread that panics waits one second at most for the write, and not at all once the write is known to stall |
| `log-zone`                 | Finds the offset of the local time zone every 10 seconds, with `log_local_time` on          | A line of the log does no lookup of the time zone                    |
| `signals`                  | Waits for `SIGTERM` and `SIGINT`, and starts the stop                                       | A second signal ends the process even where the runtime is busy       |

The tasks of `crates/tasks` run on the tokio runtime for as long as the server runs. They keep the zones, the resolver
and the cache current. They send NOTIFY, refresh the stub and secondary zones, and run the zone clock and the expiry of
records. They also keep the trust anchors, write the snapshots of the cache, and apply the updates of RFC 2136. The
binary starts each task and stops it at the stop.

At a clean stop, the server first tries its last snapshot of the cache. It then waits for each writer of the
configuration to finish: the checkpoints, the watcher, and the command applier. Then it stops the runtime, and only
after that does the query log drain and flush what it holds, within its own time limit.
[Install and run](install.md#logging-and-stopping) gives the details.

## The limits of the query log and the cache

The query log and the cache each have their own bounds. A query hands its row to the queue of the query log and does
not wait for the disk:

- The queue of the query log holds 4,096 items and 16 MiB at most. Past that, a row drops and is counted.
- What waits for a sync, the rows, the counts and the frames to try again, holds 8 MiB at most.
- Four reads of the query log run at once at most. A read that finds no free thread answers 429 `busy`. A read that
  the indexes do not answer alone first waits up to one second for one of two places, and then answers 429 `busy`.
- The cache accounts for `cache_bytes` of memory.

These bounds hold each queue and each store, and not the whole process. The memory of the server still grows within
them as work arrives. Many queries can also contend for the same locks, and the time of an answer then changes.
[The query log](query-log.md) gives the bounds of the log and the memory that they add up to.
[Logs and metrics](observability.md) names the metric that counts each drop.
