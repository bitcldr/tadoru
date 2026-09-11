# Ariadne: a DNS and DHCP server written in Rust from scratch

[![CI](https://github.com/bitcldr/ariadne/actions/workflows/ci.yml/badge.svg)](https://github.com/bitcldr/ariadne/actions/workflows/ci.yml)

Ariadne is a DNS (Domain Name System) server for a homelab, written in Rust with no
protocol libraries. Every byte of the wire format is parsed and built by hand. DHCP
(Dynamic Host Configuration Protocol) joins it later.

What it is built to be: one static binary, TOML configuration you can edit over SSH,
a management API on a local socket, and a Prometheus endpoint built in. It is small
enough to read and to hold in your head, which is the other reason it exists.

**Ariadne is early.** It answers real queries by forwarding them, it keeps them in a
cache, and it can be configured while it runs. Read [Status](#status) before you use
it for anything.

## Status

What works today:

- The full DNS message format of RFC 1035, plus EDNS (RFC 6891) and unknown record
  types that survive a parse and a write unchanged (RFC 3597).
- Typed records: A, AAAA, NS, CNAME, PTR, SOA, MX, TXT, SRV, MINFO, and the obsolete
  mail names. Everything else passes through as opaque data.
- UDP and TCP listeners, name compression, truncation with a TCP retry, and a
  transport-neutral request pipeline.
- Forwarding to a list of upstream resolvers over UDP and TCP, with source port
  randomization, reply matching (RFC 5452), retries against a deadline, and failover
  when an upstream fails or refuses.
- A bounded in-memory cache, with negative caching (RFC 2308) and one upstream query
  for many clients asking the same question at once.
- TOML configuration files, every change a durable revision with an audit trail. An
  edit made with an editor over SSH becomes a revision and takes effect with no
  restart.
- A management API over a Unix domain socket, with an OpenAPI schema, API tokens,
  session cookies, and three roles.
- A query log in SQLite, hourly aggregates read back over the API, and redaction
  decided at write time.
- `ariadne backup` and `ariadne restore`, with a checksum for every file and the
  secrets encrypted under a passphrase.
- A Prometheus metrics endpoint.

What does **not** exist yet: blocking, recursion, DNSSEC, zone files, DHCP, and a
management API on a network address. There is no release binary and no package.

## Install

Ariadne needs a recent stable Rust. The workspace uses edition 2024, which needs 1.85
or newer.

```bash
git clone https://github.com/bitcldr/ariadne.git
cd ariadne
cargo build --release
```

The binary lands in `target/release/ariadne`. The examples below call it `ariadne`. From
a checkout that is `./target/release/ariadne`, or put it on your path once:

```bash
export PATH="$PWD/target/release:$PATH"
```

## Run

```bash
# Write the configuration files, then serve on what they say.
cargo run -- --data-dir ./data --runtime-dir ./data/run
```

`--runtime-dir` is separate because a socket does not belong in a data volume, and
`--data-dir` leaves it alone. Naming it keeps every path in this file under `./data`,
whatever platform you are on: without it, Linux puts the socket in `/run/ariadne`.

The first run writes the configuration files, adopts them as revision 1, and serves.
Every setting is there, commented out at its default, with prose above it saying what
it does and what values it takes. A run after that reads them and changes nothing.

Out of the box the server answers on `127.0.0.1:5300` and forwards nothing, so every
name it does not hold itself gets NXDOMAIN. Port 5300 rather than 53, because 53 needs
privilege a development run does not have. Binding 53 and dropping privilege comes
later.

The first run also writes a one-time setup token, because nobody can use the
management API yet. It goes to a file at mode 0600 in the state root, and the server
prints it to a terminal only. A secret printed to a log
lives in `journalctl` and in `docker logs` for as long as those are kept.

```bash
cat ./data/state/setup-token
```

Set `RUST_LOG` to change what is logged. The default is `info`. `SIGTERM` and `SIGINT`
both stop the server through the same path, which flushes the query log.

## Configure

There are two ways to change the configuration and they are the same way underneath.
You can edit a file, and the watcher turns your edit into a revision. You can call the
API, and it writes the file for you. Both go through one write path, and both appear in
the audit trail.

Most changes take effect with no restart: the forwarders, the timeouts, the cache
size, the time-to-live bounds, the query log settings, and the listen addresses. Three
changes need a restart, and the log names the one you made: moving the metrics
endpoint, turning it off, and changing `udp_workers` for an address that is already
served.

A hand edit and an API write can race. The last write wins, and the audit trail records
both, so nothing is lost silently. Pick one way for one file rather than both at once.

### Where the files live

| Directory     | Holds                                                          | Flag             |
| ------------- | -------------------------------------------------------------- | ---------------- |
| Config root   | The TOML files you edit                                        | `--config-dir`   |
| State root    | Revisions, the databases, the secrets                          | `--state-dir`    |
| Runtime root  | The API socket                                                 | `--runtime-dir`  |

`--data-dir DIR` sets the config root to `DIR/config` and the state root to
`DIR/state`, which is what a container uses: one volume, two subdirectories. It leaves
the runtime root alone, because a socket does not belong in a data volume.

With no flag at all, the three roots on Linux are `/etc/ariadne`, `/var/lib/ariadne`
and `/run/ariadne`. On macOS, which is where a checkout is developed, they are
`./data/config`, `./data/state` and `./data/run`.

`bootstrap.toml` in the config root can name the state root and the runtime root. It
is read before anything else runs, it holds nothing but those two paths and startup
settings, and no revision ever carries it. It cannot name the config root, because it
lives in the config root: only a flag moves that root, since a flag is read before the
file is looked for.

### `node.toml`: what this machine does

This file stays on the machine. Nothing in it travels to another server in a cluster,
because every setting in it is about this machine's own network.

| Setting          | Default              | Range        | What it does                          |
| ---------------- | -------------------- | ------------ | ------------------------------------- |
| `listen`         | `["127.0.0.1:5300"]` | Addresses    | Where to answer DNS, UDP and TCP on every entry |
| `metrics_listen` | `"127.0.0.1:9153"`   | One address  | Where Prometheus reads, or empty for off |
| `api_listen`     | `""`                 | One address  | Refused today, and ADR-018 says why    |
| `udp_workers`    | `0`                  | 0 to 256     | UDP workers, each with its own socket. Zero means one per core |

An entry is an IP address, with a port after it or left out to default to 5300. A
name is refused, because resolving one needs the resolver this file configures. A
wildcard address is refused, because answering from an address the query did not arrive
on makes a client discard the reply. Port zero is refused too. Every worker binds
separately, so port zero gives each worker a different port and a client none of them.

### `server.toml`: how this server resolves

This file is shared. In a cluster every node runs the same copy of it, because
nothing in it is about one machine.

| Setting                  | Default    | Range              | What it does                        |
| ------------------------ | ---------- | ------------------ | ----------------------------------- |
| `forwarders`             | `[]`       | Addresses          | Where to send a question this server cannot answer |
| `resolution_deadline_ms` | `3000`     | 100 to 10000 ms    | How long one resolution takes at most, across every attempt |
| `upstream_timeout_ms`    | `2000`     | 100 to 10000 ms    | How long to wait for one upstream before trying elsewhere |
| `max_retries`            | `2`        | 0 to 10            | Attempts after the first failure. Every upstream is tried at least once |
| `latency_alpha`          | `20`       | 1 to 100 hundredths| How far one measurement moves an upstream's average round-trip time |
| `cache_bytes`            | `67108864` | 32768 per shard up | How much memory the cache accounts for |
| `minimum_ttl`            | `0`        | 0 to 86400 s       | The shortest time to live an answer is stored with |
| `maximum_ttl`            | `86400`    | 60 to 604800 s     | The longest, so a week-long answer cannot pin a name that changed |
| `failure_ttl`            | `60`       | 1 to 300 s         | How long a resolution failure is remembered (RFC 9520) |
| `store_names`            | `true`     | On or off          | Whether the query log stores the name that was asked for |
| `store_clients`          | `true`     | On or off          | Whether it stores the address that asked |
| `retention_days`         | `30`       | 1 to 3650 days     | How long a query log row is kept |

To forward, name some upstreams:

```toml
forwarders = ["1.1.1.1", "9.9.9.9"]
```

An entry is an address, with a port after it or left to default to 53. Names are not
accepted: a name needs a resolver to become an address, which is the thing this list
configures. With more than one upstream the fastest is preferred, and the others keep
receiving a small share, so an upstream that recovers is noticed.

`upstream_timeout_ms` must not outlive `resolution_deadline_ms`, and `minimum_ttl`
must not exceed `maximum_ttl`. A floor above a ceiling is two rules that cannot both
hold, so the server refuses the pair rather than choosing one.

### Accounts: who can use the management API

An account is not configuration, so there is no account file. The whole of one lives
in `auth.sqlite`: the name, the role, the password verifier, the API tokens and the
sessions. They have one lifecycle, so they live in one place (ADR-021).

There are three roles and there will not be a fourth:

| Role       | Can do                                                        |
| ---------- | ------------------------------------------------------------- |
| `admin`    | Anything, including the accounts and setting somebody else's password |
| `operator` | Changes settings, rolls back, reads the configuration, the query log and the statistics, and clears the query log |
| `viewer`   | Reads the configuration, the query log and the statistics          |

Only an administrator reads the account list, so "reads" for an operator and a viewer
does not include who exists.

A name is lower case letters, digits, and `-` `_` `.` so that one person cannot become
two accounts. An account can exist with no password, which is what an administrator adding
somebody leaves behind. That person cannot set the first one themselves, because nothing
can authenticate as an account with no password: an administrator sets it, and after that
a change of your own takes the password being replaced.

The last administrator who can log in is not demoted or removed. There is no file to
repair that from. The way back is `ariadne accounts` with the server stopped, or the
setup token a start writes for a server nobody can administer.

Change an account over the API while the server runs. With the server stopped, use the
command line:

```bash
# Who has an account.
ariadne accounts list

# Make one. The password comes from a file, not an argument.
ariadne accounts add alice --role admin --password-file ./passphrase

# Change a role, set a password, remove an account.
ariadne accounts role alice operator
ariadne accounts password alice --password-file ./passphrase
ariadne accounts remove alice
```

A state root from an earlier build does not open. This project has no release, so such
a root is a development one: its `auth.sqlite` records a schema version this build
refuses, and deleting that file is the way on. A start with no account writes a setup
token, which is how the accounts are made again.

### What a bad value does

A value the server cannot use is refused, and the message names the file, the setting
and the problem:

```
ariadne: ./data/config/server.toml, setting latency_alpha: 500 hundredths is outside 1 to 100 hundredths
```

On a first boot that stops the server, which is the right answer before anything is
running. Once a revision is current, a refused edit is a refused revision. The last good
configuration keeps serving, and the refusal goes in the audit trail. The watcher
repeats the refusal every half minute until you fix the file. A bad hand edit never
takes DNS down.

### What a damaged state root does

The server serves the generation its pointer names, and it checks that generation against
what was recorded for it first. Three things stop the start: a file that changed behind the
server's back, a file nobody recorded, and a pointer that is gone. The message names the
file and the way out. It does not fall back to an older revision. That leaves the pointer
naming one revision and the server running another, and then nothing says which is
current.

There are three ways out, and the message names them: roll back to a revision that
verifies, restore from a backup, or move the state root aside and start fresh.

```bash
# Which revisions are on disk. The pointer names the one that was being served.
ls ./data/state/generations

# Run revision 4's content again, as a new revision. Needs the server stopped.
ariadne config rollback 4
```

The rollback reads revision 4 and checks it against its own record, so it never reads the
damaged one. With a server running, `GET /revisions` says what each revision did and who
asked for it.

### From the command line

`validate` and `show` never take a lock, so they work while the server runs. `apply`,
`edit` and `rollback` take the state root's own lock, so they need the server stopped. Use
the API to change the configuration while the server runs.

```bash
# Check a file and change nothing. No lock, so this works any time.
ariadne config validate ./data/config/server.toml

# Print the running configuration, or one setting of it. No lock either.
ariadne config show
ariadne config show server.max_retries --json

# Submit a file as a change, from a path or from standard input. Needs the server stopped.
ariadne config apply ./server.toml
cat server.toml | ariadne config apply - --as-file server.toml

# Open a file in $EDITOR, check what you save, and submit it. Needs the server stopped.
ariadne config edit server.toml

# Run an older revision's content again, as a new revision. Needs the server stopped.
ariadne config rollback 4
```

## The management API

The API is served over a Unix domain socket at `RUNTIME/api.sock`, mode 0660, owned by
the service group. It is not on a port. An interface that can change what a network
resolves has no business being reachable from that network. ADR-018 holds a network
address back until the encrypted transports of phase 08 can give it TLS.

Every path below is under `/api`. Two of them answer without credentials, because a
monitoring system has to be able to ask whether the server is up:

```bash
S=./data/run/api.sock
curl -s --unix-socket $S http://localhost/api/health
curl -s --unix-socket $S http://localhost/api/openapi.json
```

The path carries no version, and the interface is not promised to stay compatible
across releases (ADR-020). A client that has to know what it is talking to reads
`info.version` in the schema document. That number goes up on a change that breaks a
client, and it is `1` today.

### Getting in the first time

The setup token creates the first administrator. It works once, it lasts a day, and
presenting it spends it.

```bash
TOKEN=$(cat ./data/state/setup-token)
curl -s -X POST --unix-socket $S \
  -H 'content-type: application/json' \
  -d "{\"token\":\"$TOKEN\",\"user\":\"alice\",\"password\":\"a long enough passphrase\"}" \
  http://localhost/api/setup
```

That makes the account in `auth.sqlite`, in one transaction with spending the token.
The token file is then deleted. It is not a configuration change, so it produces no
revision (ADR-021). A password is at least twelve
characters, and there are no rules about which characters: length is what makes a
password hard to guess.

### Logging in, and calling with a token

A program sends `Authorization: Bearer <id>.<secret>`. A browser logs in and gets a
cookie plus a forgery token.

```bash
# Log in. The body carries the forgery token, and the cookie comes back in a header.
BODY=$(curl -s -D headers.txt -X POST --unix-socket $S \
  -H 'content-type: application/json' \
  -d '{"user":"alice","password":"a long enough passphrase"}' \
  http://localhost/api/session)
CSRF=$(printf '%s' "$BODY" | python3 -c 'import json,sys; print(json.load(sys.stdin)["csrf"])')
JAR=$(grep -i '^set-cookie:' headers.txt | sed 's/^[Ss]et-[Cc]ookie: //' | cut -d';' -f1)

# A token for a script. It is shown once and stored as a hash, so keep it now.
TOK=$(curl -s -X POST --unix-socket $S \
  -H "cookie: $JAR" -H "x-csrf-token: $CSRF" \
  -H 'content-type: application/json' -d '{"label":"a dashboard"}' \
  http://localhost/api/tokens \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
```

Every example after this one sends that token, as `-H "authorization: Bearer $TOK"`.

A change made with a cookie must echo the session's forgery token in the
`x-csrf-token` header. A browser sends a cookie whether or not the page meant to. So a cookie on its own
lets another site make a request in your name. A bearer token needs
no forgery token, because a browser does not send one by itself.

### Every endpoint

| Method and path                         | Role        | What it does                                     |
| --------------------------------------- | ----------- | ------------------------------------------------ |
| `GET /health`                           | open        | Liveness, the running revision, the listen addresses, how many upstreams, and the last refusal |
| `GET /openapi.json`                     | open        | The OpenAPI document, generated from the handlers |
| `POST /setup`                           | open        | Redeem the setup token and create the first administrator |
| `POST /session`                         | open        | Log in. Answers with the role and the forgery token |
| `DELETE /session`                       | session     | Log out, and end that session. For a cookie, not a bearer token |
| `GET /server`                           | any role    | The resolver settings that are running           |
| `PATCH /server`                         | operator    | Change the settings a JSON object names          |
| `PUT /server`                           | operator    | Replace the whole file with the text in the body |
| `GET /node`                             | any role    | What this machine does                           |
| `PATCH /node`, `PUT /node`              | operator    | The same two ways of changing it                 |
| `GET /accounts`                         | admin       | The accounts: the identifier, the name, the role. Never a verifier |
| `POST /accounts`                        | admin       | Make an account, with no password yet            |
| `PATCH /accounts/{id}`                  | admin       | Change a role, a display name, or the name itself |
| `DELETE /accounts/{id}`                 | admin       | Remove an account, its tokens and its sessions   |
| `GET /accounts/history`                 | admin       | What was done to the accounts, and by whom       |
| `PUT /accounts/{id}/password`           | own, or admin | Set a password. Your own takes the one being replaced |
| `GET /tokens`                           | any role    | Your tokens, or everybody's for an administrator |
| `POST /tokens`                          | any role    | Make a token that acts as you, shown once        |
| `DELETE /tokens/{token}`                | own, or admin | Revoke one. The row is deleted                 |
| `GET /revisions`                        | any role    | The history: what was applied, what was refused, and who asked |
| `POST /revisions/{revision}/rollback`   | operator    | Put an older revision's content back, as a new revision |
| `GET /queries`                          | any role    | The query log, by time range, client and limit   |
| `POST /queries/redact`                  | operator    | Clear a column in the rows already written       |
| `GET /stats/hourly`                     | any role    | Hour by hour: queries, blocked, cached, failed, and the latency at the middle and the tail |
| `GET /stats/top`                        | any role    | The busiest names or clients across a range      |

"Operator" in that table means the `operator` role or the `admin` role. "Own, or
admin" means you can do it to yourself, and an administrator can do it to anybody.

### Reading and changing settings

A read answers from the snapshot the query path is using, not from the file on disk.
The two differ for the moment between a write and its activation, which is exactly
the moment somebody is watching.

```bash
A="authorization: Bearer $TOK"

# What is running, with the revision as an entity tag.
curl -s -D - --unix-socket $S -H "$A" http://localhost/api/server

# Change one setting. PATCH edits the lines it names and keeps your comments.
curl -s -X PATCH --unix-socket $S -H "$A" \
  -H 'content-type: application/json' -d '{"max_retries":4}' \
  http://localhost/api/server

# Replace the whole file. PUT takes the file's text, not JSON.
curl -s -X PUT --unix-socket $S -H "$A" \
  --data-binary @server.toml http://localhost/api/server
```

`PATCH` takes an object of settings and keeps the comments and the layout you wrote.
`PUT` takes the file's own text and replaces everything. There is deliberately no
`PUT` of a JSON object: writing one back means naming every setting, and a file that
names every default never receives an improved default from an upgrade.

### Four conventions for a configuration change

These four govern the configuration endpoints: `PATCH` and `PUT` of `/server` and
`/node`, and the rollback. An account, a token, a password, a session, and a
redaction are their own operations, and they do not use `If-Match` or an idempotency
key.

- **`If-Match` carries the revision you read.** A read of `/server` or `/node`
  answers with that revision in an `ETag` header. A change written against a
  revision that moved on gets 409 and the current revision. A client that means to
  overwrite omits the header.
- **`Idempotency-Key` makes a retry safe.** The key is hashed with the change, so one
  key cannot answer for a change it was never sent with. Without the header, a bare
  retry against an unmoved revision is still one command.
- **A failure is a problem document.** `application/problem+json` (RFC 9457), carrying
  the setting and the line for a failure about a setting. A validation failure
  that reaches a person through a web interface has to say which field.
- **Every change is a revision.** `GET /revisions` shows what was applied, what was
  refused and why, and which identity asked.

### Reading the query log

Every answered query becomes a row: when it arrived, which client, what was asked,
what was answered, how long this server took, and where the answer came from.

```bash
# The last hundred rows, newest first.
curl -s --unix-socket $S -H "$A" "http://localhost/api/queries?limit=100"

# One client, between two moments, in milliseconds since the Unix epoch.
curl -s --unix-socket $S -H "$A" \
  "http://localhost/api/queries?client=192.0.2.10&from=1788900000000&to=1788999999999"

# Hour by hour, and the busiest names.
curl -s --unix-socket $S -H "$A" http://localhost/api/stats/hourly
curl -s --unix-socket $S -H "$A" "http://localhost/api/stats/top?kind=domains&limit=20"
```

The answer says how many rows were dropped inside the range, so an incomplete answer
says so rather than looking complete. A log with gaps and no way to know is worse than
one that reports what it lost.

### Privacy

`store_names` and `store_clients` decide what a row carries, and the redaction happens
at write time. What is not written cannot leak: not through a backup, not
through a stolen disk, and not through an endpoint somebody adds in two years.

Turning a setting off stops new rows carrying the value. It does not erase the rows
already there, and the answer to the change says how many still carry it. To clear
those as well:

```bash
curl -s -X POST --unix-socket $S -H "$A" \
  -H 'content-type: application/json' -d '{"column":"name","purge":true}' \
  http://localhost/api/queries/redact
```

`purge` drops the aggregates built from that column too. The clearing is written down
in the query log's own record: when, which column, how many rows, and who asked.

## Backup and restore

One archive holds the state root: the generation store, the databases, the secrets, and a
manifest with a checksum for every file. A database goes through SQLite's own backup
interface rather than a file copy. A copy of a live database is missing whatever is in its
write-ahead log.

The configuration files you edit are not in it, and that is deliberate. The generation is
what the server runs. The config root is a copy of it you can edit, so a restore writes
that copy from the generation it put back. An archive carrying both restores an edit
nobody adopted, and then adopts it.

A passphrase encrypts the secrets. Give one, and the signing keys, the node key and
the credentials database travel encrypted. Leave it out, and a state root holding
signing keys is refused, so those never leave in the clear. The credentials database
is the one exception: without a passphrase it travels in the clear, because a backup
nobody can take is a backup nobody has. It holds password verifiers and token hashes,
not keys.

Both commands need the server stopped, because they take the state root's own lock.

```bash
# Write an archive. The passphrase encrypts the secrets and is not stored.
ariadne backup --data-dir ./data --output ariadne-backup.tar.gz \
  --passphrase-file ./passphrase

# Say what a restore will replace and what it will delete, and write nothing.
# The same passphrase as the real one, or the two see different files.
ariadne restore ariadne-backup.tar.gz --data-dir ./data \
  --passphrase-file ./passphrase

# Do it.
ariadne restore ariadne-backup.tar.gz --data-dir ./data \
  --passphrase-file ./passphrase --yes
```

A restore stages the archive and checks every checksum. It reads the configuration inside
the archive's generations with the server's own reader, and it opens the control database
and the credentials database. So a configuration or a schema this build cannot read is
refused before anything is replaced. It says what it will replace **and** what it will
delete before it writes anything, and `--yes` is what makes it write. Then the restored
configuration becomes a revision of its own, which is also what writes your config root.
Without the passphrase it restores everything else, leaves the sealed secrets alone on
disk, and says how many stayed in the archive.

A restore ends the sessions the archive carried. A session is a cookie one server issued,
and the machine you restore onto never issued it. The accounts stay, because carrying them
is what the archive is for.

The query log is left out unless `--include-telemetry` asks for it. It is the one an
operator sometimes wants and never needs.

## Try it

```bash
# A name Ariadne holds itself, with no upstream needed.
dig @127.0.0.1 -p 5300 example.test A

# A name it does not hold, so it asks an upstream.
dig @127.0.0.1 -p 5300 example.com A

# The same over TCP.
dig +tcp @127.0.0.1 -p 5300 example.com A

# An answer too large for a datagram: the reply sets TC and dig asks again over TCP.
dig @127.0.0.1 -p 5300 big.example.test A
```

`example.test` and `big.example.test` are compiled in, so the transports have something
to prove themselves against. Real zone files replace them.

## Metrics

Prometheus metrics are served at `http://127.0.0.1:9153/metrics`. The default is the
loopback address, because these numbers describe the inside of the server. Set
`metrics_listen` to move it, or set it to an empty string to turn it off. Moving the
endpoint and turning it off both take effect on the next restart. The exporter takes
one address for the life of the process. The log records the change.

```bash
curl -s http://127.0.0.1:9153/metrics | grep dns_
```

The metrics report what is happening now. The hourly aggregates report what happened,
on disk, by range. Neither replaces the other: the metrics have no history and the
aggregates have no immediacy.

## Development

```bash
cargo build              # build everything
cargo test               # run all tests
cargo test -p dns-proto  # tests for one crate
cargo clippy --all-targets
cargo fmt --all
```

Run all three of `cargo test`, `cargo clippy --all-targets`, and
`cargo fmt --all -- --check` before you send a change. CI runs the same three, plus a
one-minute smoke fuzz per target. A longer run per target is scheduled nightly.

The parser is fuzzed with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which
needs a nightly toolchain. Targets live in the crate that owns them.

```bash
cd crates/dns-proto
cargo +nightly fuzz run name_parse fuzz/corpus/name_parse fuzz/seeds/name_parse \
  fuzz/regressions/name_parse -- -max_total_time=300
```

Every input that ever crashed a target is kept in `fuzz/regressions/` and replayed by
`cargo test`, so a fixed bug cannot come back quietly.
See [docs/01-wire-format-and-transports/08-fuzzing.md](docs/01-wire-format-and-transports/08-fuzzing.md).

## Crates

The workspace splits by concern, and the dependency direction is a rule rather than a
habit. A crate never depends on one below it.

| Crate               | Holds                                                          |
| ------------------- | -------------------------------------------------------------- |
| `crates/dns-proto`  | The DNS wire format. No IO, no async, and it never panics on network input |
| `crates/core`       | Shared domain types: cache keys, secrets, password and token hashing |
| `crates/cache`      | The bounded in-memory cache, sharded and synchronous            |
| `crates/resolver`   | The upstream client, retries, and failover                      |
| `crates/config`     | The configuration manager: files, generations, the watcher, the write path |
| `crates/state`      | The SQLite stores, and backup and restore                       |
| `crates/pipeline`   | The transport-neutral request pipeline                          |
| `crates/server`     | Transport adapters only: UDP and TCP today                      |
| `crates/api`        | The management API. It turns requests into commands and writes nothing itself |
| `ariadne`           | The binary. It wires the crates together, runs, and carries the command line |

More crates arrive with the features that need them. The target shape is in
[01-architecture.md](docs/00-project/01-architecture.md).

## What is hand-rolled

All protocol logic: the DNS and DHCP wire codecs, the resolver, the cache, the zone
engine, DNSSEC validation and signing, zone transfers, and the blocking engine.

Proven crates carry the rest. tokio runs the async work, rustls does TLS, quinn does
QUIC, and hyper and axum serve HTTP. ring and RustCrypto give the crypto primitives,
and SQLite holds the state and the telemetry. The line is drawn in
[ADR-001](docs/00-project/02-decisions.md).

Two workspace lints are denied and stay that way: `unsafe_code` and
`clippy::unwrap_used`.

## Documentation

`docs/` is the source of truth. It says what to build, why, and in what order. Code
follows the documentation, not the other way around.

- [docs/README.md](docs/README.md): the map of everything, and where the work stands.
- [docs/00-project/00-vision.md](docs/00-project/00-vision.md): what Ariadne is for,
  and what it refuses to be.
- [docs/00-project/01-architecture.md](docs/00-project/01-architecture.md): the crate
  map and the dependency rules between crates.
- [docs/00-project/02-decisions.md](docs/00-project/02-decisions.md): the decision log
  (ADRs). Append-only: a decision is superseded, never edited.
- [docs/00-project/03-rfc-index.md](docs/00-project/03-rfc-index.md): every RFC that
  applies, with what is implemented.
- [docs/00-project/05-storage-layout.md](docs/00-project/05-storage-layout.md): every
  file and database, what is replicated, and what the server rebuilds for itself.
- [docs/03-config-store-and-api/](docs/03-config-store-and-api/): the configuration
  files, the write path, the API, authentication, the query log, and backup.
- [docs/99-reference/glossary.md](docs/99-reference/glossary.md): the terms, expanded.

## Contributing

Read `AGENTS.md` first. It carries the work order, and the commit message format, which is
[Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) with the crate as
the scope. It carries one more rule: a documentation update ships in the same commit as
the code that makes it necessary. Stale documentation is a bug.

## License

MIT. See [LICENSE](LICENSE).
