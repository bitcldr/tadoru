# Configuration

Every setting lives in a TOML file you can edit, and every change becomes a numbered
revision with an audit trail. There are two ways to make a change and they are the same
way underneath. You edit a file, and the watcher turns your edit into a revision. Or you
call the API, and it writes the file for you.

Most changes take effect with no restart. Three need one, and the log names the change you
made: moving the metrics endpoint, turning it off, and changing `udp_workers` for an
address that is already served.

A hand edit and an API write can race, and one of the two can be lost. A save that lands
between the API reading the file and replacing it overwrites what the API wrote, or the
other way round. No rule of the file system can prevent that (ADR-014).

`ariadne config edit` is the way round it. It edits a copy, and it sends the revision it
started from. A change that arrives while you are typing is refused rather than
replaced. [cli.md](cli.md) has it, and it works whether or not the server is running.

## `node.toml`: what this machine does

This file stays on the machine. Nothing in it travels to another server in a cluster,
because every setting in it is about this machine's own network.

| Setting          | Default              | Range       | What it does                                                  |
| ---------------- | -------------------- | ----------- | ------------------------------------------------------------- |
| `listen`         | `["127.0.0.1:5300"]` | Addresses   | Where to answer DNS, on UDP and TCP for every entry           |
| `metrics_listen` | `"127.0.0.1:9153"`   | One address | Where Prometheus reads, or an empty string for off            |
| `api_listen`     | `""`                 | One address | Refused today, whatever it says. ADR-018 says why             |
| `udp_workers`    | `0`                  | 0 to 256    | UDP workers, each with its own socket. Zero means one per core |

An entry is an IP address, with a port after it or left out to default to 5300. Five
kinds of entry are refused, each for its own reason. A name needs the resolver this file
configures. A wildcard address answers from an address the query did not arrive on, and a
client discards that reply. Port zero gives every worker a different port, and a client
none of them. The same address twice can be bound once, and the second failure names the
wrong listener. An empty list is a server that answers nothing.

## `server.toml`: how this server resolves

This file is shared. In a cluster every node runs the same copy of it, because nothing in
it is about one machine.

| Setting                  | Default    | Range               | What it does                                                        |
| ------------------------ | ---------- | ------------------- | ------------------------------------------------------------------- |
| `forwarders`             | `[]`       | Addresses           | Where to send a question this server cannot answer                  |
| `resolution_deadline_ms` | `3000`     | 100 to 10000 ms     | How long one resolution takes at most, across every attempt         |
| `upstream_timeout_ms`    | `2000`     | 100 to 10000 ms     | How long to wait for one upstream before trying elsewhere           |
| `max_retries`            | `2`        | 0 to 10             | Attempts after the first failure. Every upstream is tried at least once |
| `latency_alpha`          | `20`       | 1 to 100 hundredths | How far one measurement moves an upstream's average round-trip time |
| `cache_bytes`            | `67108864` | 32768 or more       | How much memory the cache accounts for, divided between its shards  |
| `minimum_ttl`            | `0`        | 0 to 86400 s        | The shortest time to live an answer is stored with                  |
| `maximum_ttl`            | `86400`    | 60 to 604800 s      | The longest, so a week-long answer cannot pin a name that changed   |
| `failure_ttl`            | `60`       | 1 to 300 s          | How long a resolution failure is remembered (RFC 9520)              |
| `store_names`            | `true`     | On or off           | Whether the query log stores the name that was asked for            |
| `store_clients`          | `true`     | On or off           | Whether it stores the address that asked                            |
| `retention_days`         | `30`       | 1 to 3650 days      | How long a query log row is kept                                    |

To forward, name some upstreams:

```toml
forwarders = ["1.1.1.1", "9.9.9.9"]
```

An entry is an address, with a port after it or left to default to 53. A name is refused,
because a name needs a resolver to become an address, and this list is what configures
that resolver. With more than one upstream the fastest is preferred, and the others keep
receiving a small share, so an upstream that recovers is noticed.

Two pairs have to agree. `upstream_timeout_ms` must not outlive
`resolution_deadline_ms`, and `minimum_ttl` must not exceed `maximum_ttl`. A floor above a
ceiling is two rules that cannot both hold, so the server refuses the pair rather than
choosing one.

`store_names`, `store_clients` and `retention_days` are about the query log.
[query-log.md](query-log.md) says what they do to the rows you already have.

## Changing a file by hand

Edit it, save it, and the watcher notices. A file that validates becomes the next
revision, and the running server uses it without a restart. A file that does not validate
is refused, the last good configuration keeps serving, and the refusal goes in the audit
trail. [troubleshooting.md](troubleshooting.md) shows what a refusal looks like.

The command line can check a file before the server sees it, and can submit one while the
server is stopped. [cli.md](cli.md) has both.

## Changing a file over the API

`GET /api/server` and `GET /api/node` answer with what is running. `PATCH` changes the
settings a JSON object names and keeps your comments. `PUT` replaces the whole file with
the text in the body. [api.md](api.md) has every parameter and every answer.

```bash
S=./data/run/api.sock
A="authorization: Bearer $TOK"

# What is running, with the revision as an entity tag.
curl -s -D - --unix-socket $S -H "$A" http://localhost/api/server

# Change one setting.
curl -s -X PATCH --unix-socket $S -H "$A" \
  -H 'content-type: application/json' -d '{"max_retries":4}' \
  http://localhost/api/server

# Replace the whole file. PUT takes the file's text, not JSON.
curl -s -X PUT --unix-socket $S -H "$A" \
  --data-binary @server.toml http://localhost/api/server
```

A read answers from the snapshot the query path is using, rather than from the file on
disk. The two differ for the moment between a write and its activation, which is exactly
the moment somebody is watching.

There is deliberately no `PUT` of a JSON object. Writing one back means naming every
setting, and a file that names every default never receives an improved default from an
upgrade.

### Four rules for a configuration change

These four govern the configuration routes: `PATCH` and `PUT` of `/api/server` and
`/api/node`, and the rollback. An account, a token, a password, a session and a redaction
are their own operations, and they use neither `If-Match` nor an idempotency key.

- `If-Match` carries the revision you read. A read answers with that revision in an `ETag`
  header. A change written against a revision that moved on gets 409 and the current
  revision. A client that means to overwrite sends no `If-Match`.
- `Idempotency-Key` makes a retry safe. The key is hashed with the change, so one key
  cannot answer for a change it was never sent with. Without the header, a bare retry
  against an unmoved revision is still one command.
- A failure is a problem document, as `application/problem+json` (RFC 9457). A failure
  about a setting names the file, the setting and the line.
- Every change is a revision. `GET /api/revisions` says what was applied, what was refused
  and why, and which account asked.
- A change that writes what is already there is not a change. The answer names the
  revision that already holds it, and no new revision is made. That covers a `PUT` and a
  `PATCH` sent without an idempotency key, and `ariadne config apply`. A rollback always
  makes a revision, and a request with a key is answered by that key.
