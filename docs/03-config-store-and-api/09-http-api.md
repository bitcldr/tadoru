# The HTTP API

Tracked in [#26](https://github.com/bitcldr/tadoru/issues/26).

## What

A REST interface at `/api` for reading and changing everything the server
does, with a published OpenAPI schema. Resources are grouped the way the
configuration is grouped, not flattened into one settings blob. It listens on a
Unix domain socket, and on a TCP address once phase 10, the web console, gives that
address TLS (ADR-018, ADR-086).

## Why

The command-line interface and hand editing both need somebody at a shell. An
API is what lets a web interface exist in phase 10, what lets a deployment tool
apply a configuration, and what lets a monitoring system ask a question without
parsing log lines.

Publishing a schema rather than documenting endpoints by hand is the difference
between an interface people can generate a client for and one they have to read
about. It also fails loudly when the code and the documentation disagree, which
prose cannot.

## Spec

No RFC beyond HTTP itself. These rules are ours.

### Resources are grouped, not flattened

One endpoint returning every setting is easy to write and bad to use: a client
that wants to change one thing sends back everything, including the parts it did
not understand, and the parts it did not understand are the ones that get lost.

So the resources follow the files, with one exception: the accounts follow no file,
because an account is not configuration (ADR-021).

| Path                          | Holds                                    |
| ----------------------------- | ---------------------------------------- |
| `/api/server`                 | Resolver, forwarders, cache policy       |
| `/api/node`                   | Listen addresses, interfaces, services   |
| `/api/blocking`               | Blocklist sources and rules              |
| `/api/clients`                | Client identities, groups, policies      |
| `/api/zones`                  | Zones, and `/zones/{id}/records`         |
| `/api/accounts`               | The accounts (ADR-021), never a verifier |
| `/api/setup`                  | The one-time token (`10-auth-tokens.md`) |
| `/api/session`                | Log in, log out                          |
| `/api/tokens`                 | API tokens, made once and shown once     |
| `/api/accounts/{id}/password` | A password for an account                |
| `/api/revisions`              | The generation history and rollback      |
| `/api/queries`                | The query log (`11-query-log.md`)        |
| `/api/queries/redact`         | Clear a column (`12-privacy-levels.md`)  |
| `/api/stats/hourly`           | Hour by hour (`13-stats.md`)             |
| `/api/stats/top`              | The busiest names or clients             |
| `/api/health`                 | Liveness, the running revision, failures |

### The path carries no version

`/api/server`, not `/api/v1/server`. A version in the path pays for one thing:
serving two shapes of the interface at once. That is what lets an old client keep
working while a new client arrives. This server does not promise that, and the
path is where such a promise gets read into an interface that never made it.
A common blocker made the same choice (ADR-020).

The version moves into the schema document instead. `info.version` is the
contract's own number. It goes up on a change that breaks a client, and it is one
digit today. A client that has to know what it is talking to reads that field
rather than a path segment.

The cost is stated rather than discovered. A breaking change breaks every script
written against the old shape, at the moment of the upgrade, and the release notes
are what carries that. One binary **can** serve two prefixes, so this is a choice
about what to promise rather than a limit of the design. Reversing it means an ADR
that says what changed about the promise.

### A change carries the revision it was made against

`PUT` and `PATCH` take the entity tag of the client's last read of the configuration, in an
`If-Match` header. The tag names the revision and the record of that revision, as
`"<revision>.<record>"`. `<record>` is 32 hexadecimal digits of the identity of the record, a
digest of its nonce (`03-generations.md`). A restore can bring a revision number back for other
files, and the record of that number then has another nonce. So a tag from before a restore does
not match after it.

`If-Match` is `*`, or a list of entity tags over its field lines, as RFC 9110 section 13.1.1
writes it, read as bytes. The applier compares the tags strongly, byte for byte, with the tag of
the running revision, under its lock. So a keyed repeat gets its first answer, and a change that
reaches the applier keeps its refusal in the ledger (`04-command-write-path.md`). A stale tag is
a 409 with the current revision. A bare revision, as a server before ADR-099 gave it, a weak tag,
a revision with a leading zero and `"*"` in quotes never match. An empty list, such as an empty
field line or `,`, holds no tag. It matches no revision, so it gets the 409 of a stale tag. The
route of the records of a zone answers it the same way (`09-authoritative-zones/07-zone-types.md`).
A bare `*` beside an empty element is a 400. A running revision whose record is missing is a
failure of the store, a 500, and not a stale tag.

Only a read whose body is the configuration answers with that tag in an `ETag` header:
`/api/server`, `/api/node`, `/api/blocking` and `/api/clients`, as JSON and as text, and
`/api/zones/{id}`. A read
of state that moves with no new revision, such as `/api/health`, carries none, on every door,
because a strong tag says that the bytes stay the same. A row of `/api/revisions` that is staged
or activated carries the tag of its revision in `tag`. The client sends a tag back as it read it,
and it does not build one from a revision in a body. Without the tag a client has to read the
revision from somewhere else, and that read races with whatever else is changing the
configuration. Found by review. The history and the schema document carry no `ETag`, because
neither is a resource that a client sends back.

**A deviation from RFC 9110.** A stale `If-Match` answers `409 stale-revision`, and not the `412`
of section 13.1.1. ADR-099 already breaks a client that sends a bare revision, so the reason is
not compatibility. It is one answer for every stale precondition of this API, which the maintainer
kept on 2026-10-20 (ADR-099).

A client that means to overwrite omits the header. That is the same choice the
command path offers, spelled the way HTTP spells it.

### Creating and deleting, not only setting

`PUT` and `PATCH` change a resource that exists. A zone has to be made and
unmade, and phase 04's local records are a file that did not exist before.

So `POST` to a collection creates (`POST /api/zones`), `DELETE` removes, and
both become the payloads `04-command-write-path.md` carries. Review found the
first version had neither, and that phase 04 would have needed them immediately.

A request that changes more than one file becomes one `Batch` command and one
revision: adding a zone writes its `zone.toml` and its `records.zone` together
or not at all.

### Every mutation carries an idempotency key

An `Idempotency-Key` header becomes the command identifier. A client that
retries after a timeout gets the first attempt's answer rather than applying the
change twice, which is the property `04-command-write-path.md` builds and this
is how a client asks for it.

The key is hashed **with** the change rather than used as the identifier. One key
sent with two different bodies is two commands. So one key cannot answer for a change it was never
sent with. The
revision is deliberately not in a keyed identifier. A client retrying does not
know whether its first attempt moved the revision, and an identifier that carries
the revision applies such a change twice.

Without the header the identifier comes from the change and the revision that is
running. A bare retry against an unmoved revision is one command. A, then B, then
A again is three: the third one is written against a different revision from the
first. Deriving it from revision zero instead made the third change look like a
repeat of the first, and it silently did not happen. Found by review.

Without the header, a repeat of a change that was refused is judged again (ADR-200). The refusal
can have come from the machine rather than the change: a port in use, a certificate file not there
yet, a stop of the server between the record and the stage. The identifier stays the same, and the
ledger records the new attempt as `<identifier>#<revision>`. A repeat of a change that landed gets
its first answer while its identifier is the same: with `If-Match`, whatever ran or was refused
since. So with `If-Match`, a retry after a lost answer never applies twice. Without a key and
without `If-Match`, the identifier holds the revision that runs, which a change that landed moved,
so a retry after a landing is a new change: a change that writes what runs already says so, and a
rollback makes a revision again. A key makes every retry exact. A repeat that waits behind an
attempt sees how it settled: it gets the answer of one that landed, and it is judged again behind
one that was refused. Each resend of a refused change adds one failed row, and only a client's
own send makes one.

The record change of `POST /api/zones/{id}/records` departs from both rules (ADR-095). It needs a
key on every request. The caller and the key name the command, so a second body under one key is
`422 key-reused`, and a repeat gets the first answer.

Two clients sending one change against one revision at the same time are therefore
one command, and both are told it is applied. That is the answer both asked for.
What the same change twice **cannot** do is answer the second caller with the
first caller's revision after the configuration moved on.

### A configuration read answers two ways

`GET /api/server` and `GET /api/node` answer with the settings as JSON, and with the
file's own text for `Accept: text/plain`. The text is what `PUT` takes back, comments and
all, so an editor has somewhere to start. A JSON object cannot carry a comment, and a
round trip through one deletes every line somebody wrote above a setting.

The text comes from the generation that is running rather than from the config root. The
config root is an editable checkout, so it can hold an edit nobody adopted (ADR-013).

The read takes the one file that the request names, and not the whole generation, so a request
holds one file in memory. It reads the file as the projection does: no link at the last step,
no wait on a pipe, no more than the bound of its kind, and the digest of the recorded manifest.
A requested file that does not match its record, or a running revision with no record, answers
500, with the way out that a command gives. A damaged file that the request does not name does
not change the answer.

### A caller on the socket can be the kernel's word

Every route wants a credential, and some take one more thing: the peer credential of the
connection. `SO_PEERCRED` says which uid connected, the server accepts its own uid and
root, and that caller acts as an operator. The configuration and revisions routes take it
(ADR-025), for `tadoru config apply` against a running server, which cannot take the state
root's lock while the server holds it. So do the blocklist routes and the switch of
blocking (ADR-031, ADR-032), the cache routes (ADR-041), and twelve zone routes. ADR-087 names
nine of them:
- `GET /api/zones`, `GET /api/zones/{id}`, its records and its export
- `POST /api/zones`, and `DELETE` and `PATCH` of `/api/zones/{id}`
- `POST` of `/api/zones/{id}/freeze` and of `/api/zones/{id}/thaw`

The tenth is `PUT /api/zones/{id}/import`, the import of a master file (ADR-150). The eleventh is
the checkpoint of a zone, `POST /api/zones/{id}/checkpoint` (ADR-098). The twelfth is the change of
records, `POST /api/zones/{id}/records` (ADR-095 Decision 8). ADR-334 names two more. The
resume of the zone clock, `POST /api/zone-clock/resume`, takes it. The merge of a zone file into a
zone, `POST /api/zones/{id}/records/import`, takes it when that route lands. ADR-093 adds the routes of
`blocking.toml` and `clients.toml`, as each one lands. `GET /api/blocking` is the first,
`PATCH /api/blocking` the second, `PUT /api/blocking` the third, `POST /api/blocking/check` the
fourth, `GET /api/clients` the fifth, `PATCH /api/clients` the sixth, `PUT /api/clients` the
seventh, and `POST /api/clients/check` the eighth. ADR-343 point 10 adds the three routes of the
secrets of the node: `GET /api/node/secrets`, and `PUT` and `DELETE /api/node/secrets/{name}`.
The last two need an admin, and they are the only routes of an admin that take the kernel's word.
The word still stands for an operator there and proves no role of an admin anywhere else
(`11-console-parity/07-web-service.md`). `HEAD` of a read follows its `GET`. The
kernel's word counts on the socket alone: the extractor of the handler reads it only on that door,
so a TCP door never carries it, behind the guard or not.

A credential wins over the kernel's word. A credential counts in any `Authorization` header and
in any `Cookie` header of the request. Somebody who sends a token means to act as that
account, and answering as `uid:998` puts the wrong name in the audit row. A credential
that is there and unreadable is refused rather than passed over, for the same reason.
ADR-025 says what this path refuses and what it does not carry.

### The socket comes first

The default listener is a Unix domain socket in the runtime directory, mode
0660, owned by the service group. That makes the default reachable by a local
administrator and by nothing on the network.

A TCP listener is configuration, and turning it on is refused rather than warned
about. The failure mode being avoided is a management API on 0.0.0.0 that somebody
meant to put behind a proxy. Authentication arrived in `10-auth-tokens.md` and the
refusal stayed, with a new reason. A token or a session cookie on plain HTTP is one
any machine on the path can read and reuse. Phase 10 lifts this with a listener that
carries TLS (ADR-018, ADR-086).

### Behind a proxy, the client address comes from the proxy

`X-Forwarded-For` is trusted only from addresses an operator listed as proxies,
and ignored from everywhere else. An unconditioned trust of that header lets any
client claim any address, which matters here because the audit log records who
made a change.

### A replay of a refused change says it was refused

A retry with the same `Idempotency-Key` of a command the server already refused answers 409 with
the reason from the audit row. Without a key, the retry is judged again instead (ADR-200), and it
gets the status of its own answer: `422`, `409 stale-revision` for a stale `If-Match`, or the
revision where it lands. Not the status the first attempt got: the row records why a command
failed, and not which status somebody was given. Answering 422 here instead is right for the
common case, a setting the server cannot use. It is wrong for a stale revision and
for a storage failure. Review argued both ways, and this
answers "resolved, and refused" for all three.

The record change of `POST /api/zones/{id}/records` departs from this rule (ADR-095). Its row keeps
the first answer as it was sent, so a repeat gets its status and its body, a `404` or a `422` too.
A `503` and a `429` record no row there, and a repeat after them can apply.

### Errors are a problem document

`application/problem+json` (RFC 9457), carrying the setting and the line from
`ConfigError` where there is one. A validation failure that reaches a person
through a web interface has to say which field, and a bare 400 cannot.

## Design

Crate: a new `api` crate, with `axum` and `utoipa`.

```rust
/// Everything a handler needs. Cheap to clone: three pointers.
#[derive(Clone)]
pub struct ApiState {
    pub config: Arc<ConfigManager>,
    pub live: Arc<Live>,
    /// `None` when the query log is off or could not be opened.
    pub queries: Option<Arc<TelemetryStore>>,
}
```

One store rather than a set of them. Phase 03 reads two things: the generation
history, which comes from the manager, and the query log. The other stores arrive
with the phases that write them.

Handlers do three things: check the caller's permission, turn the request into a
`Command`, and submit it. No handler writes a file or a database row directly,
which is what keeps the single-writer rule true rather than aspirational. The
manager hands out reads rather than its store, so a handler has nothing to write
with: review pointed out that a `&ControlStore` carries every write method on it,
and the rule then rests on everybody choosing not to call them.

The permission check is `10-auth-tokens.md`'s, and it is one function for a read
and one for a change. Four routes are open. `/health`, because a monitoring system has to
be able to ask whether the server is up. `/openapi.json`, because it is documentation.
`/setup`, which is how the first administrator comes to exist, and it carries its own
one-time secret. `/session`, which is where credentials are presented. Everything else
answers 401 without credentials, and the schema document marks these four. The
permission check waits for `10-auth-tokens.md`. Until then the socket's mode is
what limits the caller.

### `PATCH` is JSON and `PUT` is the file

`PATCH` takes an object of settings and becomes a `Set` command. `Set` edits the
lines it names, and leaves the comments and the layout alone. `PUT` takes the
file's text and becomes `ReplaceFile`.

There is deliberately no `PUT` of a JSON object. To write one, the server has to
write out every setting, including the ones the file leaves to the default. A file
that names every default never gets an improved default from an upgrade
(`01-storage-roots.md`). A client cannot tell the two kinds of value apart to avoid
that.

### The TCP listener is refused in the write path

`api_listen` in `node.toml` is off by default. The preflight refused a generation
that set it (`07-hot-reload.md`), until the door carried TLS. Phase 10 lifted that refusal
(`10-web-console/01-console-listener.md`). A build with the `console` feature serves the console on
`console_listen`, and in a build without it the same preflight refuses an address of
`console_listen`. An operator who turns it on reads the refusal
as they apply the change. The other place to put this check is
the startup path alone. Then the change applies, and the server fails to start
months later. The startup path goes through the same preflight, so both refuse.

### The socket is taken by renaming, not by unlinking

Nothing unlinks the name. The server binds a private name of its own, sets the
mode on it, and renames it onto `api.sock`, which is one atomic step. A connection
that is refused, or a name that is not there, means nobody is serving. Any other
failure means the server cannot tell, and it refuses rather than taking over: a
socket somebody else owns answers `EACCES`, and reading that as proof of death is
how a live server loses its name.

Review found the unlinking version stealing a live socket in both of the obvious
orders. Two servers with different state roots can share one runtime directory. One race is left knowingly. Two servers starting at the same instant
both find the name free and both rename onto it. The second wins the name, and the
first says in its log that it is not reachable. Closing it needs a lock over the
probe and the rename together, which needs file locking this workspace does not
depend on. The case is a misconfiguration: two servers of one installation are
already stopped by the state root's lock, and DNS is unaffected either way.

### A change that does not settle says so

A change takes milliseconds and waits for one lock. Past 20 seconds the answer is
a problem document saying the outcome is unknown. Giving up on the wait does not
cancel the work.

The answer carries the command's identifier, which is what makes the uncertainty
resolvable. A client that sent a key sends the change again with it and gets the
outcome. A client that sent none cannot do that: a retry derives a new
identifier once the revision moves. It reads `/api/revisions` instead and looks
for the identifier it was given, which every row carries. The generic 503 from the timeout layer said none of
this. The first version of this paragraph then told every client to retry with a
key it did not have. Both found by review.

### An account is named by its identifier, not by its name

`PATCH`, `DELETE` and the password route take the account's identifier. A name moves. A
rename, plus a name that comes back, sends a request written against the old name to
whoever holds it now. A client that read the list and then acted on a row therefore acts
on a different account. The identifier never moves and is never reused (ADR-021). `GET
/api/accounts` answers with both, so a person works by name and a program works by
identifier. Found by review.

### Every route, in one page

The reference is `manual/api.md`. One section per route: the role it needs, every
parameter with its type, every answer, and a call you can run. It is rendered from the
schema document rather than written, so the routes and answers it lists are the ones this
build declares. `cargo test -p api` compares the committed page with what this build
renders, and refuses a difference.

It sits in the manual because its reader is running the server rather than changing it
(ADR-024). This file stays the design: why the API is shaped this way, and what each
convention costs. The reference says what it is.

### The schema is generated from the handlers

`utoipa` derives the OpenAPI document from the types the handlers use, and the
document is served at `/api/openapi.json`. A test asserts it is generated,
parses, and covers every route: a route without a schema entry is a route nobody
outside can discover.

The document also says how to authenticate, which a derived document does not say by
itself. Both ways in are named: the bearer token and the session cookie, with the routes
that need neither marked as such. Every change names the `x-csrf-token` header, and a
configuration change names `If-Match` and `Idempotency-Key` as well. A read that carries
an entity tag says so. Every problem response says it is `application/problem+json`.
Without all of that the document describes an API that looks unauthenticated, and a
generated client makes calls that cannot work. Found by review.

### Health carries the last refusal

`/health` answers liveness, the running revision, the listen addresses, and the
newest change the server refused. A monitoring system asks the last one. It reports a
change somebody made that the server refused. It is one
indexed row, read on a blocking thread, so a poll every few seconds costs almost
nothing.

The refusal carries its own words, which name a file, a setting and a value, and the route takes
no credentials. Review read that as an open route leaking configuration, and the exposure is real. A member of
the socket's group reads the listen addresses, the refused setting and its value, and which
sources are serving nothing. No account at all. That group is not the administrators: ADR-025
says so, and the first version of this paragraph claimed otherwise.

It stays open, and here is the trade. A supervisor has to ask whether the server is up, and it
has no account to ask with. `tadoru health` is a command inside a container image, with no
credential in it (`04-blocking-and-first-deploy/13-packaging-basics.md`). The group is granted by
an operator, one member at a time, to whoever runs the command line. Nothing secret is in the
answer either way, because secrets are never in configuration (ADR-012). So the worst it carries
is a setting somebody wrote wrong, to somebody the operator let near the socket.

What has to change with a network listener is in the task list below. Liveness stays open there
and the detail moves behind a credential. On an address, the caller is whoever reached the port.

### Reads come from the snapshot, not from the files

A `GET` answers from the published snapshot (`07-hot-reload.md`), which is what
the server is running. Reading the files would answer what is on disk, and the
two differ for the moment between a write and its activation, which is exactly
when somebody is watching.

### Long reads do not block writes

The query log and the statistics endpoints read `telemetry` through its
read-only connection, on a blocking thread. A dashboard asking for a month of
history must not delay a configuration change.

## Tasks

- [x] `api` crate with `axum`, and `ApiState` holding the manager, the snapshot
      and the stores.
- [x] Unix domain socket listener in the runtime directory, mode 0660.
- [x] No accept error ends this listener. It returned every error, and when the API stopped,
      `main.rs` ended the process, so a caller killed between its connect and this accept stopped
      the DNS server. `api::tcp::Failures` holds a copy of the rule of the DNS transports
      (`01-wire-format-and-transports/05-udp-transport.md`), because this crate does not depend on
      `server`, and the socket and the doors of phase 10 use it. Review found this defect beside
      that fix.
- [x] Optional TCP listener, refused. Authentication was the first reason and TLS is
      the one that stands: a token on plain HTTP is a token any machine on the path
      can reuse (ADR-018).
- [x] The open half of `/health` shrinks to liveness with the TLS listener of ADR-018. The
      refused setting, its value and the listen addresses move behind a credential. On an
      address the caller is no longer somebody an operator let near a socket. Review found the
      open route naming a setting, and the trade is written above. Phase 10 does it: a TCP door
      answers `Liveness` with no credential, and the whole report to a credential of any role
      (`10-web-console/01-console-listener.md`, "`/api/health` on a TCP door").
- [x] `GET /api/zones`, which **phase 09** brings with the authoritative zones. A route for a
      file that does not exist answers about nothing. Every other group is served: `server`,
      `node`, `accounts`, `revisions`, `queries` and `health` here, `setup`, `session` and `tokens`
      from `10-auth-tokens.md`, and `blocking` and `clients` from phase 04.
- [x] `POST` to a collection to create, `DELETE` to remove, both as commands. It needs a
      collection, and the first is `/zones` in **phase 09**. Phase 04 brought zones as files an
      operator edits, with no route of their own. So this waits for the phase that owns the API for
      them.
- [x] A multi-file change becomes one `Batch` and one revision. The write path carries `Batch`
      already, and no endpoint changes two files. **Phase 09** brings the first one:
      `POST /api/zones` writes a `zone.toml` and a records file together or not at all. The command
      line already sends such a batch, so the shape is proven and the route is what is missing.
- [x] `PUT` and `PATCH` turning into `Set` and `ReplaceFile` commands.
- [x] `If-Match` as the revision, and 409 with the current one on a conflict.
- [x] `Idempotency-Key` as the command identifier.
- [x] `/revisions` with the history, and `POST /revisions/{n}/rollback`.
- [x] `/health`: liveness, the running revision, and the last failure.
- [x] Problem documents (RFC 9457) carrying the setting and the line.
- [x] `manual/api.md`, rendered from the schema (ADR-024). `cargo test -p api` compares
      the committed page with what the build renders, and
      `TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference` writes it again.
- [x] `utoipa` schema at `/api/openapi.json`, naming both ways to authenticate, the
      forgery, revision and idempotency headers, the entity tag on a read, and
      `application/problem+json` on every failure a handler raises.
- [x] Every answer a handler can give is declared. A script walked each
      `#[utoipa::path]` block against its handler and found 54 missing answers. Most
      were 500 from a store failure, and 429 from the per-credential attempt limit.
      Review found the first one, and the script found the rest.
- [x] A rejection from a body extractor answers `application/problem+json` too. A route
      with no credential uses an extractor of ours around `Json`, and a route that needs
      one reads the bytes after it knows who is calling: a caller told their content type
      is wrong has otherwise learned that the route exists and that nothing checked them
      first. A body that is not JSON, one JSON this route cannot use, a missing content
      type, and a `PUT` body that is not text each answer with a problem document naming
      the part that is wrong. The size limit and the timeout are still the framework's
      bare statuses, because no extractor of ours sees them, and the manual says so.
- [x] No route reads its body or its path before the credential. The guard of the role of
      phase 10 checks the credential and the role on every route, after the route matched and
      before axum reads the path or the body (`10-web-console/01-console-listener.md`, "The guards
      of every door"). It came from review ZW1-06 of the zone routes, 2026-10-19.
- [x] `X-Forwarded-For` honoured only from configured proxy addresses. Phase 10 reads it on a
      TCP door from a peer of `api_trust` alone, and the client counts the failed attempts
      (`guard::Remote`, ADR-089). Nothing reaches the socket through a proxy.
- [x] A request body size limit and a request timeout, and a change that outlasts
      the write timeout answers that its outcome is unknown.
- [x] An `ETag` on every read of the configuration, carrying the revision and its record to send
      back in `If-Match` (ADR-099).
- [x] The entity tag names the record of its revision, and the applier checks it under its lock, so
      a tag from before a restore, a bare revision and a weak tag are a conflict (ADR-099, decided
      by the maintainer on 2026-10-20).
- [x] An array of tables through the JSON body of a `PATCH`. `json_as_value` refuses a JSON
      object, because a table is a group of settings rather than a value. So `[[source]]`,
      `[[block]]`, `[[allow]]`, `[[client]]`, `[[group]]`, `[[regex]]` and `[[forward]]` are sent
      as file text instead. The schema names every one of them, so a caller reads a field they
      cannot set. One change covers all seven: a JSON object becomes an inline table. The cost is
      the layout. A hand-written `[[forward]]` block comes back as `forward = [{ ... }]`, so the
      manual page has to say so (`04-blocking-and-first-deploy/12-reverse-forwarding.md` raised
      it). Built otherwise by task 9 of `10-web-console/03-settings-forms.md` (ADR-092): a list of
      objects replaces the array whole as `[[name]]` blocks, not as an inline array, so the blocks
      that a person wrote stay blocks, and the comment lines above each block stay by place. It
      serves `[[forward]]` and `[[negative_trust_anchor]]` of `server.toml`. The arrays of
      `blocking.toml` and `clients.toml` take the same code with their rules and routes, in
      `10-web-console/05-blocking-and-clients.md`.
- [x] Every closed vocabulary in an answer of the health route, the routes of the blocklist
      sources, the blocking switch and the history is a schema enum rather than a `String`
      with the words in a doc comment. A caller generating a client from `/api/openapi.json`
      got `string` for each of them. Raised by review of `GET /api/clients`, which counted
      eight such fields; the crate now has 32, so the work is split by route. What it built:
      nine enums in `api::routes::vocabulary`, for `DiscoveryUpgrade::upgrade`,
      `CertificateHealth::state`, `ClockHealth::state`, `NegativeTrustAnchorHealth::state`,
      `EmptySource::state`, `LastAttempt::state`, `SourceReport::state`,
      `BlockingState::state`, `Revision::origin` and `Revision::state`. Each is built from the
      type that decides the word, by an exhaustive `match`, and writes the word that the label
      of that type gives, so every answer is the same JSON, byte for byte. `core` takes no
      serde: the schema types live in `api`, as `ZoneHealthState` does. The doc of
      `Revision::origin` named three of its six words, and now names `dynamic-update`, `acme`
      and `witness` too. A test holds every word of each enum to a literal, to the label of
      its type and to the list of the schema. A second test reads each word of the schema back
      to its type, through `from_label` or `from_parts`, or through an `ALL` that `Upgrade`,
      `CertificateState`, `NegativeAnchorState` and `blocklist::record::State` now carry.
- [x] The same for the account, client and query log answers: `AccountRow::role`,
      `Identity::role`, `ClientGroup::sources`, `ClientGroup::mode`,
      `ClientGroup::private_relay`, `Query::source`, `Query::policy`, `Query::block_origin`,
      `Query::kind`, `Redacted::column` and `StillStored::column`. What it built: seven more
      enums in `api::routes::vocabulary`, and `Query::source` and `Query::policy` take the
      `QuerySource` and `QueryPolicy` that the filter of `GET /api/queries` already named, so
      a row and its filter share one set of words. `mode` maps every address shape of
      `Blocked` to `address`, as `Blocked::mode` does. The tests hold each word to a literal
      and to its label, and read each word of the schema back to its type through
      `from_label`, which `state::telemetry::Origin` and `Kind` now offer outside their
      crate. `Blocked` carries its addresses, so one value of each shape stands in for an
      `ALL`.
- [x] The same for the zone answers: `Checkpointed::result`, `Checkpointed::text`,
      `RecordProblem::list` and `RecordRefusal::list`. What it built: `CheckpointResult` and
      `CheckpointText` beside `Checkpointed`, and `RecordList` beside `RecordProblem`, built
      from `zone::EditList`, so `RecordProblem::with_line` takes the list rather than its
      word. Tests hold each word to a literal, and each list to `EditList::label` and
      `EditList::ALL`. `QueryStep::answer` stays a `string`: it names any response code, such
      as `SERVFAIL`.
- [ ] The same for `GET /api/blocking/search`: `Search::policy`, `SearchRule::action`,
      `SearchRule::origin`, `SearchMatch::action`, `SearchMatch::origin` and
      `SearchMatch::effect` (`crates/api/src/search.rs`). They are typed in Rust and named as
      `string` in the schema. The route is designed in
      `10-web-console/05-blocking-and-clients.md`, so the change belongs with that file.
- [ ] `AccountChangeRow::action` as a schema enum. `auth.sqlite` keeps the action as free
      text, so the store has to read it into a closed type first, with an answer for a word
      that this build does not know.

## Testing

- **Every route is in the schema.** Walk the router and assert each path has an
  entry. This is the test that catches an endpoint added without documentation.
  It counts them too, so a path in one list and not the other is a failure. And
  for every documented path, a method the schema names is a method the router
  accepts, and every other method on that path answers 405.
- **A stale `If-Match` is 409**, carrying the current revision, and the file is
  unchanged. A tag of the running revision with another record is stale too, as after a restore,
  and so are a bare revision, a weak tag and a revision with a leading zero.
- **A repeated idempotency key applies once**, and the second response matches
  the first. One key sent with two different bodies applies both, and an empty key
  is refused.
- **A, then B, then A again applies three times.** Without a key and without
  `If-Match`, the same change twice applies twice, and with `If-Match` the retry
  gets the first attempt's answer.
- **A change without a key that was refused is judged again when it is sent again**, and lands
  once the cause is gone. A change without a key that landed answers its first answer to a retry,
  with `If-Match` after a refusal of another change too. Two identical sends behind a refusal are
  each judged, and each refused one adds a row.
- **A read of the configuration carries the revision and its record as an `ETag`**, and that
  value is accepted in `If-Match`.
- **A refusal reaches `/health`** as the last failure, and does not move the
  revision.
- **A TCP listener is refused** by the preflight the write
  path runs, naming the setting to fix. `node.toml` refuses to hold an address
  that is already a DNS listener or the metrics endpoint.
- **A `PATCH` keeps the comments** and a `PUT` replaces the file, which is the
  whole difference between them.
- **A read reflects the snapshot.** `/health` answers the published revision, and
  a `GET` answers the settings that are running.
- **A problem document names the field** for a validation failure, and a file
  that does not parse carries the line.
- **The socket is 0660**, answers, and a second server on it is refused while the
  first is answering. A socket nobody answers on is taken over, tested with a real
  socket that nobody is behind rather than with a plain file.
- **A replay of a refused change is 409** carrying the reason, and two clients
  sending one change at one revision make one revision.
- **The commit runs before the publish**, proved by a hook that reads the published
  revision and finds the one before it.
- **An edit keeps the line endings** the file had, and does not add a last
  newline.
- **`X-Forwarded-For` from an unlisted address is ignored**, and the audit row
  records the real peer (waits for the TCP listener).
- **Creating a zone is one revision**, holding both of its files (waits for
  phase 04).

## References

- RFC 9457 (problem details for HTTP APIs).
- `04-command-write-path.md` - what every mutation becomes.
- `07-hot-reload.md` - what every read answers from.
- `10-auth-tokens.md` - who is allowed to call these.
- [axum](https://docs.rs/axum/), [utoipa](https://docs.rs/utoipa/).
