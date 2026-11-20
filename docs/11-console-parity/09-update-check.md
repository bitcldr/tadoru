# Update Check

Tracked in [#570](https://github.com/bitcldr/tadoru/issues/570).

## What

This feature lets the server check whether a newer release of Tadoru exists, and lets the console
name it after a login.

- `update_check` in `node.toml`, `false` by default, turns the check on.
- While it is on, the server asks the list of releases of the project on GitHub about once a day.
  The request takes the route of the kind `updates` of feature 08.
- `GET /api/info` gains `update`: the newest release that the check found, its link, and whether it
  is newer than the running one. It also gives the time of the last check.
- While the check is off, the server makes no request of it, and `update` is absent.
- The server never downloads or installs a release. It names one, and the operator decides.

## Why

The status icon and the Disk and API tab of This node wait for this feature. The row of
`tadoru-console/docs/07-parity/00-phase.md`, "Where each function goes", is "The update check", on
This node, Disk and API tab, and the status icon. The row "The newest release that the update check
found (11.09)" of `tadoru-console/docs/99-reference/server-requests.md` names the field.

An exit criterion of phase 11 asks two things of the check. It names a newer release of a fake
release feed. And it makes no request while it is off.

Without it, an operator learns of a release with a fix of security only by watching the project.

## Spec

- The REST API of GitHub, "List releases": `GET /repos/{owner}/{repo}/releases`, which answers a
  JSON array, newest first, with `per_page` and `page`. Each release has `tag_name`, `draft` and
  `prerelease`, among other fields. Drafts are visible only to the owner, so an anonymous request
  gets none.
- The same API asks for a `User-Agent`, and limits an anonymous client to 60 requests an hour for
  each address. It answers 403 or 429 past the limit, with `Retry-After` or `x-ratelimit-reset`.
- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html): the grammar of a version in its
  "Backus-Naur Form", and the order of two versions in section 11. A version with a pre-release part
  comes before the same version without it, and build metadata takes no part in the order.

## Design

Crates: `tadoru-core` for the version and the choice of a release, with no IO. `config` for the
settings. `api` for the field of `GET /api/info`, and its types. `tadoru` for the task of the check,
with the connector of feature 08 and the roots of `tadoru/src/trust_store.rs`. `api` never depends
on the binary: the binary writes the report to a pointer whose type is in `api`.

### The settings (decision 340, Q1 and Q3)

Two settings of `node.toml`, because each node runs its own binary:

| Setting                | Default | Range               | What it does                                                    |
| ---------------------- | ------- | ------------------- | --------------------------------------------------------------- |
| `update_check`         | `false` | `true` or `false`   | Whether the server asks GitHub about once a day for a newer release |
| `update_prereleases`   | `false` | `true` or `false`   | Whether a pre-release counts as a newer release                 |

- A node that runs a pre-release counts pre-releases whatever `update_prereleases` says, because it
  already runs one. The manual says so beside the setting.
- The manual says what the request tells GitHub, and what the route tells others (below).

### The feed (decision 340, Q2)

The feed is a constant of the binary: the owner and the name of the public repository of the
project, and the host `api.github.com`. No setting changes it.

**The identity of the repository.** The public repository is `bitcldr/tadoru`, the remote of the
checkout and the home that the maintainer names (ADR-357, which supersedes the name of ADR-347).
The tree named `TadoruDNS/tadoru` and `Tadoru-DNS/tadoru` before that decision, and the project
holds both old names so that nobody else can take one. `Cargo.toml` names `bitcldr/tadoru` as the
home of the project, and every crate inherits the field. The repository is private today, so the
anonymous feed answers 404, and the check fails with `unavailable` until it is public. A 404 does
not tell a private repository from a missing one.

The check follows no redirect and sends no token. So a moved repository fails the check with
`unavailable`, but only while nobody holds the old name. A party that takes a freed old name can
serve a false release to a binary of before the move. So the project keeps every old owner name
held after a move (decision 356).

The server has no release yet: the repository holds no tag `v...`. The console publishes its own
pre-releases in its own repository, which this check does not read. So the check finds nothing until
the first release of the server.

A test hands the task another target through its constructor: a name, a port, a path and the roots
of a test authority. No setting can do that.

### The path of a request (decision 340)

1. Before each page, the task reads the `Routes` of the running revision. Once it has chosen a
   route through a proxy with a user, it reads the password of the proxy of now. So a password that
   changes, or a proxy that a revision adds, applies to the next page (decision 357). The check
   keeps no connection from one page to the next, so it needs no generation of the password
   (feature 08, "A change of the password").
2. The task builds the target: the name `api.github.com`, port 443, and its identity, the same name.
3. It calls `Routes::select(updates, &target)` of feature 08, for each page, as feature 08 does for
   each request.
4. Through a proxy, it calls `outbound::connect_gated` with the name and the gate of its epoch
   (task 11). The proxy resolves it, and this
   machine looks up nothing. It hands the credential for the tunnel alone. Where
   `outbound_proxy_user` is set, it follows feature 08 (review UC-C-003). With no password stored,
   an HTTP proxy gets Basic with an empty password, and a SOCKS5 proxy fails the check with
   `proxy`. A password that does not read fails the check with `proxy` on both kinds. The check
   never goes direct.
5. On `Direct`, it looks the name up on this machine, and calls `outbound::connect_gated` once for
   each address, in turn, until one connects. Each address has 10 seconds of the time of the page.
   That is the one lookup of the check, and it goes to the resolver of this machine. A lookup that
   fails, or a name with no address, fails the check with `connect`.
6. Over the stream, it speaks TLS with `tokio-rustls` and the roots that ACME uses. The certificate
   must name `api.github.com`. Then HTTP/1.1 with `hyper`.

**The new dependencies of the binary.** `tokio-rustls` moves from the dev-dependencies of `tadoru`
to its dependencies. It takes `default-features = false` and the feature `ring`, as the line of the
workspace says (ADR-001). The random parts of the schedule come from `Draw::random` of
`tadoru-core`, which holds `rand`, so the binary takes no `rand` of its own (decision 665). Task 5 adds the edge from the binary to
`outbound`, before task 15 of feature 08 (decision 582). `hyper`, `hyper-util`, `http-body-util`
and `serde_json` are dependencies of the binary today.

**What each party learns.**

- GitHub learns the address of the node, or of the proxy, and the version of the server in its
  `User-Agent`.
- Direct, an observer of the network path sees the address of GitHub and the name `api.github.com`
  in the TLS handshake (SNI). The client of rustls sends no encrypted ClientHello.
- Through an HTTP proxy, the request `CONNECT api.github.com:443` crosses the network to the proxy
  in the clear, as feature 08 says. Through SOCKS5, the name crosses it in the clear too. The proxy
  learns that the node reaches `api.github.com`.
- Direct, the resolver of this machine learns the name `api.github.com`.
- Nothing else goes to GitHub: no name of the node, no setting, no token. Through a proxy with a
  user, the user and the password go to the proxy in the clear, as feature 08 says.

### The request and the answer

The task asks page 1, then the next page, up to 5 pages of 30 releases:
`/repos/<owner>/<repo>/releases?per_page=30&page=<n>`. It builds each address itself from the
constant. It never reads the `Link` header for the next page.

- Each request: `GET`, with `Accept: application/vnd.github+json`,
  `X-GitHub-Api-Version: 2022-11-28` and `User-Agent: tadoru/<version>`. No conditional request: a
  check costs a few requests a day, and the limit is 60 an hour.
- The task stops at a page with fewer than 30 releases, or after page 5. So the check promises the
  newest eligible release among the 150 most recent. The manual says so: a release older than that
  is not seen.
- A redirect is not followed. A request of a page has 30 seconds, and the whole check 2 minutes.
- **A page has a bound of 4 MiB.** Each release in the list carries its notes and an array of
  assets, and each asset carries an object of its uploader of about 1 KiB. A page of 30 releases
  with 20 assets each is about 1 MiB. So 4 MiB holds an honest page with a margin, and still bounds
  a hostile one. A longer body fails the check with `body`, and the client stops reading.
- **The fields.** `serde_json` reads `tag_name`, `draft` and `prerelease` of each release, and
  nothing more. Each is optional in the type. An entry that lacks one, or holds one of another type,
  is skipped, and the page still reads. A body that is not a JSON array fails the page.

**The reasons.**

| What happens                                                      | `reason`      |
| ----------------------------------------------------------------- | ------------- |
| A lookup that fails, a name with no address, or a connect that fails | `connect`  |
| A proxy that refuses, a SOCKS5 proxy with a user and no password, or a password that does not read | `proxy` |
| A TLS handshake that fails, or a certificate that does not name `api.github.com` | `tls` |
| The 30 seconds of a page, or the 2 minutes of the check          | `timeout`     |
| A 404, or a 3xx, which GitHub answers for a repository that moved or that this check cannot read | `unavailable` |
| A 403 with `x-ratelimit-remaining: 0` or `Retry-After`, or a 429  | `limit`       |
| A 403 without those, or any other status                          | `status`      |
| A 200 whose `content-type` is not JSON, a body past 4 MiB, a body that is not a JSON array, or a body that breaks or fails to read after a 200 head | `body` |
| The running version does not read as a version, so no check runs (decision 666) | `version` |

- A 200 with an empty array is a good check with no release.
- A message of failure holds the status or the kind of failure, never bytes of the body and never
  the text of a header. The message of `limit` gives the wait in seconds, a count read from a
  header.

### The version (decision 340)

A tag counts only where it is `v`, then a version, with nothing else. The grammar is the
"Backus-Naur Form" of Semantic Versioning 2.0.0, with these bounds:

- The tag is ASCII, at most 64 bytes.
- `MAJOR.MINOR.PATCH`: each is `0` or a digit 1 to 9 followed by digits, at most 19 digits, read
  with a checked conversion into a `u64`. A longer number is refused, not wrapped.
- A pre-release part after `-`: identifiers split by `.`, each one or more of `[0-9A-Za-z-]`. A
  numeric identifier has no leading zero and at most 19 digits. The part is at most 48 bytes.
- A tag with build metadata, after `+`, is refused, so two tags never name one version.
- The running version is `RELEASE_VERSION`, the release version of the binary (ADR-358, task 7), so
  a node on a dev build counts pre-releases. Its build metadata, where it has any, takes no part in
  the order, as section 11 says.
- Every refusal is a value, never a panic.

The order is section 11, written as a small function of our own in `tadoru-core`. Its tests:

- A table of the examples of section 11, in order, and a table of pairs that are equal.
- A property, on arbitrary bytes: the parser never panics, and never takes more than the bound.
- A property, on generated versions: the order agrees with a plain reference in the test that
  compares the parts one by one, it is total, and it is the reverse of itself with its arguments
  swapped.
- A test of each property changes the order in a known way, such as reading `alpha.10` before
  `alpha.9`, and finds that the property fails. So no property can pass in silence.
- The property tests run 10,000 cases each, as the bounded smoke run of the parser.

### Which release counts (decision 340, Q3)

- A draft is skipped.
- A release is a pre-release where its tag has a pre-release part, or where the feed says
  `prerelease: true`. Both make it a pre-release: a tag `v2.0.0-alpha.1` with `prerelease: false`,
  and a tag `v2.0.0` with `prerelease: true`.
- A pre-release counts where `update_prereleases` is `true`, or where the running version has a
  pre-release part.
- The newest release is the counted one with the highest version. It is newer where it is higher
  than the running version.

**Its link.** The link is built from the tag, never read from the feed:
`https://github.com/<owner>/<repo>/releases/tag/v<version>`. The tag passed the grammar, so it holds
no `/`, no `.` segment and no character to escape. `html_url` and the text of a release, its name
and its notes, are never read, so nothing of them reaches the console.

**What the check keeps.** The slot of the report keeps the last good check as two picks: the newest
counted release where pre-releases count, and the one where they do not. Each pick comes from the
whole set of that check, every release that passed the grammar with its two flags. The running
version does not change while a process runs, so a later change of `update_prereleases` needs no
more than these two picks. A revision that changes the setting shows the other pick, with no
request. A failure keeps the picks. A revision that turns the check off drops them, so a check that
is turned on again starts from nothing.

### Who runs the check (decision 340)

One task owns the schedule, each request and its connection. The connection of hyper is driven
inside the same task, in one `select!` with the request, and never spawned.

- **What stops with the task.** A cancel drops the connection, the tunnel, TLS and the body at once.
  A lookup of the name on this machine runs on the blocking pool of tokio, which no cancel stops: it
  finishes there, to its own end, and nothing reads its result. The test of a cancel during a lookup
  drives a lookup fixture, and proves that no result of it is read.
- **`ReleaseCheck` holds the runtime.** It holds a `tokio::runtime::Handle`, as the listener set
  does, and starts and stops its task through it. The commit of the start runs outside any
  `runtime.enter()` (`tadoru/src/main.rs`), so a bare `tokio::spawn` there has no runtime and
  panics.
- **`apply` is synchronous, infallible and quick.** `ReleaseCheck::apply(check)` takes `None`
  while the check is off, and the choice of `update_prereleases` while it is on, so an off check
  has no choice (decision 666). It spawns or aborts through the handle, moves the epoch and writes
  the report, and returns. It does no IO, no asynchronous wait and no join of a task, and it never
  fails. It can wait for the mutex of the report while a holder ends its step. A holder of the
  mutex does a compare, then a store or one poll of one step, which makes only calls that do not
  block (review UC-C-001).
  The commit is code that must not fail, under `Live::hold()`.
- **Where it runs.** Inside `Reload::commit`, under the publishing lock of `Live`, before the
  pointer of the snapshot moves. So it runs in the order of the revisions, the start included. It
  does not read a `watch`, which can skip a value, so a quick off and on is seen as two changes.
- **On, from off:** the task starts, with a new epoch, and the report is `waiting`.
- **Off, from on:** the task is cancelled, the epoch moves, and the report goes.

**The epoch and the report are one value.** A `Mutex<(epoch, Option<Report>)>` holds both, so a
compare and a store are one step. `abort` takes effect only at the next yield of the task, so a task
can reach its publish after `apply(None)`.

- `apply` moves the epoch and writes the report under the lock.
- The task publishes under the lock, and only where the epoch that it carries is the epoch of now.
  So a task that `apply(None)` stopped, and then `apply(Some)` replaced, cannot publish its report,
  even where it reached its publish after `apply(None)`.
- Once `apply(None)` returns, no new connection of the check starts, and no request is handed to
  hyper (decision 666). Each step that sends something runs its first poll under the lock, and only
  where the epoch is the epoch of now: the lookup, each connect, and the TLS handshake. The first
  poll of a connect makes its non-blocking `connect` call. The hand-off of the request is a call of
  `send_request` under the lock, which only puts the request in the queue of the connection. A
  request whose bytes hyper is already writing can finish, and the epoch refuses its result.
- Through a proxy, `outbound::connect_gated` takes the gate as a hook. The open of the socket to the
  proxy runs its first poll under the lock. Each write of the tunnel request runs each of its polls
  under the lock: the `CONNECT` of HTTP, and the greeting, the login and the `CONNECT` of SOCKS5.
  A write can wait for the socket between two polls, and the lock is let go at the end of each
  poll. So once `apply(None)` returns, no new write of a tunnel request reaches the socket. Bytes
  that an earlier poll gave to the system can still reach the proxy (review RC-A-001, task 11).
- The direct path takes the same hook for the open of each address. No `Gate::start` wraps a
  connect, because the inner gated open would lock the mutex again on the same thread.
- Under the mutex, the task does a compare, then a store or one poll of one step. That poll
  makes only calls that do not block, and never waits for IO. It can take the internal locks of
  tokio, of its timer, its reactor and its blocking pool, and TLS can work on messages of the peer
  that already came, so a hold has no fixed bound of time (reviews RC-X-003 and RC-A-002). The task
  never awaits under the mutex, takes no other lock of this server, and never takes the publishing
  lock of `Live` while it holds it. `apply` runs under the publishing lock, and waits for the mutex
  while a holder ends its step. So the two locks never wait on each other (review UC-C-001).
- A drop of `ReleaseCheck` moves the epoch before it aborts the task, so the drop refuses a publish
  as `apply(None)` does (review RC-P-002).

**A short window.** `GET /api/info` reads the snapshot and then the report. Take the moment between
the commit of a revision that turns the check off and the move of the pointer of the snapshot. A
read then can find the old snapshot, with the check on, and no report. It then shows
`state: "waiting"` for that moment. The next read is right. `GET /api/info` shows `update` only
where `update_check` is on in the snapshot that it reads. `UpdateSlot::update(enabled)` gives that
answer from `update_check` of the snapshot of the reader (review RC-P-003).

**The route.** Each page reads the `Routes` and the credential of now before it starts, as above. A
revision that changes the proxy applies to the next page.

### When it runs (decision 340, Q4)

**The deadlines are of a type that cannot hold a wall time.** Each deadline of the schedule is a
`tokio::time::Instant`, in the types. The wall clock is read only through a clock that the task is
given, for `checked_at`, `good_at`, and the date of `Retry-After`. So a jump of the wall clock moves
no deadline, and on a paused clock a test can show it.

**The schedule is a pure function** in `tadoru-core`: from the count of failures in a row, the wait
that GitHub named, and a random draw, to the next wait. A named wait can be absent. The task calls
it, and the tests of it need no runtime.

- **The first check** runs 1 to 10 minutes after the task starts, at a random moment.
- **After a good check**, the next runs 24 hours later, plus a random part of up to one hour. So two
  checks are at most 25 hours apart.
- **After a failure**, the wait is the back-off: 1 hour after the first failure in a row, then 2, 4,
  8, 16, and 24 at most. A random part of up to a quarter of it comes on top.
- **After a failure of `limit`**, the wait is the larger of the back-off and the wait that GitHub
  names, with a random part of up to a quarter of that larger wait on top. So a wait is never
  past 30 hours (decision 389). `Retry-After` comes first, as seconds or as a date of HTTP.
  `x-ratelimit-reset` comes next, as seconds since 1970.
- **A wait that GitHub names** is read once, at the answer, by `retry_after` and `http_date`, which
  move from `acme/src/client.rs` to `tadoru-core`, with the calendar helper `days_from_civil` of
  `acme/src/der.rs`. Both clients then use one reader, and `tadoru-core` gains no edge to `acme`. It
  reads the IMF-fixdate form and the two obsolete forms of RFC 9110 section 5.6.7: the RFC 850
  form, whose two-digit year is the latest year that is not more than 50 years after the present,
  and the asctime form, whose day of one digit has a space before it (task 9). A valid IMF-fixdate
  reads as it did in `acme`. A malformed one is refused (review UC-C-002). Today an hour, a
  minute or a second below 0 passes, because the reader checks the upper bound alone, and `hour * 3600` can then overflow. The moved
  reader refuses a field with a sign or out of its range, and a day past the end of its month. It
  computes with checked arithmetic. The seconds are ASCII digits alone, so a sign is refused, and
  `acme` now ignores `+120`, which it read as 120 seconds before. A number past `u64::MAX` reads as
  `u64::MAX` seconds, as a cache reads a delta past its bound (RFC 9111 section 1.2.2, review
  RT-A-001). A date is turned into a span from the wall clock of that moment,
  with checked arithmetic, and then lives on the monotonic clock. A value that does not read is
  ignored. A span below 0 is 0, and one past 24 hours is 24 hours. That clamp is the update check's,
  outside the shared reader, so `acme` keeps the waits that it reads today.
- The random draw comes from `rand`, through `Draw::random` of `tadoru-core`.
- The result lives in memory alone. A restart starts again with no result.

The random parts spread the checks of one node over time. They do not keep many nodes behind one
address under the limit of GitHub. While the feed holds fewer than 30 releases, a check is one
request, and some checks get a 403 past about 60 such nodes. Once a check reads 5 pages, that
happens past about 12 nodes. The back-off takes them. The manual says so.

### What the console reads (decision 340, Q5)

`GET /api/info`, any role, gains `update`, present only while `update_check` is on. `latest` is the
version without its `v`, such as `1.2.0` or `1.3.0-rc.1`. Its shape in each state:

| State                                       | Fields                                                           |
| ------------------------------------------- | ---------------------------------------------------------------- |
| Before the first check                      | `state: "waiting"`                                               |
| A good check, no release                    | `state: "ok"`, `checked_at`, `newer: false`                      |
| A good check, a release                     | `state: "ok"`, `checked_at`, `latest`, `url`, `newer`            |
| A failure, no good check yet                | `state: "failed"`, `checked_at`, `reason`                        |
| A failure after a good check with no release | `state: "failed"`, `checked_at`, `reason`, `newer: false`, `good_at` |
| A failure after a good check with a release | `state: "failed"`, `checked_at`, `reason`, and `latest`, `url`, `newer` and `good_at` of the good check |

- `checked_at` is the time of the last check, good or failed, and `good_at` the time of the last
  good one, each in seconds since 1970.
- `reason` is one of the reasons of the table above.
- The OpenAPI document gives an example of each state.
- `api` makes no request. The binary writes the report to the pointer, whose types are in `api`.

**The choice of a permission.** `GET /api/info` takes any role that has a session or a token, and no
anonymous client. The field tells a viewer whether the check is on, and what it found. That is new
to a viewer: today a viewer sees the version and not the state of a check. The design chooses it on
purpose, so that a viewer of the console also learns of a release. ADR-347 records it.

### What an operator sees

- With the check off: no request, and no field.
- With it on: the field in `GET /api/info`, and one line in the log for each new release that it
  finds.
- A check that fails: `state: failed` with its reason, and a warning in the log, once for each kind
  of failure in a row.
- `manual/configuration.md` gains the two settings. Beside them it says:
  - that a node on a pre-release counts pre-releases whatever `update_prereleases` says
  - the first wait of 1 to 10 minutes, the next check up to 25 hours later, and the back-off
  - that a failure keeps the last good result, marked failed
  - that an empty feed is a good check with no release, and that the server has none yet
  - what the request tells GitHub, a proxy, the resolver of this machine and the network path
  - that only the 150 most recent releases are read
- `manual/troubleshooting.md` gains a row for each `reason`.

### Failure and crash points

1. GitHub is down, or the proxy refuses: `state: failed`, and the check tries again after its
   back-off.
2. GitHub limits the address: the check waits for the larger of the back-off and the wait that it
   names.
3. A body that is too large, or that does not parse: `state: failed` with `body`.
4. A revision that turns the check off during a request: the task is cancelled, the request is
   dropped, and `update` goes. A request of the old task cannot publish later. A lookup that runs
   finishes on the blocking pool, and nothing reads it.
5. A crash or a restart: nothing of this feature is state.

### What task 5 built

The module `tadoru/src/release_check.rs`, with the plan review UF-P-001 to UF-P-008 folded in
(decision 582). No task runs it yet.

- `Feed::check(&Way, wall)` gives the releases whose tag passed the grammar, drafts included, or one
  `Failure` with its `Reason`. `Feed::github(roots)` is the feed of the project, and a test alone
  names another target. `link(&Version)` builds the link from `OWNER`, `REPOSITORY` and the version.
- `Way` holds the routes and the password as two handles that the clones share. Each page reads the
  routes again, and reads the password only once it has chosen a route through a proxy with a
  user. The check keeps no connection, so it needs no generation of the password. Task 15 writes
  the live routes and the credential into a `Way`.
- A refusal of the selector, which the constant target never meets, is `proxy`, with no socket.
- Direct, the addresses of the lookup are tried in the order of the resolver, one after the other,
  with no rule on public addresses. Each address has 10 seconds of the time of the page, so an
  address that never answers, such as one on a broken path of IPv6, leaves time for the next
  (review UF-A-002). A private or a loopback answer is connected to, and TLS then refuses a peer
  that lacks the certificate of the name.
- The head of an answer has a bound of 64 KiB (`max_header_size` and `max_buf_size` of hyper). A
  head that does not read is `status`. A body that breaks or fails to read after a 200 head is
  `body`.
- A `content-length` past 4 MiB is refused before the body is polled. Every value counts: a second
  field, and each length of a list such as `5000000, 5000000`, which hyper takes where they agree.
  The read also refuses a body whose least size, which hyper sets from the length, passes 4 MiB,
  before its first poll. Otherwise the read stops at the first frame that passes 4 MiB, and polls
  no frame after it. Every value of `content-encoding` must be `identity` (reviews UF-001 and
  UF-002).
- The reader of the body builds no tree. A scan of the bytes first refuses a nesting past 32, since
  the skip of a value of `serde_json` has no bound of its own. Then `serde_json` reads the array
  with each element as a borrowed `RawValue`, which it skips by the grammar. So a number such as
  `1e400` in a field that is not read fails nothing. Each element is read again as an object of the
  three fields. A key that comes twice skips the entry. A page of more than 30 elements, skipped
  ones included, is `body`, so the bound of 150 releases holds against any answer.
- The deadline of a page is checked before each step, around each await, and after the parse.
  tokio polls a step before its timer, so a step that is ready at or past the deadline is still
  refused. The timer cuts an await and not the parse: the check after the parse refuses one that
  ends late, whether it read the page or failed (review UF-003). The end of the page ends a direct
  connect at once. The end of the share of one address moves to the next.
- The wait that a failure of `limit` names reads the wall clock once. `Retry-After` comes first,
  and `x-ratelimit-reset` where it is absent or does not read. A 403 with `Retry-After` present is
  `limit` even where its value does not read.
- `serde_json` gains its feature `raw_value` in the binary alone.

### What task 6a built

`api::info::UpdateSlot` in `crates/api/src/info/update.rs`, with no caller yet.

- One mutex holds the epoch and what the check found: nothing while the check is off, and while it
  is on, the choice of `update_prereleases`, the last good check, and the failure after it. The
  report `Update` is built from these at each read, so it takes only the six shapes of the table.
- The last good check is kept as its two picks, the newest release where pre-releases count and
  where they do not. The running version does not change while a process runs. So a later change of
  the setting needs only these two picks. A new choice is a store of the choice alone.
- `start` and `stop` move the epoch. `restart` moves it and keeps the report, for a task that ended.
  `publish` compares and stores in one hold of the lock. `holding` runs a step under the lock, where
  the epoch is the epoch of now. The step makes only calls that do not block, and takes no lock of
  this server. It can take the internal locks of tokio, so a hold has no fixed bound of time
  (reviews RC-X-003 and RC-A-002).
- `update(enabled)` takes `update_check` of the snapshot that the reader loaded: absent where it is
  off, and `waiting` where it is on and the slot holds nothing (review RC-P-003).
- `UpdateReason` has a ninth word, `version`, for a running version that does not read (decision
  666). The check then does not run.

### What task 6b built

`ReleaseCheck` in `tadoru/src/release_check/task.rs`, with no caller yet.

- `ReleaseCheck::new(runtime, feed, way, running)` reads the running version once, at the start.
  Where it does not read, `apply` with the check on starts no task, and the report is `failed` with
  `version` at the wall time of that call, with a warning. A test holds the version of this build
  to the grammar.
- `apply` moves through three states: off, on with a task, and on with none, for a version that
  does not read. On to on is a new choice and no request. Where the task has already ended when
  `apply` looks, which only a panic does, it starts a new task under `restart`, and the report stays
  (review RC-P-004). A task that panics after that look waits for the next revision.
- The task waits, checks, publishes, and again. Each deadline is a `tokio::time::Instant`, and the
  wall clock is read after the check for `checked_at`, and in the feed for a date of `Retry-After`.
  A failure of the gate is `Reason::Stopped`, which no report shows: the task that meets it ends.
- The log has an info line for a newer version, and names it again only after another one is named
  (review RC-P-009). A warning comes for each kind of failure in a row, and a good check resets it.
- The wall clock and the draws are enums with one variant for a test, as `Net` is, so no closure and
  no trait carries them. A probe of the deadlines and a synchronous pause exist only in the tests of
  the binary.

### What task 10 built

The fuzz target `feed_page` in `tadoru/fuzz/`, a fuzz workspace of the binary. The binary has no
library, so the target compiles `answer.rs`, `body.rs` and the oracle with `#[path]`, as the fuzz
targets of `api` include their oracles. The other way, to move the reader into a crate that has a
fuzz workspace, would move `Failure` and `Reason` with it and add a dependency for a reader that
only the binary calls, so the code stays where it is, and the reader does what it did.

- The oracle is `body/oracle.rs`, which the unit tests and the target share. It holds the rules
  of `page` against a second reader: it never panics, a body of an array of at most 30 elements
  nested at most 32 deep is never refused, any other body is refused with the reason `body` and a
  message of a kind and numbers, and the releases are those that a reader which keeps every member
  of an object finds in the first 30 elements.
- `body/regressions.rs` writes the seeds with `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p tadoru
  seeds`, holds them to their files, and replays `tadoru/fuzz/regressions/feed_page/` and the
  seeds under `cargo test`. The four files of the directory were written by hand, from the rules
  of the reader: no crash has been found yet.
- Task 10a put the target in `ci.yml` and `nightly-fuzz.yml`, as the crate `tadoru` with a `dir` of
  `tadoru`, and `fuzz_schedule.rs` reads `tadoru/fuzz/` too.

### What task 7 built

The settings, the call of the check in each commit, and the field, with the plan pass UC-P-001 to
UC-P-006 folded in (decision 816).

- `update_check` and `update_prereleases` in `node.toml`, both `false`, and neither waits for a
  restart. They are independent: the choice of pre-releases is kept while the check is off.
- The start builds the check through `release_check()` in `tadoru/src/main.rs`, on the way of
  `updates` of the handles of feature 08 (`Ways::updates`), with the feed of the project and
  `RELEASE_VERSION`. `Reload` holds it, and `Process` of `api` holds its slot, so the field exists
  only where the start handed the check to both.
- `Reload::commit` turns the check off before it sets the routes of the revision, and on after
  them (review UC-P-002). So no page of the check starts on the routes of a revision that has it
  off, and a check that a revision turns on starts on that revision's routes. A test hook sees the
  order; the race between threads that it guards is not one that a test can force.
- The stop closes the check for good, in `run()` right after the stop is chosen, before the stop
  of the expiry sweep and of the zone clock, which can wait for a writer (reviews UC-P-003,
  UC-X-101 and UC-A-102). So a revision that a writer commits during the stop starts no check. The
  stop in `start` closes it again, for a run that ended before it chose its stop, such as on a
  signal before the serve. An early stop
  of the start needs no such step, because it stops the runtime at once, and the task with it. A
  lookup that already runs on the blocking pool can finish, and nothing reads it.
  A test holds `wind_down`, which closes the check before the waits of the stop. No test drives
  `run`, so review alone holds that `run` calls it (review UC-Y-102).
- `Process::info` takes the `node.toml` of the snapshot that the reader loaded, and gives `update`
  only where `update_check` is on there. The handler loads the snapshot first and the slot second.
  Test hooks around the load hold that order through the real handler (review UC-P-004).
- The OpenAPI document gives seven examples of the answer: the check off, and the six states. A
  test holds each to the object written by hand and to what the slot gives.
- `CONTRACT_VERSION` stays `3`: an optional field breaks no client.
- A test of the binary runs it in a user and network namespace of its own, with `update_check` on
  (review UC-P-001). The feed is fixed, so that is what keeps its request from GitHub. It skips
  where the host gives no such namespace, as the test of a gone device does. The unit tests run the
  check of the start to a finished check against a fake feed.

### The ADR this feature needs

ADR-347, after ADR-346 of feature 08. Its title: "The server can ask GitHub about once a day for a
newer release, off by default, and never installs one". Its points:

1. Off by default, a setting of each node.
2. One fixed feed, the releases of the public repository of the project, `bitcldr/tadoru`, which
   the maintainer named (ADR-357, which supersedes the name of decision 351). Through the route of
   `updates`, with bounded pages and
   bodies, no redirect and no token.
3. What the request tells GitHub, a proxy, the resolver of this machine and the network path: the
   name in the TLS handshake, and the request to the proxy in the clear. Nothing else goes.
4. A release counts by a tag of a bounded grammar, its flags of pre-release are both read, and its
   link is built from its tag.
5. One task owns the check, through the runtime handle. The epoch and the report are one value under
   one lock, so a stopped task cannot publish. `apply` runs in `Reload::commit`. It does no IO, no
   asynchronous wait and no join, and it never fails.
6. Any role reads the result in `GET /api/info`, by choice.
7. The server names a release, and never downloads or installs one.

### Decisions

1. 340 (Zeus, on autopilot, for the review of the maintainer): Q1 to Q5 take pick A, with the
   conditions of the plan pass. Eligibility reads the parsed version and the flag of the feed
   together. The retries have their own random part on the monotonic clock. The design makes no
   claim that the delay at a start saves many nodes behind one address. The field of `GET /api/info`
   is recorded as a chosen permission. The maintainer gives the identity of the public repository
   before ADR-347.
2. 351 (the maintainer, 2026-11-07): the check reads the public repository `TadoruDNS/tadoru`, the
   name of the remote of the checkout. `Cargo.toml` and the docs change to match it in task 2.
   Superseded by ADR-357 (the maintainer, 2026-11-13): the repository carries `bitcldr/tadoru`
   again, and the feed and the files name that.
3. 355 to 357 (Zeus, on autopilot, for the review of the maintainer, review A347-A-001, A347-A-002
   and A347-A-007): GitHub gives `TadoruDNS/tadoru` for the three names of the tree. The project
   keeps every old owner name held, and a request by the id of the repository is rejected. The
   check selects its route before each page.

4. 582 (Zeus, on autopilot, for the review of the maintainer): the plan review of task 5,
   UF-P-001 to UF-P-008, and its four questions, as "What task 5 built" says.
5. 591 (Zeus, on autopilot): the reader of a page gets a fuzz target in task 10. Task 5 holds it to
   property tests alone, because the binary has no fuzz workspace.
6. 665 and 666 (Zeus, on autopilot): the plan pass of task 6, RC-P-001 to RC-P-009. The binary takes
   no `rand`. The slot lives in `api`. Once the check is off, no step of it starts. A drop moves the
   epoch first. An empty slot reads `waiting` while the check is on. A restart keeps the report. A
   version is named once until another one is. Task 6 is two commits, 6a and 6b.

## Tasks

Each task that adds a setting gives it a rule in `Node::RULES` and a row in
`manual/configuration.md`. It writes `manual/api.md` again, whose lines count in its estimate. It
also writes fresh seeds of the fuzz targets `setting_write` (`config`) and `settings_body` (`api`).
The parts land dormant, and the last task turns them on with the settings. Each task is one commit
of about 400 changed lines of code and docs, with its tests on top. The estimate of each is in
brackets.

- [x] 1. Docs: this feature file, with the row of phase 11 in `docs/README.md`. [docs]
- [x] 2. Docs: the identity of the public repository, from the maintainer, and ADR-347 in
      `docs/00-project/02-decisions.md` with that identity. [about 100] The maintainer named
      `TadoruDNS/tadoru` (decision 351, review UC-P-010), and `bitcldr/tadoru` on 2026-11-13
      (ADR-357), which is the name the files carry now. `Cargo.toml`, the CI badge of
      `README.md`, the clone commands of `manual/building.md` and `manual/install.md`, and the
      `Documentation=` lines of `packaging/tadoru.service` and
      `packaging/tadoru-clock-chrony.service` name it too.
- [x] 3. `tadoru-core`: the version, its grammar and its bounds, the order of section 11, and the
      choice of the newest release from a set with its flags and the running version. No IO. Tests:
      - the tables of section 11, and the pairs that are equal
      - a tag with build metadata, a leading zero, 20 digits, an empty identifier, a byte that is
        not ASCII, and a tag past 64 bytes: refused
      - each mismatch of the tag and the flag: a pre-release
      - the running pre-release counts pre-releases with `update_prereleases` off
      - the properties above, with a test that each can fail [about 350]
- [x] 4. `tadoru-core` and `acme`: `retry_after`, `http_date` and `days_from_civil` move from
      `acme` to `tadoru-core`, and `acme` calls them. A valid date reads as today, and a malformed
      one is refused, with checked arithmetic (review UC-C-002). The schedule of the check as a
      pure function: from the failures in a row, a named wait and a random draw, to the next wait.
      Tests:
      - the tests of `acme` on `Retry-After` and on the dates of a certificate pass unchanged
      - named regressions, each refused with no panic: `Mon, 01 Jan 2024
        -9223372036854775808:00:00 GMT`, a negative minute and second, a field with `+`, a day of
        0, and `Fri, 30 Feb 2024 00:00:00 GMT`
      - property: `http_date` never panics on arbitrary text, and agrees with a reference that
        writes a time as IMF-fixdate and reads it back
      - property, on structured dates: take a valid date and replace one field. A value out of its
        range, a sign, `i64::MIN`, `i64::MAX` and 21 digits: each is refused, with no panic
      - a `Retry-After` of `u64::MAX`, a date in the far future, and a value that does not read
      - the back-off, its random part, and the larger of it and a named wait [about 300]
- [x] 5. `tadoru`: the request of the pages through the route of `updates`, with the bounds of a
      page, of a body and of the time, the reading of the answer, the reasons, and the link built
      from the tag. The route and the credential read before each page. `tokio-rustls` with `ring`
      moves to the dependencies of the binary. No task runs it yet. Needs the connector of feature
      08 (its tasks 3 to 6). Tests against a fake feed:
      - through a fake proxy of each kind, with the feed under a name of `.invalid` that the proxy
        maps to it: the check reads it, and the lookup fixture and the direct connect are never
        called.
      - direct, through the lookup fixture of the test, and a lookup that fails: `connect`
      - a proxy that fails, a host of the bypass list, and a change of the route between two checks
      - with a user set and no password: an HTTP proxy gets Basic with an empty password, and a
        SOCKS5 proxy fails with `proxy` (review UC-C-003)
      - with a user set and a password that does not read: `proxy` on both kinds, with no direct
        connect
      - a 200 with a release, an empty array, a 404, a 301, a 403 with `x-ratelimit-remaining: 0`, a
        403 without it, and a 500, each with its reason.
      - a 200 that is not JSON, a body past 4 MiB, and a body that is not an array: `body`
      - a page shaped like a real one, with notes and assets, that reads within the bound
      - a page with a draft whose `published_at` is null, and an entry with a field of another type:
        the page reads, and the entry is skipped
      - each flag through the reader on its own, into `ReleaseFlags`: an entry with `draft: true`
        alone, and one with `prerelease: true` alone, each against the control of an entry with
        neither (review VR-A-002)
      - an eligible release on page 2, and a stop at page 5
      - a redirect: not followed
      - the request carries the `User-Agent` and nothing of the node beyond it
      - the owner and the name of the feed constant match those of `env!("CARGO_PKG_REPOSITORY")`
        [about 400]
- [x] 6. `tadoru` and `api`: `ReleaseCheck` with its runtime handle, and the task that owns the
      check and its connection. The epoch and the report under one lock, the deadlines as `Instant`,
      the kept set, and the types of the report in `api`. The binary takes no `rand` of its own:
      `Draw::random` of `tadoru-core` draws (decision 665). No commit calls it yet. Two commits
      (decision 666):
      - [x] 6a. `api`: `UpdateSlot`, which holds the epoch and what the checks found under one
            mutex, and the report `Update` with the six shapes of its table. Tests: each shape, a
            publish of an old epoch, a stop that drops the kept result, a new choice and a restart
            that keep it, the field for a snapshot with the check on and off, and the compare and
            the store under one hold of the lock (review RC-P-005) [about 300]
      - [x] 6b. `tadoru`: `ReleaseCheck` and its task, and the gate that each step of a check
            starts under. Tests, on a paused clock:
            - a cancel during the tunnel, TLS and the body: nothing runs on. A cancel during the
              lookup fixture: no result of it is read
            - a hook pauses the task at its publish, before it takes the mutex of the report.
              `apply(None)` and `apply(Some)` run to their end. The task then resumes, takes the
              mutex, and its publish is refused: nothing of the old epoch shows (review UC-C-001)
            - a hook pauses the task after TLS and before the hand-off of the request. `apply(None)`
              runs to its end, and the feed reads no request (review RC-P-001)
            - a drop of the check while the task waits before its publish: nothing shows (review
              RC-P-002)
            - two calls in a row, off then on: both are seen
            - a jump of the injected wall clock moves `checked_at` and no deadline, and a date of
              `Retry-After` reads the injected wall clock (review RC-P-007)
            - a change of `update_prereleases` picks again from the kept set, with no request, and
              a running pre-release counts pre-releases
            - a task that panicked starts again at the next revision, and keeps the report (review
              RC-P-004)
            - the log lines: each kind of failure in a row once, and each newer version once until
              another one is named (review RC-P-009) [about 350]
- [x] 7. `config`, `api` and `tadoru`: `update_check` and `update_prereleases`, the call of `apply`
      inside `Reload::commit`, and the field `update` of `GET /api/info` with its states and their
      examples. The running version is `RELEASE_VERSION`, not `CARGO_PKG_VERSION` (ADR-358). Needs
      feature 08 task 15, so that the check never goes direct where a proxy covers
      `updates`. `manual/configuration.md`, `manual/troubleshooting.md` and `manual/api.md`. Tests:
      - on a paused clock, with the check off at the start: past 10 minutes and past 25 hours, a
        fake feed counts no request. The control, on the same clock and setup with the check on,
        counts at least one.
      - on a paused clock, a good check, then a revision that turns it off: no request past 25
        hours, and the field goes at once
      - a start with `update_check = true` already in `node.toml`: the server starts, and the check
        runs
      - through the real settings: `outbound_proxy` with the default `outbound_proxy_for`, and the
        feed under `.invalid` through a fake proxy. The check reads it, and the lookup fixture and
        the direct connect are never called
      - `updates` taken out of `outbound_proxy_for`: the check goes direct
      - a revision that adds the proxy: the next check takes it
      - a revision that adds a proxy between page 1 and page 2: page 2 goes through it
      - each state of the table, with a viewer, an operator and an admin, and a 401 with no
        credential
      - a forced interleaving: the commit that turns the check off clears the slot, and a read
        that loads the old snapshot before its pointer moves shows `waiting` (review RC-P-003)
        [about 400]
- [x] 11. `outbound` and `tadoru`: the tunnel request of a proxy starts under the gate of the
      check too, so that through a proxy no new write of a tunnel request reaches the socket once
      `apply(None)` returns (review RC-A-001, decision 669). A new `outbound::connect_gated` takes
      a hook. `connect` keeps its signature, and calls `connect_gated` with a hook that always runs
      the step. The open of the socket runs its first poll inside the hook. Each poll of each tunnel
      write runs inside it: the `CONNECT` of HTTP, and the greeting, the login and the `CONNECT` of
      SOCKS5 (review TG-P-001). The check passes the gate of its epoch as the hook, on the direct
      path too, and no `Gate::start` wraps a connect. Tests: a stop before the first tunnel write,
      for each kind, leaves the proxy with no byte of the tunnel. Each point where the gate closes
      in a handshake, and a write driven by hand through a first poll that writes nothing or a
      part. Task 11 comes before task 7, because it uses nothing of task 7 (decision 735). [about
      250]
- [x] 8. Docs: the template of `docs/00-project/04-doc-style.md` names `bitcldr/tadoru` (ADR-357),
      and so do the issue and milestone links of the feature files. The template named it already,
      and the commit of ADR-357 moved the links. The "Tracking on GitHub" part of `AGENTS.md` is for
      Zeus and the maintainer.
- [x] 9. `tadoru-core`: `http_date` reads the two obsolete forms of RFC 9110 section 5.6.7 too.
      The RFC 850 form needs the rule for a two-digit year more than 50 years ahead. The asctime
      form pads its day with a space. Both need refusal tests as the IMF-fixdate form has, and
      the deviation lines of this file and of `06-acme.md` go. Review RT-C-004, decision 390.
      `http_date` takes the present as a second argument, in seconds since 1970, for the
      two-digit year. [about 150]
- [x] 10. `tadoru` and fuzz: a fuzz target of the reader of a page of the feed, in a fuzz workspace
      of the binary, or with the reader moved into a crate that has one. Its seeds, a bounded run
      of 60 seconds, its row in `01-wire-format-and-transports/08-fuzzing.md`, and its directory
      of regressions under `cargo test`. Decision 591. [about 150] Built in a fuzz workspace of the
      binary, `tadoru/fuzz/`, as "What task 10 built" says. Its place in `ci.yml` and
      `nightly-fuzz.yml` is task 10a.
- [x] 10a. `.github` and `crates/dns-proto/tests/fuzz_schedule.rs`: the two workflows run the
      target `feed_page` of `tadoru/fuzz/`, and the test that holds the matrices to the fuzz
      workspaces reads `tadoru/fuzz/` too, as it reads `crates/*/fuzz/`. [about 60]

Notes for Zeus:

- 12 tasks: 2 of docs, 1 of an ADR, 9 of code and tests. Task 10, the fuzz target, is of medium
  risk, and so is task 10a (CI and one test only, about 60 changed lines). Of high risk: 2 (an ADR), 4 (a reader of
  network input moved), 5, 6, 7 and 11 (a request to a third party from a setting, its route, its
  cancellation, and what each role reads). Task 11 comes before task 7, because it uses nothing of
  task 7 (decision 735), and it adds a hook to `outbound`, a crate of feature 08. Of medium risk: 1 and 3. Of low risk: 8, a change of
  links.
- The maintainer named the public repository for task 2: `bitcldr/tadoru` (ADR-357, which
  supersedes the name of decision 351). The
  check is off by default, so a private repository costs a failed check, `unavailable`, and nothing
  more. An old owner name that somebody else takes costs more, so the project holds each one.
- Tasks 3 to 6 landed dormant. Task 7 turned them on with the settings, and alone calls `apply`.

## Testing

- **No request while the check is off**, on a paused clock past every wait, beside a control that
  shows one where it is on.
- **A newer release shows**, after a check, in `GET /api/info`, in each state of the table.
- **Only a tag of the grammar counts**, both flags of pre-release are read, and the link is built
  from the tag.
- **The bounds hold**: the pages, the body, the time, no redirect, and the waits of GitHub.
- **The request goes through the route of `updates`**, through the real settings: through a proxy,
  the machine looks up nothing, and nothing goes direct.
- **A stopped check never publishes**, a quick off and on is seen, and a start with the check on
  starts.
- **Every deadline is an `Instant`**, so a jump of the wall clock moves none.
- **Controls.** With `update_check` off, the server behaves as today.

## References

- `11-console-parity/08-outbound-proxy.md` - the connector, `Routes::select` and the kind `updates`.
- `10-web-console/02-session-and-node.md` - `GET /api/info`.
- `tadoru-console/docs/07-parity/00-phase.md` - feature 06, the update notice.
- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).
- The REST API of GitHub,
  [List releases](https://docs.github.com/en/rest/releases/releases#list-releases).
