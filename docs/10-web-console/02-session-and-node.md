# Session and Node

Tracked in [#357](https://github.com/bitcldr/tadoru/issues/357).

## What

This file gives the web console four answers that it waits for.

- `GET /api/session` reads the session of the cookie back: the account, the role, the forgery
  token and the time the session ends. So a reload of a page keeps the session.
- `GET /api/setup` is open, and says whether the server still needs its first administrator, and
  whether the setup token in the state root still works. So the console picks the setup page or
  the login page. Before a login, the only route that needs a session that it calls is the read of
  the session itself.
- `GET /api/info` gives the version and the build of the binary, the time it started, and the name
  of the node.
- `node.toml` gains `name`, the name of the node that `GET /api/info` gives. Without it, the name
  is the host name of the machine.

## Why

The console keeps the forgery token in the memory of the page, and nothing secret goes to web
storage (console ADR-003). The session cookie is `HttpOnly`, so a script cannot read it. Today only
the answer of `POST /api/session` carries the role and the forgery token. After a reload, or in a
new tab, the page has neither. Every change then answers 403, and the console opens the login page.
An edit that was not saved is lost (gap E3 of `docs/99-reference/admin-portal-gaps.md`).

`POST /api/setup` answers 401 for a wrong token and for a spent one. So the console cannot tell a
new server from a server that has an administrator. Its login page always links to setup, and the
setup page shows a refusal on a server that has an administrator (gap E5).

No route gives the version of the server. The version is in one log line at the start.
`info.version` of the OpenAPI document is the number of the contract, not of the release. No route
names the node either. A console that shows two servers cannot label them, and a bug report from
the console cannot say which build it was (gap D6).

## Spec

No RFC defines these routes. Two rules of HTTP apply.

- [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) section 5.2.2.5: `Cache-Control:
  no-store` tells every cache, the browser and a proxy, to keep no copy of the answer. An answer
  that carries the forgery token sends it.
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 12.5.5: `Vary: Cookie` says that
  the answer depends on the cookie. A cache that ignores `no-store` still keeps one copy per
  cookie.

The forgery token follows the synchronizer token pattern. The
[OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
describes it.
A page of the same origin can read the token, and a page of another origin cannot. The
same-origin policy of the browser enforces this, as long as the server sends no
[CORS](https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS) (cross-origin resource sharing)
header that admits another origin.

## Design

All four parts are in `crates/api`, except `name`, which `crates/config` reads and checks. No part
writes a file or a database. `name` changes through the command write path, as every setting of
`node.toml` does (ADR-005, ADR-013).

### `GET /api/session`

The session of the cookie, read back. Role: any role, with a session cookie.

The handler calls a new function, `auth::current_session`. It does what `auth::reader` does for a
cookie, and it gives back the `state::Session` row as well as the `Caller`. `from_session` already
reads that row, so the new function returns it rather than reading it twice. The failed-attempt
count works as it does for every read.

- **No credential, a cookie that the server does not know, or a session at its end:** 401
  `unauthenticated`, with the words of every other refusal of a session. The console reads this as
  "no session", and opens the login page.
- **A bearer token:** 400, with the words of `DELETE /api/session`: "this is for a session cookie,
  and you sent a token". A token has no forgery token and no session, so the route has nothing to
  read back.
- **The socket with no credential:** 401. This route is not a configuration route or a revisions
  route of ADR-025, and no later decision names it, so the socket proves nobody here. The console
  runs on `console_listen`, where the socket never applies (`01-console-listener.md`).
- **A session:** 200 with `Identity`, the type that `POST /api/session` answers already:

  ```json
  {"id": "b470dfe3a6d01b92", "user": "alice", "role": "admin",
   "csrf": "3635e66f...dd74309", "expires_at": 1789166216}
  ```

`Identity` gains `expires_at`, in seconds since the Unix epoch, and `POST /api/session` gives it
too. So the two answers have one shape, and the console reads both with one function. `POST
/api/setup` starts no session, so its answer has no `expires_at` and no `csrf`, as now.

The route does not move `expires_at`. A session lasts eight hours from the login,
`auth::SESSION_LIFETIME`, whatever the user does. A session that grows with each request is a
different decision, and this file does not make it.

Both answers that carry the forgery token, this one and `POST /api/session`, send
`Cache-Control: no-store` and `Vary: Cookie`. Today no answer of the API sends `Cache-Control`.
`console_listen` can sit behind a reverse proxy, and a proxy that keeps a copy of a forgery token
gives it to the next caller.

The read widens what the cookie alone can do, and the design says so rather than hiding it.

- Today a cookie without its forgery token can read, and cannot change anything. Somebody who
  steals the cookie, from the disk of the browser for example, gets a reader. With this route the
  same cookie gets the token too, so a stolen cookie becomes a whole session that can write.
- Today a script that runs in a page of the console has the token only in the tab that logged in.
  `frame-ancestors 'none'` stops it from framing that tab. With this route, a script in any page
  load of the console reads the token.

OWASP says that a script in the page defeats every defence against forgery, and the second point
follows from that. So the controls are the ones that keep the cookie and the script out:

- The cookie is `HttpOnly` and `SameSite=Strict`, and `Secure` on a listener with TLS
  (`01-console-listener.md`).
- The session ends eight hours after the login. A logout or a new password ends it at once.
- The content security policy of feature 01 refuses any script that the console build did not
  hash. The console writes no HTML from data.
- No listener sends a CORS header that admits another origin. So a page of another origin cannot
  read the answer.
- `Cache-Control: no-store` keeps the token out of every cache.

A test holds each control of this server: the cookie flags, the lack of a CORS header on every
answer, and `no-store`. Feature 01 holds the policy. ADR-091
records the decision and this cost.

The OpenAPI entry: `get` on `/api/session`, tag `session`, `security(("session" = []))`, the 200
with `Identity` and an example, and the 400, 401, 429 and 500. The path is in `PATHS` already.

As built: `ROUTES` gains the row `GET /api/session`, `Needs::Own` and without the socket, so the
guard answers the 401 before the handler. `auth::current_session` and `auth::caller` share one
function that proves the caller and keeps the session row, so the row is read once. A bearer token
that proves somebody gets the 400 of `DELETE /api/session`, from one function, `auth::not_a_session`;
a token that proves nobody gets the 401 of the guard. `Vary: Cookie` is on the 200 of both routes:
a refusal carries no token. `Cache-Control: no-store` comes from `answer_headers` on every answer,
so neither route adds it. The worked call of a cookie route in `manual/api.md` sends no
`x-csrf-token` for a `GET`, because a read needs none, and this read is how a page gets the token.

### `GET /api/setup`

Whether setup is still needed. Role: open, with no credential. The setup token is the credential
of `POST /api/setup`, and this route asks for none, so it can answer before anybody logs in.

The answer is a new type, `SetupState`, with two fields:

```json
{"needed": true, "token_usable": false}
```

`needed` is true while no account with the role `admin` can log in. That is the condition under
which a start writes a setup token (`setup::ensure`, ADR-008).

`token_usable` is there while `needed` is true. It says whether the token in the state root works
now. The test is the one that a start uses to keep a token rather than write a new one. A token
lasts 24 hours (`setup::LIFETIME`). Only a start, or an account change that leaves nobody who can
administer the server, writes a new one (`setup::after_a_change`). Take a server that runs for two
days with nobody set up. Its token no longer works. For `token_usable` false, the setup page says
"restart the server to write a new setup token".

So `token_usable` false means that the next start writes a new token: the file is missing, does not
read, or no longer matches its row, its row expired, or, on Unix, its mode is wider than 0600. It
does not mean that the token cannot redeem. `POST /api/setup` checks the row alone, so until that
start, a token copied before still redeems, a token whose file was widened included. The route
answers the question of the start, and `POST /api/setup` does not change.

The test is one function, `setup::usable(state_root, auth, now) -> Result<bool, StoreError>`, which
`setup::ensure` calls too, so the two can never disagree. It is true where all of these hold, as
`ensure` checks them today:

1. The file `setup-token` is there and reads.
2. Its text parses as a token (`Presented::parse`).
3. The store holds a row of that id, of the kind `TokenKind::Setup`.
4. The row is usable at `now`: it has not expired.
5. The secret of the file matches the verifier of the row (`token_matches`).
6. On Unix, the mode of the file is 0600. A start replaces a token whose file somebody widened, so
   such a token is not usable.

`setup::ensure` keeps its writes, and makes its choice from `usable`. `setup::status(state_root,
auth, now) -> Result<SetupState, StoreError>` calls `administrator_can_log_in` and `usable`, and
writes nothing: no file, no row and no change of mode. An open route that a stranger calls must
not write a secret. The handler runs it on a blocking thread, through the places and the budget
of the reads of the store (ADR-336).
A store that cannot be read answers 500 `storage`. The cause goes to the log and not to the
detail of the answer, because a stranger reads the answer, and the text of a store error can
name a path. `POST /api/setup` follows the same rule: a stranger reads its 500 too, so the answer
holds no cause and the log does. So does `POST /api/session`: its 500s are the same whether the
name has an account or not, and the log says why. A stored password verifier that this build
cannot read is no 500, because a 500 for that account alone would tell a stranger which names
exist. The login logs an error, hashes the password against the verifier of its own so the time
matches, and answers the 401 of a wrong password. Only `status` builds a `SetupState`, so
`token_usable` is never there without `needed`.

This is a new disclosure. Today `POST /api/setup` gives one 401 for a wrong token and for a server
that has an administrator (`refuse_setup`). A stranger cannot tell the two apart. With this
route a stranger learns whether the server is still unclaimed, and whether its token expired. The
risk is low: the token is a secret in a file at mode 0600, so the answer gives no way in. Setup
changes the answer, so the answer carries `Cache-Control: no-store`. Feature 01 already puts that
header on every answer of every door (`answer_headers`), so the route adds none of its own, and
its test checks the header.

When a cluster exists (phase 14), a node in it mints no setup token (ADR-023 point 4). There
`needed` is false. `14-clustering/08-auth-replication.md` owns that rule, and this route then
follows it.

The OpenAPI entry: `get` on `/api/setup`, tag `session`, `security()`, the 200 with `SetupState`
and both examples, and the 500. The path is in `PATHS` already, and `ROUTES` gains its row, open
and without the socket. `manual/api.md` showed one example per answer, so the reference page now
also shows each named example of `examples`, after its summary.

The console calls `GET /api/setup` at the start. While `needed` is true, it opens the setup page.
Otherwise it calls `GET /api/session`, and a 401 there opens the login page.

`GET /api/session` answers 401 with no credential too, rather than 200 with `{"session": null}`. A
reload most often carries a cookie whose session ended, and that has to be a 401: it is a
credential that failed, and the limiter counts it. A 200 for "no cookie at all" then gives the
console two answers for one fact. The console already reads this 401 without its handler of an
ended session (`ignoreUnauthorized`).

So the exit criterion of `00-phase.md` changes in the commit of task 2, to this text:

> A reload of a page keeps the session. An open route says whether setup is still needed. Before a
> login, the console calls no route that needs a session, except the read of the session itself.

### `GET /api/info`

What runs, and where, and what waits for a restart. Role: any role, through `auth::reader`. It is
not open. The version and the build tell an attacker which known defects apply. The open
`/api/health` already says too much, and `03-config-store-and-api/09-http-api.md` has the task that
makes it smaller. Not on the socket, for the reason of `GET /api/session` above.

```json
{"version": "0.1.0", "build": "c1847881", "contract": "3",
 "started_at": 1789137416, "uptime_seconds": 3600, "node": "dns1",
 "waits_for_restart": ["udp_workers"]}
```

| Field               | Type             | From                                                 |
| ------------------- | ---------------- | ---------------------------------------------------- |
| `version`           | string           | `env!("CARGO_PKG_VERSION")` of the binary crate      |
| `build`             | string or absent | The commit of the build, where the build knew it     |
| `contract`          | string           | `routes::CONTRACT_VERSION`, the same as `info.version` |
| `started_at`        | integer          | The wall clock at the start of the process, in seconds |
| `uptime_seconds`    | integer          | The monotonic clock since then                       |
| `node`              | string or absent | `name` of `node.toml`, or the host name              |
| `waits_for_restart` | list or absent   | The settings that wait for a restart                 |

- `version` is the version of the binary, and `contract` the version of the API. A console that
  shows a bug report names both.
- `build` comes from `TADORU_COMMIT`, an environment variable at build time. `tadoru/build.rs`
  passes it on as `TADORU_BUILD` with `cargo:rustc-env`. A change of the variable runs the script
  again, as `SOURCE_DATE_EPOCH` already does. The script takes 7 to 40 lower-case hexadecimal
  digits, and fails the build for any other text, so a typo never reaches an answer. A build
  without the variable has no `build`.
- The image build sets it. `packaging/Dockerfile` gains `ARG TADORU_COMMIT` beside
  `ARG SOURCE_DATE_EPOCH`, and the job `image-source` of `.github/workflows/ci.yml` passes the
  short hash as a build argument, as it passes `SOURCE_DATE_EPOCH`. A release builds its image from
  the binaries of its archives, and the job `image` of `.github/workflows/release.yml` checks their
  version line. `tadoru --version` prints
  the build after the version, so the workflow checks the image with the command it already runs. No
  release workflow exists yet. When one is written, it sets the variable the same way. `build.rs`
  does not run `git`. A build from a source archive has no repository. A script that calls `git`
  also makes the binary depend on the state of the directory of the build.
- `started_at` and `uptime_seconds` come from one `Started` value that `main` takes before the
  first log line: a `SystemTime` and an `Instant`. The wall clock can move after the start, so the
  two are separate fields. The console shows the uptime from `uptime_seconds`, not from the clock
  of the browser.
- `node` reads the running snapshot each time: `snapshot.node.name()`, or the host name that the
  start read. With neither, it is absent.
- `waits_for_restart` is `Node::waits_for_restart` for the running revision and what the process
  serves (`03-settings-forms.md`). It is absent while the list is empty. It is here and not in the
  open half of `/api/health`, which holds no new field: an open caller learns nothing about the
  configuration from it. Task 6 of `03-settings-forms.md` adds it.

The binary hands the API the values that only the binary knows. `ApiState` gains one field,
`info: Option<Arc<Process>>`, with the version, the build, `Started` and the host name. A test that
builds the state by hand gives `None`. The route then answers 503, as the cache routes do with no
cache behind them. The version string is read in the binary crate, not in `api`, because
`CARGO_PKG_VERSION` of `api` is the version of the library.

The OpenAPI entry: `get` on `/api/info`, tag `health`, the 200 with `Info` and its example, and
the 401, 429, 500 and 503. The 500 is a store that `auth::reader` cannot read. `PATHS` gains
`/api/info`.

As built: the route, `Info`, `Started` and `Process` are in `crates/api/src/info.rs`. The state
holds `Process`, not `Info`, because `Info` is the answer, which the route builds at each read with
the monotonic clock of that moment. Task 3 gives `Process` the version, the build and `Started`.
Task 5 adds the host name to `Process` and `node` to `Info`, and task 6 of `03-settings-forms.md`
adds `waits_for_restart` to `Info`. Both are optional. `name` and the list come from the running
snapshot at each read, and the host name comes from `Process`, read once at the start. `ROUTES`
gains the row `GET /api/info`, `Needs::Viewer` and without the socket, so the guard answers the 401 before the
handler, and the 503 comes only after a credential. `main` takes `Started` just before `start`.
The check of `TADORU_COMMIT` is `tadoru/src/commit.rs`, which `build.rs` takes with `#[path]` and
the binary compiles only for its tests, as `crates/console-files` does with its checks. An empty
variable counts as no variable, because an image build without the argument can leave it empty.
`build.rs` always sets `TADORU_BUILD`, empty where there is no commit, so a `TADORU_BUILD` of the
shell never reaches the binary past the check. `tadoru --version` prints `tadoru 0.1.0 (c1847881)`,
or `tadoru 0.1.0` with no commit.

Feature 01 embeds the console that `console/` builds (`01-console-listener.md`, ADR-351). A later
task can give `Info` a field `console`, the digest of the embedded console that the build prints,
absent in a build without the `console` feature. The console has no version of its own in the
build (decision 465), and that field is not a task of this file.

### `name` in `node.toml`

The name of this node, as a person reads it: a label for the top bar of the console and for a list
of nodes. It is not an identity. Phase 14 gives each node an identifier that does not move
(ADR-022 rule 2), and a rename of a node changes this setting alone.

- The raw field: `name: Option<String>` in `config::raw::Node`, with a doc comment that states the
  rule and the default.
- The rule: 1 to 63 characters, of ASCII letters, digits, `-`, `_` and `.`. Anything else is
  refused with the setting named, through `Node::validate` and `node_name`. A name of a DNS host
  fits, and so does a name such as `dns_1`. The rule keeps a control character and a long line out
  of a log line and out of the top bar.
- The default: none. `config::Node::name()` gives `Option<&str>`. `GET /api/node` answers `"name":
  null` where the file leaves it out, the same as `root_hints` of `server.toml`, because the value
  that applies comes from the machine and not from the file.
- The host name: the start reads `/proc/sys/kernel/hostname` once, and trims it. A file that
  cannot be read, as on macOS, or a name that the rule refuses, gives no host name. Reading a file
  needs no new dependency. The `uname` call of `rustix` needs its `system` feature, which ADR-030
  does not cover.
- `node.toml` is the file of the node, so the name never travels to another node (ADR-013). A
  change applies at the next read of `GET /api/info`, with no restart.
- The default file of `node.toml` (`config::defaults`) documents `name` in prose, with an example
  and no setting line, and `manual/configuration.md` names it, or the test of that page fails.

A container has a host name that the runtime makes up, such as `3f2a9c1d7b44`. An operator sets
`name`, or gives the container a host name.

As built: the rule is `config::node::is_node_name`, public, so that `validate` and the start hold
the file and the host name to one rule. A refusal echoes the first 64 characters of the text, so a
long line is not copied into a message.

The start reads the host name in `process` of `tadoru/src/main.rs`. `read_host_name` takes the
path, and `host_name` takes the text, so a test hands either in. `Process::info` takes the `name`
of the running snapshot as an argument, and the route passes `snapshot.node.name()` at each read.

The default file documents `name` in a section of its own at the top, `Name`, as a prose example
with no setting line, as it does for `tls_server_name`. A commented `# name = "dns1"` line would
break two tests, because the file with every comment removed must set nothing and must equal the
defaults. So the first `PATCH` of `name` on a fresh `node.toml` has no line to bring to life, and
the command path writes the key above the banner of the file, as it does for any such setting.

### What a reload does in the console

1. `GET /api/setup`. `needed` true opens the setup page.
2. Else `GET /api/session`. A 200 fills the store of the console with the identity and the forgery
   token, and the page stays. A 401 opens the login page.
3. `GET /api/info` fills the top bar.

The console changes follow each server change (console ADR-003 and `01-foundation/03-session.md`).
This file only builds the routes.

## Tasks

The exit criterion "A reload of a page keeps the session" needs tasks 1 and 2. Each task that adds
a route or a field writes `manual/api.md` again in the same commit, with
`TADORU_WRITE_API_REFERENCE=1 cargo test -p api reference`, or `crates/api/src/reference.rs` fails
the build. It also updates the manual page that names the route. `Identity` gains a field. So
`info.version` of the OpenAPI document moves once for the phase, at the last task of the phase that
changes a type.

- [x] `GET /api/setup` with `SetupState`, `setup::usable` shared with `setup::ensure`, and
      `setup::status`: `needed` and `token_usable`, `Cache-Control: no-store`, the OpenAPI entry,
      and `manual/api.md` written again. `manual/accounts.md` says how a page learns that setup is
      needed, and that a restart writes a new token for one that expired. (#326)
- [x] `GET /api/session`: `auth::current_session`, and `expires_at` in `Identity` and in the
      answer of `POST /api/session`. Both answers send `Cache-Control: no-store` and `Vary: Cookie`.
      A token gets the 400, and the socket the 401. The OpenAPI entry, and `manual/api.md` written
      again.
      `manual/accounts.md` says that a page reads its session back, and that a session still ends
      eight hours after the login. ADR-091 is in
      `docs/00-project/02-decisions.md` with this task, and the exit criterion of `00-phase.md`
      takes the text above. (#325)
- [x] `GET /api/info` with `Info`. `TADORU_COMMIT` goes through `tadoru/build.rs` with its check,
      and the build shows in `tadoru --version`. `Started` in `main`, `ApiState::info` and the 503
      with no `Info`. The OpenAPI entry, `PATHS`, and `manual/api.md` written again.
      `manual/install.md` says that a build from source sets `TADORU_COMMIT` to give the build its
      commit.
- [x] The image build: `ARG TADORU_COMMIT` in `packaging/Dockerfile`, and the build argument in
      `packaging.yml`, whose check of `--version` then finds the hash.
      `manual/building.md` names the variable.
- [x] `name` in `node.toml`: the raw field, the check, the default file, `Node::name`, the host
      name that the start reads, `node` in `GET /api/info`, and `manual/configuration.md`. (#327)
- [x] The 500 of `POST /api/setup` names no store error, as the 500 of `GET /api/setup` does,
      because a stranger reads it. The cause goes to the log.
- [x] The 500s of `POST /api/session` name no store error, as those of `POST /api/setup` do,
      because a stranger reads them. The cause goes to the log.
- [x] The pinned console uses these routes (needs a console release that does). The console
      reads its session back after a reload, picks setup or login from `GET /api/setup`, and shows
      `GET /api/info` in the top bar. The browser check of `01-console-listener.md` covers it.
      - Done on 2026-11-04 with the pin `0.1.0-alpha.2`, by a read of its code: the start reads
        `GET /api/session`, the setup view reads `GET /api/setup`, and the top bar and the sidebar
        read `GET /api/info` once a session exists. The browser check of this release is in
        `99-reference/manual-tests.md`.

## Testing

- **The 500s of setup and login name no cause.** For `POST /api/setup` and `POST /api/session`,
  a test breaks the table that one store step reads or writes. The answer is the fixed 500, the
  body holds no store text, the log holds the cause on an error line, and no password or token
  is in the log. The login also answers the same with and without an account of that name, and a
  damaged verifier answers the 401 of a wrong password for both.
- **Setup is needed on a store with no administrator.** `GET /api/setup` with no credential on a
  fresh store with a token answers `{"needed": true, "token_usable": true}`. After
  `POST /api/setup` it answers `{"needed": false}`. Control: the same store with an `operator` who
  can log in and no `admin` still answers `needed` true.
- **Each part of the test of a token counts.** With the clock passed as `now`, each case answers
  `token_usable` false:

  - A token 24 hours old, and a missing file.
  - A file that does not parse, and an id with no row.
  - A row of the kind `api`, and a file with the id of the row and another secret.
  - On Unix, a file at mode 0644.

  Control: the token as a start wrote it answers true. For each case, `setup::ensure` on the
  same root writes a new token where `usable` said false, and keeps it where `usable` said true.
- **False is the answer of the start, not of a redemption.** After the mode of the token file
  becomes 0644, `setup::status` gives `token_usable` false, and `POST /api/setup` with that token
  still creates the administrator.
- **The status writes nothing.** The state root and `auth.sqlite` are the same, byte for byte,
  before and after `setup::status` with an expired token. Control: `setup::ensure` on the same
  root writes a new file. `auth.sqlite-shm` is left out of the comparison: it is the shared memory
  of SQLite, and every reader writes its marks there. The database and its write-ahead log are
  in.
- **The setup answer needs no credential and takes none.** A request with a wrong bearer token gets
  the same 200, and no failed attempt is counted against that token.
- **A reload reads the session back.** Log in, then `GET /api/session` with the cookie alone. The
  answer holds the `id`, the `user`, the `role` and the `csrf` of the login answer, and the same
  `expires_at`. A `PATCH /api/server` with that `csrf` in `x-csrf-token` is accepted.
- **The session read does not extend the session.** Two reads an hour apart, with the clock passed
  as `now`, give the same `expires_at`. A read at `expires_at` answers 401.
- **A logout ends the read.** After `DELETE /api/session`, `GET /api/session` with the old cookie
  answers 401.
- **A token and the socket get no session.** A bearer token answers 400. A request on the socket
  with no credential answers 401. Control: the same socket request to `GET /api/server` answers
  200, so the test proves that this route alone refuses the socket.
- **The answers that carry a forgery token are not cached.** The login answer and the session read
  both carry `Cache-Control: no-store` and `Vary: Cookie`. The answer of `POST /api/setup`, which
  carries no forgery token, has `expires_at` and `csrf` absent.
- **No answer admits another origin.** A request with `Origin: https://evil.example` to the
  session read, the login and a read of settings gets no `Access-Control-Allow-Origin` header and
  no `Access-Control-Allow-Credentials` header.
- **The info answer names this build.** `version` of the `Process` that `main` builds
  equals the hand-written version of the workspace, `contract` equals `CONTRACT_VERSION`, and `started_at` and `uptime_seconds` come from
  a `Started` that the test builds with a fixed time. With no `Info` in the state, the route
  answers 503. With no credential, 401.
- **The build check refuses a bad commit.** A unit test of the check that `build.rs` uses takes
  `c1847881` and 40 hexadecimal digits, and refuses `C1847881`, 6 digits, 41 digits and
  `c1847881\n`.
- **The node name follows the file.** A `name = "dns1"` revision gives `"node": "dns1"`. A
  revision without it gives the host name that the test hands in, and with none, no `node`.
- **The rule of `name` refuses what it must.** An empty name, 64 characters, a space, a control
  character and a non-ASCII letter are each refused with `name` in the problem. `dns-1.lab_2` and a
  name of 63 characters pass.
- **The OpenAPI document has each route.** The test of `PATHS` and the generated `manual/api.md`
  hold the three routes and the new fields.

## References

- `01-console-listener.md` - `console_listen`, where the console calls these routes, and the
  `Secure` cookie.
- `03-config-store-and-api/10-auth-tokens.md` - sessions, the forgery token and the setup token.
- `03-config-store-and-api/09-http-api.md` - the routes, the schema and the smaller `/health`.
- `docs/99-reference/admin-portal-gaps.md` - gaps D6, E3 and E5.
- ADR-008 (the setup token), ADR-021 (an account is one object), ADR-023 (sessions stay on their
  node), ADR-025 (the socket).
- The console: `docs/99-reference/server-requests.md`, `docs/01-foundation/03-session.md` and
  console ADR-003.
- [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) section 12.5.5 - `Vary`.
- [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) section 5.2.2.5 - `no-store`.
- [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).
