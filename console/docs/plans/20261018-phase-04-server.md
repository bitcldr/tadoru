# Phase 04: Server

## Overview

- Build the Settings group of the page map: the DNS page, the This node page, the History page
  and the Accounts page. Build Your account at `/account/` too.
- At the end, an `operator` or an `admin` changes `server.toml` and `node.toml` in forms. Each
  save goes through a review list and one `PATCH` with `If-Match` and an `Idempotency-Key`.
- A save that meets another change merges the two. The form asks only where both changed the
  same setting. A save with no answer is sent again with the same key, so it never applies twice.
  The key stays on the draft until the outcome is known or the body changes.
- A user sees every revision of the settings, and an `operator` or an `admin` rolls back to one.
- An `admin` makes, changes and removes accounts, and sees their tokens and their history.
- Each user changes their own password and makes and revokes their own tokens.
- The exit criteria are in `docs/04-server/00-phase.md`. This plan is the order of the work.

## Context (from discovery)

- Phase 03 is done on the branch `phase-03-filter`. This branch, `phase-04-server`, starts from
  it. The five pages are empty: `app/(dashboard)/settings/dns/page.tsx`, `node/page.tsx`,
  `history/page.tsx`, `accounts/page.tsx` and `app/(dashboard)/account/page.tsx` each show
  `EmptyPage`. The Accounts page already shows "Only an administrator can see this page" to
  another role, with `canOpen`.
- Code to reuse:
  - `request(method, path, options, send)` in `lib/api/client.ts`. Its options take `body`,
    `ifMatch`, `idempotencyKey`, `signal` and `ignoreUnauthorized`. Its `Result` holds the
    `etag` of the answer. It sends `x-csrf-token` on each change.
  - `Problem` and `consoleProblem` in `lib/api/problem.ts`. `Problem` already holds `setting`,
    `file`, `line` and `current_revision`.
  - `canWrite(role)` and `Identity` (`id`, `user`, `role`) in `lib/session/store.ts`. `clear` of
    the store ends the session with a reason.
  - `useRead(read)` in `hooks/use-read.ts` for a page that reads on open and on "Read again".
    `useUnmountSignal` in `hooks/use-unmount-signal.ts`.
  - `Loading`, `Empty`, `Failure`, `PanelFailure` in `components/feedback/states.tsx`, and `Ask`
    in `components/feedback/ask.tsx`.
  - `saved`, `failed`, `stopped` and `info` in `lib/feedback/toast.ts`. `problemMessage` in
    `lib/feedback/problem-message.ts`.
  - `formatCount`, `formatBytes` and `formatDayClock` in `lib/format.ts`. `Phrase` in
    `lib/phrase.ts`. `withZone` in `tests/helpers.ts`.
  - `useApi()` in `contexts/api.tsx` gives the OpenAPI document of the server.
  - The shadcn `alert-dialog`, `button`, `dropdown-menu`, `field`, `input`, `label`, `sheet`,
    `skeleton` and `tooltip` are in `components/ui/`. A select, a switch, a text area and a
    dialog are not there yet.
- The generated types in `lib/api/schema.d.ts` hold the settings: `Server`, `ServerPatch`,
  `Node`, `Applied`, `StillStored`, `Forward`, `NegativeTrustAnchor` and `PortEntry`. They hold
  the rest too: `Revision`, `AccountRow`, `AccountChangeRow`, `NewAccount`, `ChangeAccount`,
  `NewPassword`, `TokenRow`, `NewToken` and `Created`. The fixture `tests/fixtures/openapi.json`
  has every route below.
- The fixture matches the server source at its last commit. `Server` has 45 properties and
  `Node` has 40, the same names as `crates/config/src/raw.rs`. So this phase needs no new fixture.
- Server routes used in this phase. They were read in `crates/api/src/routes.rs`,
  `crates/api/src/problem.rs`, `crates/api/src/auth.rs`, `manual/api.md` and
  `docs/03-config-store-and-api/` (`03-generations.md`, `07-hot-reload.md`, `09-http-api.md`):
  - `GET /api/server` and `GET /api/node`: any role. Each answers the settings that run, with the
    revision in `ETag`, such as `"41"`. Every setting is in the answer, with its default filled
    in. `root_hints` is the one exception, and it is `null` while the file leaves it out.
  - In `server.toml`, `zones` is an object of ten settings. `forward` and `negative_trust_anchor`
    are arrays of tables. `node.toml` has no table, and `exclude_ports` holds numbers and text.
  - `PATCH /api/server` and `PATCH /api/node`: `operator` or `admin`, with `x-csrf-token`. They
    take `If-Match` and `Idempotency-Key`. The body is a JSON object of settings.
  - A setting of `[zones]` goes by its dotted name, such as `zones.default_ttl` (the schema
    `ServerPatch`). An object, a `null` and an empty body each answer 400. An unknown key is
    refused.
  - One `PATCH` is one revision. A success answers 200 with `Applied`: `{ revision, command,
still_stored? }`. `still_stored` lists `{ column, rows?, clear_with }` for each privacy
    setting that the change turned off.
  - A 409 of type `/problems/stale-revision` holds `current_revision`. Other 409 types are
    `already-refused`, `unfinished` and `not-a-revision`.
  - The server hashes the key with the body, and leaves the revision out. So the same key with
    the same body is the same command (`09-http-api.md`).
  - A resend of a known key gets a replay. A 200 replay is the first success, and its
    `still_stored` is always empty (`routes.rs`). A 409 `already-refused` holds the first refusal
    in `detail`. That refusal can be a 422 or a stale revision. A 409 `unfinished` means that the
    outcome is not settled yet (`problem.rs`, `command.rs`).
  - A 422 of type `/problems/invalid-configuration` holds `file`, `setting` and sometimes `line`.
    `setting` is the name in the file, such as `max_retries`, `forwarders[2]` or `zones.retry`.
  - After 20 seconds, the server answers 503 of type `/problems/still-writing`. The outcome is
    then unknown, and the work goes on. A resend with the same key gets the first outcome.
  - The server answers 503 `/problems/stopping` and changes nothing while it stops. It answers
    503 `/problems/too-many-changes` while 8 changes wait. The other answers are 400, 401, 403,
    415, 429 and 500.
  - With a key, the server records each change, also a change of nothing. Without a key, a
    change of nothing takes no revision.
  - One revision counter covers every settings file. So a change of `node.toml` makes the
    `If-Match` of the DNS form stale too.
  - Three changes apply only after a restart (`07-hot-reload.md`): moving `metrics_listen`,
    turning it off, and `udp_workers`. Turning `metrics_listen` on applies at once.
  - `GET /api/revisions`: any role. The newest first, at most 200, with no `ETag`. A `Revision`
    is `{ revision, command, summary, origin, actor?, state, problem?, at }`.
  - `origin` is `api`, `filesystem` or `cluster`. `state` is `activated`, `failed`, `staged` or
    `received`. `summary` is the words of the server, such as "set max_retries to 4 in
    server.toml".
  - `POST /api/revisions/{revision}/rollback`: `operator` or `admin`, with `If-Match` and
    `Idempotency-Key`. It writes a new revision with the content of every settings file of the
    older one. It answers `Applied`.
  - The server keeps the 10 generations before the one that runs. An older revision, a refused
    one and the running one answer 422. The 409 and 503 answers are the same as for a `PATCH`.
  - `GET /api/accounts`: `admin`. An array of `AccountRow`: `{ id, name, role, display?,
can_log_in, created_at, updated_at }`. `can_log_in` is false for an account with no password.
  - `POST /api/accounts`: `admin`. The body is `NewAccount`: `{ name, role, display? }`. It
    answers 201 with the `AccountRow`, with no password. A taken name answers 409 of type
    `/problems/refused`. A bad name, role or display answers 422 `/problems/invalid-account`.
  - The rules of a name are lower case letters, digits, `-`, `_` and `.`, at most 64 characters.
    A display name is at most 128 characters.
  - `PATCH /api/accounts/{account}`: `admin`. The body is `ChangeAccount`: `{ name?, role?,
display? }`. An empty `display` clears it. It answers the new `AccountRow`. It answers 409
    `/problems/last-administrator` or `/problems/name-taken`, 404 and 422.
  - `DELETE /api/accounts/{account}`: `admin`. It answers 204, and the tokens and sessions of the
    account go with it. The last administrator who can log in answers 409.
  - `GET /api/accounts/history`: `admin`. The newest 200 `AccountChangeRow`: `{ at, actor,
actor_name, action, account, name, detail? }`. `action` is `create`, `rename`, `role`,
    `display`, `password`, `delete`, `token` or `revoke-token`.
  - In a history row, `actor` is an id, or `setup` or `cli`.
  - `PUT /api/accounts/{account}/password`: any role for its own account, with `current`. An
    `admin` sets the password of another account with no `current`. The body is `NewPassword`:
    `{ password, current? }`.
  - The password route answers 204, and every session of that account ends, the session of the
    caller too. A password under 12 characters answers 422 `/problems/weak-password`.
  - A wrong `current` answers 401 `/problems/unauthenticated`, with the words "That is not the
    password being replaced". 429 limits the attempts, and 503 means that too many passwords
    wait for their check.
  - `GET /api/tokens`: any role. It answers the tokens of the caller, or of every account for an
    `admin`, newest first. A `TokenRow` is `{ id, label?, account, created_at }`.
  - `POST /api/tokens`: any role, with `x-csrf-token`. The body is `{ label? }`, at most 200
    characters, or no body. It answers 200 with `Created`: `{ id, token }`. The server shows the
    token this once only, and the token acts as the account.
  - `DELETE /api/tokens/{token}`: any role for its own token, and an `admin` for any token. It
    answers 204, 403 for the token of another account, and 404.
- Gaps that shape this phase (`docs/99-reference/server-requests.md` and
  `admin-portal-gaps.md` of the server):
  - C3: `PATCH` refuses an array of tables and a `null`. So `[[forward]]` and
    `[[negative_trust_anchor]]` are read-only, and a form never sends back the whole answer.
  - C4: the schema gives no default, no maximum and no closed choices. Its only minimum is the 0
    of an unsigned type. So the console describes each field itself (decision 2).
  - C5: no dry run. A refused value shows only after "Save changes".
  - C6: no `PATCH` puts a setting back to its default, and the answer does not mark a default.
  - C7: the schema does not say which settings wait for a restart. The console keeps the list.
  - C8: no paging of the revisions, no file text, no difference, and no list of the revisions
    that a rollback can reach.
  - E3: a reload loses the session. E11: an `admin` makes a token only for their own account.
  - E14: the account history gives the newest 200 rows only.
- The decisions are ADR-001 to ADR-021 in `docs/00-project/02-decisions.md`. ADR-007, ADR-008,
  ADR-012, ADR-016 and ADR-017 shape this phase the most.
- The page map approves the design of the settings forms in "The settings forms". It has no
  design of the History page, the Accounts page or Your account. So tasks 1, 18, 20, 21, 22 and
  23 build small draft designs, and the maintainer reviews them later.
- The page map gives privacy to This node, and `00-phase.md` repeats it in feature 3. The server
  keeps the three privacy settings in `server.toml`. Task 1 names this conflict (decision 5).

## Development Approach

- Testing approach: TDD. Write the test, see it fail, then write the code (AGENTS.md).
- Complete each task before the next. All five checks pass before the next task:
  `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run` and `pnpm build`. If a
  tool is not on the path, run it with `mise exec --`. The last checkbox of every task runs all
  five.
- One task is one commit, in the format of `04-doc-style.md`. Use the scope of the area:
  `settings`, `revisions`, `accounts`, `api`, `shell`, `session`, `feedback`. No
  `Co-Authored-By` line, and no generated-by line.
- In the commit of each change, follow "Keep the docs up to date" in AGENTS.md. Tick the task in
  its feature file. Write the ADR of a new decision. Write or update the manual page of each
  screen that the change builds or alters.
- Keep a pull request to about 400 changed lines, tests included. The suggested pull requests
  hold the tasks 1, 2 to 4, 5 to 6, 7 to 8, 9 to 10, 11, 12, 13, 14 and 15. Then come 16 to 17,
  18, 19 to 20, 21, 22 to 23, and 24 to 26.
- Every task with code includes its tests, for the success cases and the error cases.
- Each feature starts with its feature file in `docs/04-server/`. Tick its tasks in the same
  commit as the code.
- Never change `~/Projects/tadoru`. Never edit `components/ui/` by hand. Add a primitive with
  `pnpm dlx shadcn@latest add <name>`.
- Every string on the screen comes from i18next, in `i18n/locales/en/common.json`. A helper in
  `lib/` never gives words. It gives a `Phrase`, and the component calls `t`
  (`06-typescript-style.md`). Docs follow `04-doc-style.md` and the `simple-english` skill.
- Code in `lib/` imports with relative paths that end in `.ts`, and uses no `enum` and no
  parameter property ("Code that Node runs" in `06-typescript-style.md`).
- No `style` prop and no `<style>` element outside `components/ui/` (ADR-017). The scan of
  `tests/components/inline-style.test.ts` covers each new component.

## Testing Strategy

- Unit tests with `node:test` for every function in `lib/`. That is the route functions, the
  field table, the values of a field, the draft, the merge and the save sequence. It is also the
  helpers of the History, Accounts and Your account pages.
- The network is mocked at the API client. A route function takes `send` as its last parameter,
  and a test gives its own `fetch`.
- Logic stays out of React. A component calls a pure function in `lib/` and draws its answer. The
  save sequence takes the change function, the wait and the key as parameters, so a test reaches
  each retry with no timer and no network.
- The field table test reads `tests/fixtures/openapi.json`. It holds the names and the types of
  the table to the schemas `ServerPatch` and `Node`. A second test finds each `fallback`, `least`
  and `most` value as text in the description of its property.
- Words tests hold `common.json` to the table of words in each feature file, as the words tests
  of `tests/lib/blocklists/` and `tests/lib/devices/` do. A second words test makes sure that
  each field of the table has a label and a help text.
- The label and the help of each field are not copied into the tables of the feature files. The
  words test holds them by key only: each field has both keys, and neither is empty.
- `tests/lib/plurals.test.ts` checks each new text with a count for its `_one` form.
- The existing scans still pass: no `fetch(` outside `lib/api/`, no web storage, no inline style.
- At the end, a check in headless Chrome against a scratch Tadoru of the run, as task 15 of phase
  03 did. Never use the server of the maintainer at `127.0.0.1:8080`. If Chrome is not on the
  machine, the task marks those items skipped with a note.

## Progress Tracking

- When an item is done, mark it `[x]`.
- Add a new task with the ➕ prefix, and a blocker with the ⚠️ prefix.
- If the scope changes, change this plan.

## Solution Overview

- The route functions are thin, one for each route, in `lib/api/settings.ts`,
  `lib/api/revisions.ts`, `lib/api/accounts.ts` and `lib/api/tokens.ts`.
- The fields of each form come from a table in `lib/settings/fields.ts`, one entry for each
  setting of `server.toml` and `node.toml`. The schema has no defaults, limits or choices yet
  (C4). A test holds the names and types of the table to the fixture (ADR-022, task 5). A second
  test holds each default and limit to the text of the schema (task 6).
- The rules of a form are pure functions in `lib/settings/`:
  - `values.ts` turns a value of the answer into the text of an input, and back.
  - `draft.ts` gives the changes, the body of the `PATCH`, the review list and the field of a
    problem.
  - `merge.ts` puts the edits of the user on top of a newer revision after a 409.
  - `save.ts` sends the `PATCH`, and sends it again with the same key while the outcome is
    unknown (ADR-023, task 10).
  - `key.ts` makes the key, and keeps it on the draft until the outcome is known or the body
    changes (ADR-023, task 10).
- `hooks/use-settings-form.ts` wires these rules for one file. `components/settings/` draws the
  form: the header, the sections, the fields, the save bar, the review list and a field in
  conflict. The DNS page and the This node page are the same form with another file.
- `contexts/unsaved.tsx` knows whether a form holds changes. The links of the shell and "Log out"
  ask before they leave such a page, and the browser asks before a reload or a close.
- The History page reads `GET /api/revisions`. Its rules are in `lib/revisions/view.ts`. The
  running revision is the newest `activated` row, and a rollback sends it in `If-Match`
  (ADR-026, task 17).
- The Accounts page reads the accounts, the tokens and the account history. Your account reads
  the tokens of the user. Their rules are in `lib/accounts/view.ts`.
- No page of this phase polls. Each reads on open, on "Read again", and after each change.

## Technical Details

### The routes

| Function                                   | Route                                     |
| ------------------------------------------ | ----------------------------------------- |
| `readServerSettings(signal?, send?)`       | `GET /api/server`                         |
| `changeServerSettings(body, guard, send?)` | `PATCH /api/server`                       |
| `readNodeSettings(signal?, send?)`         | `GET /api/node`                           |
| `changeNodeSettings(body, guard, send?)`   | `PATCH /api/node`                         |
| `readRevisions(signal?, send?)`            | `GET /api/revisions`                      |
| `rollBack(revision, guard, send?)`         | `POST /api/revisions/{revision}/rollback` |
| `readAccounts(signal?, send?)`             | `GET /api/accounts`                       |
| `createAccount(account, send?)`            | `POST /api/accounts`                      |
| `changeAccount(id, change, send?)`         | `PATCH /api/accounts/{account}`           |
| `removeAccount(id, send?)`                 | `DELETE /api/accounts/{account}`          |
| `readAccountHistory(signal?, send?)`       | `GET /api/accounts/history`               |
| `setPassword(id, password, send?)`         | `PUT /api/accounts/{account}/password`    |
| `readTokens(signal?, send?)`               | `GET /api/tokens`                         |
| `createToken(label, send?)`                | `POST /api/tokens`                        |
| `revokeToken(id, send?)`                   | `DELETE /api/tokens/{token}`              |

- `guard` is `{ ifMatch: string; idempotencyKey: string; signal?: AbortSignal }`. The three
  changes of a settings file always send all three.
- `readServerSettings` and `readNodeSettings` give `{ settings, etag }` as their data. `useRead`
  takes an `Outcome<T>`, which has no `etag` (`lib/polling/panel.ts`). So the tag travels inside
  the data.
- Each function puts an id or a revision in the path with `encodeURIComponent`.
- `setPassword` sends `ignoreUnauthorized`. A wrong current password answers 401, and that 401
  must not end the session (decision 25).
- `createToken` sends no body for a token with no label.
- The types come from `schema.d.ts`. The body of a settings change is
  `Record<string, SettingValue>`, where `SettingValue` is a boolean, a number, a string or an
  array of numbers and strings. So the type itself keeps a `null` and an object out of the body.

### The field table

`lib/settings/fields.ts` holds one entry for each setting (ADR-022). An entry is data:

| Part       | Holds                                                                     |
| ---------- | ------------------------------------------------------------------------- |
| `key`      | The name in the body of a `PATCH`, such as `cache_bytes` or `zones.retry` |
| `file`     | `server` or `node`                                                        |
| `section`  | The id of its section on the page                                         |
| `kind`     | `switch`, `whole`, `text`, `choice`, `list`, `ports` or `table`           |
| `unit`     | `bytes`, `seconds`, `milliseconds`, `minutes`, `days` or `percent`        |
| `least`    | The smallest value, only where the description of the server states it    |
| `most`     | The largest value, only where the description of the server states it     |
| `fallback` | The default, as the description of the server gives it                    |
| `choices`  | The closed words of a `choice`, such as `forward` and `recurse`           |
| `restart`  | True for `metrics_listen` and `udp_workers` (ADR-016)                     |
| `readOnly` | True for `forward`, `negative_trust_anchor` and `api_listen`              |

- `whole` is a whole number. `list` is a list of text, one entry on each line. `ports` is
  `exclude_ports`: a number for one port, or text such as `8000-8100` for a range. `table` is an
  array of tables that the form shows read-only.
- The label and the help of a field are keys of `common.json`:
  `settingsFields.server.cache_bytes.label` and `settingsFields.server.cache_bytes.help`. The
  console writes the help in plain words. It is not the description of the schema.
- `limitsPhrase(field)` gives the line under the help: "From 1 to 300 seconds. Default: 60." The
  numbers come from the table, so the words in `common.json` never repeat them. A field with a
  default and no stated limit gives "Default: 60." alone, as the approved design shows.
- The table copies `fallback`, `least` and `most` by hand from the prose of the server. So a
  test reads the description of each property in the fixture. Each value of the entry has to
  appear there as text, such as `60` or `300`. A value that the description does not state
  stays out of the table, and the server still checks the range.
- The test reads `ServerPatch` and `Node` from the fixture. Each name of the schema is in the
  table, and each key of the table is in the schema. The kind matches the type of the schema.
  `switch` is a boolean, `whole` an integer, and `text` and `choice` a string. `list` is an
  array of strings, `ports` an array of `PortEntry`, and `table` an array of objects.
- The choices of today, from the descriptions of the server:

| Setting              | Choices                                   |
| -------------------- | ----------------------------------------- |
| `resolution`         | `forward`, `recurse`                      |
| `ipv6`               | `enabled`, `disabled`, `preferred`        |
| `qname_minimization` | `relaxed`, `strict`, `off`                |
| `ecs_accept`         | `off`, `trusted`                          |
| `dnssec_sha1`        | `insecure`, `validate`                    |
| `zones.serial`       | `increment`, `unixtime`, `date`           |
| `acme_challenge`     | `http-01`, `tls-alpn-01`, `dns-01`        |
| `log_level`          | `error`, `warn`, `info`, `debug`, `trace` |
| `log_format`         | `text`, `json`                            |

- `ecs_send` and `acme_directory` take open text, so they are `text` fields. Their help names the
  usual words, such as `off` or `24/56`.
- A `choice` whose value is not in its list keeps that value as one more choice, with the word of
  the server. A newer server can add a word.

### The sections of the DNS page

`server.toml` is a list of plain settings, one `[zones]` table and two arrays of tables. The
sections are topics. `[zones]` is a section of its own (ADR-022).

| Section                   | Settings                                                                                                                                                                                                    |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Resolution                | `resolution`, `forwarders`, `root_hints`, `qname_minimization`, `ipv6`, `local_zones`                                                                                                                       |
| Upstreams                 | `max_retries`, `upstream_timeout_ms`, `resolution_deadline_ms`, `latency_alpha`, `hedge`, `case_randomization`, `max_concurrent_resolutions`, `lame_interval_minutes`                                       |
| Forwarding by name        | `forward` (read-only)                                                                                                                                                                                       |
| Cache                     | `cache_bytes`, `delegation_bytes`, `minimum_ttl`, `maximum_ttl`, `failure_ttl`, `prefetch_minimum_ttl`, `prefetch_trigger_percent`, `stale_ttl`, `stale_answer_ttl`, `stale_max_wait_ms`, `stale_reset_ttl` |
| DNSSEC                    | `dnssec_validation`, `dnssec_sha1`, `aggressive_nsec`, `negative_trust_anchor` (read-only)                                                                                                                  |
| Client subnet             | `ecs_accept`, `ecs_send`, `ecs_exclude`                                                                                                                                                                     |
| Rebinding protection      | `rebind_protection`, `rebind_allow`, `rebind_inside`, `rebind_nat64`                                                                                                                                        |
| Rate limits               | `rate_queries_per_minute`, `rate_resolutions_per_minute`, `rate_resolutions_in_flight`, `rate_connections`                                                                                                  |
| Query log and privacy     | `store_names`, `store_clients`, `retention_days`                                                                                                                                                            |
| Zone defaults (`[zones]`) | The ten `zones.*` settings                                                                                                                                                                                  |

### The sections of the This node page

| Section             | Settings                                                                                                                                                                                                               |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Listeners           | `listen`, `udp_workers`, `outbound_addresses`, `exclude_ports`                                                                                                                                                         |
| Who can ask         | `allow_recursion`, `encrypted_allow_recursion`, `rate_bypass`, `proxy_protocol_from`, `ecs_trust`                                                                                                                      |
| Behind a proxy      | `http_listen`, `http_socket`, `http_trust`, `http_client_header`, `http_path`                                                                                                                                          |
| Encrypted DNS       | `tls_listen`, `https_listen`, `quic_listen`, `http3_listen`, `tls_certificate_file`, `tls_private_key_file`, `tls_server_name`, `advertise_encrypted`, `quic_backlog`, `quic_idle_timeout_seconds`, `quic_max_streams` |
| Certificates (ACME) | `acme_names`, `acme_challenge`, `acme_directory`, `acme_contact`, `acme_terms_agreed`, `acme_http_listen`, `acme_dns01_skip`                                                                                           |
| Logging and metrics | `log_level`, `log_format`, `metrics_listen`                                                                                                                                                                            |
| Clock               | `clock_grace_minutes`, `clock_grace_names`, `clock_synchronized_file`                                                                                                                                                  |
| Disk and API        | `cache_snapshot_minutes`, `api_listen` (read-only)                                                                                                                                                                     |

- The page map lists privacy under This node. The three privacy settings are in `server.toml`,
  so they are on the DNS page (decision 4). Task 1 names this conflict in `02-dns.md`, and moves
  privacy from feature 3 to feature 2 in `00-phase.md`.
- `api_listen` is read-only. The server refuses every address there until its API has TLS.

### The values of a field

`lib/settings/values.ts` holds the rules of one value:

- `flatten(answer)` turns the `zones` object of the answer into the ten `zones.*` keys. It keeps
  the other keys as they are.
- `inputOf(field, value)` gives the text of the input, or a boolean for a `switch`. A list joins
  its entries with a line break. A `null` gives an empty input, and the field says "Not set".
- `valueOf(field, input)` gives `{ ok: true, value }` or `{ ok: false, problem: Phrase }`:
  - `whole`: digits only, with an optional minus sign. "Enter a whole number" otherwise.
  - `list`: one entry for each line that is not blank, trimmed.
  - `ports`: a line of digits becomes a number, and any other line stays text.
  - `text` and `choice`: the text as it is. `switch`: the boolean.
- The console checks the shape only. The server checks the range, because its rules decide
  (decision 7).
- `sameValue(a, b)` compares two values in depth. A list compares entry by entry, in order.

### The draft of a form

`lib/settings/draft.ts`. A draft is `{ base, etag, edits, pending }`:

- `base` is the flat copy of the answer that the form shows. `etag` is the `ETag` of that read.
- `pending` is `{ key, body }` of the last save whose outcome is not known, or `null`. The rule
  of the key is in "When the server refuses".
- `edits` maps a key to the input of the user. An input that gives the value of `base` again is
  no change, so its key leaves `edits`.
- An empty input on a field whose `base` is `null` is no change. The console never sends `null`
  (C6).
- `changesOf(draft)` gives one entry for each changed key, in the order of the table:
  `{ key, old, new, restart }`. An input that does not parse gives a field error and no change.
- `bodyOf(changes)` gives the body of the `PATCH`: only the changed keys, with their values.
- `restartPhrase(changes)` gives "1 setting applies only after a restart of the server." With no
  restart setting among the changes, it gives nothing.
- `fieldOfProblem(setting)` removes an index such as `[2]` from the end and finds the field.
  `forwarders[2]` gives `forwarders`. A setting that no editable field holds gives `null`.
- `revisionOf(etag)` reads `"41"` as 41. A tag that is not a number gives `null`.

### The form

```
+----------------------------------------------------------------------------+
| DNS                                  server.toml, shared by every node     |
| Running revision 41, by dana: set max_retries to 4 in...      [Read again] |
+-------------------------------------------------+--------------------------+
| Resolution                                      | Resolution               |
|   Resolution mode           [Forward v]         | Forwarding by name       |
|   Help text.                                    | Cache                    |
|   Default: forward.                             | DNSSEC                   |
| | Retries after a failure   [ 4 ]               | ...                      |
| | From 0 to 10. Default: 2.                     |                          |
| Cache                                           |                          |
|   ...                                           |                          |
+-------------------------------------------------+--------------------------+
| 2 changes                              [Discard]  [Review and save]        |
+----------------------------------------------------------------------------+
```

- The header names the file and says whether every node shares it. It gives the revision of the
  form: "Running revision 41, by dana: set max_retries to 4 in server.toml". The who and the
  summary come from the row of that revision in `GET /api/revisions` (task 18). Without the
  row, the line gives the revision alone.
- One revision counter covers every settings file. So the `ETag` of `/api/server` can be a
  revision that changed only `node.toml`. The line says "running revision", not "saved", and it
  shows the summary of the server. So the reader sees which file that revision changed.
- The who of the header follows `origin`: "by dana" for `api`, "edited in the file on the server"
  for `filesystem`, "from the cluster" for `cluster`, and the word of the server otherwise.
- One column under the tabs (ADR-024, task 14a). Each section has a heading and an id. The tabs
  replace the list of section links at the side.
- On a wide screen, each setting is a row of two columns (ADR-025, task 15a): the label, the
  help, the limits and the error on the left, and the input on the right.
- Each field shows its label, its input, its help, the line of its limits and its error, in that
  order (`03-design-system.md`). A `whole` field shows its unit after the input. `cache_bytes`
  and `delegation_bytes` also show the size in words, such as "64 MiB", with `formatBytes`.
- A changed field has a mark at its left edge in the color `primary`, and "Changed" for screen
  readers. A state color is not used, because a change is not a fault.
- A `table` field shows its entries in a small read-only table. A line under it says "Edit these
  in server.toml on the server. The console cannot change them yet."
- A setting of the answer that the table does not know shows in a last section, "Other
  settings". It is read-only, with its name and its value as JSON text in the mono face.
- The save bar sticks to the bottom while the draft has changes. It says "2 changes", and offers
  "Discard" and "Review and save". "Discard" asks first with `Ask`: "Discard 2 changes?"
- "Read again" keeps the edits of the draft. It reads the file and runs
  `mergeAfterConflict`, as after a conflict. The new `base` is the new read. If the revision
  changed, the toast of the merge shows, and a field in conflict asks for a pick. With no edits,
  "Read again" only replaces `base`.
- A `viewer` sees each value as text with its label, its help and its limits. No input, no save
  bar and no "Review and save" (ADR-007).
- The loading state is gray rows in the shape of the sections. A failed first read shows
  `Failure` with "Try again".
- `contexts/unsaved.tsx` holds whether the page has changes. The links of the sidebar, the logo
  and the user menu use `onNavigate` of `next/link`. With changes, they stop the move and ask
  with `Ask`: "Leave this page? Your 2 changes are not saved." A `beforeunload` handler asks
  before a reload or a close. The Back button of the browser does not ask (decision 13).
- "Log out" in the user menu is a button, not a `Link`. With changes, it asks first with the same
  leave guard and the same words. The logout runs only after "Leave".

### Review and save

- "Review and save" opens a dialog with one row for each change: the label of the setting, the
  old value and the new value. A list shows its entries, one on each line, in the mono face.
- A setting that applies only after a restart has "Applies after a restart" in its row, and the
  line of `restartPhrase` is above the list.
- "Save changes" takes the key of `keyFor` and runs the save sequence of `lib/settings/save.ts`.
  While it runs, the dialog says "Saving" and its buttons wait.
- The key is 16 random bytes in hexadecimal, from `crypto.getRandomValues`. `crypto.randomUUID`
  needs a secure context, and the console can run on plain HTTP until A1 (decision 14).
- After a save, the toast says "Changes saved as revision 42", with the action "Show in History".
  The action opens `/settings/history/?revision=42`. The form then reads the file again, and the
  draft starts empty.
- `saved(message, action?)` in `lib/feedback/toast.ts` takes an optional `{ label, onClick }`.
  The page gives `onClick`, because `lib/` cannot use the router.
- `still_stored` in the answer gives an `info` toast for each column: "The query log still holds
  the names of 4,120 rows", or "the names of some rows" with no count. No action clears them,
  because a clear of the query log needs a design of its own (decision 20).
- A replayed success has an empty `still_stored`. So a save that succeeds only on a resend shows
  no `info` toast (ADR-023).

### When the server refuses

- `saveSettings(change, body, etag, key, options)` in `lib/settings/save.ts` gives one outcome:
  - `saved`: a 200 with `{ revision, stillStored }`. A 200 replay is `saved` too.
  - `refused`: a 422 with its problem, and the field of `fieldOfProblem` or `null`. A 409 of type
    `/problems/already-refused` is `refused` with no field. It is the replay of a first try that
    the server refused.
  - `conflict`: a 409 of type `/problems/stale-revision`.
  - `unknown`: the outcome is still unknown after the last resend. A 409 of type
    `/problems/unfinished` gives `unknown` at once, because only the recovery of the server
    settles it.
  - `failed`: any other problem, such as a 409 `not-a-revision`. `aborted`: the page closed.
- The resend rule (ADR-023):
  - Each try has a deadline of 25 seconds: the 20 seconds of the server and a margin.
  - Each try sends `AbortSignal.any([page, deadline])`. `request` turns any abort into the
    network problem. So after a network problem, the sequence reads the signal of the page first.
    If the page aborted, the outcome is `aborted`, with no resend.
  - A 503 of type `/problems/still-writing`, a network problem, or the deadline makes the outcome
    unknown. The sequence then waits 2 seconds and sends the same body with the same key.
  - It sends at most two resends. Then it gives `unknown`.
  - A 503 of type `stopping` or `too-many-changes` is `failed`. The server took no change, and the
    user saves again.
  - The change, the wait, the deadline and the signal of the page are parameters, so a test
    reaches each branch with no timer.
- The key belongs to the draft, not to one click (ADR-016, ADR-023):
  - `keyFor(draft, body, random)` in `lib/settings/key.ts` reuses `pending.key` while
    `pending.body` is the same as `body`. Otherwise it makes a new key with `newKey`.
  - Before the first try, the form sets `pending` to `{ key, body }`.
  - After `saved`, `refused` or `conflict`, the outcome is known, and `pending` goes back to
    `null`. The next save then makes a new key.
  - After `unknown`, `failed` or `aborted`, `pending` stays. So the next "Save changes" of the same
    body sends the same key, and the server answers with the first outcome. It cannot apply the
    change twice.
  - An edit that changes the body gives a new key at the next save. "Discard" empties `edits`,
    and `pending` goes with them.
- A `refused` outcome puts the `detail` of the server under its field, and the form keeps every
  value. The page scrolls to the first field with an error. A problem with no field shows above
  the first section, with the words of the server. An `already-refused` problem shows there.
- An `unknown` outcome shows the `failed` toast with the words of the server. A line above the
  form says "The server did not say whether it saved your changes. Save them again to ask. The
  same changes cannot apply twice." The form keeps the edits and the key.
- A `conflict` outcome reads the file again and runs the merge.

### The merge after a conflict

`mergeAfterConflict(base, theirs, edits)` in `lib/settings/merge.ts` gives
`{ base, edits, conflicts }`. `base` is the copy that the form first read, and `theirs` is the
new read:

| The user changed it | The other revision changed it | Result                                  |
| ------------------- | ----------------------------- | --------------------------------------- |
| No                  | No or yes                     | The form shows the value of `theirs`    |
| Yes                 | No                            | The edit stays                          |
| Yes                 | Yes, to the value of the edit | The edit goes, because it is no change  |
| Yes                 | Yes, to another value         | A conflict: the field shows both values |

- The new `base` is `theirs`, and the new `etag` is the tag of the new read.
- A field in conflict shows "Your value" and "Value of revision 43" as two choices, with each
  value. The user picks one. The pick of "Value of revision 43" removes the edit.
- "Review and save" waits until each conflict has a pick. The save bar then says "Pick a value
  for 1 setting first".
- A toast says "Another change came first. Your changes are kept on top of revision 43." With
  one conflict or more, it adds "Pick a value for 1 setting".
- "Read again" with edits runs the same merge (see "The form").
- Only `stale-revision` runs the merge. A 409 `already-refused` is `refused`, and a 409
  `unfinished` is `unknown`. Another 409 type is `failed` with the words of the server.

### The History page (draft design)

No design of this page is approved yet. This plan proposes a small one, and `04-history.md` marks
it as a draft for the review of the maintainer.

```
+----------------------------------------------------------------------------+
| History                                                        [Read again] |
| Every change of the settings files, newest first. The newest 200.          |
+----------------------------------------------------------------------------+
| Revision  When            Who              What                    State   |
| 43        10-18 21:40:12  dana             roll back to rev...     Running |
| 42        10-18 21:31:05  dana             set max_retries t...    Applied |
|                                                    [Roll back to this]     |
| 41        10-18 21:02:44  On the server    replace server.toml    Refused  |
|           The configuration would not be valid: ...                        |
+----------------------------------------------------------------------------+
```

- `revisionRows(revisions)` in `lib/revisions/view.ts` gives the rows in the order of the
  server. Each row has the revision, the time, the words of who, the summary as the server wrote
  it, and the state.
- Who: the `actor` for `api`, "On the server" for `filesystem`, "From the cluster" for
  `cluster`, and the word of the server otherwise. An actor such as `uid:998` stays as it is.
- The state: `activated` is "Applied" in `pine`, `failed` is "Refused" in `crimson`, `staged`
  and `received` are "Interrupted" in `ochre`. Another state shows the word of the server in
  `ochre`.
- `runningRevision(revisions)` gives the newest `activated` row. Its state says "Running"
  (ADR-026).
- A `failed` row shows its `problem` under it, in the words of the server.
- `canRollBack(row, revisions, role)` is true for an `operator` or an `admin`, and for one of the
  10 newest `activated` rows below the running revision. The server keeps only those 10
  generations, so an older row offers no "Roll back to this".
- The 10 rows are a guess from the list, because no route names the generations (C8). If the
  server no longer keeps one of them, it answers 422, and the page shows the words of the server.
- "Roll back to this" asks with `Ask`: "Roll back to revision 38?" The description says "Every
  settings file goes back to its content at revision 38, as a new revision. The changes after it
  are undone. Accounts do not change." The action is "Roll back".
- The rollback sends `rollBack` with `If-Match` of the running revision and a key. It uses the
  resend rule and the outcomes of the save sequence. The toast says "Rolled back to revision 38
  as revision 44". Then the page reads the list again.
- The key follows the rule of the form. After an `unknown` outcome, the page keeps the key for
  that revision. A second "Roll back" of the same revision then sends the same key.
- A 409 of type `/problems/stale-revision` reads the list again, with the toast "Another change
  came first. Look at the list again before you roll back." The list then shows the newer change.
- A 422 shows the words of the server, such as a revision that the server no longer keeps (C8).
  It stays as the fallback of the rule of 10 rows.
- `?revision=42` in the address marks that row and scrolls to it. If the row is not in the
  answer, a line says "Revision 42 is not in the newest 200". The page reads the query string
  with `useSearchParams` inside a `Suspense` boundary, as the static export needs.
- On a phone, each row stacks in two lines: the revision, the state and the time, then who and
  the summary.

### The Accounts page (draft design)

No design of this page is approved yet. This plan proposes a small one, and `05-accounts.md` marks
it as a draft for the review of the maintainer.

```
+----------------------------------------------------------------------------+
| Accounts                                    [New account] [Read again]     |
+----------------------------------------------------------------------------+
| Name          Shown as     Role        Password    Changed                 |
| dana (you)    Dana F.      Admin       Set         10-17 20:00   Your account |
| bob           Bob Smith    Operator    None        10-18 21:00   [...]     |
+----------------------------------------------------------------------------+
| Tokens                                                                     |
| Token        Label          Account   Made                                 |
| 7a9282af6cc6 a dashboard    bob       10-18 21:05            [Revoke]      |
+----------------------------------------------------------------------------+
| History                                                                    |
| When            Who      What                                              |
| 10-18 21:05:00  bob      Made a token for bob: a dashboard                 |
+----------------------------------------------------------------------------+
```

- Only an `admin` opens the page. Another role sees "Only an administrator can see this page", as
  today.
- `accountRows(accounts, me)` gives the rows by name. The row of the user says "(you)". A role
  that the console does not know shows the word of the server.
- The menu of a row ("...") holds "Edit", "Set password" and "Remove". The row of the user has
  no menu, and links to Your account (decision 23).
- "New account" opens a dialog: name, shown name, role, password and the password again. The
  help of the name gives the rules of the server. The console checks that the two passwords
  match and hold at least 12 characters. Then it sends `createAccount`, then `setPassword` with
  no `current`.
- If `setPassword` fails after `createAccount`, the toast says "bob exists, but has no password
  yet", with the words of the server. The row then shows "None" and its "Set password".
- "Edit" opens a dialog with the name, the shown name and the role. It sends only the changed
  fields. An emptied shown name sends `""`, which clears it.
- "Set password" opens a dialog with the password and the password again. It says that every
  session of that account ends.
- "Remove" asks with `Ask`: "Remove the account bob?" The description says "Its tokens and its
  sessions end too." The action is "Remove account".
- A 409 `last-administrator`, `name-taken` or `refused`, and a 422 `invalid-account`, show in the
  dialog with the words of the server. The dialog keeps its values.
- Tokens: `GET /api/tokens` gives the tokens of every account to an `admin`. `tokenRows(tokens,
accounts)` names the account of each token, or shows its id. "Revoke" asks with `Ask`:
  "Revoke the token 7a9282af6cc6?" The action is "Revoke token". An `admin` cannot make a token
  for another account (E11), so the page offers no such control.
- History: `historyRows(changes)` gives one row for each change. "What" comes from the action,
  and the `detail` is data. Another action shows the word of the server with the name.

| `action`       | What                                |
| -------------- | ----------------------------------- |
| `create`       | "Made the account bob, as Operator" |
| `rename`       | "Renamed bob to robert"             |
| `role`         | "Changed the role of bob to Viewer" |
| `display`      | "Changed the shown name of bob"     |
| `password`     | "Set the password of bob"           |
| `delete`       | "Removed the account bob"           |
| `token`        | "Made a token for bob: a dashboard" |
| `revoke-token` | "Revoked a token of bob"            |

- Who: `actor_name`, or "Setup" for `setup` and "Command line" for `cli`.
- After each change, the page reads the accounts, the tokens and the history again.
- On a phone, each table stacks its rows in two lines, and the menu stays at the end of the
  first line.

### Your account (draft design)

This design is a draft in `05-accounts.md` too.

```
+----------------------------------------------------------------------------+
| Your account                                                               |
| dana, Administrator                                                        |
+----------------------------------------------------------------------------+
| Password                                                                   |
|   Current password    [            ]                                       |
|   New password        [            ]   At least 12 characters.            |
|   New password again  [            ]                                       |
|   Changing it ends every session of this account. [Change password]        |
+----------------------------------------------------------------------------+
| Your tokens                                               [New token]      |
| Token         Label         Made                                           |
| 7a9282af6cc6  a dashboard   10-18 21:05                     [Revoke]       |
+----------------------------------------------------------------------------+
```

- Every role opens the page. The identity comes from the session store.
- "Change password" checks that the new password holds at least 12 characters and that the two
  match. Then it sends `setPassword` with `current`.
- A 401 puts the words of the server under "Current password". A 422 puts them under "New
  password". A 429 and a 503 show the `failed` toast.
- A session that truly expired also answers 401 `unauthenticated` here. The console does not
  tell the two apart by the words of `detail`, because those words can change. So the words of
  the server show under "Current password", and the next read ends the session.
  `manual/your-account.md` says this.
- After a 204, the toast says "Password changed. Log in with your new password." The console ends
  the session in the store with the reason `logout`. So the login page opens with no `next`,
  because the server ended this session too.
- `ownTokens(tokens, me)` keeps the tokens of the user, because an `admin` gets every token.
- "New token" opens a dialog with an optional label. After `createToken`, the dialog shows the
  token once, in a read-only input in the mono face: "Copy this token now. The server shows it
  only once."
- "Copy" shows only where `navigator.clipboard` exists, because it needs a secure context. The
  token stays in the state of the dialog only, and closing the dialog drops it.
- "Revoke" asks with `Ask`, as on the Accounts page. Then the page reads the tokens again.
- An empty list says "No tokens yet. A token lets a script use the API as you."

## What Goes Where

- Implementation Steps: code, tests, the feature files, the ADRs and the manual pages in this
  repository.
- Post-Completion: work in the server repository, and checks that need the maintainer.

## Implementation Steps

### Task 1: Write the feature files of phase 04

**Files:**

- Create: `docs/04-server/01-forms.md`
- Create: `docs/04-server/02-dns.md`
- Create: `docs/04-server/03-this-node.md`
- Create: `docs/04-server/04-history.md`
- Create: `docs/04-server/05-accounts.md`
- Modify: `docs/04-server/00-phase.md`
- Modify: `docs/README.md`

- [x] write each file from the template of `04-doc-style.md`, with the routes, roles, states and
      a table of the words on the screen from this plan. The label and the help of each field
      stay out of the tables. The words test holds them by key.
- [x] in `01-forms.md`, follow "The settings forms" of the page map. Name each choice that goes
      past it: the sections as topics, the view of a `viewer`, the resend rule, the key on the
      draft and the merge table.
- [x] put a line at the top of `04-history.md`, and above the Accounts and Your account parts of
      `05-accounts.md`: the design is a draft for the review of the maintainer.
- [x] in `02-dns.md`, name C3, C4, C5 and C6. Say that the privacy settings are on this page
      because `server.toml` holds them. Name the conflict with the page map, which puts privacy
      under This node, for the maintainer to decide. In `04-history.md`, name C8.
- [x] correct the features of `00-phase.md`. Feature 3 becomes "`node.toml`: listeners, TLS,
      logging". Feature 2 adds "the privacy of the query log", with a pointer to `02-dns.md`.
- [x] set phase 04 to `docs written` in `docs/README.md`. Run the plain-English lint on each file
      and fix every hit.
- [x] run all five checks, which must pass before task 2.

### Task 2: The routes of the settings files

**Files:**

- Create: `lib/api/settings.ts`
- Create: `tests/lib/api/settings.test.ts`

- [x] write tests: each read sends `GET` with `Accept: application/json`, and gives
      `{ settings, etag }` as its data.
- [x] write tests: each change sends `PATCH` with the forgery token, `If-Match`,
      `Idempotency-Key` and the JSON body, and gives `Applied`.
- [x] write tests: a 409 keeps `current_revision`, a 422 keeps `setting` and `file`, and a 503
      keeps its type.
- [x] write tests: a 400, a 403 and a network failure each give their problem.
- [x] write the four functions, the type `SettingValue` and the type of `guard`.
- [x] run all five checks, which must pass before task 3.

### Task 3: The routes of the revisions

**Files:**

- Create: `lib/api/revisions.ts`
- Create: `tests/lib/api/revisions.test.ts`

- [x] write tests: `readRevisions` sends `GET /api/revisions` and gives the rows.
- [x] write tests: `rollBack` sends `POST` to the path with the revision, with `If-Match`,
      `Idempotency-Key`, the forgery token and no body.
- [x] write tests: a 409, a 422 and a 503 each give the problem of the server.
- [x] write `readRevisions` and `rollBack`.
- [x] run all five checks, which must pass before task 4.

### Task 4: The routes of accounts, passwords and tokens

**Files:**

- Create: `lib/api/accounts.ts`
- Create: `lib/api/tokens.ts`
- Create: `tests/lib/api/accounts.test.ts`
- Create: `tests/lib/api/tokens.test.ts`

- [x] write tests: each account route sends its method, its path with the id encoded, and its
      body, and gives its answer. A 201 and a 204 are successes.
- [x] write tests: `setPassword` sends `ignoreUnauthorized`, so a 401 does not call the handler of
      an ended session.
- [x] write tests: `createToken` with no label sends no body, and with a label sends `{ label }`.
- [x] write tests: a 403, a 404, a 409 of each type and a 422 each give the problem of the server.
- [x] write the eight functions, typed from `schema.d.ts`.
- [x] run all five checks, which must pass before task 5.

### Task 5: The field table: names, kinds and sections

**Files:**

- Create: `lib/settings/fields.ts`
- Create: `tests/lib/settings/fields.test.ts`
- Modify: `docs/00-project/02-decisions.md`

- [x] write tests: each property of `ServerPatch` and `Node` in the fixture has an entry, and
      each entry names a property.
- [x] write tests: the kind of each entry matches the type of the schema, and each section of
      the two section tables holds the right keys.
- [x] write tests: `restart` is true only for `metrics_listen` and `udp_workers`, and `readOnly`
      only for `forward`, `negative_trust_anchor` and `api_listen`.
- [x] write tests: each `choice` field has the choices of the table in "The field table".
- [x] write the table with the keys, files, sections, kinds, units, choices and flags. Leave the
      defaults and limits to task 6.
- [x] append ADR-022: the fields of a form come from a table in the console until C4. The
      sections are topics. Unknown settings show read-only, and the privacy settings are on the
      DNS page. The table keeps each default, and a limit only where the description of the
      server states it. A test holds each of them to that description.
- [x] run all five checks, which must pass before task 6.

### Task 6: The defaults and limits of the field table

**Files:**

- Modify: `lib/settings/fields.ts`
- Modify: `tests/lib/settings/fields.test.ts`

- [x] write tests: each `fallback`, `least` and `most` value of an entry appears as text in the
      description of its property in the fixture.
- [x] write tests: `limitsPhrase` gives a range with its unit and default, a lower limit alone,
      a default alone, and nothing for a field with neither.
- [x] add `fallback` to each entry whose description gives a default. Add `least` and `most` only
      where the description states them.
- [x] write `limitsPhrase`. It gives a `Phrase`.
- [x] run all five checks, which must pass before task 7.

### Task 7: The values of a field

**Files:**

- Create: `lib/settings/values.ts`
- Create: `tests/lib/settings/values.test.ts`

- [x] write tests: `flatten` turns `zones` into ten dotted keys, and keeps the other keys.
- [x] write tests: `inputOf` and `valueOf` of each kind, both ways, with a `null` value.
- [x] write tests: `valueOf` refuses "12a" and "1.5" for a `whole` field, drops blank lines of a
      list, and reads `8000-8100` as text and `53` as a number for `ports`.
- [x] write tests: `sameValue` of two equal lists, two lists in another order, and a number and
      its text.
- [x] write the functions. Each problem is a `Phrase`.
- [x] run all five checks, which must pass before task 8.

### Task 8: The draft and the review list

**Files:**

- Create: `lib/settings/draft.ts`
- Create: `tests/lib/settings/draft.test.ts`

- [x] write tests: an edit back to the old value is no change, and an empty input on a `null`
      value is no change.
- [x] write tests: `changesOf` keeps the order of the table, marks the restart settings, and
      gives a field error for an input that does not parse.
- [x] write tests: `bodyOf` holds only the changed keys, never a `null`, and `zones.retry` by its
      dotted name.
- [x] write tests: `fieldOfProblem` of `max_retries`, `forwarders[2]`, `zones.retry` and
      `forward[0].to`, and `revisionOf` of `"41"` and of a bad tag.
- [x] write the functions and `restartPhrase`. A new draft has `pending` at `null`, and an empty
      `edits` drops `pending`.
- [x] run all five checks, which must pass before task 9.

### Task 9: The merge after a conflict

**Files:**

- Create: `lib/settings/merge.ts`
- Create: `tests/lib/settings/merge.test.ts`

- [x] write tests: each row of the merge table, with a whole number and with a list.
- [x] write tests: an edit of a key that the other revision changed to the same value leaves
      `edits`.
- [x] write tests: two conflicts and one kept edit give the right counts, and the new `base` is
      `theirs`.
- [x] write tests: "Read again" with edits. A new read of the same revision keeps every edit with
      no conflict. A newer read keeps the edits on top of it, as after a 409.
- [x] write `mergeAfterConflict` and the `Phrase` of its toast.
- [x] run all five checks, which must pass before task 10.

### Task 10: The save sequence and the key

**Files:**

- Create: `lib/settings/save.ts`
- Create: `lib/settings/key.ts`
- Create: `tests/lib/settings/save.test.ts`
- Create: `tests/lib/settings/key.test.ts`
- Modify: `docs/00-project/02-decisions.md`

- [x] write tests: a 200 gives `saved` after one try, with the revision and `still_stored`.
- [x] write tests: a 503 `still-writing`, then a 200, gives `saved` after two tries with the same
      key and body, and one wait of 2 seconds.
- [x] write tests: three unknown outcomes give `unknown`. A deadline and a network problem count
      as unknown.
- [x] write tests: a page abort during a try gives `aborted` with no resend, though `request`
      gives the network problem. A deadline abort during a try gives a resend.
- [x] write tests: a 422 gives `refused` with its field, a 409 `stale-revision` gives
      `conflict`, and a 503 `stopping` gives `failed` with no resend.
- [x] write tests for the replays. A 409 `already-refused` gives `refused` with no field and the
      `detail` of the server. A 409 `unfinished` gives `unknown` with no more resends. A 200
      replay with an empty `still_stored` gives `saved` with no entries.
- [x] write tests for `keyFor`: no `pending` makes a new key. A `pending` with the same body keeps
      its key. A `pending` with another body makes a new key.
- [x] write tests for the key across two saves. After `unknown`, a second save of the same body
      sends the first key. After `saved`, `refused` or `conflict`, a second save sends a new key.
- [x] write `saveSettings`, with `AbortSignal.any` for the signal of the page and the deadline.
      Write `newKey(random)` with 16 bytes of `crypto.getRandomValues` in hexadecimal, and
      `keyFor`.
- [x] append ADR-023: the save of a settings form in detail (extends ADR-016). It covers the
      body, the deadline, the two resends and the outcomes, with the three replays. It also
      covers the read after a save.
- [x] in ADR-023, state the rule of the key. The key stays on the draft until the outcome is
      known or the body changes. A save after `unknown` sends the same key, so the change never
      applies twice (ADR-016.3). A new key comes only after `saved`, `refused`, `conflict` or an
      edit.
- [x] in ADR-023, note that a replayed success has an empty `still_stored`. A save that succeeds
      only on a resend shows no `info` toast.
- [x] run all five checks, which must pass before task 11.

### Task 11: The primitives, the toast link and the leave guard

**Files:**

- Create: `components/ui/native-select.tsx`, `switch.tsx`, `textarea.tsx`, `dialog.tsx` (shadcn
  CLI)
- Create: `contexts/unsaved.tsx`
- Modify: `lib/feedback/toast.ts`
- Modify: `tests/lib/feedback/toast.test.ts`
- Modify: `components/shell/sidebar.tsx`, `components/shell/user-menu.tsx`
- Modify: `app/(dashboard)/layout.tsx`
- Modify: `docs/00-project/01-architecture.md`

- [x] add `native-select`, `switch`, `textarea` and `dialog` with `pnpm dlx shadcn@latest add`.
      Run `pnpm build`, and make sure that the inline style scan passes.
- [x] write tests: `saved` with an action passes its label and its callback to Sonner, and
      `saved` with no action stays as it is.
- [x] give `saved` its optional action.
- [x] write `UnsavedProvider` and `useUnsaved`. Put the provider in the dashboard layout. Give
      each `Link` of the sidebar and the user menu an `onNavigate` that asks with `Ask`.
- [x] make "Log out" of the user menu ask first with the same leave guard while a form has
      changes. The logout runs only after "Leave".
- [x] add the `beforeunload` handler while a form has changes. Add the leave guard to "State" in
      `01-architecture.md`.
- [x] run all five checks, which must pass before task 12.

### Task 12: The form: the hook, the field kinds and the viewer view

**Files:**

- Create: `hooks/use-settings-form.ts`
- Create: `components/settings/form.tsx`
- Create: `components/settings/field.tsx`
- Create: `components/settings/save-bar.tsx`
- Modify: `i18n/locales/en/common.json`

- [x] write `useSettingsForm(file)`: the read with `useRead`, the draft, and the count of
      changes. It tells `useUnsaved` whether the draft has changes.
- [x] make "Read again" run `mergeAfterConflict` while the draft has edits, and show its toast
      when the revision changed.
- [x] write the form: the header, the sections with their links, each kind of field, the
      changed mark, the read-only tables, "Other settings", and the loading and error states.
- [x] write the view of a `viewer`: each value as text, with no input and no save bar.
- [x] write the save bar with its count, and "Discard" with `Ask`. "Review and save" arrives in
      task 14.
- [x] add the strings of the frame of the form only: the header, the save bar, "Other settings",
      "Not set" and the states. The fields get their strings in task 13.
- [x] run all five checks, which must pass before task 13.

### Task 13: The DNS page: the strings of server.toml, the words test and the manual

**Files:**

- Modify: `app/(dashboard)/settings/dns/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `tests/lib/settings/words.test.ts`
- Create: `manual/settings.md`
- Modify: `manual/README.md`

- [x] build the DNS page with `useSettingsForm("server")`.
- [x] add the label and the help of each `server.toml` field, and the names of the sections.
      Remove `emptyPage.dns`.
- [x] write the words test. It holds the strings of the frame to the table of `01-forms.md`. It
      checks by key that each `server.toml` field has a label and a help that are not empty.
- [x] write `manual/settings.md`: how a settings form works, "Read again" with edits, and the DNS
      page. Add it to `manual/README.md`.
- [x] run all five checks, which must pass before task 14.

### Task 14: Review and save

**Files:**

- Create: `components/settings/review.tsx`
- Modify: `hooks/use-settings-form.ts`
- Modify: `components/settings/form.tsx`
- Modify: `components/settings/field.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/settings/words.test.ts`
- Modify: `tests/lib/plurals.test.ts`
- Modify: `manual/settings.md`

- [x] write the review dialog: one row for each change, the restart line and the restart mark of
      each row.
- [x] wire "Save changes" to `saveSettings` with the key of `keyFor`, and keep `pending` on the
      draft by the rule of task 10. Show the toast with "Show in History", and read the file
      again.
- [x] show a `refused` problem under its field, or above the form. An `already-refused` problem
      shows above the form. Scroll to the first error.
- [x] show the `unknown` line above the form, the `failed` toast, and an `info` toast for each
      entry of `still_stored`.
- [x] add the strings, such as "2 changes" and "Changes saved as revision 42". Extend the words
      test, and check each text with a count in `tests/lib/plurals.test.ts`.
- [x] update `manual/settings.md`: the review list, the restart settings, the toast, what each
      error means, and why a second save after no answer is safe.
- [x] run all five checks, which must pass before task 15.

### Task 14a: Tabs on the settings pages

➕ The maintainer asked for this task on 2026-10-18: the settings pages are long, so the form
groups related sections into tabs. It takes ADR-024, so the ADR of the rollback in task 17 is
ADR-025. Task 15a later takes ADR-025, and the rollback moves to ADR-026.

**Files:**

- Modify: `lib/settings/fields.ts`
- Create: `lib/settings/tabs.ts`
- Create: `tests/lib/settings/tabs.test.ts`
- Modify: `tests/lib/settings/fields.test.ts`
- Create: `components/ui/tabs.tsx` (shadcn CLI)
- Modify: `components/settings/form.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `docs/00-project/02-decisions.md`
- Modify: `docs/00-project/05-page-map.md`
- Modify: `docs/04-server/01-forms.md`
- Modify: `docs/04-server/02-dns.md`
- Modify: `docs/04-server/03-this-node.md`
- Modify: `docs/04-server/04-history.md`
- Modify: `manual/settings.md`

- [x] write the tests first: each section of `SECTIONS` sits in one tab, in the order of the page,
      and each tab id has a label key with English text. Test `tabOf`, `tabMarks`, `tabsOf` and
      `parseTab`.
- [x] add the tab data: `TABS` in `lib/settings/fields.ts`, five tabs for `server.toml` and four
      for `node.toml`. Move "Behind a proxy" before "Encrypted DNS", so each tab holds its
      sections in the order of the page. Write the rules in `lib/settings/tabs.ts`.
- [x] add the `tabs` primitive with the shadcn CLI, and change the form: the tabs in place of the
      section links, one draft for all tabs, the mark of each tab, the tab of a refused field or a
      conflict opens and its field takes the focus, `?tab=` inside `Suspense`, and "Other
      settings" as a last tab only when needed.
- [x] append ADR-024: the tabs supersede the section links at the side of the settings forms
      design.
- [x] update `05-page-map.md`, `01-forms.md`, `02-dns.md`, `03-this-node.md` and
      `manual/settings.md`, and add the strings to `common.json`.
- [x] run all five checks, which must pass before task 15.

### Task 15: The conflict in the form

**Files:**

- Create: `components/settings/conflict.tsx`
- Modify: `hooks/use-settings-form.ts`
- Modify: `components/settings/field.tsx`
- Modify: `components/settings/save-bar.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/settings/words.test.ts`
- Modify: `manual/settings.md`
- ➕ Create: `lib/settings/conflicts.ts` and `tests/lib/settings/conflicts.test.ts` (the rules of the pick)
- ➕ Create: `components/ui/radio-group.tsx` (shadcn CLI)
- ➕ Modify: `components/settings/form.tsx`, `components/settings/review.tsx`, `components/providers.tsx`,
  `tests/lib/plurals.test.ts` and `docs/04-server/01-forms.md`

- [x] on a `conflict` outcome, read the file again and run `mergeAfterConflict`. Show its toast.
- [x] write the field in conflict: "Your value" and "Value of revision 43", with each value and a
      choice of one.
- [x] make the save bar wait until each conflict has a pick, with "Pick a value for 1 setting
      first".
- [x] check by hand with two tabs: a change of another setting keeps the edits, and a change of
      the same setting shows both values. Check "Read again" with edits too.
- [x] add the strings, extend the words test, and update `manual/settings.md` with what happens
      when another change comes first.
- [x] run all five checks, which must pass before task 16.

### Task 15a: Two columns for each setting

➕ The maintainer asked for this task on 2026-10-18: the settings fields are too narrow on a wide
screen. Each setting becomes a row of two columns. It takes ADR-025, so the ADR of the rollback in
task 17 is ADR-026.

**Files:**

- Modify: `components/settings/field.tsx`
- Modify: `components/settings/form.tsx`
- Modify: `components/settings/conflict.tsx`
- Modify: `docs/00-project/02-decisions.md`
- Modify: `docs/00-project/03-design-system.md`
- Modify: `docs/00-project/05-page-map.md`
- Modify: `docs/04-server/01-forms.md`
- Modify: `docs/04-server/04-history.md`
- Modify: `manual/settings.md`

- [x] when the form is 56rem wide or more, lay out each setting in two columns: the label, the
      help, the limits and the error on the left, and the input on the right. The input fills
      the column, a switch keeps its size, and a number field keeps its width. The conflict
      choice stays in the right column. Under 56rem, keep the one column.
- [x] give the viewer view the same two columns, with the value as text on the right.
- [x] append ADR-025, and update `03-design-system.md`, `05-page-map.md`, `01-forms.md` and
      `manual/settings.md`. Move the rollback ADR to ADR-026 in this plan and in `04-history.md`.
- [x] check the DNS page live at 1440, 1280, 1024 and 360 px in both themes against a scratch
      Tadoru: the columns, no sideways scroll, a change mark, a field error, a conflict pick, the
      viewer view and no CSP violation.
- [x] run all five checks, which must pass before task 16.

### Task 16: The This node page

**Files:**

- Modify: `app/(dashboard)/settings/node/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/settings/words.test.ts`
- Modify: `manual/settings.md`

- [x] build the page with `useSettingsForm("node")`. The header says "node.toml of this node".
- [x] check the `ports` field of `exclude_ports`, the restart rows of `metrics_listen` and
      `udp_workers`, and the read-only `api_listen`.
- [x] add the label and the help of each `node.toml` field, and remove `emptyPage.node`. The
      words test checks each field by key.
- [x] add the This node page to `manual/settings.md`, with the two settings that apply after a
      restart.
- [x] run all five checks, which must pass before task 17.

### Task 17: The helpers of the History page

**Files:**

- Create: `lib/revisions/view.ts`
- Create: `tests/lib/revisions/view.test.ts`
- Modify: `docs/00-project/02-decisions.md`

- [x] write tests: `revisionRows` gives who and the state of each origin and each state, with the
      word of the server for an unknown one.
- [x] write tests: `runningRevision` picks the newest `activated` row over a newer `failed` row,
      and gives `null` for no `activated` row.
- [x] write tests: `canRollBack` of each role, the running row and a `failed` row. The 10th
      `activated` row below the running one gives true, and the 11th gives false.
- [x] write tests: the question, the toast after a rollback, and each time inside
      `withZone("America/New_York", ...)`.
- [x] write tests: the header line of a form for each origin, such as "Running revision 43, by
      dana: set max_retries to 4 in server.toml", and the line with no row.
- [x] write the helpers. Each one that gives text gives a `Phrase`.
- [x] append ADR-026: the running revision is the newest `activated` row. A rollback sends it in
      `If-Match`. Only the 10 newest `activated` rows below it offer "Roll back to this", and a
      422 of the server stays the fallback.
- [x] run all five checks, which must pass before task 18.

### Task 18: The History page (draft design) and the form header

**Files:**

- Modify: `app/(dashboard)/settings/history/page.tsx`
- Create: `components/revisions/page.tsx`
- Create: `components/revisions/table.tsx`
- Modify: `hooks/use-settings-form.ts`
- Modify: `components/settings/form.tsx`
- Modify: `i18n/locales/en/common.json`
- Create: `tests/lib/revisions/words.test.ts`
- Create: `manual/history.md`
- Modify: `manual/README.md`

- [x] build the draft design of `04-history.md`. The maintainer has not approved it yet, and the
      work goes on (decision 1).
- [x] write the page with "Read again", the table with TanStack Table, the phone layout, and the
      loading, empty and error states.
- [x] write "Roll back to this" with `Ask`, `rollBack`, the resend rule and the rule of the key,
      for `operator` and `admin` only, on the rows of `canRollBack`.
- [x] mark the row of `?revision=` and scroll to it, inside a `Suspense` boundary.
- [x] read `GET /api/revisions` in `useSettingsForm` too. The header of each form says "Running
      revision 43", with who and the summary of the server.
- [x] add the strings, remove `emptyPage.history`, and write the words test. Write
      `manual/history.md`, and add it to `manual/README.md`.
- [x] ➕ add `rollBackKey`, `rollBackPendingAfter`, `ifMatchOf`, `markedRevision` and
      `notInListPhrase` to `lib/revisions/view.ts`, with tests, so the rule of the key and the
      `?revision=` value are tested outside React. Update `manual/settings.md` for the header.
- [x] run all five checks, which must pass before task 19.

### Task 19: The helpers of the Accounts pages

**Files:**

- Create: `lib/accounts/view.ts`
- Create: `tests/lib/accounts/view.test.ts`

- [x] write tests: `accountRows` sorts by name, marks the user, and gives the word of the server
      for an unknown role.
- [x] write tests: `historyRows` gives the words of each action, "Setup" and "Command line", and
      the word of the server for an unknown action.
- [x] write tests: `tokenRows` names the account of each token or keeps its id, and `ownTokens`
      keeps only the tokens of the user.
- [x] write tests: `passwordProblem` gives "At least 12 characters" and "The two passwords do not
      match", and nothing for a good pair. Assert each time inside `withZone`.
- [x] write the helpers. Each one that gives text gives a `Phrase`.
- [x] run all five checks, which must pass before task 20.

### Task 20: The Accounts page (draft design)

**Files:**

- Modify: `app/(dashboard)/settings/accounts/page.tsx`
- Create: `components/accounts/page.tsx`
- Create: `components/accounts/table.tsx`
- Create: `components/accounts/new-form.tsx`
- Create: `components/accounts/edit-form.tsx`
- Create: `components/accounts/password-form.tsx`
- ➕ Create: `components/accounts/fields.tsx` (the fields and the problem line that the three
  dialogs share)
- ➕ Create: `lib/accounts/make.ts` and `tests/lib/accounts/make.test.ts` (the two requests of
  "New account")
- ➕ Modify: `lib/accounts/view.ts` and `tests/lib/accounts/view.test.ts` (`roleChoices`,
  `newAccountBody` and `accountChange`)
- Modify: `i18n/locales/en/common.json`
- Create: `tests/lib/accounts/words.test.ts`
- Create: `manual/accounts.md`
- Modify: `manual/README.md`

- [x] build the draft design of `05-accounts.md`. The maintainer has not approved it yet, and the
      work goes on (decision 1).
- [x] write the page with "Read again", the table, the phone layout, and the loading, empty and
      error states. Keep the closed page for another role.
- [x] write "New account" with its two requests, "Edit" with only the changed fields, and "Set
      password".
- [x] write "Remove" with `Ask`. Give the row of the user no menu, and a link to Your account.
- [x] add the strings, remove `emptyPage.accounts`, and write the words test.
- [x] write `manual/accounts.md`: each column, each action, the roles and each error. Add it to
      `manual/README.md`.
- [x] run all five checks, which must pass before task 21.

### Task 21: Tokens and history on the Accounts page

**Files:**

- Create: `components/accounts/tokens.tsx`
- Create: `components/accounts/history.tsx`
- Modify: `components/accounts/page.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/accounts/words.test.ts`
- Modify: `manual/accounts.md`

- [x] write the tokens table of every account, with "Revoke" and `Ask`.
- [x] write the history table, newest first, with the words of `historyRows`.
- [x] read the accounts, the tokens and the history again after each change.
- [x] add the strings, extend the words test, and update `manual/accounts.md` with the tokens and
      the history.
- [x] run all five checks, which must pass before task 22.

### Task 22: Your account: the password (draft design)

**Files:**

- Modify: `app/(dashboard)/account/page.tsx`
- Create: `components/accounts/your-account.tsx`
- Create: `components/accounts/own-password.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/accounts/words.test.ts`
- Create: `manual/your-account.md`
- Modify: `manual/README.md`, `manual/logging-in.md`
- ➕ Modify: `components/accounts/fields.tsx` (a field error can be the words of the server)
- ➕ Modify: `lib/accounts/view.ts` and `tests/lib/accounts/view.test.ts` (`ownPasswordPlace`)

- [x] build the draft design of Your account in `05-accounts.md` (decision 1).
- [x] write the header with the name and the role, and the password form with its three fields.
- [x] put a 401 under "Current password" and a 422 under "New password". Show the `failed` toast
      for a 429 and a 503.
- [x] after a 204, show the toast and end the session in the store with the reason `logout`.
      Check by hand that the login page opens with no `next`.
- [x] add the strings, remove `emptyPage.account`, and extend the words test. Write
      `manual/your-account.md`, add it to `manual/README.md`, and add the password to
      `manual/logging-in.md`.
- [x] in `manual/your-account.md`, say that an expired session also shows its words under
      "Current password". The next page then asks the user to log in again.
- [x] run all five checks, which must pass before task 23.

### Task 23: Your account: the tokens (draft design)

**Files:**

- Create: `components/accounts/own-tokens.tsx`
- Create: `components/accounts/new-token.tsx`
- Modify: `components/accounts/your-account.tsx`
- Modify: `i18n/locales/en/common.json`
- Modify: `tests/lib/accounts/words.test.ts`
- Modify: `manual/your-account.md`
- ➕ Modify: `components/accounts/tokens.tsx` (`withAccount`, so Your account leaves out the account)
- ➕ Modify: `docs/04-server/05-accounts.md`, `docs/04-server/00-phase.md` (task and exit criterion 4)

- [x] write the list of the tokens of the user with `ownTokens`, its empty state and "Revoke".
- [x] write "New token": the label, then the token once in a read-only input, and "Copy" only
      where `navigator.clipboard` exists.
- [x] drop the token from the state on close. Make sure that the token goes to no storage and no
      log.
- [x] add the strings, extend the words test, and update `manual/your-account.md` with the tokens.
- [x] run all five checks, which must pass before task 24.

### Task 24: Check the pages in Chrome against a scratch Tadoru

**Files:**

- Modify: `docs/04-server/01-forms.md`
- Modify: `docs/04-server/02-dns.md`
- Modify: `docs/04-server/03-this-node.md`
- Modify: `docs/04-server/04-history.md`
- Modify: `docs/04-server/05-accounts.md`
- ➕ Modify: `lib/settings/form.ts`, `components/settings/review.tsx`, `tests/lib/settings/form.test.ts`
  (the fix of the review list: an empty text says "Not set")

- [x] if headless Chrome is not on the machine, mark the next five items skipped with a note, and
      go on to the last item. (headless Chrome 155 is on the machine)
- [x] start a scratch Tadoru from `~/Projects/tadoru/target/release/tadoru`, with its root
      directories and data in the scratchpad. Never use the server at `127.0.0.1:8080`:
  - DNS on port 5399 and metrics off, as in phase 03.
  - The accounts `admin`, `keeper` as `operator`, and `watcher` as `viewer`. Make them with
    `POST /api/setup` and the routes of task 4, through the bridge.
  - A TCP bridge from a free port, such as `127.0.0.1:18399`, to its `api.sock`. Use the
    `node:http` bridge script of phase 03, kept in the scratchpad. `socat` is not on the machine.
- [x] before the first save, read `GET /api/health` through the bridge, and make sure that its
      `listen` names port 5399. Compare the `Server` and `Node` properties of its OpenAPI document
      with the fixture, and note a difference.
- [x] run `pnpm build`, then `pnpm serve:csp` with `TADORU_API_URL` set on the command line to the
      bridge, not read from `.env.local`. Open each page with a CDP script in the scratchpad, at
      360 px and 1280 px, in both themes.
- [x] check the forms: a save with its review list and History link, a 422 under its field, a
      merge from a change in a second tab, "Read again" with edits, and a `viewer` with no
      inputs. Check "Log out" with changes, a rollback, each account action, a password change
      and a token.
- [x] check the 503 `still-writing` resend and the loading states with the CDP Fetch domain. After
      an `unknown` outcome, check that a second save sends the same `Idempotency-Key`. Read the
      browser console of each page. A violation of the policy stops the work.
- [x] write what the check found in the Testing section of each feature file. Stop the scratch
      Tadoru and the bridge.
- [x] run all five checks, which must pass before task 25.

### Task 25: Verify acceptance criteria

- [x] make sure that each exit criterion of `docs/04-server/00-phase.md` is met.
- [x] make sure that the loading, empty and error states exist on each page of this phase.
- [x] make sure that no control edits an array of tables, no control sends a `null`, and no
      control is a disabled stand-in (ADR-007, ADR-008).
- [x] make sure that no bare string is in JSX, no `style` prop is outside `components/ui/`, and
      no helper in `lib/` gives words.
- [x] make sure that `manual/settings.md`, `manual/history.md`, `manual/accounts.md`,
      `manual/your-account.md` and `manual/logging-in.md` match the screens. ➕ `manual/logging-in.md` now says that "Log out" asks "Leave this page?"
      when a settings form holds changes.
- [x] run all five checks: `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run`
      and `pnpm build`.

### Task 26: [Final] Update documentation

- [x] tick the exit criteria in `docs/04-server/00-phase.md`, the tasks in each feature file, and
      the status in `docs/README.md`.
- [x] update `01-architecture.md` and `06-typescript-style.md` where the code chose something new:
      the field table, the save sequence, the leave guard and the key on the draft.
- [x] add to `docs/99-reference/server-requests.md`: the revisions that a rollback can reach, and
      the files that a revision changed (C8). Add a section "What phase 04 learned".
- [x] move this plan to `docs/plans/completed/` (the run moves the plan at the end).
- [x] run all five checks.

## Decisions made while planning

1. The History page, the Accounts page and Your account have designs of their own in
   `04-history.md` and `05-accounts.md`, marked as drafts for the maintainer. The forms follow
   "The settings forms" of the page map, which the maintainer approved. The drafts do not block
   the work, and they stay small, so a change after the review is cheap.
2. The fields of each form come from a table in `lib/settings/fields.ts`. The schema has no
   defaults, limits or closed choices (C4). A test holds the names and the types of the table to
   the fixture. So a new server setting fails the test until the table follows.
3. Reading the fields from the live schema was rejected. Its descriptions are long English prose
   for developers, they cannot go through i18next, and they hold the limits as words only. Task
   5 writes ADR-022.
4. The sections are topics, not the tables of the files. Both files are mostly plain keys, so "a
   section per table" gives one section of 42 fields. `[zones]` keeps a section of its own. The
   three privacy settings are in `server.toml`, so they are on the DNS page.
5. The page map lists privacy under This node, and feature 3 of `00-phase.md` repeats it. The plan
   follows the file, and does not change the approved page map. Task 1 corrects feature 3 and
   names the conflict in `02-dns.md`. ADR-022 and the Post-Completion list name it to the
   maintainer.
6. `[[forward]]` and `[[negative_trust_anchor]]` are read-only tables, because `PATCH` refuses an
   array of tables (C3, ADR-008). `api_listen` is read-only too, because the server refuses every
   address there until its API has TLS.
7. The help of each field is short plain words in `common.json`, written by the console. The
   limits and the default come from the table as a line of their own. The console checks the
   shape of a value only. The server checks the range, because its rules decide and a copy can
   drift. There is no dry run (C5), so a range error shows after "Save changes". The table keeps
   each default, and a limit only where the description of the server states it. A test finds
   each of these values as text in that description, so a copy that drifts fails (task 6).
8. The form sends only the changed settings, and never `null`. `null` in the answer, such as
   `root_hints`, shows as "Not set". An empty input on such a field is no change. No control puts
   a setting back to its default (C6).
9. A list is a text area with one entry on each line. Blank lines are dropped. For
   `exclude_ports`, a line of digits is a number and any other line is text.
10. A `viewer` sees the values as text, with no input and no save bar. Inputs that refuse to
    type are a disabled stand-in, which ADR-007 refuses.
11. The mark of a changed field uses `primary`. The state colors carry meaning only, and a change
    that waits for a save is not a fault.
12. "Discard" asks first, because it throws away typed work.
13. The leave guard covers the links of the shell with `onNavigate`, and a reload or a close with
    `beforeunload`. "Log out" with unsaved changes asks first too, with the same leave guard. The
    Back button of the browser does not ask, because the App Router gives no hook for it. The
    plan accepts that gap.
14. The `Idempotency-Key` is 16 random bytes from `crypto.getRandomValues`. `crypto.randomUUID`
    needs a secure context, and the console can run on plain HTTP until A1. The key stays on the
    draft until the outcome is known or the body changes. The server hashes the key with the
    body, so the same key and body are the same command. A save after `unknown` sends that key
    again, and the change never applies twice (ADR-016.3). A new key comes only after `saved`,
    `refused`, `conflict` or an edit.
15. The resend follows the 20 seconds of the server. Each try has a deadline of 25 seconds. A 503
    `still-writing`, a network problem or the deadline gives one resend with the same key, 2
    seconds later, at most twice. `AbortSignal.any` joins the deadline and the signal of the page.
    A page abort gives `aborted`, never a resend. Task 10 writes ADR-023.
16. A 503 `stopping` or `too-many-changes` is not resent. The server took no change. The user saves
    again, with the same key while the body is the same.
17. The merge after a 409 compares values in depth. Two changes to the same value are no
    conflict. Only the type `/problems/stale-revision` runs the merge. "Read again" with edits
    runs it too, so a new read never drops typed work. A 409 `already-refused` is `refused`, with
    the words of the server above the form. A 409 `unfinished` is `unknown`. Another 409 type is
    `failed`. A 200 replay is `saved` with an empty `still_stored`, so it shows no `info` toast.
18. `fieldOfProblem` drops a trailing index, so `forwarders[2]` puts its error under
    `forwarders`. A setting with no editable field, such as `forward[0].to`, shows above the form.
19. After a save, the form reads the file again, so the server stays the source of truth. The
    toast links to the revision in History with `?revision=N`.
20. `still_stored` gives an `info` toast with the count of rows. No action clears them. A clear of
    the query log needs a design of its own (`02-monitor/03-query-log.md`).
21. The header of a form says "Running revision 43, by dana: <summary>", from the row in
    `GET /api/revisions`. One counter covers every file, so the `ETag` of `/api/server` can be a
    change of `node.toml`. "Saved by" was rejected, because it can name the wrong person. The
    summary of the server names the file. Without the row, the header gives the revision alone.
    The extra read costs one request on open.
22. The running revision is the newest `activated` row of the History answer. A rollback sends it
    in `If-Match`. So the user rolls back from the list that they see. A newer change then gets
    a 409. A read of `/api/health` was rejected, because it races with the list. Task 17 writes
    ADR-026.
23. "Roll back to this" shows only on the 10 newest `activated` rows below the running one. The
    server keeps only 10 generations, and no route says which (C8). If the server no longer keeps
    a row, it answers 422 with its words, and that stays the fallback. Task 26 asks the server for
    that list.
24. The row of the user on the Accounts page has no menu. An `admin` who removes their own
    account or their role locks themselves out. A rename leaves an old name in the session store.
    The row links to Your account for the password.
25. `setPassword` sends `ignoreUnauthorized`, as the login does. A wrong current password answers
    401, and that 401 must not end the session. A truly expired session also answers 401, and its
    words show under "Current password". Then the next read ends the session.
    `manual/your-account.md` says this. Telling the two apart by the words of `detail` was
    rejected, because those words can change.
26. A new account takes its password in the same dialog. The console checks the length of 12 and
    the match before `createAccount`, so a short password does not leave an account with no
    password. If `setPassword` still fails, the row shows "None" with "Set password".
27. After a change of the own password, the server ends every session of the account. The
    console shows the toast and ends its session as a `logout`, so the login page opens with no
    `next`. A new end reason was rejected, because the toast already says why.
28. Your account keeps only the tokens of the user, because `GET /api/tokens` gives every token to
    an `admin`. The Accounts page shows every token with "Revoke". It offers no new token for
    another account (E11).
29. A new token shows once in a read-only input. "Copy" shows only where `navigator.clipboard`
    exists. The token lives in the state of the dialog only, and goes to no storage.
30. No page of this phase polls. ADR-009 names only the overview and the query log. Each page
    reads on open, on "Read again", and after each change.
31. No new fixture is needed. The fixture holds every route of this phase, and its `Server` and
    `Node` match the server source at its last commit. Task 24 compares the schema of the
    binary with the fixture.
32. The primitives come from the shadcn CLI: `native-select`, `switch`, `textarea` and `dialog`.
    A native select keeps the closed list in the HTML, and the build scan checks each one for an
    inline style.
33. Task 24 runs a scratch Tadoru of its own with the `node:http` bridge, and sets
    `TADORU_API_URL` on the command line. Before the first save, it reads `/api/health` through
    the bridge and checks the port 5399. So a save never reaches the server of the maintainer.
34. Each ADR and each manual page goes into the commit of its change. ADR-022 is in task 5,
    ADR-023 in task 10, ADR-024 in task 14a, ADR-025 in task 15a, and ADR-026 in task 17.
    `manual/settings.md` starts in task 13.
35. Each test of a clock text runs inside `withZone("America/New_York", ...)`, because
    `test:run` sets `TZ=UTC`.

36. The field table is two tasks. Task 5 holds the names, kinds and sections, and task 6 the
    defaults and limits. The form is two tasks too. Task 12 holds the hook, the field kinds and
    the view of a `viewer`. Task 13 holds the strings of `server.toml`, the words test and the
    manual. So each commit stays near the limit of 400 lines.

## Post-Completion

Manual verification:

- The History page, the Accounts page and Your account are drafts. The maintainer reviews the
  designs. If they are approved, their sections go into `05-page-map.md`. If not, tasks 18 and 20
  to 23 change to match the review.
- The maintainer decides where the privacy settings belong in the page map. The server keeps them
  in `server.toml`, so the DNS page shows them today.
- The maintainer approves the sections of each form, the words of each label and help, and the
  view of a `viewer`.
- Look at each page with a screen reader. Check the changed mark, the review list and a field in
  conflict.
- Save a change of `metrics_listen` on a test server, and check that the review list names the
  restart.
- If task 24 was skipped for want of Chrome, run the check in Chrome by hand.

Deferred to a later phase:

- Edit controls for `[[forward]]` and `[[negative_trust_anchor]]`, in the release of the server
  that lets `PATCH` change an array of tables (C3).
- A control that puts a setting back to its default (C6), and a check before the save (C5).
- The fields, limits and choices from the schema, once the server adds them (C4). The field table
  then shrinks to the sections and the words.
- A clear of the query log after a privacy setting turns off.

External system updates (the maintainer decides, in the server repository):

- Defaults, limits, closed choices and the restart flag of each setting in the schema (C4, C7).
- `PATCH` of an array of tables, and `PATCH` that puts a setting back to its default (C3, C6).
- A dry run of a change (C5).
- The revisions that a rollback can reach, and what each revision changed (C8).
