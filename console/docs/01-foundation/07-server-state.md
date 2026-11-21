# Server State: TanStack Query and a Generated Client

## What

Every read and every change of the server goes through TanStack Query. A read is a query with a
key, and a change is a mutation that marks the keys it makes stale. Hey API generates the client
and the types from the OpenAPI document of the server. It replaces `openapi-typescript` and the
paths that the console writes by hand. The rules of the console stay where they are now, in pure
functions of `lib/`: the key of a save, the resends, the merge after a conflict, the pages.

The maintainer decided this on 2026-10-30 (ADR-046). It follows the move to a single-page app in
`06-single-page-app.md`, and it moves one group of pages at a time.

## Why

Each page now holds its reads in its own state. It has its own abort, its own "Read again" and its
own rule for the data after a failed read. Nothing tells the blocking switch of the top bar that a save of `blocking.toml` changed it. A cache of queries gives one place for each answer and one rule for a
stale answer. It also gives one way to say "this change makes these answers stale".

The paths of the API are strings in `lib/api/`, such as `` `/api/zones/${id}/records` ``. A route
that the server renames fails only at run time. A generated SDK (software development kit, here
one function per route) fails the type check instead.

## Routes

The task calls no new route. Each route of `lib/api/` moves onto the generated SDK, and keeps the
function of the console that calls it, such as `readZone` and `saveSettings`. The table in "Query
keys" names each read, and the table in "Changes" names each change.

The server has no 412 answer. A stale `If-Match` gives 409 `stale-revision` on a settings file, and
409 `version-moved` on the records of a zone. The flows below handle those two.

## Design

### Versions

| Package                         | Version at 2026-10-30 | Job                                                                                                    |
| ------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------ |
| `@tanstack/react-query`         | 5.105                 | The cache of queries, `useQuery`, `useMutation`                                                        |
| `@hey-api/openapi-ts`           | 0.99.0, exact         | The generator. It writes the fetch client into the output, so the console has no client package to run |
| `@tanstack/eslint-plugin-query` | 5.105                 | Lint rules: a stable query key, no rest spread of a query, every value of a query function in its key  |

The rule `exhaustive-deps` of the lint plugin holds for the code of the console. A test builds
its queries around a stub of `fetch` and its own counters, so the rule is off in `tests/`. A read
takes the `fetch`, the clock and the deadline of a test as `send`, `now` and `deadline`. They do
not change what the read means, so the option `allowlist` of the rule in `eslint.config.mjs` skips
these three names, and the rule checks every other value (decision 891). The search of the lists
keeps one comment that turns the rule off: its key holds each part of the ask, through names that
the rule cannot follow back.

Hey API is not at version 1 yet, and a minor version can change its output. So `package.json`
pins the exact version, and a change of the version is a task of its own. The devtools of
TanStack Query do not ship. They add a script, and the console has no use for them in a release.

### The generator

`openapi-ts.config.ts` at the root of the repository:

```ts
import { defineConfig } from "@hey-api/openapi-ts"

export default defineConfig({
  input: "tests/fixtures/openapi.json",
  output: {
    path: process.env.TADORU_API_OUT ?? "lib/api/gen",
    module: { extension: ".ts" },
    entryFile: false,
    clean: true,
  },
  logs: { file: false },
  plugins: [
    { name: "@hey-api/client-fetch", throwOnError: false, baseUrl: false },
    "@hey-api/typescript",
    "@hey-api/sdk",
  ],
})
```

The plan named `importFileExtension: ".ts"`. Version 0.99.0 marks that option as deprecated, so the
config uses `module.extension`, which gives the same output. Three more options came in during the
build:

- `entryFile: false`. The generator writes no `index.ts`, because the console imports each file by
  its name.
- `baseUrl: false` on the client plugin. Without it, the generator takes a base URL from the input
  path, such as `'tests'`, and writes it into `client.gen.ts`. Then the output changes with the
  address of the document. `lib/api/client.ts` gives the base URL. One line still depends on the
  input path: `ClientOptions.baseUrl` in `types.gen.ts` holds `` `${string}://tests` ``. It changes
  no behavior, and the test of the output always uses the same path of the fixture.
- `logs: { file: false }`. A failed run writes no log file into the repository.
- `input` is the fixture only, with no address of a server. So the output depends on one file, and
  the `ClientOptions.baseUrl` line always says `://tests`.

- `pnpm api:fetch` reads the document of a running server into `tests/fixtures/openapi.json`, and
  runs Prettier on it. It reads the address in `TADORU_OPENAPI`, or the dev address. It refuses an
  answer that is not 200, and a body that is not an OpenAPI document. `scripts/api-fetch.ts` holds
  it, and `tests/scripts/api-fetch.test.ts` tests its checks.
- `pnpm api:types` runs `openapi-ts` on the fixture. The name of the script stays, so the steering
  files and the habits stay. `pnpm api:fetch && pnpm api:types` reads the types of a server again.
- The output is `lib/api/gen/`: `types.gen.ts`, `sdk.gen.ts`, `client.gen.ts`, and the folders
  `client/` and `core/` of the fetch client. It replaces `lib/api/schema.d.ts`. Nobody edits it.
  Prettier and ESLint skip it. Its lines do not count against the 400 lines of a pull request, as
  `schema.d.ts` does not now.
- `tests/scripts/api-types.test.ts` runs the generator on the fixture into a temporary folder,
  through `TADORU_API_OUT`, and compares it with `lib/api/gen/`. So an edit by hand, or a new
  version that writes other code, fails `pnpm test:run`.
- `module.extension: ".ts"` makes every import of the output end in `.ts`, also in `client/` and
  `core/`. So `node --test` loads the output with type stripping, as it loads `lib/`. The first
  task proves it with a test that imports `client.gen.ts`.
- The `@hey-api/typescript` plugin writes types and unions, and no `enum`. Type stripping cannot run
  an `enum` (`06-typescript-style.md`).
- The fixture is the document of the server at commit 28380494. The types of `schema.d.ts` came
  from that commit, but the fixture was older, so task 1 made it again. A running server serves its
  document at `/api/openapi.json`, and `pnpm api:fetch` reads it. For the document of an old commit
  with no running server, copy the server tree with `git archive <commit>` to a
  scratch folder. There, add a test to `crates/api/src/routes.rs` that writes
  `ApiDoc::openapi().to_json()` to a file, and run it with `cargo test -p api --lib`. This is the
  same call as the handler of `/api/openapi.json`. Write the document with
  `JSON.stringify(document, null, 2)`, then run Prettier on it, so a diff shows only the changes.
- The console does not use the TanStack Query plugin of Hey API. Its query functions give only the
  data, and the console needs the `ETag` of a read too. Its keys are objects of the generator. A
  family of them can be matched only with a function over those objects, and the console wants
  short keys that a reader can see. The console also needs its own `Problem` for each failure.
- The console uses no validator of the answers, such as Zod. The types say what the server
  promises, and `console/bad-body` stays the answer for a body that does not parse.

### Files that use the generated types

Task 1 moves every import of `lib/api/schema.d.ts` to `lib/api/gen/types.gen.ts`. Outside
`lib/api/`, these files import it now: `features/history/preview.ts`, `features/history/changes.ts`,
`features/zones/stub.ts` and `tests/features/zones/stub.test.ts`. They import it through `lib/api/` after the
task, so the scan of imports of `lib/api/gen/` passes. That scan came in task 1, in
`tests/lib/api/gen.test.ts`, and not in task 14 as planned. `tests/features/blocklists/sources.test.ts` and
`tests/lib/drafts/rules.test.ts` read the schemas of the fixture, not `schema.d.ts`, so they need
no change, but the task runs them.

The generated types differ from `schema.d.ts` in one way. A property with a default in the document
is optional now, where `openapi-typescript` made it required. The fixture has 114 of them, all in
the schemas of the configuration: `Blocking`, `BlockingSource`, `BlockingRegex`, `ClientsGroup`,
`Forward`, `NegativeTrustAnchor`, `Node`, `Server` and `ZoneDefaults`. So code that reads them later
must handle `undefined` as well as `null`. Task 1 changes no code for it, because the type check
passes.

### The hard rules

- Only `lib/api/` calls `fetch`. The fetch client of Hey API is in `lib/api/gen/client/`, so the
  rule holds as it is. A new source scan refuses an import of `lib/api/gen/` outside `lib/api/`. So
  a component never calls the SDK, and every call gets the headers and the problem rules of
  `lib/api/client.ts`. The scan skips two tests that load the output on purpose:
  `tests/lib/api/gen.test.ts`, which proves that Node runs it, and `tests/helpers.test.ts`, which
  sends calls through the generated client.
- API types come from the OpenAPI document. They now come from `lib/api/gen/types.gen.ts`, and
  `lib/api/<domain>.ts` gives them the names of the console, as now: `export type ZoneRow = ...`.
- `Problem` in `lib/api/problem.ts` stays written by hand, for the same reason as now: a body that
  is not a problem document still becomes a problem.
- The forgery token stays in memory, in `lib/session/store.ts` (ADR-003). An interceptor of the
  client reads it for each change. The cache of queries lives in memory only. The console adds no
  persister, so no answer of the server goes to web storage.

### The client

`lib/api/client.ts` configures the one client that `client.gen.ts` makes. It stays the one
module-level singleton of the API, as now.

- `baseUrl` is the origin of the page. In Node there is no page, so it is
  `http://console.invalid`. A `Request` in Node needs a whole URL.
- `throwOnError: false`.
- A request interceptor sets `Accept: application/json` where the call set no `Accept`. On a
  method other than `GET` and `HEAD`, it sets `x-csrf-token` from the session store, but only for
  a request to the origin of the console. A call can name another base URL, and the token never
  goes there. It keeps the generation of the session store for the call, in a `WeakMap` keyed by
  the options of the call. The client gives the same options to both interceptors, so the key
  holds where an interceptor gives a new `Request`. A call with no generation runs no handler.
- A response interceptor runs the handler of `setUnauthorizedHandler` on a 401, and on a 403 of
  the type `/problems/forgery-token`. It reads the type from a clone of the answer. It gives the
  handler the generation of the request, so a late 401 never ends a newer session. A call that
  sets `ignoreUnauthorized` skips it, as now. The interceptor reads the flag from the options of
  the call: `ignoreUnauthorized` travels in the `meta` option of the SDK, typed by extending the
  `ClientMeta` interface of the generated client in `lib/api/client.ts`.
- `If-Match`, `Idempotency-Key`, a text body and an `Accept` of another type are headers and
  options of the one call, set by its route function.

`call(answer)` takes the promise of an SDK function and gives the `Result` of today:
`{ ok: true, data, etag } | { ok: false, problem }`. It awaits the promise in a `try`, so a throw
anywhere in the SDK or in an interceptor still gives a `Result`. A route function therefore never
throws, as now.

- A `SyntaxError`, thrown or in `error`: `console/bad-body`. A 2xx body of broken JSON makes the client throw it.
- Any other throw, and any `error` with no answer: `console/network`. This covers no answer, an
  abort before the answer, and an abort or a break in the middle of the body. ADR-023.4 needs an
  abort to give the network problem.
- An answer that is not 2xx: `problemOf(error, response)` of `lib/api/problem.ts`. It reads the
  body that the client parsed, and the status and the content type of the answer, by the rules of
  `toProblem` now. An abort or a break while the client reads that body is `console/network`, so a 503 cut by
  a deadline stays unknown.
- A 2xx with the status 204, or with `Content-Length: 0`: the data is `undefined`. The client gives
  `{}` there, and the console gave `undefined` before. A 2xx with an empty body and no length
  still gives `{}`. No route of the server answers so, because the server sends the length of
  each body.
- A 202 with a problem body is still a success. The route functions of the blocklists keep their
  `PassAnswer`.

A route function keeps its name and its parameters. Its last parameter stays `send`, the `fetch`
of a test, and it goes to the SDK as the `fetch` option of the one call.

### The test helpers of `fetch`

The client of Hey API calls `fetch(request)` with one `Request`. The stubs of `tests/helpers.ts`
(`stubFetch`, `heldFetch` and `headersOf`) keep `{ url, init }` of a call. About 136 assertions in
25 files read them. A task before the client changes the helpers, so those assertions stay:

- A call with a `Request` gives `url` as the path and the query, with no origin. It gives `init`
  as `{ method, headers, body, signal }` of the `Request`. `headers` is the `Headers` of the
  `Request`, so `headersOf` reads it as now. The `credentials` of a `Request` are not kept, and no
  test reads them.
- The stub reads the body as text with `await request.clone().text()`, before it keeps the call
  and before it answers. So `JSON.parse(String(call.init.body))` works with no new `await`. A
  `Request` with no body keeps an undefined body.
- The stub reads the bodies in turn, in a queue. So the calls keep the order in which `fetch` got
  them, even where a call with no body is read faster than the call before it. A body that fails
  to read rejects its own call only, and the queue goes on with the next call.
- The stubs took a call with a string and an `init` too, while `request` used it. The task that
  removed `request` removed that form, and a stub now refuses a call that is not a `Request`.
- A test that reads a `Request` call before the answer awaits `nextCall()` of the stub. It gives
  each call once, in order, and waits for a call that is not there yet.
- The `signal` of a `Request` is a new object that follows the signal of the call. About 23
  assertions compare the signal itself. They change to `followsSignal(call, controller)`, which
  aborts the controller and checks that `init.signal` aborts too. It is false for no call, for a
  call with no signal, and for a signal that was aborted before. In Node, the signal of a
  `Request` follows the signal of the call only while the `Request` lives. So the stub keeps each
  `Request` as long as its calls, and a collection of garbage does not break `followsSignal`.
- `stalledFetch` is a stub whose server never answers. When the signal aborts, the stub rejects
  with the reason of the signal, as `fetch` does. While a test waits for a deadline, nothing else
  holds the `Request`. So the stub keeps it in a set of the module until the abort. `fetch` also
  holds a `Request` while it runs. The old stubs of the deadline tests held the `Request` only in
  their closure. On a busy machine, a collection of garbage in the wait dropped it. Its signal
  never aborted, and the deadline test of the session or of setup never settled. The run stalls
  while anything keeps the event loop alive, then node:test cancels the test and the rest of its
  file.
- The generated client writes a space in a query as `%20`, where `URLSearchParams` wrote `+`. A
  route test that expects such a query changes its expected `url` when its route moves.
- `tests/helpers.test.ts` sends requests through the generated client: a read with a query, a
  JSON body with `If-Match`, a text body, and no body. It checks that the helper keeps the `url`,
  method, headers and body of each. Until `request` went, it compared each with the call of
  `request`. It is the one test outside `lib/api/` that loads the generated client, with
  `tests/lib/api/gen.test.ts`.

### Queries

`app/main.tsx` makes one `QueryClient` and gives it to `QueryClientProvider` and to the context of
the router. The defaults:

| Option                         | Value      | Why                                                                                    |
| ------------------------------ | ---------- | -------------------------------------------------------------------------------------- |
| `queries.retry`                | `false`    | A failed read shows its error and "Try again"                                          |
| `queries.refetchOnWindowFocus` | `false`    | A page reads on open, on "Read again", and on its poll (ADR-009)                       |
| `queries.refetchOnReconnect`   | `false`    | The same                                                                               |
| `queries.networkMode`          | `"always"` | A read while the browser says "offline" still runs, and gives `console/network`        |
| `queries.staleTime`            | `0`        | A key that a change marks reads again at once                                          |
| `queries.gcTime`               | `0`        | A page opened again shows its loading state, as today                                  |
| `mutations.retry`              | `0`        | The resends of a save are the rules of ADR-023, in `sendGuarded`                       |
| `mutations.networkMode`        | `"always"` | A change while the browser says "offline" still goes out, and its outcome is `unknown` |

A mutation that answers a secret, such as a new token, or that sends a password, sets `gcTime: 0`.
The page copies the secret into the state of its component and calls `reset()` of the mutation. So
the secret lives only as long as the dialog that shows it, as now.

`Register` gives every query and every mutation the error type `Problem`. It sets
`defaultError` only, because the console gives no meta to a query or a mutation. The meta of a
call is `ClientMeta` of the generated client. A query function throws
the `Problem` of a failed `Result` with `unwrap`, so `query.error` is a `Problem`, and
`problemMessage` shows it as now.

A query keeps its data after a failed read again. So `nextPanel` of `lib/polling/panel.ts` goes:
a panel shows its data with the time of the last read, and only a panel without data shows its
error. `pollFailure` reads the errors of the queries of the poll.

### A page opened again, and drafts

The maintainer decided on 2026-10-30: a page opened again shows its loading state until its new
read lands, as today. It shows no answer from the cache, and this holds for pages and forms alike.

- The default `gcTime` of a query is 0. When the last component that watches a query unmounts,
  TanStack Query drops the query. So a page that opens again finds no data, shows its loading
  state, and reads.
- This is the simplest way. It is one default, in one place. The other way is to keep the
  answers and hide them on each new mount. That needs a check in every hook of a page, and a
  hook that forgets the check shows an old answer.
- A query that a mounted component watches keeps its data. So a poll, "Read again" and a change
  still show the last answer while they read, as today.
- A form or a draft starts only from a read of this visit, because no other answer exists. So a
  draft never starts from an old tag.
- A new answer can still land under a draft with edits while the form is open: a read again, a
  poll, or a change that marks the key stale, such as a rollback. The hook then runs the merge of
  "Read again" of today, `mergeAfterConflict` of `lib/drafts/merge.ts`, or the rule of ADR-038
  for the records. The base and the tag of the draft change together, in one step. So the draft
  never holds the values of one read and the tag of another.
- `tests/features/settings/reads.test.ts` holds the test: a draft with an edit takes a new read
  with `takeRead`, and keeps its edit, the new base and the new tag together. `takeRead` lives
  in `features/settings/`, because it runs the rule of the addresses of `blocking.toml`.
  `tests/lib/api/settings.test.ts` opens a page again and finds no answer of the last visit.
- The lists of the Blocklists and Rules pages (`hooks/use-lists-edit.ts`) watch
  `settingsQuery("blocking")` too, and land each new answer with `withListsRead`. The devices page
  uses the same hook on the query of `clients.toml`, whose lists are in `file` of the read. The page
  gives the hook its file, `BLOCKING_LISTS` or `CLIENTS_LISTS` of `lib/drafts/lists-save.ts`
  (ADR-062). `landsRead` of
  `lib/drafts/lists-read.ts` says which answer lands: only one that this page fetched, so a page
  opened right after another page never starts from the answer of that page; each answer once;
  none that the cache held at a save or a pick; and none while a save runs, which lands after the
  outcome. A save and a pick stop the read in flight with `dropListsRead`, so a read that started
  before them drops its answer (ADR-036.9). "Read again" of the Blocklists page waits while a save
  runs. `tests/lib/drafts/lists-read.test.ts` holds the tests.
- The save and the dry run of those lists are mutations, `listsSave` and `listsCheck` of
  `lib/drafts/lists-save.ts`, as the save of a settings form is. The step of the page puts the
  outcome into the draft first. Then a saved save runs the actions of its file in "Changes". For
  `blocking.toml`, they mark the file, the rest of `["blocking"]` (the sources and the switch) and
  the health stale, and read the history again. For `clients.toml`, they mark the file stale and
  read the history again. A 409 marks the file stale, so the
  merge runs on the new read. `tests/lib/drafts/lists-save.test.ts` holds the tests.

### The end of a session

The session store keeps its generation. A login, a log out, a setup and a 401 that ends the
session change it. Then the cache must lose every answer of the old session. The order matters.
A query that a page still watches is reset, and reads again at once. That read goes out with no
session and gets a 401.

1. The frame moves to the login page first, with `ignoreBlocker: true`. The dashboard and its
   queries unmount.
2. Then `forgetAnswers` of `lib/api/end-session.ts` stops every read in flight with
   `cancelQueries`, so no answer of the old session lands. It leaves `["session"]` and `["setup"]`
   alone. `GET /api/setup` is open, so its answer belongs to no session, and the login page that a
   login leaves still watches it.
3. It removes each query that no component watches, with `removeQueries`.
4. It resets each query that a component still watches, with `resetQueries`. The old answer goes,
   and the query reads again at once. The OpenAPI document of `ApiProvider` is such a query. A
   removed query stays on its observer with no read until its component draws again, so it can
   stay at "loading". In query-core, a dropped query does not read again by itself. Only a new
   draw of its component builds a new one.
5. `queryClient.getMutationCache().clear()` drops the mutations.

A change in flight still answers after the end of a session, because `clear` does not stop it. So
each change keeps the generation of the session when it starts: `startChange` of
`lib/api/keys.ts`, in `onMutate`. `applyActions` does nothing when the generation moved, so the
answer of an old change never reaches the cache of the next session. Every mutation hook calls `startChange` in
`onMutate`. The blocking switch of task 5 is the first caller. `applyActions` needs the
generation, so the type check refuses a hook that does not pass it.

After a login, the same step runs before the move to `next`, while no page of the dashboard
watches a query yet. After a setup, it runs after the move to the login page, so the setup page
reads nothing more, and the login page reads the new setup state once. `leaveSession` runs the
move and then the step. `tests/lib/api/end-session.test.ts`
mounts a `QueryObserver` of `@tanstack/query-core`, which needs no React. It runs the end of a
session, and makes sure that a page that unmounts reads nothing after it. A page that stays
mounted reads once more and ends nothing more, so no loop of 401 answers starts. A watched query
with a read in flight reaches its answer, and a change that answers late changes no answer.

### Query keys

`lib/api/keys.ts` holds every key, as data and functions, with no React. Each key starts with the
family of its routes.

| Read                                                                        | Key                                                              | Carries `ETag`   |
| --------------------------------------------------------------------------- | ---------------------------------------------------------------- | ---------------- |
| `GET /api/openapi.json`                                                     | `["openapi"]`                                                    | no               |
| `GET /api/session`, `GET /api/setup`                                        | `["session"]`, `["setup"]`                                       | no               |
| `GET /api/health`, `GET /api/info`                                          | `["health"]`, `["info"]`                                         | no               |
| `GET /api/stats/hourly`, the top lists                                      | `["stats", "hourly", span]`, `["stats", "top", list, span]`      | no               |
| The busiest devices that the query log offers                               | `["stats", "top", "devices", "log", range]`                      | no               |
| `GET /api/stats/top-blocked`                                                | `["stats", "top-blocked", span]`                                 | no               |
| `GET /api/stats/latency`                                                    | `["stats", "latency", span]`                                     | no               |
| `GET /api/blocking/state`                                                   | `["blocking", "state"]`                                          | no               |
| `GET /api/blocking/sources`                                                 | `["blocking", "sources"]`                                        | no               |
| `GET /api/blocking/search`                                                  | `["blocking", "search", name, by, device, type]`                 | no               |
| `GET /api/forwarders/catalog`                                               | `["forwarders", "catalog"]`                                      | no               |
| `GET /api/node/secrets`                                                     | `["secrets", "node"]`                                            | no               |
| `GET /api/queries`                                                          | `["queries", filters]`                                           | no               |
| `GET /api/cache/...`                                                        | `["cache", name]`, its pages under it                            | no               |
| `GET /api/server`, `/api/node`, `/api/clients`, the read of `blocking.toml` | `["settings", file]`                                             | yes              |
| `GET /api/revisions`, a difference                                          | `["revisions", "list"]`, `["revisions", "difference", revision]` | no               |
| `GET /api/accounts`, the history, tokens                                    | `["accounts", "list"]`, `["accounts", "history"]`, `["tokens"]`  | no               |
| `GET /api/zones`                                                            | `["zones", "list"]`                                              | no               |
| `GET /api/zones/{id}`                                                       | `["zones", "one", id]`                                           | yes              |
| `GET /api/zones/{id}/records`                                               | `["zones", "records", id]`                                       | yes, the version |
| `GET /api/zones/{id}/export`                                                | not a query: a mutation of a download                            | no               |

The devices page reads `/api/clients`, the file of the devices, so its key is
`["settings", "clients"]`. A read that carries an `ETag` gives `{ data, etag }` as its query data.
Each `["settings", file]` key holds `Settings<T>` of `lib/api/settings.ts`, `{ settings, etag }`.
The zones keep the list, one zone and the records apart under their second part. So a change of a
zone can read the zone again with no read of its records.

Each `lib/api/<domain>.ts` gives the options of its reads, such as `settingsQuery(file)`, which hold the
key and the query function. It imports the types of TanStack Query with `import type` only. So
`lib/` keeps no import of React, and a test of `lib/` still runs in Node. Options that need the
rules of one page live in `features/<page>/reads.ts`, such as `hourlyQuery(range)` of the overview,
`cacheQuery(name)` of the cache, `pageQuery(filters, before)` of the query log and `zoneQuery(id)` of the
zones. Options of a key that
more than one page reads stay in `lib/api/<domain>.ts`, such as `sourcesQuery()` of the overview and
the blocklists.

### Changes

Each change is a `useMutation` in the hook of its page. After it, the hook runs the actions that
`afterChange` of `lib/api/keys.ts` gives for the change. Each action names a key, what to do, and
whether the key matches exactly or as a prefix:

- `invalidate` marks the answer stale, and a page that watches it reads again. It is for a plain
  query.
- `reset` drops the answer and reads the first page again. It is for an infinite query, so no
  older page is read again with an old cursor or an old version.
- `restart` is the same for a page that keeps its rows while it reads: `restartPages` stops the
  read in flight, keeps the first page alone in the key, and reads it again. It is for the
  History page and the history of the accounts, so their rows stay on the screen. A clear of the
  query log keeps the real reset.
- `set` writes the answer of the change into the key, with no read.

| Change                                              | Actions                                                                                                                                               |
| --------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Save of `server.toml`, `node.toml`, `blocking.toml` | invalidate `["settings", file]` exact, restart `["revisions", "list"]`, invalidate `["health"]`, invalidate `["blocking"]` prefix for `blocking.toml` |
| Save of `server.toml` or `node.toml`, also          | invalidate `["forwarders", "catalog"]` exact: `in_use` follows `server.toml`, and the mark of decision 360 follows the proxy of `node.toml`           |
| Save of `node.toml`, also                           | invalidate `["info"]` exact: `node.toml` holds the name of the node, which the top bar reads from `GET /api/info`                                     |
| Save of the devices (`clients`)                     | invalidate `["settings", "clients"]` exact, restart `["revisions", "list"]`, invalidate `["blocking", "search"]` prefix                               |
| Save of a settings file that gets 409               | invalidate `["settings", file]` exact, so the merge runs on the new read                                                                              |
| Rollback                                            | reset each family of pages, restart each family that restarts, invalidate every other key except `["openapi"]` and `["session"]`                      |
| Rollback refused, stale or failed                   | restart `["revisions", "list"]`. A rollback with no known outcome counts as one that applied                                                          |
| Blocking switch                                     | set `["blocking", "state"]` from the answer, invalidate `["blocking", "search"]` prefix                                                               |
| Blocking switch that fails                          | invalidate `["blocking", "state"]` exact, because the change stopped the read in flight, and invalidate `["blocking", "search"]` prefix               |
| Refresh, accept, "Refresh all" of blocklists        | invalidate `["blocking", "sources"]` exact, invalidate `["health"]`, invalidate `["blocking", "search"]` prefix                                       |
| Flush of the cache                                  | reset `["cache"]` prefix                                                                                                                              |
| Clear of the query log                              | reset `["queries"]` prefix, invalidate `["stats"]` prefix                                                                                             |
| Account added, changed, removed, a password set     | invalidate `["accounts", "list"]` and `["tokens"]` exact, restart `["accounts", "history"]`                                                           |
| Token added, revoked                                | the same: the history holds each change of a token                                                                                                    |
| Account removed or token revoked: 404 or no answer  | the same, because the row is gone or may be. A refusal changes nothing                                                                                |
| Zone added, made from a file, removed from the list | invalidate `["zones", "list"]` exact, restart `["revisions", "list"]`                                                                                 |
| Zone turned, frozen, or removed on its page         | invalidate `["zones", "list"]` and `["zones", "one", id]` exact, restart `["revisions", "list"]`                                                      |
| Zone thawed, or its records replaced                | the same, and reset `["zones", "records", id]`                                                                                                        |
| A zone action refused, or with no answer            | the actions of its change, so a stale tag reads the zone again                                                                                        |
| A zone action that gets 404                         | nothing on the page of the zone, which goes back to the list. From the list, its actions                                                              |
| Records of a zone                                   | invalidate `["zones", "one", id]` and `["zones", "list"]` exact, reset `["zones", "records", id]`                                                     |
| A write or a clear of a secret of the node          | invalidate `["secrets", "node"]` and `["health"]` exact, after every 200, a 503 `secret-uncertain`, a network problem, a timeout and a bad body       |
| Login, setup, log out                               | "The end of a session"                                                                                                                                |

The rollback comes from the list `families` of `lib/api/keys.ts`. Each family there is plain, a
family of pages, a family that restarts, or kept. The families that restart are the revisions
`["revisions", "list"]` and the history of the accounts `["accounts", "history"]`, whose pages keep
their rows on the screen while they read again. The rollback resets each family of pages by its
prefix, restarts each family that restarts, and marks each plain family stale by its prefix. So it also marks `["setup"]` stale, and it resets the query log
`["queries"]`, whose poll merges rows into its first page.

The dry run of a settings file is a mutation too, but it has no action. `tests/lib/api/keys.test.ts`
holds the table: each change gives its actions and no other, and no change invalidates a family
of pages.

### What each rule of today becomes

- ETag and `If-Match` (ADR-029). The draft takes the tag from the query data of a read of this
  visit, and a save sends it as it came. The tag stays opaque.
- `Idempotency-Key` (ADR-023, ADR-038). The key belongs to the draft, not to TanStack Query.
  `keyFor`, `pendingAfter` and `recordsPendingAfter` stay. The variables of a mutation hold the
  body, the tag and the key. The variables of the save of a settings form also hold the signal of
  the page and the step that puts the outcome into the form.
- Outcomes. The function of a save mutation returns the outcome union of today: `saved`,
  `refused`, `conflict`, `unknown`, `failed` or `aborted`. It never throws, because `sendGuarded`
  calls route functions that never throw. So `onSuccess` gets each outcome, and the hook runs
  `afterSave` as now. The settings form gives that step in the variables of its save
  (`saveChange` of `features/settings/reads.ts`). `onSuccess` runs it before the actions, so the
  read again lands on the draft of the save. That save sets `gcTime: 0`, so the mutation leaves
  the cache when it ends, and its variables keep no step or signal of a closed page. The
  changes of the accounts and the tokens give the `Result` of their route, or the outcome of
  `makeAccount`, and never throw either. The add of an account, a password set by an admin and
  the add of a token, the change of your own password, a login, a setup and the write of a secret
  of the node leave the cache as they settle (`secretChange` of `lib/api/secret-change.ts`, with `gcTime: 0` behind it), because
  their variables hold a password or their answer holds the secret of a token.
- Problem documents. A failed read throws its `Problem` into `query.error`. A failed change gives
  its `Problem` in its outcome, or throws it into `mutation.error`. `problemMessage` and
  `problemText` stay.
- 409 `stale-revision` of a settings file (ADR-016, ADR-023.11). The outcome is `conflict`. The hook
  marks `["settings", file]` stale. When the new read lands, the merge of "A page opened again, and drafts" runs, as now.
- 409 `version-moved` of the records of a zone (ADR-038.2). The hook resets
  `["zones", "records", id]`, and the draft stays.
- The dry run (ADR-036). "Review and save" calls `mutate` of the check mutation. A mutation shows
  the state of its last call only, so a late answer of an older check never shows. The token of
  `lib/drafts/check.ts` stays the rule, and its tests stay.
- Pages of the History and of the account history (ADR-034, ADR-037). Each is a
  `useInfiniteQuery`, with `before` as the page parameter. `getNextPageParam` uses the rules of
  `lib/older-pages.ts` (`pageBelow`), and gives no parameter at the end of the list. "Read again"
  and each change restart the query (`restartPages`): the read in flight stops, the older pages
  go, and the first page reads again while its rows stay on the screen. So the rows after a
  restore never mix with the rows before it, and a late older page never lands. A failed read
  again keeps the rows, with its problem above them.
- Pages of the records of a zone. A `useInfiniteQuery`, with `{ from, version }` as the page
  parameter. A 409 of a page resets the query, and the reader starts from the first page.
- Pages of "Names below" of the cache. A `useInfiniteQuery` under the key of the name.
  "Read again" is `refetch`, which reads the first page and then each later page with the `more` of
  the new page before. So the view stays on the screen while it reads, as "Read again" does on the
  other pages. The flush resets the key, so the page shows its loading rows after it. A 429 gets one
  more read after a second through the `retry` and `retryDelay` of the query.
- The overview. Each route is a query. The keys of the hours and the top lists hold the name of the
  range, such as `["stats", "hourly", "7d"]`, and not its ends. Each read takes the ends from the
  clock when it starts, so each poll reads the same query and keeps its data. The time of the
  health read is the `dataUpdatedAt` of its query.
- Polling (ADR-009, ADR-020). `usePolling` and `decide` stay, with their tests. The read step of a
  poll calls `refetchQueries({ queryKey, type: "active" })` for the keys of the page, and waits for
  them. A query that no page watches is not read. A poll joins a read in flight, such as one of
  "Read again", with `cancelRefetch: false`, and does not stop it. While the pages move, `usePolling`
  takes a read function or `{ keys }`. A page that has not moved keeps its read function. So the 15 seconds still count from the end of
  the last read, a hidden tab still stops the poll, and the pause still holds. The queries set no
  `refetchInterval`.
- The query log (ADR-053). Each page is a query under `["queries", { ...filters, before }]`, and
  the newest page has `before: null`. The page watches the queries of its walk with `useQueries`,
  and enables only the newest page and the page that shows. A page with a cursor has
  `staleTime: Infinity`, so "Newer" shows a page of the walk again with no read. The read step of
  the poll is its own plan, `pollLog` of `features/query-log/reads.ts`. At the top of the newest
  page, newest first, it refetches the newest page, and joins a read in flight. Anywhere else, the
  route function reads the rows after the `after` of the newest page, and `setQueryData` applies
  `applyCount` to the newest page. A count that no longer fits, because the newest page read again,
  changes nothing. This count is the one read of the log that goes around a query function.
  `tests/features/query-log/reads.test.ts` checks both.
- The blocking switch (ADR-020). Its query polls as above. The change is a mutation whose `onMutate`
  awaits `cancelQueries(["blocking", "state"])`. Its answer sets the key. A read of the poll that
  ran while a change set the key drops its answer, as ADR-020.2 says. "Before the change" there
  means before the change answers, as `countChange` counted before the move. The plan was a time of
  the start of the last change in the hook. A read that starts while the `PUT` runs comes after that
  time, and its old answer can land after the `PUT`. So the query function of
  `lib/blocking/state.ts` notes the `dataUpdateCount` of the key when it starts. A change that sets
  the key moves the count, and `takeRead` then keeps the state of the change. A failed change sets
  nothing, so no read drops its answer. It marks the key stale instead, so the read that `onMutate`
  stopped is read again at once, and not only at the next poll. The query holds the `Switch`, with
  the end of a timed off fixed at the time of its read. `tests/lib/blocking/state.test.ts` holds a
  read over the `PUT`, lets the `PUT` answer first, and checks that the late read changes nothing.
- The passes of the blocklists (ADR-044). The list of the sources is the query of `sourcesQuery`.
  The pass of one source and "Refresh all" are mutations in `features/blocklists/reads.ts`. A done
  pass replaces its row at once (`afterPass`). Each answer of a pass then marks the list stale, as
  the table of "Changes" says. Each read of "Refresh all" puts its list into the query, and the end
  of the run marks the list stale. Before a change puts a list into the query, it awaits
  `cancelQueries` of the key, so a read that started before cannot land over it. The cancel runs
  only while the query holds a list that the answer fits (Decision 4). `tests/features/blocklists/reads.test.ts` holds a read of the page over a read of
  the run, and checks that the older list does not land.
  The blocklists page watches the query, so it reads the list again after each pass and at the end
  of each run.
- The devices. `devicesQuery` of `lib/api/devices.ts` reads `/api/clients` under
  `["settings", "clients"]`, with `Settings<T>` as its data and a `select` that gives the policy.
  The devices page, the dialog of a pattern on the Rules page, and the question before the removal
  of a blocklist watch it. The question watches it only while it is open, and names no group while
  its read runs or after it failed. The path panel of the query log watches it while the panel is
  open, so each open reads the devices.
- The session (ADR-030). The read at start is `queryClient.query` of `["session"]`, with a
  deadline of 10 seconds. Version 5.105 marks `fetchQuery` as deprecated and names `query` in its
  place. Its answer fills the session store, as now. The query keeps only the kind of the state of
  the store, such as `"active"`, so the forgery token stays in the store alone. A second read while
  one runs joins it. Login, setup and log out are mutations that
  fill or clear the store. The store stays the source of the identity and the forgery token.
- The contract (ADR-004). `ApiProvider` reads `["openapi"]` with `staleTime: Infinity`. It watches
  the query all the time, so the end of a session resets it, and it reads again. A session can
  also become active with no login: a reload, or "Try again" after a read of the session that did
  not reach the server. So `followSession` of `lib/api/openapi.ts` follows the session store. When
  the session becomes active, it reads the document again, but only when the last read failed or
  gave nothing. A document that is there is not read again.

### What stays written by hand

- `Problem`, `toProblem`, `problemOf` and the `console/` problem types.
- `call` and `Result`, and one route function per route, with the name of the console.
- The keys, the options of each read, and the table `afterChange`.
- The sequences and the rules: `sendGuarded`, `sendKeyed`, `refreshAll`, the dry run, the paging
  rules, the merges, `keyFor` and `newKey`.
- The contract check and the capability helper, which read the OpenAPI document at run time.

### Decisions on 2026-10-30

Zeus decided these open points of the design, and the maintainer approved the design on 2026-10-30.

1. A page opened again shows its loading state until its new read lands, as today. The maintainer
   chose this. "A page opened again, and drafts" says how.
2. The leave guard asks on the Back and Forward buttons and before a reload, with unsaved changes
   (`06-single-page-app.md`). The maintainer approved it.
3. The console has its own theme provider. The exception of the storage scan is one exact path and
   the key `theme` only, with a test.
4. The query log merges its rows outside a query function, with the cancel and the test above.
   The cancel before a merge runs only while the answer still fits the rows on the screen. So a
   late read cannot stop the read of a reset. ADR-053 changed this: the log now merges only a
   count of new rows into its newest page, with no cancel, and a count that no longer fits changes
   nothing.
5. The generated files do not count against the 400 lines of a pull request. The version is exact,
   and a test compares a new run of the generator with the committed output.
6. The branch of the PEM record fields waits, and is done again after the task of the path
   addresses in `06-single-page-app.md`.

## Tasks

Each task is one commit that passes the five checks, after the tasks of `06-single-page-app.md`.
Each group of pages moves in one task. Until its task, a group keeps `request` and its own
state. The numbers in parentheses are the estimated changed lines, tests included. They do not
count the generated files.

The move of `08-feature-folders.md` runs after task 4 and before task 5. So tasks 5 to 14, and the
tests of "Testing", use the paths of the new layout, such as `features/query-log/log.ts` for
`lib/queries/log.ts` and `lib/drafts/draft.ts` for `lib/settings/draft.ts`. The map of that file
gives the new path of each file.

- [x] Generate the client with Hey API, at an exact version: `openapi-ts.config.ts`,
      `pnpm api:types`, and `lib/api/gen/` from the fixture. Move the type names of
      `lib/api/<domain>.ts` and the four files of "Files that use the generated types" to
      `types.gen.ts`. Add the ignores of Prettier and ESLint, the test that Node loads the output,
      and `tests/scripts/api-types.test.ts`. Remove `openapi-typescript` and `schema.d.ts`.
      (about 230)
- [x] Teach the helpers of `tests/helpers.ts` a `Request`: `url`, `init`, `nextCall` and
      `followsSignal`, with `tests/helpers.test.ts`. No test of a page changes yet. (about 160)
- [x] Configure the client: the interceptors, `call`, `problemOf`, and the move of the session,
      setup, OpenAPI, health and info routes to the SDK. Rewrite `tests/lib/api/client.test.ts`.
      Its new cases are broken JSON on a 200 and an abort in the middle of the body.
      Two more are a 204 and a 401 of an old generation. (about 420)
- [x] Add the `QueryClient`, its defaults, `Register`, `lib/api/keys.ts` and `afterChange` with its
      test. Add the end of a session with its test, and move the session read, `ApiProvider` and
      the read step of `usePolling` onto queries. (about 400)
- [x] Move the blocking switch: its query, its mutation, the cancel and the test of a read held
      over the `PUT`. (about 200)
- [x] Move the overview, with its route functions and its tests. (about 320)
- [x] Move the cache, with its route functions and its tests. (about 370)
- [x] Write the reads of the query log in `features/query-log/reads.ts`: its first page, the poll, "Load
      older queries" and "Show the newest", on the generated client, with the test that the older
      rows stay after a poll. (about 370)
- [x] Move the query log page and its clear onto those reads, the clear as a mutation, and remove
      `applyPoll`. (about 260)
- [x] Write the changes of the blocklists in `features/blocklists/reads.ts`: the pass of a source
      and "Refresh all", on the generated client, with the guarded cancel and its test. (about 420)
- [x] Move the filter pages onto the server state: the blocklists page and its actions, the devices
      page under `["settings", "clients"]`, and the reads of the groups in the dialogs of the Rules
      page and the blocklists. (about 370)
- [x] Move the reads of `useSettingsForm` for each file and each scope: the loading state of a page opened again, and the merge of a new answer under a draft, with its
      test. (about 320)
- [x] Move the save and the dry run of `useSettingsForm` onto mutations, with their tests. (about 300)
- [x] Move the History page: the pages of the revisions as an infinite query with `pageBelow` and
      `pagesLoaded` of `lib/older-pages.ts`, and the rollback as a mutation. (about 500)
- [x] Move the reads of the accounts: the accounts, their history as an infinite query that
      restarts, and the tokens of the Accounts page and of Your account. (about 290)
- [x] Remove `useOlderPages` and the older rules of `lib/older-pages.ts`,
      `features/history/paging.ts` and `features/accounts/paging.ts`, with their tests. (about 250)
- [x] Move the changes of the accounts onto mutations: add, change, remove, the passwords, and
      the tokens, the add of a token with `gcTime: 0`. The change of the own password stays as it
      is, because it ends the session. (about 300)
- [x] Move the change of your own password onto a mutation with `gcTime: 0`, and clear its form
      after a refused submission. (about 100)
- [x] Move the reads of the zones list and of one zone: `zonesQuery` and `zoneQuery` of
      `features/zones/reads.ts`, with the time of each read. (about 115)
- [x] Move the records of a zone: the pages, the merge of a new answer under the draft, and the save of the
      draft. (about 380)
- [x] Move the actions of a zone onto mutations: add, remove, turn, freeze, thaw, import, replace
      and export. The changes of the page read the records again, so they follow the records.
      (about 330)
- [x] Move the routes of the revisions, the accounts, the tokens and the changes of the settings
      files onto the generated SDK, and remove the reads that no page uses: `mapOutcome`,
      `stampRead` and `afterPage` of the zones. (about 300)
- [x] Move the read of the devices in `features/query-log/path-panel.tsx` onto `devicesQuery`.
      (about 40)
- [x] Move the routes of the zones onto the generated SDK, and remove `request` and its tests.
      Update "How a request travels", "Polling" and "State" of `01-architecture.md`,
      `02-api-client.md`, and "The API client" and "Tests" of `06-typescript-style.md`. Zeus adds
      the line of `lib/api/gen/` to the hard rules of `AGENTS.md`, and the line of `pnpm api:types`
      in "Commands". (about 300)
- [x] Move the lists of `hooks/use-lists-edit.ts` (the Blocklists and Rules pages) onto
      `settingsQuery("blocking")`, then remove `useRead`, `nextPanel` and `EMPTY_PANEL`.
      (about 300)
- [x] Move the save and the dry run of the lists of `blocking.toml` onto mutations with
      `afterChange`.
- [x] Move the read of the setup state, `readSetup` in `features/session/use-setup-view.ts`, onto
      a query under `["setup"]`. `setupQuery` of `lib/api/setup.ts` holds it, and `setupView`
      takes the state of the query.
- [x] Move the read of the revisions of a settings form, `readRevisions` in
      `features/settings/use-settings-form.ts`, onto a query of its own under
      `["revisions", "newest"]`: `newestRevisionsQuery` of `lib/api/revisions.ts`, one read of
      `FIRST_PAGE`, in a plain family. The History page holds `["revisions", "list"]` as an
      infinite query. One shared key would hand the cache of one page to the other on a move, so
      the History page could open with no loading state and older pages, and the form would read
      each loaded page again. Each change that restarts `["revisions", "list"]` also marks
      `["revisions", "newest"]` stale, and so does a 409 of a save, because the form read the list
      again with each read of the file before. `tests/lib/api/revisions.test.ts` holds the key and
      the read of `newestRevisionsQuery`. `tests/features/history/reads.test.ts` holds both moves:
      the History page opened from a form is pending with no data, and a form opened from the
      History page with two pages sends one `GET /api/revisions?limit=200`. Note: the form reads
      no revisions since 2026-11-06, so `newestRevisionsQuery`, its key and these tests went
      (`04-server/01-forms.md`, decision 225).
- [x] Move the read of the difference of a rollback, `readDifference` in
      `features/history/roll-back.tsx`, its first page and "more", onto an infinite query under
      `["revisions", "difference", revision]`, with the cursor of the difference as its page
      parameter. In the same task, make the family `["revisions", "difference"]` of
      `lib/api/keys.ts` a family of pages in place of a plain one. `keys.difference` takes the
      revision as a string, and `readDifference` takes it as a number, so the query converts once.
      `differenceQuery`, `restartPreview` and `closePreview` of `features/history/reads.ts` hold
      it, and `previewOfPages` of `features/history/preview.ts` folds the pages into the preview.
      Closing the question drops its pages, so a new question about the same revision starts at
      its first page. Only a failed next page keeps the files; any other failed read shows its
      failure.
- [x] Move the read of the devices that the query log offers, `readTop` in
      `features/query-log/filters.tsx`, onto a query under a key of its own in the family
      `["stats"]`, such as `["stats", "top", "devices", "log", range]`, with its row in "Query
      keys". The key of the overview, `["stats", "top", list, span]`, has a span of other ends.
      `offeredQuery(range)` of `features/query-log/reads.ts` holds it. A new range keeps the offer
      of the range before until its own read comes.
- [x] Move the read of a zone before its removal, `readZone` in
      `features/zones/use-remove-zone.ts`, onto `zoneQuery(id)`. `askRemoval` of
      `features/zones/reads.ts` reads it at each ask. A page that closes cancels the read, and a
      read that the cache cancels shows nothing too.
- [x] Move the login, `logIn` in `features/session/login-page.tsx`, onto a mutation.
      `logInChange` of `lib/api/session.ts` holds it. Its variables hold the password, so it
      leaves the cache as it settles (`secretChange`, which moved from `features/accounts/reads.ts`
      to `lib/api/secret-change.ts` for it). `runSecret` resets the observer of the page after each
      answer, so a refused login keeps no password in it. The login still drops the answers before
      its move.
- [x] Move the setup, `setUp` in `features/session/setup-page.tsx`, onto a mutation.
      `setUpChange` holds it, as `secretChange`, and the page sends it through `runSecret`. The
      setup still moves before it drops the answers.
- [x] Move the log out, `logOut` in `components/shell/user-menu.tsx`, onto a mutation.
      `logOutChange` holds it, with `gcTime: 0`. A second log out while one runs still sends no
      request, because `logOut` joins the one that runs.

## Testing

- `tests/lib/api/client.test.ts`: a read sends `Accept: application/json` and no forgery token. A
  change sends `x-csrf-token`, `If-Match` and `Idempotency-Key`. A 401 and a forgery 403 run the
  handler once, with the generation of the request. `ignoreUnauthorized` skips it. No answer gives
  `console/network`, and so does an abort in the middle of the body. Broken JSON on a 200 gives
  `console/bad-body`. A 204 gives `undefined`. A body that is not a problem document gives
  `about:blank` with the status.
- `tests/helpers.test.ts`: the helpers record the path, the query, the headers, the body and the
  signal of a call of the client.
- `tests/lib/api/keys.test.ts`: each change of the table gives its actions, and no other.
- `tests/lib/api/end-session.test.ts`: no read goes out after the end of a session, with an
  observer mounted.
- `tests/lib/blocking/state.test.ts`: a read held over the `PUT` changes nothing after it.
- `tests/features/query-log/reads.test.ts`: the older rows stay after a poll.
- `tests/features/accounts/reads.test.ts`: the accounts and the tokens under their keys, and the
  pages of the history by `seq` until the end, with no pages for a server with no `seq`. Each
  change of an account or a token reads the three lists again, also a new account whose password
  the server refused, and a removal or a revoke with a 404 or no answer. A refused change reads
  nothing. `takeSecret` takes the secret of a new token out of the mutation, and the cache holds
  no mutation right after. The add of an account and a password, saved or refused, leave the
  cache as they settle, with no timer. So does the change of your own password: saved, it ends the
  session as a logout and reads nothing; refused with a 401, it keeps the session and reads the
  tokens once. A change
  after the end of the session reads nothing.
- `tests/features/zones/reads.test.ts`: the list and one zone under their keys, with the time and
  the tag of the read, and a zone that is gone throws its problem. The records read page by page
  with `from` and `version` and keep the tag of the first page. `recordsView` says more only
  before the end. A next page with a 409 reads the first page alone again and gives the line of
  the move, and another failure keeps the lines. The save tests load two pages first, and no page
  with `from` is read after the save. A save that asks for a read reads the zone and the first page of the records again after
  the page takes the outcome. One that asks for none, or that answers after the end of the
  session, reads nothing.
- `tests/features/zones/reads.test.ts` and `tests/features/zones/records-save.test.ts`: after a new
  first page, the view of the records gives its tag, and a save with that tag sends it in
  `If-Match`. `withShownRead` takes a new read once, and gives the same state for the read that the
  state holds and for no read. These tests do not run the page.
- `tests/features/zones/zone-page.test.tsx` runs the page under Vitest (ADR-088): a new first page
  of the records lands while the review is open, and the save right after it sends the tag of that
  page in `If-Match`.
- `tests/features/zones/reads.test.ts`: `askRemoval` reads the zone under its key at each ask and
  asks with its tag, a zone that is gone reads the list again, a failure and an answer with no tag
  toast, and a page that closes or a cancel of the cache stops the read and gets nothing.
- `tests/features/history/reads.test.ts`: the preview reads its first page under the key of the
  revision and each next page after the last, keeps its files while a next page reads, keeps
  them with the problem of a failed next page, and gives `unknown` for a first page of 404. A
  next page of another running revision, or a 503 `unavailable`, reads the first page alone
  again. A question closed and asked again about the same revision reads its first page alone,
  and a failed read again shows its failure, not the files before.
- `tests/lib/api/session.test.ts`: a login runs as a mutation, fills the store, and leaves the
  cache with its password. A refused login and a setup leave the cache too, and the setup leaves
  the store empty. A log out runs as a mutation and clears the store.
- `tests/lib/api/secret-change.test.ts`: after a refused login through `runSecret`, the observer
  holds no variables, and without the reset it still holds the password. The type refuses a
  secret change whose variables are a string.
- `tests/components/session-calls.test.ts`: no file outside `lib/api/` imports `logIn`, `setUp`
  or `logOut` as a value, and the check finds each way to write the import.
- `tests/features/query-log/reads.test.ts`: the offered devices read the ten busiest devices of
  the range under their own key, and the top list of the overview keeps a second entry for the
  same range. The offer of "1h" stays while "24h" reads, a failed read of "24h" offers none, and
  a failed read throws.
- `tests/features/session/setup-view.test.ts`: an observer of `setupQuery` shows "reading", then
  the view of each answer, and "unknown" for a failed read or a body without `needed`. A page
  that opens right after the other shows "reading" until its own read.
- `tests/lib/api/end-session.test.ts`: `forgetAnswers` keeps a watched `["setup"]` with no read,
  and after a setup the setup state reads once on each page.
- `tests/features/zones/reads.test.ts` holds the actions of a zone too: each reads once what it
  changed (a turn the zone and the list, a thaw the records too, a removal the list), a refusal
  and an answer that never came read too, a zone that is gone and a closed page read nothing, and
  the download keeps nothing in the cache.
- `tests/features/history/reads.test.ts`: the pages of the list until the end, a server with no
  pages, each outcome of a rollback and what it reads again, "Read again" with the rows on the
  screen, a failed read again that keeps the rows, a late older page that a rollback drops, and a
  rollback after the end of the session.
- `tests/features/settings/reads.test.ts`: a new read under an edit keeps the edit and swaps the
  base and the tag together. A saved save and a 409 read the file again after the form takes the
  outcome. A refusal, a save with no answer, a 500, a closed page and a save after the end of the
  session read nothing again. The dry run marks nothing.
- The tests of the rules, such as `save.test.ts`, `key.test.ts`, `check.test.ts`, `paging.test.ts`
  and `older-pages.test.ts`, stay and pass with no change. Two exceptions: `log.test.ts` of
  the query log, whose three tests of `applyPoll` moved to `reads.test.ts`, because the poll merges
  through the cache of queries now; and `outcome.test.ts`, which no longer checks `readAgain`,
  because `saveChange` reads the file again.
- A source scan finds an import of `lib/api/gen/` outside `lib/api/`.
- By hand, against a live server: each page shows its loading state on open. It does so again on its next
  open, and it shows a failed read with "Try again". "Read again" and a poll keep the last answer on the screen
  while they read. A rollback while a form holds edits merges the edits into the new read. A conflict in two
  tabs merges as before. A log out and a login as another user show no answer of the first user. The browser shows no 401
  after the log out. A new token shows its secret once, and not after
  the dialog closes and opens again.
