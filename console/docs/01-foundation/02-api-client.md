# The API Client

## What

The API client is the only code in the console that calls `fetch`. The generated SDK of
`lib/api/gen/` makes each call, and `lib/api/client.ts` configures it: its interceptors add the
headers and call one handler on a 401, and `call` turns each answer into a `Result`, with the
problem document of a failure (`07-server-state.md`). The client also holds the types that `pnpm api:types` generates from the OpenAPI document, the contract
check, and the capability helper.

## Why

Without one client, each page adds its own headers and reads errors in its own way. A forgotten
forgery token or a lost problem document is then a defect on one page only, and it is hard to
find. The contract check tells the user that the console and the server do not match. The user then
knows the cause before a page fails.

## Routes

| Route                   | Role | What the console does with the answer                                                                                                                |
| ----------------------- | ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/openapi.json` | Open | Reads it at start and after each login or logout. Compares `info.version` with the supported contract, and gives the schema to the capability helper |

Every other route goes through a function of the SDK and `call`, and its feature file names it.

## Design

### The problem type

`Problem` is
`{ type, title, status, detail?, instance?, setting?, line?, file?, current_revision? }`. A problem
document (RFC 9457,
[Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457)) becomes a `Problem` as it
is, with `setting`, `line`, `file` and `current_revision` kept. A field that is `null` is dropped.
A body that is not `application/problem+json` becomes a problem with the type `about:blank` and
the HTTP status. An empty body and broken JSON do the same. `toProblem(response)` in
`lib/api/problem.ts` does this work.

The type is written by hand, not taken from the generated types in `lib/api/gen/types.gen.ts`. The generated type needs `detail`, and a
body that is not a problem document has none.

### The client and `call`

`lib/api/client.ts` configures the one client of the SDK, and gives `call(answer)`. A route
function passes the promise of a function of the SDK to `call`, which answers
`{ ok: true, data, etag } | { ok: false, problem }`. A call gives its headers, its `signal` and
its `fetch` as options of the SDK, and the console option `ignoreUnauthorized` in `meta`.

- Every call sends `Accept: application/json`, unless it names another type. The export of a zone
  asks for `text/dns`, and reads the body as text.
- A read sends no forgery token. If the session store holds a token, every change to the origin
  of the console sends it in `x-csrf-token`.
- If the caller gives them, a change sends `If-Match` and `Idempotency-Key`.
- The text of a zone file goes as it is, with `Content-Type: text/plain; charset=utf-8`.
- The `ETag` of an answer comes back as `etag`.
- A 401 runs the handler that `setUnauthorizedHandler(fn)` registered, one time, and answers the
  problem. The handler gets the generation of the session store at the time the call went
  out. The session context registers `store.clear` as the handler, and it clears the store only
  if that generation is still the current one. So a late 401 to a request of an older session
  does not end a newer session. The dashboard layout then opens the login page, so one place
  moves the user.
- A 403 of the type `/problems/forgery-token` also runs the handler. The server sends it when the
  forgery token is missing or wrong. The console sends the token of its store, so this answer
  means that a login in another tab replaced the cookie. The session of this tab is over. Any
  other 403 does not run the handler.
- With `ignoreUnauthorized`, a 401 does not run the handler. The login and setup routes and the
  change of your own password set it, because a 401 to them means a wrong password or token, not
  an ended session. The read of the session sets it too, because its 401 means that no session
  started (ADR-030).
- `signal` stops the request. If the answer has not come yet, the browser drops it, and also its
  cookie.
- A network failure answers a problem with a type of its own.
- A success with broken JSON answers a problem of the type `console/bad-body`. A connection that
  drops, or an abort, in the middle of any body answers the network problem, because the console
  cannot know what the server did. So `call` never throws, and a form never stays busy.
- A problem of the console has the status 0, so no caller takes it for a success.
- In tests, the client takes `fetch` as a parameter.

A key generator for `Idempotency-Key` waits for its first user in phase 04.

### The contract and the rules of the schema

- `SUPPORTED_CONTRACT` is the string `"3"` in `lib/api/contract.ts`, because the server sends
  `info.version` as a string. Contract 2 gives each read of the configuration an entity tag that
  names the record of its revision (ADR-029). Contract 3 makes the answer of
  `GET /api/stats/top` an object, with the list in `ranks` (ADR-055).
- `readContract(spec)` answers a match, or a mismatch with the number of the server. A missing
  `info.version` is a mismatch too.
- No page asks the schema whether a route or a field is there, because the server that builds the
  console has them all (ADR-089). The schema gives the rules of the forms: `rulesOf` in
  `lib/drafts/rules.ts`, and `nsTtlLimits` and `transfersLimits` of `features/zones/`, which give
  the limits of the drawers of the panels "NS records" and "Transfers and NOTIFY". Those two
  panels wait for the schema, and do not show where its read failed.
- `readOpenApi()` in `lib/api/openapi.ts` reads `GET /api/openapi.json`. A body that is not a
  JSON object gives a problem of the type `console/bad-body`.
- `ApiProvider` in `contexts/api.tsx` calls `readOpenApi()` at start and after each login or
  logout, and gives the schema through a context. So a server that is down at start gets its
  contract checked after the next login.

### Generated types

`lib/api/gen/types.gen.ts` and the rest of `lib/api/gen/` come from `pnpm api:types`, which reads
`tests/fixtures/openapi.json` (`07-server-state.md`). Nobody edits them by hand. `tests/fixtures/openapi.json` is the schema of a running server, and its
paths start with `/api`.

### Rules for the code

- No file outside `lib/api/` calls `fetch`.
- Code in `lib/` uses no `enum` and no parameter property, because the type stripping of Node
  cannot run them.
- Tests import the source with relative paths that end in `.ts`, because `node --test` does not
  know the `@/` alias.

### States and words

The client shows nothing on the screen. The contract line of `01-shell.md` shows a mismatch, and
`04-feedback.md` turns a `Problem` into words.

## Tasks

- [x] Write `toProblem(response)` in `lib/api/problem.ts`.
- [x] Write `request` and `setUnauthorizedHandler` in `lib/api/client.ts`.
- [x] Save the schema of a running server to `tests/fixtures/openapi.json`.
- [x] Generate `lib/api/schema.d.ts` from the fixture.
- [x] Write `readOpenApi`, `readContract`, `hasRoute` and `hasField`.
- [x] Write the `ApiProvider`, which reads the schema once.

## Testing

- `tests/lib/api/problem.test.ts`: a problem document is read as it is, with `setting` and
  `line` kept. A body that is not a problem document, an empty body and broken JSON each give a
  problem with the HTTP status. The content type can be in upper case. A `status` that is not a
  number gives a problem with the HTTP status.
- `tests/lib/api/client.test.ts`: a read sends `Accept: application/json` and no forgery token. A
  change sends `x-csrf-token` from the store. If the caller gives them, a change also sends
  `If-Match` and `Idempotency-Key`. The `ETag` comes back as `etag`. A 401 runs the handler one
  time and answers the problem. A 403 that refuses the forgery token ends the session, but not a
  newer one. A cleared handler does not run. A network failure answers a
  problem with its own type. A success with broken JSON, or with a body that stops early, answers
  a problem and does not throw. No file outside `lib/api/` calls `fetch`, `XMLHttpRequest`,
  `sendBeacon`, `EventSource` or `WebSocket`.
- `tests/lib/api/openapi.test.ts`: a body that is not a JSON object gives a problem.
- `tests/lib/api/contract.test.ts`: a matching `info.version` passes. A different one and a
  missing one each give a mismatch.
