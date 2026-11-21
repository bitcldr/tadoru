# Architecture

## Where the console runs

Tadoru serves the console. The console has no server of its own.

```
browser ── https://host:console_listen ──> Tadoru
             /            the console files, embedded in the binary
             /api/*       the same API routes as api_listen
```

- `console_listen` in `node.toml` serves the console files and the API routes. The browser calls
  `/api` on the origin of the page, so the console needs no CORS (cross-origin resource sharing).
- `api_listen` serves the API alone, for scripts and other tools.
- An empty `console_listen` binds no port and serves no console file. Each node decides in its own
  `node.toml`.
- A Tadoru build without its `console` Cargo feature has no console files.

The server records this in an ADR of its own (server ADR-088, ADR-351). The console follows it
(ADR-004, ADR-071).

## The build

`pnpm build` checks the types with `tsc`, then Vite builds a single-page app into `out/`
(ADR-045). `out/index.html` is the one page. It loads `/theme.js` and the code of the console, and
TanStack Router draws each page in the browser. `scripts/not-found.ts` copies `index.html` to
`out/404.html`, because the server needs that file in each build. `just build-all` at the root of the
repository builds the console, then a server that embeds `out/` (server ADR-351). A change of the
console reaches the server in the same commit. The console has no release of its own (ADR-071).

Nothing runs on a server except Tadoru, so the build has these limits:

- No route handlers, no server actions and no middleware.
- Paths end in `/`, and the base path is empty. Tadoru serves the files at `/`, and it answers
  `index.html` for a path that names no file. The route table is `app/router.tsx`.
- Vite writes no source map, and it puts no file into the CSS as a `data:` address
  (`assetsInlineLimit: 0`), because the policy refuses one.

`vite.config.ts` holds the build options. In development, `pnpm dev` runs the dev server of Vite,
which forwards `/api` to `TADORU_API_URL` of `.env.local`. So the browser still sees one origin.

The server builds the console from this folder and embeds `out/` (server ADR-351, ADR-071). Vite
names each file of `out/assets/` with a hash of its content. Two local builds of one tree gave one
digest of `out/` on 2026-11-10, but no gate holds it. Tailwind reads only the sources that
`app/globals.css` names with `@source`: `index.html` and the folders of code that the image
copies. So the image and a checkout read the same classes, although the image leaves `tests/`,
`docs/` and `manual/` out. `tests/app/tailwind-sources.test.ts` holds the list to the root
`.dockerignore`. `pnpm check:same-build` runs by hand. It builds a copy of the checkout and a copy
of the files of the image, with the Node of the machine. Then it compares the two `out/` folders.

## The content security policy

Tadoru sends `Content-Security-Policy: default-src 'self'`, then `script-src 'self'`, then
`style-src 'self'` with the hashes of the build. `object-src 'none'`, `base-uri 'none'`,
`form-action 'self'` and `frame-ancestors 'none'` end it. The console has no inline script
(ADR-045). `pnpm build` reads each `.html` file of `out/`, without its HTML comments. Three
finds stop the build: a `<script>` with no attribute named `src`, an attribute whose name is `on`
and letters, such as `onload`, and a `javascript:` address in `href`, `src` or `action`. The
message names the file and the first 80 characters of each find. Before it reads an address, the
check decodes each numeric character reference, such as `&#106;`, and the named ones that can
spell `javascript:`, such as `&colon;`. It then drops each space and control character. Another
named reference stays as it is. So `script-src` holds no hash, and the policy does not grow with
a page. Sonner adds one `<style>` element with fixed CSS
text. The build writes its SHA-256 to the same file, and the server adds it
to `style-src` (ADR-017). The file also holds the SHA-256 of the empty string, because Sonner adds
the element empty and adds the text after. The file is `out/csp-hashes.json`, with the keys
`script-src` and `style-src`, and `pnpm build` writes it after `vite build`. The console never
writes a `style` attribute or a `<style>` element itself. It never uses `'unsafe-inline'`,
`'unsafe-hashes'` or `'unsafe-eval'`, and it loads no script, style or font from another origin.

Recharts sets its styles through the DOM, which the policy allows. `out/index.html` holds no page,
so no style attribute of a page reaches the HTML. The source scan
`tests/components/inline-style.test.ts` finds a `style` attribute or a `<style>` element that the
console writes itself. A size that only the browser knows, such as a
spacer row of a virtual table, goes through `useDomHeight` in `hooks/use-dom-height.ts`. That
hook sets the height through the DOM, never through a `style` prop.

`pnpm serve:csp` (`scripts/serve-csp.ts`) serves `out/` with this policy and the hashes. It reads
the path of each request as the client sent it, and finds the file as the server does: in a
table of the files of `out/`, with the case of each letter. A file of the build gives that file.
A path with a `.` in its last part, no last `/` and no file gives `404.html` with the status 404.
Any other path gives `index.html` with 200, so a deep link opens its page. A path that the
server refuses, such as one with a `..` segment, gives 400. If `TADORU_API_URL` is set, it
forwards `/api` to that address, so a person can test the build against a live Tadoru. A path in that address, such as `http://host/prefix`, goes in front of the
path of each request. A server that does not answer gives 502. A server that fails in the middle
of an answer cuts the answer to the browser too. A browser that goes away stops the request to the
server. A value that is not an `http` URL stops the script.

## Layers of the code

The code has a folder per feature and a small shared core (ADR-048). A feature is the page, or the
pages, of one item of the page map, with the parts, the hooks and the pure rules that only it
uses. The core is what several features use. `01-foundation/08-feature-folders.md` gives the old
path of each file that moved.

| Layer                 | Holds                                                                                                                   | Imports from                                           |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| `app/`                | `main.tsx`, `root.tsx` and the route table `router.tsx`                                                                 | Every layer below                                      |
| `features/<feature>/` | The page of one feature, its parts, its hooks and its pure rules                                                        | Its own folder and the core. Never another feature     |
| `components/`         | Shared parts: `ui/` (shadcn), `shell/`, `feedback/`, `nav/`, `polling/`, `forms/`, `records/`, `path/`, `providers.tsx` | `components/`, `hooks/`, `contexts/`, `lib/`           |
| `hooks/`              | Shared hooks: polling, a read, the size of a node, a phone screen, the end of a component, the lists                    | `hooks/`, `contexts/`, `lib/`                          |
| `contexts/`           | The session, the API document, the blocking switch, the leave guard, the theme, the crumb                               | `components/`, `hooks/`, `lib/`                        |
| `i18n/`               | i18next and `common.json`                                                                                               | Packages only                                          |
| `lib/api/`            | The API client and the code generated from the OpenAPI document                                                         | `lib/api/`, `lib/session/store.ts` and `lib/latest.ts` |
| `lib/`                | Shared pure helpers: formats, words, feedback, polling, the session store, drafts and saves                             | `lib/` only                                            |

The features are `accounts`, `blocklists`, `cache`, `devices`, `dns-client`, `history`,
`overview`, `query-log`, `rules`, `search-lists`, `server-log`, `session`, `settings` and
`zones`. Every folder outside `app/` and `features/` is the core. These rules hold the layers:

- A feature never imports another feature. A part that two features need moves to the core first.
  Example: the draft and the save of a configuration file, in `lib/drafts/`, which the settings
  forms, blocklists, rules, History and zones use.
- The core never imports a feature. Only `app/router.tsx` imports the pages, and the search rules
  of a route, such as `BLOCKING_SCOPE` of `features/settings/blocking.ts`.
- `lib/` imports no React, no router and no file outside `lib/`. Node loads each pure file in the
  tests (`06-typescript-style.md`, "Code that Node runs"). An `import type` is the exception: type
  stripping removes it, so it can name any file. An import with `{ type X }` is not the exception.
- Only `app/` imports `app/`.
- `components/ui/`, `lib/utils.ts` and `hooks/use-mobile.ts` stay where the aliases of
  `components.json` put them, because the shadcn CLI writes there.

ESLint holds the rules of the features, of the core and of `app/` with `import/no-restricted-paths`
of `eslint-plugin-import` 2.32.0, which the config registers already. The config has one zone per
feature: its target is `features/<feature>/`, and it refuses `features/` except that folder. One
zone has the core as its target (`components/`, `contexts/`, `hooks/`, `i18n/`, `lib/` and
`scripts/`), and it refuses `features/`. One more zone refuses `app/` to the features and the
core. The rule skips an import that it cannot resolve, so the config uses the resolver of
TypeScript for the `@/` alias. The resolver needs `unrs-resolver`, and `pnpm-workspace.yaml` tells
pnpm not to run its install script. A test lints a fixture tree of its own with the same zones,
and expects the error of each kind. It also fails when the folders of `features/` and the list of
the features differ.

Only `lib/api/` calls `fetch`. A component never calls the API itself. A test reads the source and
fails on a call to `fetch` outside `lib/api/`.

`lib/` cannot import the router or React. A helper of `lib/` that makes a link gives a plain
object, such as `{ to: "/queries/", search }`, and the `NavLink` that takes it checks its type. A
context gives `lib/` what it needs at run time. For example, `contexts/session.tsx` registers the handler of a 401 with
`setUnauthorizedHandler` in `lib/api/client.ts`. The handler clears the session store, and the
dashboard layout opens the login page.

## How a request travels

1. A component reads a resource through a query of TanStack Query, whose query function calls a
   route function of `lib/api/`, with the selected node where the route is per node. A change goes
   through a mutation that calls a route function too.
2. The route function calls the generated SDK of `lib/api/gen/` through `call` of
   `lib/api/client.ts`. The client sends the request to `/api` on the same origin, with the cookie
   of the session. A change also sends `x-csrf-token`, and `If-Match` where the route takes the tag of a read. The
   console sends a tag back as it came, and never builds one (ADR-029). A save of a
   settings form and a rollback also send an `Idempotency-Key`, so a resend never applies twice
   (ADR-023).
3. The answer is typed by the generated schema. A failure is a problem document
   (`application/problem+json`), and the client turns it into one error type. When the server
   cannot be reached, the client makes a problem of type `console/network`. When the console
   cannot read the body of a success, the client makes a problem of type `console/bad-body`.
   When the server names a role that the console does not know, `lib/api/session.ts` makes a
   problem of type `console/unknown-role`. The server never sends a type that starts with
   `console/`.
4. A 401 ends the session in the console and opens the login page, with the current page and its
   query string in `next`. After login, the console opens that page. It keeps `next` only for a
   page of the page map, and otherwise opens the overview. On the login and setup pages, a 401 is
   a wrong password or setup token, so the page stays open. After Log out, the login page opens
   with no `next`. A 403 of the type `/problems/forgery-token` means that a login in another tab
   replaced the session cookie. The console takes it as a 401: it ends the session and opens the
   login page. Any other 403 shows that the role does not allow the action.

`ApiProvider` in `contexts/api.tsx` reads the OpenAPI document of the server at start, and again
after each login or logout. It sits inside `SessionProvider` and reads the session through
`useSession()`. The contract check and the capability helper both use that read.

## Polling

A page that polls (ADR-009) reads its routes again 15 seconds after the end of the last read.

- `decide` in `lib/polling/scheduler.ts` gives the next step: read, wait, or idle. It takes the
  time as a parameter, so a test reaches each rule with no timer. A hidden tab, a pause or a read
  in flight gives idle.
- `usePolling` in `hooks/use-polling.ts` feeds `decide` the visibility of the tab, the pause and
  the end of each read. It sets one timer. It stops the read in flight on unmount. A page that
  keeps its reads in queries gives `usePolling` their keys, and each poll reads those queries
  again.
- Each route of a poll cycle fills its own panel. `panelOf` in `lib/polling/panel.ts` gives the
  panel of a query, which keeps the last data after a failed read. Only a panel without data shows its own error state, with a "Try
  again" button. `pollFailure` gives the problem that the poll bar names.
- A request outside the poll, such as a rollback of the History page, has its own
  `AbortController`. It aborts on unmount.
- `BlockingProvider` in `contexts/blocking.tsx` polls `GET /api/blocking/state` on every page, with
  `usePolling` (ADR-020). Its poll has no pause and no poll bar. The rules of each read and each
  change are in `lib/blocking/state.ts`. `useNow` in `hooks/use-now.ts` renders the countdown of
  the switch again each second, only while a timed off runs.
- The status icon of the overview takes the state of the switch through `lineProblems` in
  `features/overview/health.ts`. Its time is the later of `useNow` and the time of the read. So a clock
  that stopped never moves the days left of a certificate back.
- The blocklists page and the devices page do not poll. Each page reads on open and on "Read
  again". The blocklists page also reads after each refresh or accept, and after a 202 of
  "Refresh all" it reads until the run ends (ADR-044).

## A pass of a blocklist

A refresh or an accept of a blocklist runs a pass on the server. If the pass takes longer than 20
seconds, the server answers 202 with a problem body, and the pass goes on. `call` gives a 202
as a success, because 202 is a success of HTTP. So `refreshBlocklist` and `acceptBlocklist` in
`lib/api/blocklists.ts` look at the `type` and the `status` of the body. They give
`{ kind: "running" }` for a 202, and `{ kind: "done", source }` for a report. No other route
answers 202, so `call` stays the same for every route.

- `afterPass` in `features/blocklists/view.ts` gives the list after a pass. A done pass replaces its
  row with the report of the answer. A failure, a 202 or an unknown id gives `null`, and the row
  stays. After each answer, the page reads the whole list again.
- "Refresh all" is one `POST /api/blocking/refresh` (ADR-044). `refreshAll` in
  `features/blocklists/refresh-run.ts` sends it. After a 202, it reads the list again until each source
  shows a newer pass. `runChange` in `features/blocklists/reads.ts` gives it the refresh, the read
  and the query of the list, and the page gives it an abort signal and callbacks.
  `refreshAllSummary` gives the toast at the end.

## The settings forms

The DNS page, the This node page and the Blocking page are one form, `SettingsForm` in
`features/settings/form.tsx`, for `server.toml`, `node.toml` or `blocking.toml`.
`useSettingsForm(file, scope?)` in `features/settings/use-settings-form.ts` reads the file with
the query `["settings", file]`, holds the draft, and runs the save. A `scope` keeps the fields of
its keys alone: the Blocking page shows the single settings of `blocking.toml`, without the four
lists that the Blocklists and Rules pages change (ADR-040). The rules are in `lib/drafts/` and
`features/settings/`, and the hook only wires them.

- The fields come from a table in the console, `FIELDS` in `lib/drafts/fields.ts` (ADR-022).
  Each entry holds the key, the file, the section, the kind and the unit of a setting, and the
  flag `readOnly`. `TABS` groups the sections into tabs (ADR-024). The limits, the default, the
  closed words and the restart mark come from the OpenAPI document of the server, through
  `rulesOf` and `withRules` in `lib/drafts/rules.ts` (ADR-031). A test holds the names and the
  kinds of the table to the schema. A setting that the table does not know shows read-only in
  "Other settings".
- The draft (`lib/drafts/draft.ts`) holds the answer of the read, its `ETag`, its revision, the
  edits and the pending save. After a save, the draft has no tag until the next read, so it
  cannot save (ADR-029). The body of a `PATCH` holds only the changed settings. A `null` puts a setting back to its
  default (ADR-032).
- `sendGuarded` in `lib/drafts/save.ts` is the save sequence (ADR-023). It sends one `PATCH`
  with `If-Match` and an `Idempotency-Key`. Each try has a deadline of 25 seconds. A 503
  `still-writing`, a network problem or the deadline makes the outcome unknown. Then the sequence
  waits 2 seconds and sends the same body with the same key, at most twice. It takes the change
  function as a parameter, with the body closed over, so a test gives a stub and a rollback sends
  no body. The outcome is `saved`, `refused`, `conflict`,
  `unknown`, `failed` or `aborted`.
- The key belongs to the draft, not to one click (`lib/drafts/key.ts`). `keyFor` gives the key
  of the pending save while its body stays the same, and otherwise a new key. `pendingAfter`
  keeps the pending save after `unknown`, `failed` or `aborted`. So a second save sends the same
  key, and the change never applies twice. A new key comes after `saved`, `refused`, `conflict`
  or an edit that changes the body.
- `saveRequest` and `afterSave` in `lib/drafts/outcome.ts` hold the state of the form before
  and after a save (ADR-027): the pending save, the refusal and its field, the line of no answer,
  the read again and the toasts. A refusal names a field only of the file of the form.
- After a 409 `stale-revision`, the form reads the file again. `mergeAfterConflict` in
  `lib/drafts/merge.ts` keeps each edit of another setting, and shows both values of a setting
  that the other change also changed (ADR-016).
- The History page uses `sendGuarded` for a rollback too, with the `tag` of the running row in
  `If-Match` (ADR-026, ADR-029). So a rollback has the same resends. It uses `keyFor` and
  `pendingAfter` with the revision as the body, so it has the same rule of the key. `afterRollBack`
  in `features/history/view.ts` gives its pending key and its toasts.

## Routes and fields of the server

The server builds the console from `console/` (ADR-071), and no build feature of the server turns
a route off. So every page counts on each route and field of the server that builds it, and no
page probes the OpenAPI document for them (ADR-089). The console reads the document only for the
line of the contract and for the rules of the forms: `rulesOf` in `lib/drafts/rules.ts`, and
`nsTtlLimits` and `transfersLimits` of `features/zones/` for the drawers of the panels "NS records"
and "Transfers and NOTIFY". Those two panels wait for the document, and do not show where its read
failed. A route
that a build feature can turn off would bring back a probe and a waiting line for its panel.

## The query log

The console shows the query log one page at a time, on the cursors `before` and `after` of
`GET /api/queries` (ADR-053). `lib/page-walk.ts` holds the walk of the pages. The pure functions
of `features/query-log/paging.ts` and `features/query-log/log.ts` hold the reads, the refused
cursor and the rule of the poll. The page only sends the reads. The table keeps only the
visible rows in the DOM, with TanStack Virtual and the spacer sizes of `lib/virtual.ts`.

## Charts

The charts use Recharts directly, not the shadcn `chart` component, which writes a `<style>`
element. The four parts of the chart of queries have the tokens `--series-cached`,
`--series-answered`, `--series-blocked` and `--series-failed` in `app/globals.css` (ADR-018). The
legend and the tip are HTML of the console, so the tokens follow the theme.

## State

- The server is the only source of truth. The console keeps a copy of what it read, with the time
  of the read, and reads again after a change.
- The copy is the cache of TanStack Query, which `makeQueryClient` of `lib/api/query-client.ts`
  makes, in memory only (ADR-046). Each read has its key in `lib/api/keys.ts`, and `afterChange`
  gives the keys that a change reads again. A query goes when no component watches it, so a page
  opened again shows its loading state.
- The session is a cookie that the browser cannot read (`HttpOnly`). The forgery token is in memory
  only. Nothing secret goes to `localStorage` or `sessionStorage`. A test reads the source and fails
  on web storage in `lib/`.
- `lib/session/store.ts` holds the session: the identity and the forgery token. It is a small store
  with `get`, `set`, `clear` and `subscribe`, and `contexts/session.tsx` reads it with
  `useSyncExternalStore`. A reload loses the store. When the page loads, the console reads the
  session of the cookie back with `GET /api/session` (ADR-030).
- `BlockingProvider` in `contexts/blocking.tsx` holds the state of the blocking switch. It sits in
  the dashboard layout, around the top bar and the page, so they share one copy. `useBlocking()`
  gives the state, the problem of the last read, `readNow` and `change`. A change takes the answer
  of the `PUT` as the new state, with no second read.
- `UnsavedProvider` in `contexts/unsaved.tsx` is the leave guard. It sits in the dashboard layout
  and holds the count of changes that a form has not saved. A form tells it the count with
  `useUnsaved`. With changes, `useBlocker` of the router stops each move to another path: a link,
  a move of code, and the Back and Forward buttons of the browser. Then it asks "Leave this page?"
  with `Ask`. A move to another object on the same path, such as another zone, asks too. A move
  that changes only a view key of the query string, such as a tab or a filter, does not ask. "Log out" is no move
  of the router, so it asks through `leave` of `useLeaveGuard`, and the logout runs only after
  "Leave". The browser asks before a reload or a close while the count is not 0. A move that code
  starts with nothing left to save, such as the move to the login page or to the list of zones
  after a zone is gone, passes `ignoreBlocker`. `lib/leave-guard.ts` holds the rules
  (docs/01-foundation/06-single-page-app.md).
- Setup starts no session. The server sends no cookie and no forgery token after setup, so the
  setup page opens the login page.
- `localStorage` holds one preference: the theme, in the key `theme`. `themeStore` in `lib/theme.ts`
  writes it, and `public/theme.js` reads it before the first paint. The storage scan allows that one
  key in that one file (ADR-045). `sessionStorage` holds the scroll positions of the router, so
  Back and Forward bring a page back to its place. A position is no secret, so ADR-003 allows it, and
  no code of the console reads or writes it. The pause of polling is in memory only, because ADR-003 and the
  storage scan keep the rest of the console away from web storage. A reload, a new range or a new
  device filter resumes the poll.

## Clusters

The user logs in to one node. A per-node page (cache, query log, statistics, health) has a node
selector, and the request names the node. The logged-in node forwards the request to that node, as
the account that is logged in. The browser never talks to a second node (ADR-005).
