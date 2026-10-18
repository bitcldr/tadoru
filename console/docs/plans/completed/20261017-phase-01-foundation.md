# Phase 01: Foundation

## Overview

- Build the base that every later page uses: the shell, the API client, the session, the feedback
  helpers and the release.
- At the end, a user can set up or log in to a running Tadoru, move between the empty pages of the
  page map, and log out. A release is a zip file with its SHA-256 that the server can embed.
- The exit criteria are in `docs/01-foundation/00-phase.md`. This plan is the order of the work.

## Context (from discovery)

- The scaffold exists: Next.js 16 as a static export (`output: "export"` only on build), a dev
  rewrite of `/api` to `TADORU_API_URL`, shadcn `base-nova` with Remix Icon, Atkinson fonts, the
  tokens in `app/globals.css`, i18next in English, and `node:test`.
- `lib/api/` and `lib/feedback/` are empty. `components/ui/` holds only `button.tsx`.
- Tests import the source with relative paths that end in `.ts`, because `node --test` does not
  know the `@/` alias. Code that a test loads uses the same import style.
- Server routes used in this phase (read in `crates/api/src/routes.rs` of the server):
  - `POST /api/setup`: makes the first administrator. It answers `{ id, user, role }`, with no
    cookie and no `csrf`, so it starts no session.
  - `POST /api/session`: logs in. It answers `{ id, user, role, csrf }` and sets the cookie.
  - `DELETE /api/session`: logs out. It needs `x-csrf-token`.
  - `GET /api/openapi.json`: the schema, with the contract number in `info.version`.
  - `GET /api/health`: used to see that the server answers.
- Gaps that shape this phase: no `GET /api/session` (E3), so a reload opens the login page. No open
  answer for "setup is still needed" (E5), so the login page links to setup. If an administrator
  exists, setup shows the refusal of the server.
- The decisions are ADR-001 to ADR-016 in `docs/00-project/02-decisions.md`.

## Development Approach

- Testing approach: TDD. Write the test, see it fail, then write the code (AGENTS.md).
- Complete each task before the next. All checks pass before the next task: `mise run` or
  `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run`, and `pnpm build` where
  the task touches a page.
- Every task with code includes its tests, for the success cases and the error cases.
- Each feature starts with its feature file in `docs/01-foundation/`, from the template in
  `docs/00-project/04-doc-style.md`. Tick its tasks in the same change as the code.
- About 400 lines per pull request. Do not commit unless the maintainer asks.
- Never change `~/Projects/tadoru`. Never edit `components/ui/` by hand: add primitives with
  `pnpm dlx shadcn@latest add`.
- Every string on the screen comes from i18next. Docs follow `04-doc-style.md` and the
  `simple-english` skill.

## Testing Strategy

- Unit tests with `node:test` for every function in `lib/`: the client, the problem type, the
  capability helper, the contract check, the session store, the navigation and the build scripts.
- The network is mocked at the API client: the client takes `fetch` as a parameter in tests.
- React components hold no logic that a test needs. Logic moves into `lib/` functions that a test
  can call. The pages get tests by hand: 360 px and wide, both themes, keyboard only, and each
  state.
- There are no e2e tests in this phase. A browser test framework is a decision for a later ADR.

## Progress Tracking

- When an item is done, mark it `[x]`.
- Add a new task with the ➕ prefix, and a blocker with the ⚠️ prefix.
- If the scope changes, change this plan.

## Solution Overview

- `lib/api/` is the only code that calls `fetch`. One `request` function adds the headers, reads
  the problem document on a failure, and calls one handler on a 401.
- `lib/api/` cannot import `next/navigation`. So `client.ts` offers `setUnauthorizedHandler(fn)`,
  and the session context registers the handler. The handler clears the store and opens
  `/login/?next=<path>`.
- The session lives in memory: a small store with the identity and the forgery token, and a React
  context over it in `contexts/session.tsx`. Nothing goes to web storage (ADR-003).
- At start, an `ApiProvider` reads the open route `/api/openapi.json` once and gives the schema
  through a context. The contract check and the capability helper (ADR-013, ADR-015) both use that
  one read.
- The shell is the shadcn sidebar with the groups of the page map. The navigation is data in
  `lib/navigation.ts`, so a test can hold it to the page map.
- Two Node scripts run after the build: one writes the SHA-256 of each inline script, and one makes
  the zip file and its SHA-256.

## Technical Details

- `Problem`: `{ type, title, status, detail?, instance?, setting?, line?, file?, current_revision? }`.
  A body that is not `application/problem+json` becomes a problem with the type `about:blank` and
  the HTTP status.
- `request(method, path, options)`: options are `body`, `ifMatch`, `idempotencyKey`, `accept`. It
  answers `{ ok: true, data, etag } | { ok: false, problem }`. Every read sends
  `Accept: application/json`. If the store holds a token, every change sends it in `x-csrf-token`.
- `SUPPORTED_CONTRACT` is the string `"1"` in `lib/api/contract.ts`, because the server sends
  `info.version` as a string. A different value shows a line at the top of every page that names
  both values.
- `hasRoute(spec, method, path)` and `hasField(spec, schemaName, field)` read the schema.
- `problemMessage(problem, t)` takes the i18next function as a parameter. A test passes a stub, so
  Node never loads the JSON files of i18next.
- Code in `lib/` uses no `enum` and no parameter property, because the type stripping of Node
  cannot run them.
- `out/csp-hashes.json`: `{ "script-src": ["'sha256-...'", ...], "style-src": [...] }`. The
  first list is the set of every inline script of every page, sorted. The second holds the hash of
  the CSS text of Sonner and the hash of the empty string (ADR-017). Sonner adds its `<style>`
  element empty first, so the browser checks the empty element once.
- `next.config.ts` sets `generateBuildId` to the git commit, because the default build ID is
  random and changes the files of each build.
- The zip is written with `node:zlib` (`deflateRawSync` and `crc32`), so it needs no new
  dependency. Every entry has the time 1980-01-01 00:00, and the entries are sorted by path.
- `dist/tadoru-console-<version>.zip` and `dist/tadoru-console-<version>.zip.sha256`, in the
  format of `sha256sum`. The version comes from `package.json`.

## What Goes Where

- Implementation Steps: code, tests and docs in this repository.
- Post-Completion: work in the server repository and checks against a running server.

## Implementation Steps

### Task 1: Write the feature files of phase 01

**Files:**

- Create: `docs/01-foundation/01-shell.md`
- Create: `docs/01-foundation/02-api-client.md`
- Create: `docs/01-foundation/03-session.md`
- Create: `docs/01-foundation/04-feedback.md`
- Create: `docs/01-foundation/05-release.md`

- [x] write each file from the template, with the routes, the states and the words of this plan
- [x] run the plain-English lint on each file and fix every hit
- [x] run `pnpm format:check`

### Task 2: The problem type

**Files:**

- Create: `lib/api/problem.ts`
- Create: `tests/lib/api/problem.test.ts`

- [x] write tests: a problem document is read as is, with `setting` and `line` kept
- [x] write tests: a body that is not a problem document, an empty body and broken JSON each give
      a problem with the HTTP status
- [x] write `toProblem(response)` in `lib/api/problem.ts`
- [x] run tests, which must pass before task 3

### Task 3: The session store

**Files:**

- Create: `lib/session/store.ts`
- Create: `tests/lib/session/store.test.ts`

- [x] write tests: the store keeps the identity and the token after a sign-in, and clears both
- [x] write tests: a subscriber hears each change, and stops hearing after it leaves
- [x] write the store as a plain module with `get`, `set`, `clear` and `subscribe`
- [x] run tests, which must pass before task 4

### Task 4: The request function

**Files:**

- Create: `lib/api/client.ts`
- Create: `tests/lib/api/client.test.ts`

- [x] write tests: a read sends `Accept: application/json` and sends no forgery token
- [x] write tests: if the caller gives them, a change sends `x-csrf-token` from the store,
      `If-Match` and `Idempotency-Key`
- [x] write tests: the `ETag` of an answer comes back as `etag`
- [x] write tests: a 401 runs the registered handler once and answers the problem, a cleared
      handler does not run, and a network failure answers a problem with its own type
- [x] write `request` and `setUnauthorizedHandler` in `lib/api/client.ts`. A key generator waits
      for its first user in phase 04
- [x] write a test that no file outside `lib/api/` calls `fetch`
- [x] run tests, which must pass before task 5

### Task 5: Generated types, the contract check and the capability helper

**Files:**

- Create: `tests/fixtures/openapi.json`
- Create: `lib/api/schema.d.ts` (generated)
- Create: `lib/api/openapi.ts`
- Create: `lib/api/contract.ts`
- Create: `lib/api/capabilities.ts`
- Create: `tests/lib/api/contract.test.ts`
- Create: `tests/lib/api/capabilities.test.ts`

- [x] save the schema of a running server to `tests/fixtures/openapi.json`, and make sure that
      its paths start with `/api`
- [x] run `TADORU_OPENAPI=tests/fixtures/openapi.json pnpm api:types` and keep the output
- [x] write tests: a matching `info.version` passes, a different one and a missing one each give a
      mismatch with both values
- [x] write tests: `hasRoute` and `hasField` answer true for a route and a field of the fixture,
      and false for `/api/stats/top-blocked` and a field that is not there
- [x] write `readOpenApi`, `readContract` and the two helpers
- [x] run tests, which must pass before task 6

### Task 6: The session routes and the providers

**Files:**

- Create: `lib/api/session.ts`
- Create: `contexts/session.tsx`
- Create: `contexts/api.tsx`
- Create: `tests/lib/api/session.test.ts`
- ➕ Create: `lib/session/login-address.ts`
- ➕ Create: `tests/lib/session/login-address.test.ts`
- Modify: `components/providers.tsx`

- [x] write tests: `logIn` and `setUp` call the right method and path. `logIn` fills the store
      with the identity and the token of the answer. `setUp` leaves the store empty, because
      the server answers setup with no cookie and no token
- [x] write tests: `logOut` sends the token and clears the store, and a refusal answers the
      problem of the server
- [x] write tests: `setUp` sends `token`, `user` and `password`
- [x] write the three route functions
- [x] write the session context, which registers the 401 handler on mount and removes it on
      unmount, and the `ApiProvider`, which reads the schema once.
- [x] write a test that no code in `lib/` uses `localStorage`, `sessionStorage` or `indexedDB`
- [x] run tests, which must pass before task 7

### Task 7: Feedback helpers

**Files:**

- Create: `lib/feedback/toast.ts`
- Create: `lib/feedback/problem-message.ts`
- Create: `components/feedback/ask.tsx`
- Create: `components/feedback/states.tsx`
- Create: `tests/lib/feedback/problem-message.test.ts`
- Modify: `components/ui/` (only through `shadcn add alert-dialog skeleton`)

- [x] write tests with a stub `t`: a problem gives its `title` and `detail` as they are, and a
      problem without a title gives the message for its status
- [x] write `problemMessage`, and the `saved`, `failed` and `info` toasts over Sonner
- [x] write the question before an action, which names what the action removes, and the
      loading, empty and error states
- [x] add the strings to `i18n/locales/en/common.json`
- [x] run tests, which must pass before task 8

### Task 8: The navigation data

**Files:**

- Create: `lib/navigation.ts`
- Create: `tests/lib/navigation.test.ts`

- [x] write tests: the groups and paths match the sidebar of `05-page-map.md`, and every path ends
      in `/`
- [x] write tests: Accounts is in the list for `admin` and not for any other role
- [x] write `navigation` and `visibleNavigation(role)`
- [x] run tests, which must pass before task 9

### Task 9: The shell, and a first look at the content security policy

**Files:**

- Create: `app/(dashboard)/layout.tsx`
- Create: `components/shell/sidebar.tsx`
- Create: `components/shell/top-bar.tsx`
- Create: `components/shell/user-menu.tsx`
- Create: `components/shell/contract-line.tsx`
- Create: `scripts/serve-csp.ts`
- Modify: `components/ui/` (only through `shadcn add sidebar dropdown-menu sheet`)
- Modify: `i18n/locales/en/common.json`
- ➕ Create: `app/not-found.tsx`, `app/error.tsx`, `app/global-error.tsx`
- ➕ Modify: `components/providers.tsx` (no `disableTransitionOnChange`)

- [x] write the sidebar from `visibleNavigation`, with the current page marked
- [x] write the top bar with the user menu: Your account, the theme, and Log out. The blocking
      switch arrives in phase 03. The node selector arrives in phase 05
- [x] write the contract line, shown only on a mismatch
- [x] make the layout open `/login/` for a visitor without a session
- [x] write `scripts/serve-csp.ts`, a small `node:http` server that serves `out/` with the policy
      of `01-architecture.md`. It has no test
- [x] build, serve, and list each violation in the browser console. The sidebar sets inline style
      attributes, and Sonner adds a `<style>` element. (No browser was available, so the HTML in
      `out/` and the script files were read instead. The list of violations is in `01-shell.md`.)
- [x] ⚠️ a style that breaks the policy stops the work, and you ask the maintainer. The choices are style hashes
      with `'unsafe-hashes'` (a server request), or styles moved to CSS files. The answer is an
      ADR (maintainer chose style hashes, ADR-017. The console has its own not-found and error
      pages, and the theme provider has no `disableTransitionOnChange`. After a new build, only
      the `<style>` element of Sonner remains)
- [x] test by hand: 360 px and wide, both themes, the keyboard, and the focus ring (skipped - not
      automatable: no browser. The pages were built, served with the policy and read with curl)
- [x] run all checks, which must pass before task 10

### Task 10: The empty pages of the map

**Files:**

- Modify: `app/(dashboard)/page.tsx`
- Create: `app/(dashboard)/queries/page.tsx`, `cache/`, `blocklists/`, `devices/`
- Create: `app/(dashboard)/settings/dns/page.tsx`, `node/`, `accounts/`, `history/`
- Create: `app/(dashboard)/account/page.tsx`
- Modify: `tests/lib/navigation.test.ts`
- ➕ Create: `components/shell/empty-page.tsx` (the title and the empty state of each page)
- ➕ Modify: `lib/navigation.ts` (`canOpen(role, path)`), `i18n/locales/en/common.json`

- [x] write a test: every path of the navigation has a `page.tsx` under `app/(dashboard)/`
- [x] write each page with its title and the empty state, which says what goes there
- [x] make Accounts say "Only an administrator can see this page" to a user who is not an
      administrator and opens the address
- [x] run `pnpm build`, and make sure that each path is a folder with `index.html` in `out/`
- [x] run tests, which must pass before task 11

### Task 11: Setup, login and logout

**Files:**

- Modify: `app/(auth)/login/page.tsx`
- Create: `app/(auth)/setup/page.tsx`
- Create: `lib/session/next-path.ts`
- Create: `tests/lib/session/next-path.test.ts`
- Modify: `components/shell/user-menu.tsx`
- ➕ Create: `components/session/session-form.tsx` (the one-column form of both pages)
- ➕ Create: `lib/feedback/problem-field.ts`, `tests/lib/feedback/problem-field.test.ts` (the field
  that a problem names in `setting`)
- ➕ Add with the shadcn CLI: `components/ui/field.tsx`, `components/ui/label.tsx`
- ➕ Modify: `i18n/locales/en/common.json`, `docs/01-foundation/03-session.md`

- [x] write tests: `next` keeps a path of the console, and refuses another origin, `//host` and a
      path outside the map
- [x] write the login form, which goes to `next` after login, and links to setup. The form reads
      `next` with `useSearchParams` inside a `<Suspense>` boundary, which the static export needs.
- [x] write the setup form with the setup token, the user name and the password. If an
      administrator exists, it shows the refusal of the server. After a setup, it opens the
      login page, because setup starts no session
- [x] make Log out call `logOut` and open the login page (it already did since task 9)
- [x] test by hand against a running server: setup, login, a reload, logout, and a 401 (the
      routes and the functions of `lib/api/session.ts` ran against a fresh server through a
      proxy to the socket. The pages in a browser, and the reload, were skipped - not automatable)
- [x] run all checks, which must pass before task 12

### Task 12: The hashes of the inline scripts

**Files:**

- Create: `scripts/csp-hashes.ts`
- Create: `tests/scripts/csp-hashes.test.ts`
- Create: `tests/fixtures/pages/` (two small HTML files)
- Modify: `package.json` (`build` runs the script after `next build`)
- Modify: `scripts/serve-csp.ts` (it sends the hashes)

- [x] write tests: each inline script of the fixtures gives its hash, a script with `src` gives
      none, and the list is sorted and has no duplicates
- [x] write the script, which reads every `.html` file in `out/` and writes `out/csp-hashes.json`
- [x] ➕ make the script find the CSS text of Sonner and write its SHA-256 under `"style-src"` in
      `out/csp-hashes.json` (ADR-017). Sonner calls `__insertCSS("...")` in
      `node_modules/sonner/dist/index.mjs`, which adds a `<style>` element with that text. Hash
      the exact text that it adds.
- [x] ➕ write a test in `tests/scripts/csp-hashes.test.ts` for the hash of Sonner. If the
      hash no longer matches the CSS text of the installed Sonner, the test fails.
- [x] ➕ make `scripts/serve-csp.ts` send the `style-src` hashes too, beside the `script-src`
      hashes
- [x] serve `out/` with the policy and the hashes, and make sure that the browser console shows no
      violation (served with `scripts/serve-csp.ts`. The header holds both lists. A static check
      found the hash of each of the 60 inline scripts of the 15 pages, and no `<style>` element or
      `style` attribute. The check in a browser is left for later - no browser here)
- [x] run tests, which must pass before task 13

### Task 13: The release

**Files:**

- Create: `scripts/release.ts`
- Create: `tests/scripts/release.test.ts`
- Create: `.github/workflows/release.yml`
- Modify: `next.config.ts` (`generateBuildId` from the git commit)
- Modify: `package.json` (`release` script)

- [x] write tests: two runs over one folder give one digest, and the `.sha256` file has the
      format of `sha256sum`
- [x] write a test that reads the central directory of the zip back, and finds each file with its
      size and its CRC
- [x] write the script, which zips `out/` with `node:zlib`, fixed times and a sorted order into
      `dist/`
- [x] set `generateBuildId` from the git commit
- [x] write the workflow: on a tag `v*`, refuse a tag that differs from the version in
      `package.json`, run the checks, build twice and compare the digests, then publish the zip
      and its digest.
- [x] run tests, which must pass before task 14 (two builds of one commit gave one digest. The
      workflow is not run - no git remote yet)

### Task 14: Verify acceptance criteria

- [x] make sure that each exit criterion of `00-phase.md` is met (the release workflow is not
      met: it never ran, because the repository has no remote)
- [x] make sure that the loading, empty and error states exist on each page of this phase
- [x] run `pnpm type-check`, `pnpm lint`, `pnpm format:check`, `pnpm test:run` and `pnpm build`
- [x] make sure that no bare string is in JSX

### Task 15: Update documentation

- [x] tick the exit criteria in `docs/01-foundation/00-phase.md`, and the status in
      `docs/README.md`
- [x] update `01-architecture.md` and `06-typescript-style.md` where the code chose something new
- [x] write the first manual pages: `manual/` setup, login and logout
- [x] move this plan to `docs/plans/completed/` (the run moves the plan at the end)

## Post-Completion

Manual verification:

- Run the console against a real Tadoru through the dev rewrite, and against the socat bridge of
  `.env.example`.
- Look at each page at 360 px and wide, in both themes, with the keyboard only.
- Make sure that the contrast is WCAG 2.1 AA in both themes.

External system updates (the maintainer decides, in the server repository):

- An ADR for `console_listen`, the pinned console build, and the CSP hashes in `script-src`
  (A1, A2).
- `GET /api/session` (E3) and an open answer for "setup is still needed" (E5).
- The server records the version and the SHA-256 of the first console release.
