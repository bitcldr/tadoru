# TypeScript Style

Rules for the code. Read this page before you add a component, a hook or a function to the API
client. Prettier formats the code, and ESLint and `tsc` check it. This page covers what the tools
do not.

## Principles

- Write the smallest change that solves the problem. Reuse a component or a helper before you
  write a new one, and remove dead code as you go.
- One job per function and per component. No abstraction before a second real use. Prefer the
  plain solution to the clever one.
- Data flows through props and hooks that a reader can follow. No module-level singleton holds
  state, except the API client (its 401 handler) and the session store in
  `lib/session/store.ts`. React reads the store through `contexts/session.tsx`.
- Before you build a feature, read two or three features like it, and follow their patterns, their
  libraries and their tests.
- When two approaches both work, choose in this order: the one easier to test, easier to read,
  closer to the code that exists, simpler, and easier to undo.
- A `TODO` comment names its issue: `// TODO(#12): ...`. Review refuses a `TODO` without an issue.

## Names

- A file name is kebab-case. A component is PascalCase.
- A file does not repeat the name of its folder: `features/devices/tables.tsx`, not
  `features/devices/devices-tables.tsx`.
- A feature folder takes the name of its item of the page map, in kebab-case: `zones/`,
  `query-log/`, `history/`. A new folder of the core for one kind of thing has a plural name:
  `drafts/`, `forms/`.
- In a feature folder, a `.tsx` file is a component, a `use-*.ts` file is a hook, and every other
  `.ts` file is a pure file ("Code that Node runs"). A feature folder has a subfolder only for a
  group of parts of one kind, such as `features/zones/fields/`.
- A pure file and a component of one folder never have one name, such as `cards.ts` and
  `cards.tsx`. An import without an extension cannot tell them apart. The component keeps the
  name, and the pure file takes the name of what it gives. The move of ADR-048 met five such
  pairs:

  | Feature   | Component            | Pure file before               | Pure file after                           |
  | --------- | -------------------- | ------------------------------ | ----------------------------------------- |
  | accounts  | `own-password.tsx`   | `lib/accounts/own-password.ts` | `features/accounts/password-change.ts`    |
  | overview  | `cards.tsx`          | `lib/overview/cards.ts`        | `features/overview/card-data.ts`          |
  | query-log | `filters.tsx`        | `lib/queries/filters.ts`       | `lib/polling/log-filters.ts`, in the core |
  | settings  | `form.tsx`           | `lib/settings/form.ts`         | `lib/drafts/form.ts`, in the core         |
  | zones     | `records-review.tsx` | `lib/zones/records-review.ts`  | `features/zones/review-rows.ts`           |

  The filters of the query log and the form helpers of the drafts go to the core, because other
  features use them. So those two pairs end up in two folders. `form.ts` keeps its name, and
  `filters.ts` becomes `log-filters.ts` in `lib/polling/`.

- Forms follow one pattern per domain: `new-form.tsx`, `edit-form.tsx`, and `form.tsx` for the
  shared fields.
- Use the word of the interface in code too. If the screen says "device", the code says `device`,
  even where the API says `client`. The API client is the only place that maps the two words.
- Match the names already there before you add one. If a new name needs an exception, rename the
  set.

## Components

- Functional components only. Share logic through hooks.
- Never edit a file in `components/ui/`. The shadcn CLI owns it. Wrap a primitive outside that
  folder to change it.
- Every table uses TanStack Table. A long table also uses TanStack Virtual.
- A code with a plain description, such as a record type or "TTL", goes in `CodeTip` of
  `components/feedback/code-tip.tsx`, which opens on a tap, a click, Enter and a resting pointer.
  A code in a row that opens on a click keeps its description in what the row opens.
- A table that hides its header row on a phone puts `PhoneLabel` of
  `components/tables/phone-label.tsx`, with the text of the header, before each value that a
  phone shows without its header, unless the value names itself or leads the row. Where the
  header stays for a screen reader (`sr-only`), the label is `hidden` from it. A label that is a
  code, such as "TTL", takes the `info` of its header and opens it as `CodeTip` does.
  `tests/components/phone-label.test.ts` holds each such table to its labels.
- A record that shows as a line of a zone file goes in `LabeledRecord` of
  `components/records/labeled-record.tsx`, with the parts of `splitRecord` of `lib/record-line.ts`
  and the TTL description of the page as `ttlInfo`. It labels each part (`03-design-system.md`,
  "Words").
- A component that shows server data handles its loading state, its empty state and its error
  state.
- Every string that a user reads comes from i18next. Review refuses a bare string in JSX.
- Use the feedback helpers in `lib/feedback/` for toasts and for questions before an action.
  `info(message, description)` takes an optional second line. `stopped(message, problem, t)` is
  the error toast of a run that stopped part way, with the problem as its second line.
  `saved(message, action?)` takes an optional `ToastAction`, a button such as "Show in History".
  The page gives its `onClick`, because a pure file (`lib/` or `features/<feature>/`) cannot use
  the router. `notify(notices, t, action?)` shows the notices that a rule of a pure file gives, such
  as `afterSave`. The toasts sit above the
  save bar (`components/providers.tsx`).
- An effect sets no state in its own body, because the `react-hooks` lint rule refuses it. Set the
  state in a timer or in a callback instead. Example: `useNow` in `hooks/use-now.ts` sets its first
  tick in a timer of 0 ms.
- A helper in a pure file (`lib/` or `features/<feature>/`) gives no English. It gives a key of `common.json` and its values as
  `{ key, values }`, the type `Phrase` of `lib/phrase.ts`, and the component calls
  `t(key, values)`. A name, an address or a number is data, not words, so the helper gives it as
  it is. Examples: `resultOf` in `lib/query-rows.ts` and `entryWhat` in `features/cache/view.ts`.
- A value that a newer server can add, such as a new kind of cache entry, gets an `other` key
  with the raw value. The page never hides what it cannot name.
- Never set a size with a `style` prop. A size that only the browser knows goes through
  `useDomHeight` in `hooks/use-dom-height.ts` (`01-architecture.md`).
- A chart draws only after its data arrives, so the prerendered HTML holds no chart.
- A form that can hold changes tells the leave guard its count with `useUnsaved(count)` of
  `contexts/unsaved.tsx`. The blocker of the router asks before each move to another path. A
  button that leaves the page with no move of the router, such as "Log out", asks first through
  `leave` of `useLeaveGuard()`. A move that code starts with nothing left to save passes
  `ignoreBlocker: true` to `navigate` of `useNavigate()`.
- A link to a page of the console is `NavLink` of `components/nav/link.tsx`, with the typed target
  of the router: `{ to, params?, search? }`. The lint refuses the `Link` of the router, because it
  puts its own `aria-current` and `data-status` on an active link. A move that changes only the
  query string, such as a range or a name of the cache, passes `resetScroll: false`, and so does a
  link of the sidebar to the page that shows.
- A page reads the query string with `useSearch({ from })` of its route, whose `validateSearch`
  gives only the keys that the address holds. The one exception is `useAddressTab` of
  `hooks/use-address-tab.ts`, which serves the tabs of several routes with
  `useSearch({ strict: false })`. A helper of `lib/` that makes a link, such as
  `logHref`, gives the target and leaves a default out of `search`.

## Types

- The response and request types come from `lib/api/gen/types.gen.ts`, which `pnpm api:types`
  generates from the OpenAPI document of the server. Only `lib/api/` imports `lib/api/gen/`, and
  `lib/api/<domain>.ts` gives each type the name of the console. Never write such a type by hand,
  and never edit the generated files.
- No `any`. Use `unknown`, and narrow it.
- Model a state as a union with a tag, not as several flags that can disagree:
  `{ kind: "loading" } | { kind: "error"; problem: Problem } | { kind: "ready"; data: T }`.
- A value with a unit carries the unit in its name: `ttlSeconds`, `latencyMicroseconds`. The API
  uses seconds in some routes and milliseconds in others, and the client converts once.

## The API client

- Only `lib/api/` calls `fetch`.
- One function per route, named after what it does: `readHealth`, `rollBack`, `flushCache`.
- Every read sends `Accept: application/json`.
- Every change with the cookie sends `x-csrf-token`. A configuration change sends `If-Match` with
  the revision it read.
- A failure becomes one `Problem` type. Branch on its `type`, never on its text.
- Every route function calls a function of the generated SDK (`lib/api/gen/sdk.gen.ts`) through
  `call` of `lib/api/client.ts`. A change sends `If-Match` and `Idempotency-Key` in the `headers`
  of that call. The answer is a `Result`: `{ ok: true, data, etag }` or `{ ok: false, problem }`.
  The function does not throw.
- `send` is the `fetch` to use, and it defaults to `globalThis.fetch`. A test gives its own `send`
  and never patches the global.
- A 202 with a problem body is a success for `call`. A route function that can get one gives
  its own union with a tag, such as `PassAnswer` (`done` or `running`) in `lib/api/blocklists.ts`.
  It tells the two shapes apart by the `type` and the `status` of the body, so the page never
  does.
- A change with an `Idempotency-Key` keeps its key until the outcome is known (ADR-023). The key
  belongs to the draft, not to one click. `keyFor` and `pendingAfter` in `lib/drafts/key.ts`
  hold the rule for the save of a form and for a rollback, whose body is its revision. `newKey`
  makes 16 random bytes in hexadecimal with `crypto.getRandomValues`. Never use
  `crypto.randomUUID`, because it needs a secure context.
- A problem that the console makes itself has a type that starts with `console/`, exported as a
  constant from `lib/api/problem.ts`: `NETWORK_PROBLEM_TYPE`, `BAD_BODY_PROBLEM_TYPE`,
  `UNKNOWN_ROLE_PROBLEM_TYPE`. `consoleProblem(type, detail)` makes it. Its status is 0, so no
  caller takes it for a success.
- `Problem` is written by hand in `lib/api/problem.ts`, as the exception to the rule of generated
  types. A body that is not a problem document becomes a problem of type `about:blank`. So the type
  cannot need the fields of the generated one.

## Errors

- Fail where the fault is, with a message that says what failed. Never swallow an error.
- Show the `title` and the `detail` of a problem document. Do not invent a message where the server
  gave one.
- `problemMessage(problem, t)` in `lib/feedback/problem-message.ts` turns a problem into
  `{ title, detail? }`. A problem of the console and a problem without words of the server get a
  message from `common.json`. `problemText(problem, t)` gives one line: the detail, or the title
  when there is no detail.
- A helper in a pure file (`lib/` or `features/<feature>/`) that needs i18next takes `t` as a parameter and does not import i18next. So a
  test gives a stub, and Node never loads i18next.

## Tests

- Tests live in `tests/`, in the shape of the source. The test of `features/zones/add.ts` is
  `tests/features/zones/add.test.ts`, and the test of `hooks/use-polling.ts` is
  `tests/hooks/use-polling.test.tsx`.
- Two runners share the tests (ADR-088). Each takes only its own ending.
  - A file that ends in `.test.ts` runs under `node:test`. It tests a pure file, a script, the
    words or a scan, and it follows "Code that Node runs".
  - A file that ends in `.test.tsx` runs under Vitest, in the DOM of happy-dom. It renders a
    component with `render`, or runs a hook with `renderHook`, of `@testing-library/react`. It
    takes `test` and `vi` from `vitest`, and it imports the code of the console with `@/`, as the
    code does. `vitest.config.ts` merges `vite.config.ts`, so the alias, JSX and JSON imports work
    as in the build.
- Both runners assert with `node:assert/strict`. A Vitest test uses no matcher of `expect`. It
  compares a text, a number or a boolean of an element, such as its `aria-checked`, and never the
  element itself. A failed assert prints its values, and an element of happy-dom is too large to
  print: the worker runs out of memory and gives no message.
- A rendered test acts as a user does, with `userEvent` of `@testing-library/user-event`. It finds
  an element by its role and its name, such as `getByRole("button", { name: String(english("a.b")) })`.
  The setup file `tests/dom-setup.ts` loads the English words of `i18n/`, and unmounts each render
  after its test.
- `waitFor` and the `find` queries of Testing Library wait up to 30 seconds, which
  `tests/dom-setup.ts` sets with `configure({ asyncUtilTimeout: 30_000 })`. The default of one
  second fails on a busy machine. A wait ends as soon as its check passes.
- Test behavior, not implementation. Mock the network at the API client. `stubFetch` and
  `heldFetch` of `tests/helpers.ts` take the one `Request` that the client sends, and keep its
  path, headers, body and signal. `followsSignal` says whether the call stops with an abort.
- A hook test or a component test that reads the server puts the stub in place of the global
  `fetch` with `vi.stubGlobal("fetch", send)`. Each call then goes through the generated client
  and `call` of `lib/api/client.ts`, as in the browser. The wrapper of `renderHook` gives a new
  client of `makeQueryClient` to `QueryClientProvider` in each test. Vitest removes the stub after
  each test.
- A test of a timer uses `vi.useFakeTimers()`, and moves the time with
  `await act(() => vi.advanceTimersByTimeAsync(ms))`. Vitest gives the real timers back after each
  test.
- A stub of `fetch` that waits for the abort of its call is `stalledFetch` of `tests/helpers.ts`.
  Do not write one by hand. A test can wait for a deadline. In that wait, a collection of garbage
  can drop a `Request` that only the stub holds. Its signal then never aborts, and the test never
  settles. The run stalls while anything keeps the event loop alive, then node:test cancels the
  test and the rest of its file. `stalledFetch` holds each `Request` until the abort. A test that
  waits for a timer while `stalledFetch` holds a call runs `collectGarbage` in that wait. Then a
  wrong stub fails the test each time.
- The rule does not cover a stub that answers and then breaks the body on an abort, such as
  `cutBody` of `tests/lib/api/client.test.ts`. Its test aborts in the same turn, with no wait for
  a timer, so no collection can fall between the call and the abort.
- `pnpm test:run` runs `node:test`, then Vitest, and fails where one of them fails. Both stop
  each test after 60 seconds. The limit is for each test, not for each file. A test that hangs
  fails with its name, and does not stop the whole run with no output.
- A test must be able to fail. Run it once against code that is wrong, and see it fail.
- Every behavior change comes with a test. A fixed bug comes with the test that found it.
- Put a rule in a pure file (`lib/` or `features/<feature>/`), as data or as a pure function. A
  `node:test` test holds the rule, and a rendered test holds what the component adds: the roles,
  the names, the focus, the keys and the calls. Example: the sidebar
  is the data `navigation` in `lib/navigation.ts`, and `visibleNavigation` and `canOpen` apply the
  roles.
- A context or a page keeps its rules in a pure file (`lib/` or `features/<feature>/`) too, and
  only wires them. Examples: `switchQuery`
  and `switchChange` in `lib/blocking/state.ts` for `BlockingProvider`, `lineProblems` in
  `features/overview/health.ts` for the status icon, and `afterPass` in `features/blocklists/view.ts` for
  the blocklists page.
- A sequence of requests takes the request function as a parameter, so a test gives a stub.
  Example: `refreshAll(page, { refresh, read, signal, ... })` in `features/blocklists/refresh-run.ts`.
  A sequence that waits or has a deadline takes those as options too, so a test runs with no
  timer. Example: `sendGuarded(change, etag, key, { signal, wait, deadline })` in
  `lib/drafts/save.ts`.
- A table of data that copies the server is held to the server by a test. `FIELDS` in
  `lib/drafts/fields.ts` copies each setting of `server.toml` and `node.toml` (ADR-022).
  `tests/lib/drafts/fields.test.ts` holds its names and kinds to the schemas of
  `tests/fixtures/openapi.json`. It also finds each default and limit as text in the description
  of its property. So a new setting or a changed description fails the test until the table follows.
- A test can read a file to hold two sources together. The navigation test reads the sidebar table
  of `05-page-map.md`, so a change to the page map fails the test until the code follows.
  `tests/app/tailwind-sources.test.ts` reads `app/globals.css` and `.dockerignore`, so each entry
  that the image copies is a source of Tailwind or has its reason not to be.
- `pnpm test:run` sets `TZ=UTC`. A test that reads a time of day still sets its zone itself with
  `withZone` of `tests/helpers.ts`. A person can then run the file alone, and the test still
  passes.
- A text with a count has a form for one in the key that ends in `_one`, and its form for more in
  the key with no ending, such as `settings.changes_one` and `settings.changes`. Do not use
  `_other`. `tests/lib/plurals.test.ts` checks each text with a count in `common.json`.
- Each feature file has a table of its words on the screen. The words tests of
  `tests/features/overview/`, `tests/features/query-log/`, `tests/features/cache/`, `tests/lib/blocking/`,
  `tests/features/blocklists/`, `tests/features/devices/`, `tests/features/settings/`, `tests/features/history/`,
  `tests/features/accounts/` and `tests/features/session/` hold `common.json` to those tables. i18next cannot give one key a
  text and keys below it. So in the query log and the cache, such a key fails the test.
- A test can scan the source for a hard rule. Eight tests do, and they stay:
  - `tests/lib/api/client.test.ts` finds `fetch(`, `XMLHttpRequest`, `sendBeacon`, `EventSource`
    and `WebSocket` outside `lib/api/`.
  - `tests/lib/api/gen.test.ts` finds an import of `lib/api/gen/` outside `lib/api/`.
  - `tests/components/session-calls.test.ts` finds an import of `logIn`, `setUp` or `logOut`
    outside `lib/api/`.
  - `tests/lib/session/store.test.ts` finds `localStorage`, `sessionStorage` and `indexedDB` in
    the code of the console.
  - `tests/components/inline-style.test.ts` finds `style=` and `<style` outside `components/ui/`.
  - `tests/components/pure-files.test.ts` finds each value import of a pure file that "Code that
    Node runs" refuses.
  - `tests/components/next-import.test.ts` finds an import of `next` or of a path under `next/`.
  - "the new token goes to no storage and no log" in `tests/features/accounts/words.test.ts` finds
    any storage or log call in the code of a new token.

  A test can also scan the source for one rule of the design system over every file (ADR-090).
  These scans stay. Eight tests in six files:
  - "no source file and no style sheet gives text the weight 500" and "the console sets no
    weight on a part of components/ui, except a title" in `tests/components/font-weight.test.ts`.
  - "no page or component draws a native select" in `tests/components/choice-box.test.ts`.
  - "every heading and every title of a dialog has the weight 600" in
    `tests/components/labels.test.ts`.
  - "each tint of a state color in the code has its row, and no state or gray text has an alpha"
    and "no opacity class fades text" in `tests/app/contrast.test.ts`.
  - "each virtual table holds its own scroll box" in `tests/components/virtual-scroll-box.test.ts`.
  - "each file that renders ColumnLayout has a container" in `tests/lib/columns.test.ts`.

  `tests/components/phone-label.test.ts` stays whole, and its tests of one table each stay with
  it: "each table that hides its header on a phone is in the table of labels", "each DataTable
  names its phone layout as a word", "no file keeps its own label of a phone cell", and one test
  for each table of its list, "`<file>` labels its cells with PhoneLabel and the keys of its
  headers". The tests that only run a scan on a sample, such as "the check finds each way to write
  the weight 500", read no file of the console.

  A scan finds a name, so it cannot find `fetch` that a variable holds under another name. A
  review checks that.

- A test that matches the text of a component, a page or a hook with a regular expression is no
  longer written. Such a test fails on a rename and passes on wrong behavior. The ones that are
  left go in tasks 3 to 5 of `07-parity/07-audit-fixes.md`. A test goes when a test that runs the
  code holds the same behavior, and the commit that removes it names that test.
- A function that reads the outside world takes it as a parameter with a default. Example:
  `apiBase(env)` in `scripts/serve-csp.ts`.

## Code that Node runs

`node --test` loads the pure files with the type stripping of Node, with no build step. A pure file
is one of these:

- A `.ts` file of `lib/` or `scripts/`.
- A `.ts` file of `features/` whose name does not start with `use-`.

A `.tsx` file and a hook (`use-*.ts`) are not pure files. Node never loads them, so no `.test.ts`
file imports them. A `.test.tsx` file runs under Vitest, and it can import them (ADR-088). Three
rules hold for each value import of a pure file. An `import type` is not a value import: type
stripping removes the whole line before Node runs, so an `import type` line passes the scan
whatever it names: `@/`, a `.tsx` file, a hook or a React package. An import with
`{ type X }` for each name is a value import, because type stripping keeps it as an import with no
names, and Node then loads its file.

- It imports other code with a relative path that ends in `.ts`, such as
  `../../lib/drafts/key.ts`. Node does not know the `@/` alias. Tests import the same way.
- It imports no `react`, `react-dom`, `react-i18next` or `@tanstack/react-*` package, no `.tsx`
  file and no hook. `@tanstack/query-core`, `date-fns`, `fuzzysort` and `sonner` are allowed. An `import type`
  of `@tanstack/react-query`, such as its `QueryKey`, is allowed.
- It uses no `enum` and no parameter property. Type stripping removes types only, and these two
  make code.

A source scan in `tests/components/pure-files.test.ts` finds each pure file and fails on each value
import that these rules refuse. It reads the code without its comments. A relative value import
must name another pure file or a `.json` file, so a `.ts` file of `components/` fails too. The
scan finds each `import()` in the code that `stripTypeScriptTypes` of `node:module` leaves, as
Node runs it. So an `import()` in a type is gone, and every other one counts. The scan also fails
on a pure file that does not parse, and on a folder that holds `x.ts` and `x.tsx` ("Names").

## Dependencies

Add a dependency only with a reason in the pull request. Prefer what the stack of ADR-001 already
has.
