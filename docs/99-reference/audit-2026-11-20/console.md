# Audit of the console (2026-11-20)

Scope: `tadoru/console/`, without `lib/api/gen/` and `components/ui/`. The audit read the code and ran no build, lint or test. The source in `app/`, `features/`, `components/`, `lib/`, `hooks/` and `contexts/` is about 55,000 lines. The tests are about 50,000 lines in 250 files.

## Grades

| Area             | Grade | Reason in one line                                                                                       |
| ---------------- | ----- | -------------------------------------------------------------------------------------------------------- |
| Opinionatedness  | A-    | Strict written rules, held by lint and by source scans. Few breaks, and most of them are stale docs.     |
| Organization     | B-    | The layers are clean. The ban on imports between features made copies in place of shared parts.         |
| React usage      | B-    | TanStack Query use is very good. Component state is manual: setState in render, ref mirrors, DOM focus.  |
| Tests            | C+    | Pure logic has many good tests. No test renders a component or runs a hook.                              |

## Method

1. Read `01-architecture.md` and `06-typescript-style.md`, and the parts of `02-decisions.md` that they cite.
2. Searched for each hard rule: imports between features, `fetch(`, `any`, `@ts-ignore`, `eslint-disable`, English text in JSX, edits of `components/ui/`, and TanStack Table use.
3. Read the router, the query client, the keys and `afterChange`, and the polling hook.
4. Read two large features: `devices` (the largest page, 734 lines) and `zones` (the largest feature, 78 files and 12,700 lines). Compared them with `rules` and `blocklists`, which use the same list draft.
5. Form-heavy code: `features/settings/` and `components/forms/`. Table-heavy code: `features/query-log/table.tsx` and the ten TanStack tables.
6. Sampled the tests and counted the tests that read source text.

## Checks of the stated rules

| Rule                                                    | Result                                                                                                                       |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| A feature never imports another feature (ADR-048)       | Holds. Each `@/features/x` import is inside `features/x/`. The core imports no feature.                                     |
| Only `lib/api/` calls `fetch`                           | Holds. No `fetch(` outside `lib/api/`.                                                                                       |
| No `any`                                                | Holds. No `: any`, `as any` or `<any>`. One `as unknown as`. About 50 narrow `as` casts, most of them on column ids.         |
| No `@ts-ignore`                                         | Holds. `@ts-expect-error` shows only in type-probe tests.                                                                    |
| Every user-visible string through i18next              | Holds. Every literal key of `t("...")` in the source exists in `common.json` (0 missing of all literal calls). No English JSX text found. |
| Never edit `components/ui/`                             | Holds in git history: each commit only adds or deletes a file there.                                                         |
| Every table uses TanStack Table (06, "Components")      | Breaks in 4 files. See UI-5.                                                                                                 |
| An effect sets no state in its own body                 | Holds, but the rule pushes state into render (UI-8) and into 0 ms timers.                                                    |
| `eslint-disable`                                        | 31 lines. 27 are `@tanstack/query/exhaustive-deps` for the test `send` parameter (UI-17).                                    |

## Findings

### UI-1 (Major): no test renders a component or runs a hook, so source regex stands in for behavior

- Where: the test setup (`package.json` `test:run`, plain `node --test`). Examples of source-text tests: `tests/features/blocklists/view.test.ts:757-760`, `:784-791`, `:809-811`, `tests/features/blocklists/upload.test.ts:524-529`, `tests/features/blocklists/parity-words.test.ts:56-67`.
- What: Node loads only pure files, so no `.tsx` file and no hook runs in a test. About 60 test files read component or hook source with `readFileSync` and match its text. Examples: `assert.match(page, /if \(after \|\| key === null\) return addButton\.current \?\? true/)` and `assert.match(hook, /const kept = deleteKept\(pending, read\)/)`.
- Why it matters: such a test fails on a rename and passes on wrong behavior. A line can exist and never run. The hooks with the most state, `hooks/use-lists-edit.ts` (206 lines, 8 refs) and `features/settings/use-settings-form.ts` (342 lines), have no test that runs them. The style guide says "Test behavior, not implementation". These tests do the reverse.
- Fix: add a DOM runner for components and hooks, for example `happy-dom` with `@testing-library/react`, under `node:test` or Vitest. Start with `use-lists-edit`, `use-settings-form`, `use-polling` and the focus return of the three list pages. Then delete the source tests that pin variable names. Keep the source scans that hold a hard rule, such as `fetch` and inline style.

### UI-2 (Major): the three list-editing pages are copies of one page

- Where: `features/devices/page.tsx`, `features/rules/page.tsx`, `features/blocklists/page.tsx`.
- What: each page writes the same machinery by hand:
  - `control` and `focusLater`: devices `:92-93`, `:200`, rules `:106-108`, blocklists `:113-115`.
  - The close of the dialog after its entry goes: devices `:214`, rules `:118`, blocklists `:166`.
  - The `nextShown` drawer state, the `asked` and `afterReview` refs, and the `asking` state (devices `:275`, rules `:201`).
  - The "Undo" button of a removed row, and the `Failure` or `Loading` body.
  - The conflict line "Keep your list / Take revision N": devices `:718-734`, rules about `:410-420`, blocklists about `:320-330`. Each has its own i18n keys (`devices.keepMine`, `rules.keepMine`, `blocklists.keepMine`).
- Why it matters: a fix of focus or of the conflict rule must land three times. The source tests of this repo show such fixes that landed one page at a time. ADR-048 says "a part that two features need moves to the core first". Here the parts stayed in each feature.
- Fix: move a `ConflictLine` into `components/forms/list-parts.tsx`, next to `ListsReview` and `RefusalLines`. Add a hook in `hooks/`, such as `useEntryDialog(state, list)`, that owns `dialog`, `editing`, `shown`, `asked` and the focus return. Use one set of i18n keys under `lists.*`.

### UI-3 (Minor): the pager logic and the pager component exist two or three times

- Where: `features/devices/search.ts:63-113` and `features/zones/record-pages.ts:17-50`. `pagePlace` and `pageMoves` are the same code, and `pageOfStart` is `pageOfRecord`. Pager components: `components/tables/pager.tsx`, `features/devices/parts.tsx:79`, and the pager of `features/zones/records-table.tsx`.
- Why it matters: this is the second sign of the pattern of UI-2. The rule against imports between features works, but copies are cheaper than a move to the core, so code gets copied.
- Fix: move `pagePlace`, `pageMoves` and `pageOfStart` to `lib/` (for example `lib/pages.ts`). Make the devices and zones pagers use `components/tables/pager.tsx`, or extend that one.

### UI-4 (Minor): the markup of a TanStack table is copied in ten files

- Where: each file with `table.getHeaderGroups().map(`: `accounts/history.tsx:63-94`, `accounts/tokens.tsx:122-152`, `accounts/table.tsx`, `overview/top-table.tsx`, `query-log/table.tsx`, `devices/tables.tsx` (two tables), `cache/entries.tsx`, `zones/table.tsx`, `blocklists/table.tsx`, `history/table.tsx`. The blocks in `history.tsx` and `tokens.tsx` differ only in two classes of the row.
- Fix: a `DataTable` in `components/tables/` that takes the table, the label, the phone layout and a class per column. Each feature keeps its columns.

### UI-5 (Minor): four tables break the TanStack Table rule

- Where: `features/server-log/table.tsx:40`, `features/zones/records-table.tsx:212`, `features/zones/aname-table.tsx`, `features/settings/review.tsx`. The rule is `06-typescript-style.md:62`: "Every table uses TanStack Table. A long table also uses TanStack Virtual."
- Why it matters: the server log comment gives a reason (rows wrap, 500 lines a page), but the style guide records no exception. A rule that the code breaks without a note teaches the next agent to ignore rules.
- Fix: write the exception into the style guide, for short tables and tables whose rows wrap. Or move the four tables to the shared table of UI-4.

### UI-6 (Minor): the name of the node refreshes through a window event, not through the keys of the cache

- Where: `hooks/use-node-name.ts:9-39`. `lib/api/keys.ts:129-137` (`afterChange`, case `settings`).
- What: a save of `node.toml` sends the window event `tadoru:node-saved`, and the hook counts it to invalidate `["info"]`. The hook also invalidates `["info"]` at each change of the path, so each move to another page sends `GET /api/info`. `afterChange` for `node` does not mark `keys.info`.
- Why it matters: the console has one table that says what each change marks (`afterChange`). This is a second, hidden channel beside it. The read at each move is extra traffic.
- Fix: in `afterChange`, add `if (change.file === "node") actions.push(invalidate(keys.info))`. Delete the event, the counter and the effect on `pathname`.

### UI-7 (Minor): a child pushes its query data up to its parent through effects

- Where: `features/zones/zone-page.tsx:492` (`useEffect(() => onTag(etag), ...)`) and `:494` (`onRead`), into the state `recordsTag` of `ZoneBody` (`:120`).
- Why it matters: each new page of records renders twice. For one render, the parent holds the old tag, so a save in that frame can send an old `If-Match`. The server refuses it with 412 or 409, so it fails safe, but it is a race that the code makes for itself.
- Fix: call `useInfiniteQuery(recordsQuery(id))` in `ZoneBody` (same key, same cache entry) and pass the data down to `Records`. Then the tag comes from render, with no effect.

### UI-8 (Minor): "keep the last value while the drawer closes" is written by hand about 15 times

- Where: 24 top-level `if (...) setX(...)` calls during render. Examples: `features/accounts/edit-form.tsx:35`, `features/accounts/password-form.tsx:39`, `features/settings/secret.tsx:199`, `features/query-log/path-panel.tsx:60`, `features/devices/in-use-dialog.tsx:29`, `features/devices/page.tsx:275` and `:421`, `features/rules/page.tsx:201`. `nextShown` of `lib/form-close.ts` exists, but only 5 files use it.
- Why it matters: React allows a state update during render, but each one renders the component again. Each copy also has its own compare, such as a join of arrays at `devices/page.tsx:287`. The lint rule "an effect sets no state" pushed the code into this form.
- Fix: one hook, `useKept<T>(value: T | null): T | null`, in `hooks/`. Use it in each place.

### UI-9 (Minor): focus moves by global `document.querySelector` and polls for up to 30 frames

- Where: `features/devices/page.tsx:92-104` and `:161-178`, `features/rules/rule-list.tsx:93-121`, `features/blocklists/page.tsx:113-115`, `features/rules/page.tsx:106-108`, `features/zones/use-thaw-focus.ts`.
- What: the pages find a row by `[data-row="${id}"]` in the whole document, then retry with `requestAnimationFrame` until the row draws. The ids go into the selector without `CSS.escape`. That is safe today only because the keys are counters (`lib/drafts/lists-draft.ts:145`). `zone-page.tsx:211` does use `CSS.escape`.
- Why it matters: a global query can match a row in another open tree, such as a drawer. A retry of 30 frames fails without a sign on a slow machine. The same loop is written two times.
- Fix: one `useFocusTarget` hook in `hooks/`. It keeps a map from row key to element through a ref callback. It moves the focus in a layout effect after the row mounts. Use `CSS.escape` where a selector stays.

### UI-10 (Minor): effects pass a value to each other through a ref

- Where: `features/settings/form.tsx:197-220`. Two effects write `target.current` (from `refusal`, and from `merged`), and a third effect reads it.
- Why it matters: the result depends on the order of the effects in the file. The first two effects only copy props into a ref, which render can do.
- Fix: compute the target in render (`refusal?.field ?? merged[0] ?? null`) and keep one effect that moves the tab and the focus.

### UI-11 (Suggestion): the draft state machines would fit `useReducer`

- Where: `features/settings/use-settings-form.ts:110-204` and `hooks/use-lists-edit.ts:95-136`. The tree has 310 `useState`, 133 `useRef`, about 137 `.current =` writes, and no `useReducer`.
- What: each hook keeps the draft in state and also in a ref (`latest.current`) that effects update, so that async saves read it. The step functions in `lib/drafts/` are already `(state) => state` reducers.
- Fix: `useReducer` over the existing step functions, with one ref for the async readers. This removes the effects that mirror `t` and `fields` into the ref.

### UI-12 (Minor): the lint does not fail on accessibility or dead code

- Where: `eslint.config.mjs:84-93`. `package.json` (`"lint": "eslint"`).
- What: `jsx-a11y` turns on 6 rules, all at `warn`. Rules such as `click-events-have-key-events`, `no-static-element-interactions`, `label-has-associated-control` and `interactive-supports-focus` are off. `no-unused-vars` is `warn`. `pnpm lint` has no `--max-warnings 0`.
- Why it matters: the five checks before a commit pass with warnings, so an accessibility fault or an unused name does not block a commit. The code today is careful (labels, `aria-describedby`, `sr-only` names on icon buttons), but no gate holds it.
- Fix: use `jsxA11y.flatConfigs.recommended` at `error`, and run `eslint --max-warnings 0`.

### UI-13 (Minor): comments and docs claim more than the code does

- `features/query-log/table.tsx:320` and `features/rules/rule-list.tsx:66` say "the React Compiler skips this component". `vite.config.ts` uses plain `react()` with no compiler plugin, so no compiler runs.
- `docs/00-project/01-architecture.md:108-109` lists the features without `dns-client` and `server-log`. `eslint.config.mjs:18-33` has all 14.
- `docs/00-project/06-typescript-style.md:225` says "Six tests do now" (scan the source). About 60 test files read source.
- Fix: correct the comments (or turn on the compiler on purpose), and update the two docs.

### UI-14 (Suggestion): the capability probes are dead since the console ships with its server

- Where: `features/overview/waiting.ts:12-26`, `offers*` in `features/blocklists/catalog.ts`, `upload.ts`, `sources.ts`, `features/rules/import.ts`, `features/settings/catalog.ts`. `contexts/api.tsx`.
- What: every probe of `PANEL_PROBES` is present in `tests/fixtures/openapi.json`. Since ADR-071 one commit builds the server and the console, so a "later server" cannot be absent. The console still keeps "waiting" branches, and gates each read on a parse of the OpenAPI document. That document is about 900 KB, and the console reads it at start and after each login and logout.
- Fix: delete the waiting lines and the `offers*` gates, or keep them only for routes that a build feature can turn off. Keep the document read only where `rulesOf` needs it, or serve the rules in a smaller route.

### UI-15 (Suggestion): `gcTime: 0` gives up most of the cache

- Where: `lib/api/query-client.ts:29-37` (ADR-046).
- What: after the last watcher of a query unmounts, the query goes. Each return to a page and each new open of a dialog shows skeletons and reads again.
- Fix: if the loading state on return is not a product rule, set `gcTime` to about 30 seconds and keep `staleTime: 0`. The page then shows the last data at once and reads again behind it.

### UI-16 (Suggestion): the query keys do not name the node

- Where: `lib/api/keys.ts:16-21` (`hourly`, `latency`, `top`, `cache`, `queries`).
- What: `01-architecture.md`, "Clusters", says a per-node page names the node in its request. No key holds a node. When the node selector of phase 05 lands, the data of node A can show under node B for one render.
- Fix: write a task into the phase file now. With the selector, add the node to each per-node key.

### UI-17 (Suggestion): 27 lint suppressions exist only for the test parameter `send`

- Where: for example `features/overview/reads.ts:41`, `:56`, `:68`, `:82`, and the same in 14 other `reads.ts` files.
- Fix: one helper, such as `queryOf(key, run)` in `lib/api/`, that holds the one suppression. Or give the stub `fetch` to the tests through the `QueryClient` (`defaultOptions.queries.meta`), so the query functions do not take it.

### UI-18 (Minor): the zones feature is one flat folder of 78 files

- Where: `features/zones/` (12,700 lines). `records-draft.ts` has 941 lines and `record-forms.ts` has 864.
- Why it matters: records, stubs, transfers, import and notes sit side by side, with only `fields/` grouped. A reader cannot see the parts of the feature from the file list.
- Fix: group into `records/`, `stub/`, `transfers/` and `import/`. The style guide allows a subfolder "only for a group of parts of one kind", so widen that rule first.

### UI-19 (Minor): a row of the query log is a focus stop that does not say it acts

- Where: `features/query-log/table.tsx:338-347`.
- What: the `<tr>` has `tabIndex={0}`, `onClick` and Enter, but no role, no name and no Space key. A screen reader reads it as a plain row.
- Fix: put a button in the first cell that opens the path panel, or give the row `role="button"`, an `aria-label` and Space.

## Organization in short

The split works as the docs say. `app/` is three files and holds only the route table. `features/` holds pages and their pure rules. `components/`, `hooks/`, `contexts/` and `lib/` hold shared code, and `lib/` stays free of React (a test holds it). The contexts are small (365 lines in all) and each has one job.

The weak points are inside the features. The page components carry the whole page in one function: `Devices` runs from line 130 to 700, with 11 `useState` and 5 refs. Shared parts stay in features as copies (UI-2, UI-3, UI-4). Dead code is close to none: every exported value is used, and the exports that only their own file uses are constants and types.

## React in short

Server state is the strong part. Every read is a query with a key from one table (`lib/api/keys.ts`). Every change goes through `startChange` and `afterChange`, so the invalidation of each change is one place that a test can read. The route functions give a `Result` and never throw, and every mutation site checks `answer.ok` and shows `failed(...)` or `saved(...)`. A change from an old session cannot land in a new one (`applyActions`, the session generation). Loading, empty and error states use the shared `Loading`, `Empty`, `Failure` and `ProblemLines` almost everywhere.

Component state is the weak part. It uses setState in render to hold a value through an animation (UI-8). Effects copy data into parents or refs (UI-7, UI-10). Focus moves through DOM queries (UI-9). No reducer holds the state machines (UI-11). Memo use is light and fine: no `React.memo`, 134 `useMemo` and `useCallback`, and the two long tables are virtual. Forms have no form library. Each form keeps its inputs in `useState` and checks them with pure functions in `features/*/`. That is one consistent approach. But about 24 files wire the label, the help, the error and `aria-describedby` of a field by hand. Only 7 files use the shared `TextField`.

## Tests in short

There are about 3,500 tests in 250 files. The pure-logic tests are good. They test behavior through the API client with `stubFetch`. They cover the save sequence, the conflict merge and the keys of each change. Many regressions of reviews have a test with their review ID. Some tests hold the code to the docs, such as the settings table to the OpenAPI schema and the sidebar to the page map. That is useful and rare.

The gap is UI-1. Nothing that React runs is tested by running it.

## Strengths

- The rules are written, specific, and enforced. ESLint zones hold the layers, and source scans hold `fetch`, web storage, inline style and pure-file imports.
- The type discipline is high: no `any`, a hand-written `Problem` as the one exception, generated API types, typed router search.
- One table for cache invalidation (`afterChange`), with session-safe apply.
- The save sequence (`sendGuarded`, idempotency keys, `If-Match`) is pure, tested, and shared by settings, lists and rollback.
- i18n is complete: no missing literal key, and plural forms are checked.
- Accessibility work is careful: focus returns after each dialog, labeled icon buttons, `aria-describedby` on fields, phone labels held by a test.
- `components/ui/` is untouched in history.
