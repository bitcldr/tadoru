# Feature Folders

## What

The code of the console moves into a folder per feature, `features/<feature>/`. Each folder holds
the page of one feature, its parts, its hooks and its pure rules. A small shared core stays where
it is. Tests stay in `tests/`, in the new shape. ESLint refuses an import from one feature into
another, and from the core into a feature. Nothing that a user sees changes.

The maintainer decided this on 2026-10-30 (ADR-048). The move runs after PRs #82 to #89 and task 4
of `07-server-state.md` merge, and before task 5 of that file.

## Why

Today the code of one page sits in four or five folders: `components/<feature>/`,
`lib/<feature>/`, `hooks/`, `tests/lib/<feature>/` and the route table. Of the 117 components
outside `components/ui/`, 16 are the top component of a page, and about 75 are parts that one page
uses. Of the 103 files of `lib/` outside `lib/api/`, 74 sit in a folder of one feature. A reader
who changes one page opens all of those folders. Nothing stops one feature from reaching into
another, and 37 files of other features import the code of the settings forms.

## Routes

The move calls no route.

## Design

### The layout

```text
app/          main.tsx  root.tsx  router.tsx        the route table stays one file
features/
  accounts/   blocklists/  cache/   devices/  history/  overview/
  query-log/  rules/       session/ settings/ zones/
components/   ui/  shell/  feedback/  nav/  polling/  forms/  providers.tsx
hooks/        the shared hooks
contexts/     unchanged
i18n/         unchanged
lib/          api/  drafts/  feedback/  polling/  blocking/  session/  and the shared loose files
tests/        features/<feature>/   lib/   components/   scripts/
```

`01-architecture.md` ("Layers of the code") gives the rule of each layer, and
`06-typescript-style.md` ("Names", "Code that Node runs") gives the names and the rule of the pure
files. The tree above uses the map of the newest code: `main` with PRs #82 to #89 and task 4 of
`07-server-state.md`. A file that lands after that tree takes its place by the same rules.

### The features

| Feature      | Pages                    | Source files | Test files |
| ------------ | ------------------------ | ------------ | ---------- |
| `accounts`   | Accounts, Your account   | 18           | 6          |
| `blocklists` | Blocklists               | 9            | 5          |
| `cache`      | Cache                    | 5            | 2          |
| `devices`    | Devices                  | 3            | 2          |
| `history`    | History                  | 8            | 5          |
| `overview`   | Overview                 | 13           | 7          |
| `query-log`  | Query log                | 10           | 6          |
| `rules`      | Rules                    | 9            | 5          |
| `session`    | Login, Setup             | 6            | 2          |
| `settings`   | DNS, This node, Blocking | 9            | 3          |
| `zones`      | Zones, a zone            | 58           | 16         |

Two folders take new names: `revisions` becomes `history`, and `queries` becomes `query-log`. They
are the words of the screen, and `query-log` does not clash with the queries of TanStack Query.

### The shared core

These stay where they are:

- `app/`: `main.tsx`, `root.tsx`, `router.tsx`, `globals.css`, `fonts.css`.
- `components/ui/` (the shadcn CLI), `lib/utils.ts` and `hooks/use-mobile.ts` (the aliases of
  `components.json`).
- `components/shell/` (13 files), `components/feedback/` (5), `components/nav/link.tsx`,
  `components/polling/` (2) and `components/providers.tsx`.
- `contexts/`: `api.tsx`, `blocking.tsx`, `session.tsx`, `theme.tsx`, `unsaved.tsx`.
- `i18n/`: `index.ts` and `locales/en/common.json`.
- The shared hooks: `use-address-tab`, `use-dom-height`, `use-lists-edit`, `use-mobile`,
  `use-node-name`, `use-now`, `use-polling`, `use-unmount-signal`. `use-read` went once no page
  used it (`07-server-state.md`).
- `lib/api/` with `gen/`, as one folder, because only `lib/api/` calls `fetch` and imports
  `lib/api/gen/`.
- `lib/blocking/`, `lib/feedback/`, `lib/polling/`, and `store.ts`, `end.ts` and
  `login-address.ts` of `lib/session/`. The shell and the API client use them.
- The loose files of `lib/`: `format`, `help`, `hours`, `latest`, `leave-guard`, `nav-target`,
  `navigation`, `older-pages`, `phrase`, `sidebar-state`, `theme`, `utils`, `virtual`.

These join the core, because two features or a file of the core use them:

- `lib/drafts/`: 16 of the 17 files of `lib/settings/`, the draft and the save of a configuration
  file. The settings forms, blocklists, rules, History and zones use them.
- `components/forms/`: `save-bar.tsx`, `list-parts.tsx` and `tab-mark.tsx` of
  `components/settings/`, and `text-field.tsx`, which is `TextField` of
  `components/accounts/form.tsx`. Zones uses `TextField` too.
- `lib/polling/overview-range.ts` and `lib/polling/log-filters.ts`, the ranges and filters of the
  overview and the query log. The range control of the poll bar and the route table use them.
- `lib/top-rows.ts`, the top rows of the statistics, which the overview and the filters of the
  query log use.
- `lib/query-rows.ts`, the rows of the query log, which the devices page uses too.

### Why the draft engine takes 16 files

`lib/settings/` holds 17 files. Eleven of them serve other features. But they import six more:
`draft.ts` reads the table of the fields (`fields.ts`) and its limits (`rules.ts`), `values.ts`
reads `tables.ts`, the dry run reads `conflicts.ts`, and the draft of a list reads `merge.ts` and
`problems.ts`. A rename cannot cut those imports. So all 16 move together, and only `blocking.ts`
goes to `features/settings/`. To keep the six files in the feature, the engine must take the table
of the fields as a parameter. That is a change of code, not a move, and it is not part of this
feature.

### Two splits

A move cannot break two imports, so commit 2 splits two files:

- `TextField` leaves `components/accounts/form.tsx` for `components/forms/text-field.tsx`. It
  imports only `components/ui/` and `lib/phrase.ts`. `NewPasswordFields`, `RoleField` and `Busy`
  stay in the form of the accounts.
- `headerPhrase` leaves `lib/revisions/view.ts` for `lib/settings/header.ts`. Its keys are
  `settings.header.*`, and only `hooks/use-settings-form.ts` uses it. Its two tests leave
  `tests/lib/revisions/view.test.ts` for `tests/lib/settings/header.test.ts`.
  `tests/lib/revisions/words.test.ts` imports `headerPhrase` too (lines 13 to 20, and line 133), so
  that import moves to `lib/settings/header.ts`.

### Names that change

Three pure files take a new name, because a component of their feature has the same name
(`06-typescript-style.md`, "Names"):

- `lib/accounts/own-password.ts` becomes `features/accounts/password-change.ts`.
- `lib/overview/cards.ts` becomes `features/overview/card-data.ts`.
- `lib/zones/records-review.ts` becomes `features/zones/review-rows.ts`.

The other two pairs that clash today split by themselves, because the pure file goes to the core.
`lib/settings/form.ts` becomes `lib/drafts/form.ts` and keeps its name. `lib/queries/filters.ts`
becomes `lib/polling/log-filters.ts`.

Commit 2 renames four files in all, because they join a folder of the core: `log-filters.ts`
above, `lib/overview/range.ts` as `lib/polling/overview-range.ts`, `lib/overview/top.ts` as
`lib/top-rows.ts`, and `lib/queries/rows.ts` as `lib/query-rows.ts`. The map gives every name.

`components/zones/state-class.ts` is a `.ts` file, so it becomes a pure file in
`features/zones/`. Its import of `@/lib/zones/view` becomes `./view.ts`.

### The lint rule

`eslint-plugin-import` 2.32.0 is a development dependency already, and `eslint.config.mjs`
registers it as `import: importPlugin`. Commit 1 adds the rule, the resolver of TypeScript, and a
function that builds the zones, so that the test can build them for its own tree:

```js
import { join } from "node:path"

// The features of ADR-048. A test makes sure that the folders of features/ are this list.
export const FEATURES = [
  "accounts",
  "blocklists",
  "cache",
  "devices",
  "history",
  "overview",
  "query-log",
  "rules",
  "session",
  "settings",
  "zones",
]

// The folders of the core. app/ is not one of them: it may import every layer.
const CORE = ["./components", "./contexts", "./hooks", "./i18n", "./lib", "./scripts"]

// The zones of import/no-restricted-paths for a tree with these features.
export function layerZones(features) {
  return [
    ...features.map((feature) => ({
      target: `./features/${feature}`,
      from: "./features",
      except: [`./${feature}`],
      message: "A feature never imports another feature. Move the shared part to the core first.",
    })),
    { target: CORE, from: "./features", message: "The core never imports a feature (ADR-048)." },
    { target: ["./features", ...CORE], from: "./app", message: "Only app/ imports app/ (ADR-048)." },
  ]
}

// The entry of the layers for a tree at root with these features. It names the plugin that the
// entry below registers, with the same object, so it holds alone. The app and the test of the
// rule both build their entry here, so the test checks the entry that the app runs. The rule
// skips an import that it cannot resolve, so the resolver of TypeScript reads the alias @/ of
// tsconfig.json.
export function layersBlock({ root, features }) {
  return {
    files: ["**/*.{ts,tsx}"],
    plugins: { import: importPlugin },
    settings: { "import/resolver": { typescript: { project: join(root, "tsconfig.json") } } },
    rules: { "import/no-restricted-paths": ["error", { basePath: root, zones: layerZones(features) }] },
  }
}

export default defineConfig([
  // The entries of the other rules come first.
  layersBlock({ root: import.meta.dirname, features: FEATURES }),
])
```

- `except` is relative to `from`, so `./zones` lets `features/zones/` import its own folder.
- `app/` can import every layer, and only `app/` imports `app/`. `tests/` has no zone.
- `typescript-eslint` 8.72.1 runs with no `projectService`, so the resolver reads `tsconfig.json`
  for the `@/` alias itself.
- The rule skips an import that it cannot resolve. The node resolver of the plugin does not know
  `@/`, so `eslint-import-resolver-typescript` 4.4.5 joins the development dependencies, at an
  exact version, as the other plugins of the lint. Its lock entries are about 340 lines, so it
  landed in a commit of its own, before the rule.
- The resolver needs `unrs-resolver`, whose install script only checks its native binding. pnpm
  stops `pnpm install --frozen-lockfile` when a script is neither allowed nor refused. So
  `pnpm-workspace.yaml` came back with `allowBuilds: unrs-resolver: false`, the setting that the
  lint had before the move from Next.js.
- The rule also reads `import type`, so a type of another feature moves to the core too. This is
  stricter than the scan of the pure files, which allows an `import type`.

The test of the rule cannot lint the real tree in commit 1, because `features/` does not exist
yet, and the rule skips an import that it cannot resolve. So `tests/eslint-layout.test.ts` lints
a tree of its own, `tests/fixtures/layout/`:

```text
tests/fixtures/layout/
  tsconfig.json          the alias @/* for this folder
  features/a/page.tsx    the targets of the imports
  features/b/rules.ts
  components/x/part.tsx
  lib/helper.ts
  app/router.tsx
```

The test runs `ESLint` with `cwd` at the fixture and no config file of the repository. It has
three entries: the parser of `typescript-eslint`, `layersBlock({ root: FIXTURE, features: ["a",
"b"] })`, which is the same function that builds the entry of the app, and
`import/no-unresolved`. Only the root and the list of the features change. The files of the
fixture are only the targets of the imports. Each case is one import line, which the test lints
with `lintText` at a path of the fixture, such as `features/a/page.tsx`. The case first makes sure
that `import/no-unresolved` gives nothing, so the import resolves. The rule puts
`Unexpected path "..." imported in restricted zone.` before the message of the zone, and the test
compares the message of the zone alone. The `paths` of the
`tsconfig.json` of the fixture must be the `paths` of the `tsconfig.json` of the repository, and
the test makes sure of it. So an aliased `@/` import resolves in the fixture as it does in the app.

The test also checks the real config of the repository:

- `calculateConfigForFile` of the repository, for a stand-in file in each folder of the core and
  for `features/x/page.tsx`, holds the rule with `layerZones(FEATURES)`, `basePath` at the root
  and the resolver on the root `tsconfig.json`.
- `lintText` with the config of the repository, on a stand-in file at `lib/probe.ts`, gives the
  error of `app/` for `import { router } from "@/app/router"`. `app/router.tsx` exists in commit 1,
  so this proves that the resolver of the app resolves `@/` and that the rule fires.
- The folders of `features/` in the repository and `FEATURES` are the same. Until the last
  commit of the zones, the check was that each folder is in `FEATURES`.

### Scans and configuration

| File                                          | Change                                                                                                                                                                                                                                                                       | Commit                            |
| --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- |
| `eslint.config.mjs`                           | The rule, `layerZones`, `layersBlock`, `FEATURES` and the resolver, on the `eslint-plugin-import` that it registers                                                                                                                                                          | 1                                 |
| `package.json`, `pnpm-lock.yaml`              | `eslint-import-resolver-typescript`, exact. `eslint-plugin-import` 2.32.0 stays                                                                                                                                                                                              | 1                                 |
| `pnpm-workspace.yaml`                         | New. `allowBuilds: unrs-resolver: false`, so `pnpm install --frozen-lockfile` passes with the resolver                                                                                                                                                                       | 1                                 |
| `tests/fixtures/layout/`                      | New. The tree that the test of the rule lints                                                                                                                                                                                                                                | 1                                 |
| `tsconfig.json`, `eslint.config.mjs`          | `tests/fixtures/layout/` joins `exclude` and the ignores, because its imports resolve only in its own tree                                                                                                                                                                   | 1                                 |
| `tests/eslint-layout.test.ts`                 | New. Lints the fixture with `layersBlock`, the builder of the app's entry. Asks the config of the repository for the rule in each folder of the core and in a feature, and lints a probe of `@/app/`. Makes sure that the folders of `features/` and `FEATURES` are the same | 1, 14 and the commit of the scans |
| `docs/00-project/04-doc-style.md`             | The scopes `history` and `query-log` in place of `revisions` and `queries`                                                                                                                                                                                                   | 1                                 |
| `tests/components/pure-files.test.ts`         | New. The scan of "Code that Node runs". It reads the code without comments, resolves each relative value import to a pure file or a `.json` file, and skips an `import()` that names a type                                                                                  | 2, and the commit of the scans    |
| `tests/components/inline-style.test.ts`       | `features` joins `FOLDERS`, or the scan misses it with no error. Until the last commit of the zones, a missing `features/` is left out, and each other folder must be there                                                                                                  | 2, 5 and 14                       |
| `tests/components/virtual-scroll-box.test.ts` | `features` joins `FOLDERS`, with the same filter. The asserted path becomes `features/zones/records-table.tsx`                                                                                                                                                               | 2, 5, 12 and 14                   |
| `tests/lib/revisions/words.test.ts`           | The import of `headerPhrase` from `lib/settings/header.ts`                                                                                                                                                                                                                   | 2                                 |
| `tests/components/record-fields.test.ts`      | The folder becomes `features/zones/fields`                                                                                                                                                                                                                                   | 12                                |
| `tests/lib/api/gen.test.ts`                   | The two asserted paths become `features/zones/stub.ts` and `tests/features/zones/stub.test.ts`                                                                                                                                                                               | 14                                |
| `tests/lib/session/login-address.test.ts`     | It stays, and its import of `next-path.ts` becomes `features/session/next-path.ts`                                                                                                                                                                                           | 11                                |
| The words tests                               | The paths of the files that they read: accounts 13, history 4, zones 28, blocklists 1, devices 2                                                                                                                                                                             | 5 to 14                           |
| `app/router.tsx`                              | The import of each page and of `BLOCKING_SCOPE`, `logSearch` and `overviewSearch`                                                                                                                                                                                            | 2 to 14                           |

Each commit also rewrites the imports of the tests that stay, where they import a file that moves.
Each commit changes a path in a comment of each file that it moves or edits, where the comment
names a moved file.

These need no change, and each commit still runs them:

- `tests/helpers.ts`: `sourceFiles()` walks the whole repository, so the scans of `fetch`, of
  storage, of `lib/api/gen/` and of `next` find `features/`. `THEME_FILE` stays `lib/theme.ts`.
- `tests/lib/navigation.test.ts` reads `app/router.tsx` for the paths of the pages, and the route
  table stays in that file.
- `tests/lib/help.test.ts` reads `components/shell/help-link.tsx`, which stays.
- `tests/components/next-import.test.ts` asserts that `app/router.tsx` exists.
- `lib/leave-guard.ts` and `components/nav/link.tsx` stay in the core.
- `tsconfig.json` and `vite.config.ts`: one alias `@/*` for the root, and `include` takes every
  `.ts` and `.tsx` file. The one change is the `exclude` of the fixture tree.
- `components.json`: its aliases name `components/`, `components/ui/`, `lib/`, `lib/utils.ts` and
  `hooks/`, which stay.
- `package.json` `test:run`: the glob `tests/**/*.test.ts` finds `tests/features/`.

### Docs

Each commit changes the paths of the files that it moves in every file of `docs/`, except
`02-decisions.md` and `docs/plans/completed/`. An ADR and a finished plan keep the paths of their
time, and the map below gives the new path. A line that gives the new path for the old one, and
the column of the old names in `06-typescript-style.md`, keep the old path. `AGENTS.md` names the
pure files in its hard rule on the code that a test loads.

### The commits

Each commit is one task and passes the five checks. A commit renames files and rewrites their
imports, with no other change of code, except where the table says. So git shows each file as a
rename. A commit that moves part of a feature moves the files that import first. For example,
commit 12 moves the parts of the zones, which import `lib/zones/` and the hooks. Those stay in the
core until commits 13 and 14, so the lint passes in between. Commit 13 moves the rules of the
records and `use-records-save`. No file that stays in `lib/zones/` imports them. Commit 14 moves
the rest, with `view.ts`, which the files of commit 13 import.

"Import lines" counts the import lines that change. Git counts each one twice, as one line out and
one line in.

| #   | Commit                                                              | Files | Import lines | Other changes                                                                     | Lines |
| --- | ------------------------------------------------------------------- | ----- | ------------ | --------------------------------------------------------------------------------- | ----- |
| 1   | `chore(lint): refuse imports across the layers of ADR-048`          | 0     | 0            | The rule, the resolver and its lock entries (about 200), the fixture and its test | 380   |
| 2   | `refactor: move the shared parts of the features to the core`       | 11    | 55           | The two splits, the pure-file scan and its tests, `FOLDERS`, the words test       | 380   |
| 3   | `refactor(settings): move the drafts to lib/drafts, first half`     | 16    | 155          | None                                                                              | 400   |
| 4   | `refactor(settings): move the drafts to lib/drafts, second half`    | 16    | 130          | None                                                                              | 310   |
| 5   | `refactor(cache): move the cache and the devices into features`     | 12    | 30           | The paths of the words test of devices                                            | 90    |
| 6   | `refactor(overview): move the overview into features`               | 20    | 70           | The rename of `cards.ts`                                                          | 180   |
| 7   | `refactor(query-log): move the query log into features`             | 16    | 40           | None                                                                              | 110   |
| 8   | `refactor(blocklists): move the blocklists and rules into features` | 28    | 90           | The path of the words test of blocklists                                          | 220   |
| 9   | `refactor(settings): move the settings forms into features`         | 12    | 30           | None                                                                              | 90    |
| 10  | `refactor(history): move the history and accounts into features`    | 37    | 130          | The rename of `own-password.ts`, the paths of two words tests                     | 350   |
| 11  | `refactor(session): move the login and setup pages into features`   | 8     | 15           | The import of `login-address.test.ts`                                             | 45    |
| 12  | `refactor(zones): move the parts of the zones into features`        | 37    | 55           | The paths of `record-fields.test.ts`, `virtual-scroll-box.test.ts`, words         | 180   |
| 13  | `refactor(zones): move the rules of the records into features`      | 13    | 70           | The rename of `records-review.ts`                                                 | 190   |
| 14  | `refactor(zones): move the rest of the zones into features`         | 24    | 125          | The import of `state-class.ts`, `gen.test.ts`, the equality of `FEATURES`         | 330   |
| 15  | `docs: finish the layout of the feature folders`                    | 0     | 0            | The note of the old paths, and a search for old paths that are left               | 20    |

"Lines" is the estimate of the changed lines as git counts them, with the docs and the lock file.

The move landed as 19 commits, not 15. Commit 1 split in two, because the lock entries of the
resolver are about 340 lines. Commit 2 split in two too: the two splits came first, and the moves
and the scan of the pure files came second. Two more commits came from the review of the first
ones: the scope `lint` in `04-doc-style.md`, and a commit that tightens the scans. The changed lines,
as git counts them:

| Commit                                                                | Lines |
| --------------------------------------------------------------------- | ----- |
| `build(lint): add the resolver of TypeScript for the lint`            | 346   |
| `chore(lint): refuse imports across the layers of ADR-048`            | 230   |
| `refactor: split the text field and the header line from their pages` | 272   |
| `refactor: move the shared parts of the features to the core`         | 303   |
| `refactor(settings): move the drafts to lib/drafts, first half`       | 333   |
| `refactor(settings): move the drafts to lib/drafts, second half`      | 243   |
| `docs: add the scope lint`                                            | 2     |
| `refactor(cache): move the cache and the devices into features`       | 104   |
| `refactor(overview): move the overview into features`                 | 154   |
| `refactor(query-log): move the query log into features`               | 102   |
| `refactor(blocklists): move the blocklists and rules into features`   | 184   |
| `refactor(settings): move the settings forms into features`           | 86    |
| `refactor(history): move the history and accounts into features`      | 298   |
| `refactor(session): move the login and setup pages into features`     | 42    |
| `refactor(zones): move the parts of the zones into features`          | 208   |
| `refactor(zones): move the rules of the records into features`        | 146   |
| `refactor(zones): move the rest of the zones into features`           | 368   |
| `test: tighten the scans of the layout`                               | 140   |
| `docs: finish the layout of the feature folders`                      | this  |

Commits 3 and 4 split the drafts in two, so that no commit goes far over 400 lines. The first half
is `conflicts`, `draft`, `fields`, `key`, `rules`, `save`, `tables` and `values`. The second half is
`check`, `form`, `list-changes`, `lists-draft`, `merge`, `outcome`, `problems` and `tabs`. A move between two
folders of the core can split anywhere, because the lint sees both folders as the core. A move
into `features/` that goes over 400 lines splits as the zones do: the files that import move first,
so that no file left in the core imports a file that moved.

### The map

Every file that moves, from the newest tree, by commit. A test moves with its source file. A file
that is not in the map stays where it is.

#### Commit 2: the core of the setup (11 files)

| From                                 | To                                         |
| ------------------------------------ | ------------------------------------------ |
| `components/settings/list-parts.tsx` | `components/forms/list-parts.tsx`          |
| `components/settings/save-bar.tsx`   | `components/forms/save-bar.tsx`            |
| `components/settings/tab-mark.tsx`   | `components/forms/tab-mark.tsx`            |
| `lib/overview/range.ts`              | `lib/polling/overview-range.ts`            |
| `lib/overview/top.ts`                | `lib/top-rows.ts`                          |
| `lib/queries/filters.ts`             | `lib/polling/log-filters.ts`               |
| `lib/queries/rows.ts`                | `lib/query-rows.ts`                        |
| `tests/lib/overview/range.test.ts`   | `tests/lib/polling/overview-range.test.ts` |
| `tests/lib/overview/top.test.ts`     | `tests/lib/top-rows.test.ts`               |
| `tests/lib/queries/filters.test.ts`  | `tests/lib/polling/log-filters.test.ts`    |
| `tests/lib/queries/rows.test.ts`     | `tests/lib/query-rows.test.ts`             |

#### Commit 3: the drafts, first half (16 files)

| From                                   | To                                   |
| -------------------------------------- | ------------------------------------ |
| `lib/settings/conflicts.ts`            | `lib/drafts/conflicts.ts`            |
| `lib/settings/draft.ts`                | `lib/drafts/draft.ts`                |
| `lib/settings/fields.ts`               | `lib/drafts/fields.ts`               |
| `lib/settings/key.ts`                  | `lib/drafts/key.ts`                  |
| `lib/settings/rules.ts`                | `lib/drafts/rules.ts`                |
| `lib/settings/save.ts`                 | `lib/drafts/save.ts`                 |
| `lib/settings/tables.ts`               | `lib/drafts/tables.ts`               |
| `lib/settings/values.ts`               | `lib/drafts/values.ts`               |
| `tests/lib/settings/conflicts.test.ts` | `tests/lib/drafts/conflicts.test.ts` |
| `tests/lib/settings/draft.test.ts`     | `tests/lib/drafts/draft.test.ts`     |
| `tests/lib/settings/fields.test.ts`    | `tests/lib/drafts/fields.test.ts`    |
| `tests/lib/settings/key.test.ts`       | `tests/lib/drafts/key.test.ts`       |
| `tests/lib/settings/rules.test.ts`     | `tests/lib/drafts/rules.test.ts`     |
| `tests/lib/settings/save.test.ts`      | `tests/lib/drafts/save.test.ts`      |
| `tests/lib/settings/tables.test.ts`    | `tests/lib/drafts/tables.test.ts`    |
| `tests/lib/settings/values.test.ts`    | `tests/lib/drafts/values.test.ts`    |

#### Commit 4: the drafts, second half (16 files)

| From                                      | To                                      |
| ----------------------------------------- | --------------------------------------- |
| `lib/settings/check.ts`                   | `lib/drafts/check.ts`                   |
| `lib/settings/form.ts`                    | `lib/drafts/form.ts`                    |
| `lib/settings/list-changes.ts`            | `lib/drafts/list-changes.ts`            |
| `lib/settings/lists-draft.ts`             | `lib/drafts/lists-draft.ts`             |
| `lib/settings/merge.ts`                   | `lib/drafts/merge.ts`                   |
| `lib/settings/outcome.ts`                 | `lib/drafts/outcome.ts`                 |
| `lib/settings/problems.ts`                | `lib/drafts/problems.ts`                |
| `lib/settings/tabs.ts`                    | `lib/drafts/tabs.ts`                    |
| `tests/lib/settings/check.test.ts`        | `tests/lib/drafts/check.test.ts`        |
| `tests/lib/settings/form.test.ts`         | `tests/lib/drafts/form.test.ts`         |
| `tests/lib/settings/list-changes.test.ts` | `tests/lib/drafts/list-changes.test.ts` |
| `tests/lib/settings/lists-draft.test.ts`  | `tests/lib/drafts/lists-draft.test.ts`  |
| `tests/lib/settings/merge.test.ts`        | `tests/lib/drafts/merge.test.ts`        |
| `tests/lib/settings/outcome.test.ts`      | `tests/lib/drafts/outcome.test.ts`      |
| `tests/lib/settings/problems.test.ts`     | `tests/lib/drafts/problems.test.ts`     |
| `tests/lib/settings/tabs.test.ts`         | `tests/lib/drafts/tabs.test.ts`         |

#### Commit 5: cache and devices (12 files)

| From                              | To                                     |
| --------------------------------- | -------------------------------------- |
| `components/cache/below.tsx`      | `features/cache/below.tsx`             |
| `components/cache/entries.tsx`    | `features/cache/entries.tsx`           |
| `components/cache/flush.tsx`      | `features/cache/flush.tsx`             |
| `components/cache/page.tsx`       | `features/cache/page.tsx`              |
| `components/devices/page.tsx`     | `features/devices/page.tsx`            |
| `components/devices/tables.tsx`   | `features/devices/tables.tsx`          |
| `lib/cache/view.ts`               | `features/cache/view.ts`               |
| `lib/devices/view.ts`             | `features/devices/view.ts`             |
| `tests/lib/cache/view.test.ts`    | `tests/features/cache/view.test.ts`    |
| `tests/lib/cache/words.test.ts`   | `tests/features/cache/words.test.ts`   |
| `tests/lib/devices/view.test.ts`  | `tests/features/devices/view.test.ts`  |
| `tests/lib/devices/words.test.ts` | `tests/features/devices/words.test.ts` |

#### Commit 6: overview (20 files)

| From                                    | To                                          |
| --------------------------------------- | ------------------------------------------- |
| `components/overview/cards.tsx`         | `features/overview/cards.tsx`               |
| `components/overview/donut.tsx`         | `features/overview/donut.tsx`               |
| `components/overview/health-line.tsx`   | `features/overview/health-line.tsx`         |
| `components/overview/page.tsx`          | `features/overview/page.tsx`                |
| `components/overview/queries-chart.tsx` | `features/overview/queries-chart.tsx`       |
| `components/overview/top-table.tsx`     | `features/overview/top-table.tsx`           |
| `components/overview/waiting-panel.tsx` | `features/overview/waiting-panel.tsx`       |
| `lib/overview/cards.ts`                 | `features/overview/card-data.ts`            |
| `lib/overview/donuts.ts`                | `features/overview/donuts.ts`               |
| `lib/overview/health.ts`                | `features/overview/health.ts`               |
| `lib/overview/info.ts`                  | `features/overview/info.ts`                 |
| `lib/overview/series.ts`                | `features/overview/series.ts`               |
| `lib/overview/waiting.ts`               | `features/overview/waiting.ts`              |
| `tests/lib/overview/cards.test.ts`      | `tests/features/overview/card-data.test.ts` |
| `tests/lib/overview/donuts.test.ts`     | `tests/features/overview/donuts.test.ts`    |
| `tests/lib/overview/health.test.ts`     | `tests/features/overview/health.test.ts`    |
| `tests/lib/overview/info.test.ts`       | `tests/features/overview/info.test.ts`      |
| `tests/lib/overview/series.test.ts`     | `tests/features/overview/series.test.ts`    |
| `tests/lib/overview/waiting.test.ts`    | `tests/features/overview/waiting.test.ts`   |
| `tests/lib/overview/words.test.ts`      | `tests/features/overview/words.test.ts`     |

#### Commit 7: query log (16 files)

| From                                | To                                         |
| ----------------------------------- | ------------------------------------------ |
| `components/queries/clear-log.tsx`  | `features/query-log/clear-log.tsx`         |
| `components/queries/filters.tsx`    | `features/query-log/filters.tsx`           |
| `components/queries/page.tsx`       | `features/query-log/page.tsx`              |
| `components/queries/path-panel.tsx` | `features/query-log/path-panel.tsx`        |
| `components/queries/table.tsx`      | `features/query-log/table.tsx`             |
| `lib/queries/address.ts`            | `features/query-log/address.ts`            |
| `lib/queries/clear.ts`              | `features/query-log/clear.ts`              |
| `lib/queries/log.ts`                | `features/query-log/log.ts`                |
| `lib/queries/paging.ts`             | `features/query-log/paging.ts`             |
| `lib/queries/path.ts`               | `features/query-log/path.ts`               |
| `tests/lib/queries/address.test.ts` | `tests/features/query-log/address.test.ts` |
| `tests/lib/queries/clear.test.ts`   | `tests/features/query-log/clear.test.ts`   |
| `tests/lib/queries/log.test.ts`     | `tests/features/query-log/log.test.ts`     |
| `tests/lib/queries/paging.test.ts`  | `tests/features/query-log/paging.test.ts`  |
| `tests/lib/queries/path.test.ts`    | `tests/features/query-log/path.test.ts`    |
| `tests/lib/queries/words.test.ts`   | `tests/features/query-log/words.test.ts`   |

#### Commit 8: blocklists and rules (28 files)

| From                                       | To                                              |
| ------------------------------------------ | ----------------------------------------------- |
| `components/blocklists/actions.tsx`        | `features/blocklists/actions.tsx`               |
| `components/blocklists/edit-parts.tsx`     | `features/blocklists/edit-parts.tsx`            |
| `components/blocklists/page.tsx`           | `features/blocklists/page.tsx`                  |
| `components/blocklists/source-dialog.tsx`  | `features/blocklists/source-dialog.tsx`         |
| `components/blocklists/table.tsx`          | `features/blocklists/table.tsx`                 |
| `components/rules/edit-title.tsx`          | `features/rules/edit-title.tsx`                 |
| `components/rules/name-dialog.tsx`         | `features/rules/name-dialog.tsx`                |
| `components/rules/page.tsx`                | `features/rules/page.tsx`                       |
| `components/rules/pattern-dialog.tsx`      | `features/rules/pattern-dialog.tsx`             |
| `components/rules/rule-list.tsx`           | `features/rules/rule-list.tsx`                  |
| `lib/blocklists/edits.ts`                  | `features/blocklists/edits.ts`                  |
| `lib/blocklists/refresh-run.ts`            | `features/blocklists/refresh-run.ts`            |
| `lib/blocklists/sources.ts`                | `features/blocklists/sources.ts`                |
| `lib/blocklists/view.ts`                   | `features/blocklists/view.ts`                   |
| `lib/rules/edits.ts`                       | `features/rules/edits.ts`                       |
| `lib/rules/entries.ts`                     | `features/rules/entries.ts`                     |
| `lib/rules/summary.ts`                     | `features/rules/summary.ts`                     |
| `lib/rules/view.ts`                        | `features/rules/view.ts`                        |
| `tests/lib/blocklists/edits.test.ts`       | `tests/features/blocklists/edits.test.ts`       |
| `tests/lib/blocklists/refresh-run.test.ts` | `tests/features/blocklists/refresh-run.test.ts` |
| `tests/lib/blocklists/sources.test.ts`     | `tests/features/blocklists/sources.test.ts`     |
| `tests/lib/blocklists/view.test.ts`        | `tests/features/blocklists/view.test.ts`        |
| `tests/lib/blocklists/words.test.ts`       | `tests/features/blocklists/words.test.ts`       |
| `tests/lib/rules/edits.test.ts`            | `tests/features/rules/edits.test.ts`            |
| `tests/lib/rules/entries.test.ts`          | `tests/features/rules/entries.test.ts`          |
| `tests/lib/rules/summary.test.ts`          | `tests/features/rules/summary.test.ts`          |
| `tests/lib/rules/view.test.ts`             | `tests/features/rules/view.test.ts`             |
| `tests/lib/rules/words.test.ts`            | `tests/features/rules/words.test.ts`            |

#### Commit 9: settings (12 files)

| From                                  | To                                         |
| ------------------------------------- | ------------------------------------------ |
| `components/settings/conflict.tsx`    | `features/settings/conflict.tsx`           |
| `components/settings/field.tsx`       | `features/settings/field.tsx`              |
| `components/settings/form.tsx`        | `features/settings/form.tsx`               |
| `components/settings/review.tsx`      | `features/settings/review.tsx`             |
| `components/settings/table-field.tsx` | `features/settings/table-field.tsx`        |
| `components/settings/value.tsx`       | `features/settings/value.tsx`              |
| `hooks/use-settings-form.ts`          | `features/settings/use-settings-form.ts`   |
| `lib/settings/blocking.ts`            | `features/settings/blocking.ts`            |
| `lib/settings/header.ts`              | `features/settings/header.ts`              |
| `tests/lib/settings/blocking.test.ts` | `tests/features/settings/blocking.test.ts` |
| `tests/lib/settings/header.test.ts`   | `tests/features/settings/header.test.ts`   |
| `tests/lib/settings/words.test.ts`    | `tests/features/settings/words.test.ts`    |

#### Commit 10: history and accounts (37 files)

| From                                      | To                                                |
| ----------------------------------------- | ------------------------------------------------- |
| `components/accounts/admin-page.tsx`      | `features/accounts/admin-page.tsx`                |
| `components/accounts/edit-form.tsx`       | `features/accounts/edit-form.tsx`                 |
| `components/accounts/form.tsx`            | `features/accounts/form.tsx`                      |
| `components/accounts/history.tsx`         | `features/accounts/history.tsx`                   |
| `components/accounts/new-form.tsx`        | `features/accounts/new-form.tsx`                  |
| `components/accounts/new-token.tsx`       | `features/accounts/new-token.tsx`                 |
| `components/accounts/own-password.tsx`    | `features/accounts/own-password.tsx`              |
| `components/accounts/own-tokens.tsx`      | `features/accounts/own-tokens.tsx`                |
| `components/accounts/page.tsx`            | `features/accounts/page.tsx`                      |
| `components/accounts/password-form.tsx`   | `features/accounts/password-form.tsx`             |
| `components/accounts/table.tsx`           | `features/accounts/table.tsx`                     |
| `components/accounts/tokens.tsx`          | `features/accounts/tokens.tsx`                    |
| `components/accounts/your-account.tsx`    | `features/accounts/your-account.tsx`              |
| `components/revisions/page.tsx`           | `features/history/page.tsx`                       |
| `components/revisions/roll-back.tsx`      | `features/history/roll-back.tsx`                  |
| `components/revisions/table.tsx`          | `features/history/table.tsx`                      |
| `components/revisions/what.tsx`           | `features/history/what.tsx`                       |
| `lib/accounts/make.ts`                    | `features/accounts/make.ts`                       |
| `lib/accounts/own-password.ts`            | `features/accounts/password-change.ts`            |
| `lib/accounts/paging.ts`                  | `features/accounts/paging.ts`                     |
| `lib/accounts/tabs.ts`                    | `features/accounts/tabs.ts`                       |
| `lib/accounts/view.ts`                    | `features/accounts/view.ts`                       |
| `lib/revisions/changes.ts`                | `features/history/changes.ts`                     |
| `lib/revisions/paging.ts`                 | `features/history/paging.ts`                      |
| `lib/revisions/preview.ts`                | `features/history/preview.ts`                     |
| `lib/revisions/view.ts`                   | `features/history/view.ts`                        |
| `tests/lib/accounts/make.test.ts`         | `tests/features/accounts/make.test.ts`            |
| `tests/lib/accounts/own-password.test.ts` | `tests/features/accounts/password-change.test.ts` |
| `tests/lib/accounts/paging.test.ts`       | `tests/features/accounts/paging.test.ts`          |
| `tests/lib/accounts/tabs.test.ts`         | `tests/features/accounts/tabs.test.ts`            |
| `tests/lib/accounts/view.test.ts`         | `tests/features/accounts/view.test.ts`            |
| `tests/lib/accounts/words.test.ts`        | `tests/features/accounts/words.test.ts`           |
| `tests/lib/revisions/changes.test.ts`     | `tests/features/history/changes.test.ts`          |
| `tests/lib/revisions/paging.test.ts`      | `tests/features/history/paging.test.ts`           |
| `tests/lib/revisions/preview.test.ts`     | `tests/features/history/preview.test.ts`          |
| `tests/lib/revisions/view.test.ts`        | `tests/features/history/view.test.ts`             |
| `tests/lib/revisions/words.test.ts`       | `tests/features/history/words.test.ts`            |

#### Commit 11: session (8 files)

| From                                   | To                                          |
| -------------------------------------- | ------------------------------------------- |
| `components/session/form.tsx`          | `features/session/form.tsx`                 |
| `components/session/login-page.tsx`    | `features/session/login-page.tsx`           |
| `components/session/setup-page.tsx`    | `features/session/setup-page.tsx`           |
| `hooks/use-setup-view.ts`              | `features/session/use-setup-view.ts`        |
| `lib/session/next-path.ts`             | `features/session/next-path.ts`             |
| `lib/session/setup-view.ts`            | `features/session/setup-view.ts`            |
| `tests/lib/session/next-path.test.ts`  | `tests/features/session/next-path.test.ts`  |
| `tests/lib/session/setup-view.test.ts` | `tests/features/session/setup-view.test.ts` |

#### Commit 12: the parts of the zones (37 files)

| From                                   | To                                   |
| -------------------------------------- | ------------------------------------ |
| `components/zones/add-dialog.tsx`      | `features/zones/add-dialog.tsx`      |
| `components/zones/aname-table.tsx`     | `features/zones/aname-table.tsx`     |
| `components/zones/fields/address.tsx`  | `features/zones/fields/address.tsx`  |
| `components/zones/fields/apl.tsx`      | `features/zones/fields/apl.tsx`      |
| `components/zones/fields/caa.tsx`      | `features/zones/fields/caa.tsx`      |
| `components/zones/fields/dhcid.tsx`    | `features/zones/fields/dhcid.tsx`    |
| `components/zones/fields/ds.tsx`       | `features/zones/fields/ds.tsx`       |
| `components/zones/fields/hinfo.tsx`    | `features/zones/fields/hinfo.tsx`    |
| `components/zones/fields/mx.tsx`       | `features/zones/fields/mx.tsx`       |
| `components/zones/fields/name.tsx`     | `features/zones/fields/name.tsx`     |
| `components/zones/fields/naptr.tsx`    | `features/zones/fields/naptr.tsx`    |
| `components/zones/fields/parts.tsx`    | `features/zones/fields/parts.tsx`    |
| `components/zones/fields/rp.tsx`       | `features/zones/fields/rp.tsx`       |
| `components/zones/fields/srv.tsx`      | `features/zones/fields/srv.tsx`      |
| `components/zones/fields/sshfp.tsx`    | `features/zones/fields/sshfp.tsx`    |
| `components/zones/fields/tlsa.tsx`     | `features/zones/fields/tlsa.tsx`     |
| `components/zones/fields/txt.tsx`      | `features/zones/fields/txt.tsx`      |
| `components/zones/fields/uri.tsx`      | `features/zones/fields/uri.tsx`      |
| `components/zones/kind-bar.tsx`        | `features/zones/kind-bar.tsx`        |
| `components/zones/new-records.tsx`     | `features/zones/new-records.tsx`     |
| `components/zones/page.tsx`            | `features/zones/page.tsx`            |
| `components/zones/record-actions.tsx`  | `features/zones/record-actions.tsx`  |
| `components/zones/record-dialog.tsx`   | `features/zones/record-dialog.tsx`   |
| `components/zones/record-fields.tsx`   | `features/zones/record-fields.tsx`   |
| `components/zones/records-choice.tsx`  | `features/zones/records-choice.tsx`  |
| `components/zones/records-review.tsx`  | `features/zones/records-review.tsx`  |
| `components/zones/records-table.tsx`   | `features/zones/records-table.tsx`   |
| `components/zones/replace-dialog.tsx`  | `features/zones/replace-dialog.tsx`  |
| `components/zones/row-menu.tsx`        | `features/zones/row-menu.tsx`        |
| `components/zones/stub-panel.tsx`      | `features/zones/stub-panel.tsx`      |
| `components/zones/stub-servers.tsx`    | `features/zones/stub-servers.tsx`    |
| `components/zones/stub-source.tsx`     | `features/zones/stub-source.tsx`     |
| `components/zones/table.tsx`           | `features/zones/table.tsx`           |
| `components/zones/thaw-dialog.tsx`     | `features/zones/thaw-dialog.tsx`     |
| `components/zones/zone-file-field.tsx` | `features/zones/zone-file-field.tsx` |
| `components/zones/zone-menu.tsx`       | `features/zones/zone-menu.tsx`       |
| `components/zones/zone-page.tsx`       | `features/zones/zone-page.tsx`       |

#### Commit 13: the rules of the records of a zone (13 files)

| From                                      | To                                             |
| ----------------------------------------- | ---------------------------------------------- |
| `hooks/use-records-save.ts`               | `features/zones/use-records-save.ts`           |
| `lib/zones/record-forms.ts`               | `features/zones/record-forms.ts`               |
| `lib/zones/record-text.ts`                | `features/zones/record-text.ts`                |
| `lib/zones/records-draft.ts`              | `features/zones/records-draft.ts`              |
| `lib/zones/records-outcome.ts`            | `features/zones/records-outcome.ts`            |
| `lib/zones/records-review.ts`             | `features/zones/review-rows.ts`                |
| `lib/zones/records-save.ts`               | `features/zones/records-save.ts`               |
| `tests/lib/zones/record-forms.test.ts`    | `tests/features/zones/record-forms.test.ts`    |
| `tests/lib/zones/record-text.test.ts`     | `tests/features/zones/record-text.test.ts`     |
| `tests/lib/zones/records-draft.test.ts`   | `tests/features/zones/records-draft.test.ts`   |
| `tests/lib/zones/records-outcome.test.ts` | `tests/features/zones/records-outcome.test.ts` |
| `tests/lib/zones/records-review.test.ts`  | `tests/features/zones/review-rows.test.ts`     |
| `tests/lib/zones/records-save.test.ts`    | `tests/features/zones/records-save.test.ts`    |

#### Commit 14: the rest of the zones (24 files)

| From                              | To                                     |
| --------------------------------- | -------------------------------------- |
| `components/zones/state-class.ts` | `features/zones/state-class.ts`        |
| `hooks/use-remove-zone.ts`        | `features/zones/use-remove-zone.ts`    |
| `hooks/use-zone-change.ts`        | `features/zones/use-zone-change.ts`    |
| `hooks/use-zone-records.ts`       | `features/zones/use-zone-records.ts`   |
| `lib/zones/add.ts`                | `features/zones/add.ts`                |
| `lib/zones/change.ts`             | `features/zones/change.ts`             |
| `lib/zones/download.ts`           | `features/zones/download.ts`           |
| `lib/zones/header.ts`             | `features/zones/header.ts`             |
| `lib/zones/import.ts`             | `features/zones/import.ts`             |
| `lib/zones/outcome.ts`            | `features/zones/outcome.ts`            |
| `lib/zones/paging.ts`             | `features/zones/paging.ts`             |
| `lib/zones/remove.ts`             | `features/zones/remove.ts`             |
| `lib/zones/stub.ts`               | `features/zones/stub.ts`               |
| `lib/zones/view.ts`               | `features/zones/view.ts`               |
| `tests/lib/zones/add.test.ts`     | `tests/features/zones/add.test.ts`     |
| `tests/lib/zones/change.test.ts`  | `tests/features/zones/change.test.ts`  |
| `tests/lib/zones/header.test.ts`  | `tests/features/zones/header.test.ts`  |
| `tests/lib/zones/import.test.ts`  | `tests/features/zones/import.test.ts`  |
| `tests/lib/zones/outcome.test.ts` | `tests/features/zones/outcome.test.ts` |
| `tests/lib/zones/paging.test.ts`  | `tests/features/zones/paging.test.ts`  |
| `tests/lib/zones/remove.test.ts`  | `tests/features/zones/remove.test.ts`  |
| `tests/lib/zones/stub.test.ts`    | `tests/features/zones/stub.test.ts`    |
| `tests/lib/zones/view.test.ts`    | `tests/features/zones/view.test.ts`    |
| `tests/lib/zones/words.test.ts`   | `tests/features/zones/words.test.ts`   |

## Tasks

Each task is one commit that passes the five checks. The tasks start after task 4 of
`07-server-state.md` merges, and they come before its task 5. The numbers in parentheses are the
estimated changed lines as git counts them, tests and docs included.

- [x] Add the lint rule of the layers: `layerZones`, `layersBlock`, `FEATURES`, the resolver of TypeScript at an
      exact version, `tests/fixtures/layout/` and `tests/eslint-layout.test.ts`. Change the
      scopes `revisions` and `queries` to `history` and `query-log` in `04-doc-style.md`.
      (about 380)
- [x] Move the shared parts of the features to the core: split `TextField` and `headerPhrase`,
      move the files of commit 2, and add `tests/components/pure-files.test.ts` and `features` in
      the folders of the two scans. Zeus changes the hard rule of `AGENTS.md` on the code that a
      test loads. (about 380)
- [x] Move the first half of `lib/settings/` to `lib/drafts/`, with its tests. (about 400)
- [x] Move the second half of `lib/settings/` to `lib/drafts/`, with its tests. (about 310)
- [x] Move the cache and the devices into `features/`, as the first proof of the rules. The two
      scans of `FOLDERS` leave out only a missing `features/`, and each other folder must be
      there. (about 90)
- [x] Move the overview into `features/overview/`. (about 180)
- [x] Move the query log into `features/query-log/`. (about 110)
- [x] Move the blocklists and the rules into `features/`. (about 220)
- [x] Move the settings forms and `use-settings-form` into `features/settings/`. (about 90)
- [x] Move the History page and the accounts into `features/`. (about 350)
- [x] Move the login and setup pages into `features/session/`. (about 45)
- [x] Move the parts of the zones into `features/zones/`. (about 180)
- [x] Move the rules of the records of a zone and `use-records-save` into `features/zones/`.
      (about 190)
- [x] Move the rest of the zones into `features/zones/`: the rules of the list and of a zone, and
      the three hooks. The test of the rule now makes sure that `FEATURES` and the folders of
      `features/` are the same, and the two scans of `FOLDERS` lose the filter of a missing
      `features/`. (about 330)
- [x] Remove the note of the old paths from "Layers of the code" in `01-architecture.md`. Search
      the code, the comments and `docs/` for the old paths that are left, and change them. Make
      sure that no file is left in `components/<feature>/`, `lib/<feature>/` or
      `tests/lib/<feature>/` of a feature. (about 20)

## Testing

- `tests/eslint-layout.test.ts`, on the fixture tree with `layersBlock` of the app: in `features/a/`, an import of
  `@/features/b/rules` and a relative import of `../b/rules.ts` give the error of the features. An
  import type of `features/b/` gives it too. In `components/x/` and in `lib/`, an import of
  `@/features/a/page` gives the error of the core. In `features/a/` and in `lib/`, an import of
  `@/app/router` gives the error of `app/`. An import of `@/lib/helper` in `features/a/`, of
  `./rules.ts` in `features/b/`, and of `@/features/a/page` in `app/router.tsx` give no error. A
  case with an import that does not resolve proves nothing, so each case first makes sure that the
  resolver finds its file. The `paths` of the two `tsconfig.json` files are the same. With the config
  of the repository, the rule of a stand-in file in each folder of the core and in
  `features/x/` uses `layerZones(FEATURES)`, and the probe
  `lib/probe.ts` with `import { router } from "@/app/router"` gives the error of `app/`. Each folder
  of `features/` of the repository is in `FEATURES`, and from commit 14 the two are the same.
- `tests/components/pure-files.test.ts`: it finds the pure files of `lib/`, `scripts/` and
  `features/`, and no `.tsx` file and no hook. On stand-in sources, it fails on a value import of
  `@/`, of `react`, of `@tanstack/react-query` or of a `.tsx` file, and on a relative import
  without `.ts`. An `import type` line passes whatever it names, because type stripping removes it before Node
  runs. So it allows `import type { QueryKey } from "@tanstack/react-query"`,
  `import type { Phrase } from "../../lib/phrase.ts"`, `import type { Phrase } from "@/lib/phrase"`
  and `import type { PageProps } from "./page.tsx"`. It fails on `import { type Phrase } from
"@/lib/phrase"`, because type stripping keeps that line as an import with no names, and Node then
  looks for `@/lib/phrase`. It fails on a relative import of a file that is not pure, such as
  `../../components/zones/state-class.ts`. It reads an import whose comment holds an apostrophe,
  and a quote in a string or a regular expression starts no comment, also after an arrow or a
  keyword such as `return` or `typeof`. It skips an import in a comment and an `import()` in a
  type, because it reads the code after `stripTypeScriptTypes`. It refuses an `import()` of a
  `.tsx` file in an object, after `?` and `:`, after `typeof` as a value, and with a template. It
  fails on a pure file that does not parse, and on a folder that holds `x.ts` and `x.tsx`.
- Each commit: the five checks of `AGENTS.md`, and `git diff --stat -M` shows each moved file as a
  rename.
- `pnpm build` before the first commit and after the last: `out/assets/` holds the same chunks by
  the pattern of their names and by count, `index.html`, `404.html` and `csp-hashes.json` are the
  same, and the overview is still its own chunk, because the route table loads it with `lazy`.
- By hand, after the last commit, against a live server: each page of the sidebar opens, and a save
  of a settings form, of a blocklist and of a record of a zone still works. Nothing that a user sees
  changes, so the commits need no screenshots.
