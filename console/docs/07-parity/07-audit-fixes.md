# Audit Fixes of the Console

## What

This feature fixes the findings of the audit of 2026-11-20 that fall to the console, its manual and its README. The
reports are in `docs/99-reference/audit-2026-11-20/` of the server tree. Each task line names its finding IDs and
its report (`console.md`, or `manual.md` for the console manual).

- Components and hooks run under test, and the tests that match source text go (UI-1).
- The three list pages share their parts from the core (UI-2, UI-9).
- The Minor findings of state, focus, tables, lint and docs, and the console side of the manual findings.

## Why

The maintainer made the audit the top priority (decision 851), and phase 11 of the server closes only when the Major
findings are done. Two of them are the console's: UI-1 and UI-2.

Today no test renders a component or runs a hook. About 60 test files read the source of a component and match it
with a regular expression. Such a test fails on a rename and passes on wrong behavior. The hooks with the most state,
`hooks/use-lists-edit.ts` and `features/settings/use-settings-form.ts`, have no test that runs them.

The pages of devices, rules and blocklists each hold their own copy of focus return, the close of a dialog whose
entry goes, the drawer that keeps its form while it closes, and the conflict line. A fix of one of them lands three
times. ADR-048 says that a part that two features need moves to the core first.

## Design

### The test runner (UI-1)

`06-typescript-style.md` says "There is no test framework", so the runner needs a console ADR first. The maintainer
chose the shape (decision 881): Vitest with `happy-dom` and Testing Library for `.tsx` files and hooks, and
`node:test` stays for the pure files that it runs today. The regex source tests retire as rendered tests replace them. `pnpm test:run` runs both, with `TZ=UTC`, and both count in the five
checks. A hook test uses `renderHook` with the `QueryClient` of the console and `stubFetch`, so the API client stays
the only `fetch`.

A source scan stays where it holds a hard rule: `fetch` outside `lib/api/`, web storage, inline style, and the
imports of pure files. A source test that pins a variable name goes when a test that runs the code covers the same
behavior. Each task that retires source tests names the behavior test that replaces each one.

### The shared parts of the list pages (UI-2, UI-9, UI-8)

- `ConflictLine` moves to `components/forms/list-parts.tsx`, next to `ListsReview` and `RefusalLines`, with one set
  of words under `lists.*`.
- `useEntryDialog` in `hooks/` owns the dialog, the entry in edit, the shown state, the asked state and the focus
  return.
- `useFocusTarget` in `hooks/` keeps a map from a row key to its element through a ref callback, and moves the focus
  in a layout effect once the row mounts. It replaces `document.querySelector` and the retries of up to 30 frames.
  Where a selector stays, the key goes through `CSS.escape`.
- `useKept` in `hooks/` keeps the last value while a drawer closes, in place of the 24 updates during render. It
  builds on `nextShown` of `lib/form-close.ts`.

### State and tables (UI-3 to UI-7, UI-10, UI-11, UI-14, UI-17)

- The pager math moves to `lib/pages.ts`, and the devices and zones pagers use `components/tables/pager.tsx`.
- A `DataTable` in `components/tables/` takes the table, the label, the phone layout and a class per column. Each
  feature keeps its columns.
- The name of the node is marked stale through `afterChange`, not a window event.
- `ZoneBody` reads the records query itself, so the tag of `If-Match` comes from render.
- The settings form computes its focus target in render.
- `useReducer` over the step functions of `lib/drafts/` comes only after the two hooks have tests that run them.

### Words and docs (UI-13, UI-18, DOC-11, DOC-12, DOC-16, DOC-17, DOC-21)

The console manual uses the server terms, "config root" and "state root" (decision 876). The console keeps
"device" as the word of the page, and both manuals say once that a device is an entry of `clients.toml`. The glossary
page is in `manual/` of the server.

### Decisions

The maintainer decided every question of the triage in decisions 852 to 887. For the console:

- The test runner is Vitest with `happy-dom` and Testing Library, beside `node:test` (decision 881).
- `gcTime: 0` stays, as ADR-046 point 8 says, and UI-15 is closed (decision 882).
- A capability probe stays only where a build feature of the server can turn the route off. The other probes and their
  waiting lines go (decision 883).
- All four tables of UI-5 move to the shared TanStack table, with no exception in the style guide (decision 884).
- The style rule allows a subfolder per part of a feature, and `features/zones/` is grouped (decision 885).
- The two comments that name a React Compiler are corrected, and the compiler stays off (decision 886).
- The console manual uses the terms of the server manual, and keeps "device" as the word of its page (decision 876,
  which settles the question D23).
- A commit is about 600 lines of code and docs, with its tests on top (decision 871).

## Tasks

Each task is one commit of about 600 changed lines of code and docs, with its tests on top, as decision 871 sets for
the console. A
move-only commit is exempt, needs a quiet window on its files, and is reviewed with `git diff --color-moved`
(decision 862). A change that a user sees carries screenshots before and after, in both themes and at 360 px, and
loads the `frontend-design` skill first.

- [x] 1. Docs: this feature file, its entry in `00-phase.md` with an exit criterion "Each Major finding of the audit
      of 2026-11-20 is fixed", and the row of phase 07 in `docs/README.md`. The reports move to
      `docs/99-reference/audit-2026-11-20/` of the server tree in task 1 of the server file, and this file links
      them there. [docs]

The Major findings:

- [ ] 2. Docs: the console ADR of the test runner, and the part "Tests" of `06-typescript-style.md`: which files each
      runner takes, how a hook test reaches the API client, which source scans stay, and a true count of them. The ADR
      records Vitest with `happy-dom` and Testing Library for components and hooks, and `node:test` for pure files
      (decision 881). (UI-1, UI-13, `console.md`) [about 120]
- [ ] 3. The runner: the dev dependencies, its configuration, `pnpm test:run` for both runners, and the first tests:
      `hooks/use-polling.ts` under fake timers, one small component of `components/forms/`, and
      `hooks/use-lists-edit.ts` (add, edit, delete, a kept delete, a conflict and the save sequence). The source tests
      that pin the variable names of `use-lists-edit` go. Tests: each first test fails against a deliberate break of
      its unit. (UI-1, `console.md`) [about 600]
- [x] 3a. Tests: the focus effect of `features/settings/form.tsx` (task 8) runs under the runner. A refusal of a
      field on another tab opens that tab and focuses the field. A merge focuses the first choice of its first
      conflict. After the focus, a click on another tab stays there. A break check moves `served.current = now`
      above the branch of `openTab`, and the test fails. After task 3. (UI-1, UI-10, `console.md`) [about 150]
  - As built: `tests/features/settings/form.test.tsx` renders the DNS page through `SettingsForm`, as its route
    does, with a stub of the server behind the API client. The new helper `tests/render-page.tsx` puts a page in a
    router with an address in memory, inside the providers of the root and the contexts of the dashboard frame,
    with the session of an admin in the store. Each test starts once the read of the OpenAPI document is in
    (`documentSettled`), and acts as a user: an edit on "Cache and DNSSEC", then a save from "Resolving" that the
    server refuses for that field, or "Read again" on a newer revision that changed two edited settings. The third
    test clicks "Resolving" after the focus and makes an edit there. Then it waits until the router has no move
    left, and reads "Resolving" in the address and in the tabs. With `served.current = now` above the branch of
    `openTab`, all three tests fail. With no `served.current = now`, the third test fails.
- [ ] 3b. `package.json`: `react-is` as a direct dependency at the version of React (19.3.x). The test packages of
      task 3 bring `react-is` 17.0.2, and the lock file moved the peer of `recharts` from 16.13.1 to it. Tests: the
      build passes, and the chart pages of the Overview show their charts in both themes. After task 3.
      (UI-1, `console.md`) [about 20]
- [x] 9a. Tests: `ZoneBody` of `features/zones/zone-page.tsx` (task 9) runs under the runner. The page gets a new
      first page of records, and a save right after it sends the new tag in `If-Match`. A break check gives
      `useRecordsSave` the tag of the render before, and the test fails. After task 3. (UI-1, UI-7, `console.md`,
      decision 898) [about 150]
  - As built: `tests/features/zones/zone-page.test.tsx` renders `ZonePage` at `/zones/home/` through
    `tests/render-page.tsx`, whose layout route has the id `dashboard`, as `useParams` of the page asks. The user
    removes a record and opens the review, once the read of the OpenAPI document is in. Then the records key is
    marked stale, as `afterChange` of another change marks it, and the page reads a new first page with a new
    tag. From that read to the click on "Save changes", nothing else reads or changes: the document, the zone and
    the draft are in, and the open review takes no other input. So no render comes between, and a tag that lags
    one render behind is still the old one at the click. The save sends the new tag in `If-Match`. With the tag of
    the render before, kept in a ref that an effect updates, the test fails on each of five runs.
- [x] 4a. Tests: `features/settings/use-settings-form.ts` runs under the runner (a draft, a refusal under its field, a
      read again with edits, a save). Each test fails against a deliberate break of the hook. (UI-1, `console.md`)
      [about 330]
  - As built: `tests/hooks/use-settings-form.test.tsx` plays `server.toml` and `blocking.toml` on a stub of fetch,
    as the test of `use-lists-edit` plays `clients.toml`. It also holds the toasts and the action of a saved toast,
    a save with no answer that keeps its key, the rule of the addresses that clears a refusal, and the dry run of
    the review: the save sends the key of the check, a read checks again only while the review is open, a close
    turns a refused field into the refusal, and an edit or a close stops the check that runs. New fields keep the
    merged keys and send no check again. No source test pinned this hook, so none goes.
- [x] 4b. Tests: the focus return of the devices, rules and blocklists pages is rendered: after an add, an edit, a
      delete and an undo, the focus lands where the design says. The source tests of those lines go. (UI-1,
      `console.md`) [about 350]
  - As built: the rendered focus tests of tasks 6 and 7 hold more. Devices: a new device opens the page that
    holds it and its menu takes the focus, an edit of a group gives the focus back to the menu of its row, and
    the removal of a group gives the focus to its "Undo", then to its menu. Rules: an add gives the focus back
    to its button, and an edit to the menu of its row. Blocklists: an add gives the focus back to "Add a list",
    an edit to the menu of its row, the delete of an uploaded list to "Add a list", also while the read that
    drops its row still waits, and a review of the delete that closes with no delete to the menu of its row.
    Each test failed against a break of the line that it holds.
  - As built: the two source tests of `tests/features/blocklists/view.test.ts` that pinned the focus after a
    delete go. The rendered tests above hold the first. The second held that each review of "Delete" starts
    with no mark of an earlier delete. Only the back gesture of a phone closes a review while its delete
    sends, so no rendered test reaches that line, and it has no test now.
  - As built: an edit of a device gave the focus to the page, not to the menu of its row, so its rendered test
    comes with the fix of task 4c.
- [x] 4c. Devices page: the cells of the devices table and of the groups table stay the same from render to
      render, so the menu button that opened a form is still there when the form closes, and an open menu of a
      row stays open while the page renders again. `finalFocus` of the form of a device gives the focus to the
      menu of its row, to the table where the edit hides the row, and to the open tab where no row is left.
      Tests: rendered, an edit of a device gives the focus back to the menu of its row, to the table and to the
      open tab, and an open menu of a device and of a group stays open across a render. (UI-1, UI-9,
      `console.md`, decision 909) [about 100]
  - As built: the cells of `DeviceTable` read the actions of a row through a context, and the cells of
    `GroupTable` read the actions and the link of the count of devices through another. So the columns change
    only with the language and with whether the rows have actions. A `useCallback` on the actions was left out,
    because the actions change with each edit of the draft, so the cells would still mount again on the edit
    itself. The test of an open menu fails when the columns follow the actions again. The test of the edit of
    a device fails only when both halves go, because each one alone brings the focus back: with stable cells,
    the drawer gives the focus back to the button that opened its menu, and the named menu finds a cell that
    mounted again. Where the row is hidden, `finalFocus` gives the drawer no element: the drawer would move the focus
    to the first control inside the box of the table, so the box takes it after the render through the target
    of a move to another page, which falls back to the open tab. The tests of the table and of the open tab
    fail when `finalFocus` gives back no focus of its own.
- [ ] 5. Tests: the other source-text tests go, each replaced by a test that runs the code. The scans of hard rules
      stay. (UI-1, `console.md`)
  - [x] 5a. `tests/features/blocklists/`, `tests/features/devices/` and `tests/features/rules/`. [about 600]
    - As built: the rendered tests are `page-screen.test.tsx` in each of the three folders and
      `tests/features/blocklists/upload-form.test.tsx`. They mount the page on the stand-ins of
      `tests/page-mocks.tsx`: the address of the router, the links, the session of a role and a stub of fetch.
      Each test failed against a break of the line that it holds.
    - As built: devices. The texts of the screen, the row "Every other device", the form of a device with its
      addresses and subnets, and the form of a group with each answer, the two addresses of the answer
      "Address" and each choice replace the scans of `tables.tsx`, `device-form.tsx` and `group-form.tsx`. The
      link of an address to its queries and one PATCH of `clients.toml` after an add, an edit and a removal
      replace the scan of the edits. A group that a device is in cannot be removed and sends nothing, and a
      removed device whose group is removed too has no "Undo". The scan of about 75 keys of the page goes. The
      rendered tests hold the keys of the states that they reach: the screen, the forms, the pager of 60
      devices with the line of a change on another page, and the page of a viewer. `words.test.ts` holds
      every key to its text and to the table of words. A key of a rarer state, such as the line of a conflict,
      has no test of its use now.
    - As built: the scan that the page never names PUT goes (ADR-008). The rendered save sends one PATCH and no
      PUT. The page reaches the server only through `lib/api/devices.ts`, which has no function for the PUT
      of `clients.toml`, and the scan of `tests/lib/api/gen.test.ts` keeps the generated client out of the
      pages.
    - As built: rules. A refusal under a row that the filter hides shows once, above the rows, and above the
      empty state where the filter keeps no row. "Export" shows for every role and "Import from a file" for a
      writer. The import waits while the draft holds a change, sends the text of the file with the tag of the
      read, opens the tab of its list, and shows a refusal with its line, its file and its setting.
    - As built: blocklists. The totals of the header, "Refresh" on each row of a report, "Accept this copy"
      and its question, "Refresh all", the line of a copy with no checksum, the line of the setting off with
      its link, and a viewer with no known lists and "Download the file" alone in a menu. The form of a known
      list offers only a web address, and its back asks first and keeps the drawer open. Enter in the search of
      the picker sends nothing, picks nothing and opens no form. A delete with an unknown outcome sends its key
      again, and a read with a new tag gives a new key. For the upload: a move to the place of an upload gives
      the focus to the new box of the place, the help of a path names the upload only where the form offers
      one, the line of a wait comes first, a refusal of the name moves under its field with the focus, "Upload
      it anyway" sends the file again with `accept`, a resend after it keeps its accept and its key, the page
      keeps the key of an upload after the drawer closes, and "Upload a new version" shows the name of its row
      as text. A 409 stale-revision reads again and says so, and the next send carries the new tag, and where
      the new read holds a list of the same name, nothing more goes. A 202 gives the info toast, which the test
      reads from a stand-in of `lib/feedback/toast.ts`. A file with a byte order mark goes as its text alone.
    - As built: three lines that the scans held have no test now: a saved upload stops the check of its name
      while the drawer closes, the review of a new version names its change against the newest read, and a
      new version of a list that the read lost is never sent.
  - [x] 5b. The core: `tests/components/`, `tests/lib/` and `tests/app/`, and the scan of the picker of the
        public forwarders that ADR-088 names. The rest of task 5 is split by folder in 5c to 5g. [about 600]
    - As built: rendered tests replace the scans of the blocking setting and its icons, `HelpTip`, `CodeTip`
      with the label of a phone cell, `RecordType` and `LabeledRecord`, `ChoiceBox`, the search box, the
      sidebar with its version line and its help link, `SwitchField` and the three forms that use it, the
      text boxes of hex and of APL, `RefusalLines` and the refusal above the review of a list, the weight
      of a problem title, `ColumnLayout`,
      `FileField`, the route table of `app/router.tsx` and the picker of the public forwarders. Each test
      failed against a break of the line that it holds. The pure halves of the old files stay as
      `node:test` tests.
    - As built: the scans that hold one rule of the design system over every file stay (ADR-090,
      decision 917), and "Tests" of `06-typescript-style.md` lists them by the names of their tests:
      eight tests in six files, and `phone-label.test.ts` whole. A rendered test of one page cannot
      hold a rule over all pages. `app/tailwind-sources.test.ts` holds two sources together, the style
      sheet and the files of the image, so it stays too. The first test of `phone-label.test.ts` held
      the labels of the closed line of a card of Search lists, which is one page, so a rendered test,
      `tests/features/search-lists/matches.test.tsx`, replaces it. The blur of the dim behind the
      search box is a rule of `app/globals.css`, which happy-dom does not apply, so
      `search-box-blur.test.ts` reads the style sheet.
    - As built: five lines that the scans held have no test now. The forms of task 8i import no bare
      `Switch`: a bare switch with a label passes the rendered test. The switch gives the focus to the
      button of the setting after a change, and the close of the popover gives it there too, so no test
      tells the two apart. The redirect of an old address of a zone replaces its entry in the history:
      the test of `zoneRedirect` holds the `replace`, and the rendered test holds only the path. On a
      phone, the help of a field never flips below its button (`collisionAvoidance`): happy-dom has no
      layout, so the test holds only the side of the popup. The popup of a donut legend is 24rem
      wide, as the help is: that line waits for 5h.
    - As built: the test that a resting pointer opens no help moves the fake time by 10 seconds after
      a hover of user-event. That hover waits on timers of its own and never ends under fake timers
      that stand still, so the fake timers also move with the clock (`shouldAdvanceTime`).
    - As built: the reads of the words tables of `docs/` in `components/sidebar.test.ts` and in
      `lib/{version,help,file-text,places/words}.test.ts` move into literal tables in those tests
      (decision 918). Each table names its design page.
    - As built: in `labels.test.ts`, the scans of `LabeledRecord`, of the refusal in the review and of
      the icons of the blocking switch go, and rendered tests hold them. Its other scans of one page
      wait for 5f, 5g and 5h, which name them.
    - As built: `code-tip.test.ts` and the last test of `font-weight.test.ts` go whole. Their lines of
      the cache and of the zones have no test until 5d and 5f: the tip of a type in the cache, the type
      and the phone label of TTL of the records of a zone, that a description of TTL is only the info of
      a tip, and the weight of the title of a refusal in the review of the records.
  - Each of 5c to 5h also moves the read of a words table of `docs/` out of the test files that it
    rewrites, into a literal table or a shared fixture of `tests/fixtures/words/` (decision 918).
  - [x] 5c. Settings: `tests/features/settings/field.test.ts`, `review.test.ts`, `find.test.ts`,
        `secret-row.test.ts`, and the scan of the keys of the labels of values in `words.test.ts`.
        [about 600]
    - As built: rendered tests in `tests/features/settings/` replace the scans. `field.test.tsx`
      holds "Not set" and the line after "Use the default", the two columns of a wide row, the
      order of its parts, the description of the input and the help in its popup, the line of an
      inherited value, the rows of an access list with their names, their focus and the row that a
      refusal names, the boxes of a set, and what a viewer sees. On the pages, it holds the mark
      of a change from `changedKeys`, which an empty row alone does not give. `review.test.tsx`
      holds the table of the review, its refusal row, the indent of an entry, and the words of a
      set in the order of the schema. `find.test.tsx` holds `?setting=` on the DNS page, the end of
      the mark after `MARK_MILLISECONDS`, and the search of the three settings routes.
      `secret.test.tsx` holds the drawer of a secret, the read that a viewer never sends and the
      classes of a field. `form-header.test.tsx` holds the label "File". Each test failed against a
      break of the line that it holds.
    - As built: `field.test.ts` and `review.test.ts` go whole. The pure tests of `find.test.ts`
      and `secret-row.test.ts` stay. The test of the mark in `find.test.ts` still reads
      `app/globals.css`, which happy-dom does not apply: it holds the timer of the form and the
      fade of the style sheet together. The weight of the label of a box of a set is held by the
      scan of `tests/components/font-weight.test.ts`.
    - As built: one line has no test now. The drawer of a secret sends through `runSecret`, which
      resets the mutation after its answer. The page shows nothing of that reset. The test holds
      that the cache keeps no value after the write, which `secretChange` gives on its own.
    - As built: `words.test.ts` reads copies of the tables of its design pages in
      `tests/fixtures/words/` (decision 918): `forms.ts`, `dns-page.ts`, `this-node.ts`,
      `blocking-settings.ts` and `forwarders.ts`, with `new-settings.ts` and `zone-transfers.ts`
      of C104. The rows of the table of the setting Blocking are a literal in the test.
  - [x] 5d. Cache: `tests/features/cache/dnssec-tip.test.ts`, `layout.test.ts`, `times.test.ts`,
        `view.test.ts` and `words.test.ts`, the lines of the records of the cache in
        `tests/components/labels.test.ts`, and the lines of the cache that 5b left with no test. The
        overview went to 5h, because one commit could not hold both. [about 600]
    - As built: `tests/features/cache/page.test.tsx` renders the page on the stand-ins of
      `tests/render-page.tsx`, and replaces the scans of `page.tsx`, `parts.tsx`, `entries.tsx`
      and `dnssec-tip.tsx`: the layout, the strip and its states, the flushes, the headings, each
      time in words, the SOA of a denial, the popup of the word DNSSEC, the labels of each record
      with the tip of a stale TTL, and the tip of the type of an entry, which 5b left with no test.
      `tests/features/cache/dnssec-tip.test.tsx` renders the tip alone for its keys and for a
      pointer that rests on it. Each test failed against a break of the line that it holds.
    - As built: `dnssec-tip.test.ts` and `layout.test.ts` go whole. The scans of `times.test.ts`,
      `view.test.ts`, `words.test.ts` and `labels.test.ts` go, and their pure tests stay.
    - As built: the words tests read `tests/fixtures/words/cache.ts`, a copy of the table of the
      design page "The Cache", and a literal of the four rows of a record line of the table of the
      shell (decision 918).
  - [ ] 5e. Query log and DNS client: `tests/features/query-log/heads.test.ts`,
        `tests/features/dns-client/form.test.ts` and `words.test.ts`. [about 600]
  - [ ] 5f. History, zones and accounts: the scans of the keys in `tests/features/history/words.test.ts`,
        `tests/features/zones/words.test.ts` and `tests/features/accounts/words.test.ts` (the scan of the
        new token stays, as a hard rule), the lines of the zones and of the new token in
        `tests/components/labels.test.ts`, and the lines of the zones that 5b left with no test.
        [about 600]
  - [ ] 5g. The list pages: the scan of `tests/components/labels.test.ts` that the Blocklists and Rules
        pages draw `RefusalLines` for a refusal that names no row, and that the Blocklists page keeps
        the link to the Devices page under a refusal of `clients.toml`. [about 100]
  - [ ] 5h. Overview: `tests/features/overview/device-series.test.ts`, `donuts.test.ts`,
        `donut.test.ts`, `health-status.test.ts`, `names-reach.test.ts`, `series.test.ts` and
        `words.test.ts`, the line of the cards in `tests/components/labels.test.ts`, and the width
        of the popup of a donut legend, which 5b left with no test. [about 600]
- [x] 6. Core: `ConflictLine` in `components/forms/list-parts.tsx` with the words `lists.keepMine` and
      `lists.takeTheirs`, used by the three pages. The pairs `keepMine` and `takeTheirs` of `devices`, `rules` and
      `blocklists` go, with the words test. Each `pickFirst` stays, because its words differ. Then `useFocusTarget`
      and `useEntryDialog` in `hooks/`, and the devices page uses them. Tests: rendered, both buttons of the line and
      their actions; the hook tests; the rendered focus test of task 4b passes unchanged. After task 3,
      which brings the runner of its rendered tests. (UI-2, UI-9, `console.md`) [about 600]
  - As built: `ConflictLine` takes the words of the file of its page (`devices.conflict`, `rules.conflict`,
    `blocklists.conflict`), the revision and `onPick`, and draws `lists.keepMine` and `lists.takeTheirs`. The
    rules and blocklists pages use it in this task too, so the three pairs of the pages go here.
  - As built: `useFocusTarget(place)` keeps a map from a row key to its element. A row gives its element
    through `rowRef(key)`, `control(key, controls)` finds a control in that row, and `focusLater` moves the
    focus in a layout effect after the render that draws it. The selectors of the controls (`MENU`, `UNDO`)
    hold no key, so no key needs `CSS.escape`. In place of the wait of 30 frames, a target names the place of
    the page where its row shows (`at`): the devices page gives the tab, the search, the group and the page of
    its address. While the address stays at the place of the call, the target waits. It acts only at its own
    place: there, the row or its control takes the focus, and a row with no control, or no row, gives the focus
    to `orElse`, the table or the open tab. A move to a third place, or a newer target, ends it with no focus.
    Each tab panel gives its element under a key of its own (`panel-devices`, `panel-groups`), because the old
    panel stays drawn until it has gone.
  - As built: `useEntryDialog` keeps the open form, the entry that it edits, the form of each drawer while it
    slides out, the question before a removal, and the row whose "Undo" or menu takes the focus after it
    (`askedFocus`). The review and its `afterReview` stay on each page, because each page opens the row of a
    refusal in its own way.
  - As built: the tests are `tests/components/forms/conflict-line.test.tsx`, `tests/hooks/use-focus-target.test.tsx`,
    `tests/hooks/use-entry-dialog.test.tsx`, `tests/components/list-words.test.ts`, and the rendered focus test of
    the devices page, `tests/features/devices/page-focus.test.tsx`: the "Undo" after a removal, the menu after
    "Undo" and after a question with no removal, and the table once the address of the next page has come.
    A test of the hook draws the tab panels of `components/ui/tabs.tsx`. The test of the devices page here is a
    first part of task 4b, the rendered focus return of the three pages after an add, an edit, a delete and an
    undo.
- [x] 7. The rules and blocklists pages use `useEntryDialog` and `useFocusTarget`, and `features/rules/rule-list.tsx`
      and `features/zones/use-thaw-focus.ts` use `useFocusTarget`. No `document.querySelector` with a raw key is
      left. Tests: the rendered focus tests of task 4b pass unchanged. After task 6. (UI-2,
      UI-9, `console.md`) [about 350]
  - As built: the Rules page passes its focus targets down to `RuleRows`, whose box of the buttons of each row
    gives its element. A new target scrolls the list to its row, and a layout effect focuses the menu button
    or the "Undo" in the render that draws the row, so the wait of 30 frames is gone. A row that the list does
    not hold, or a row with no control, ends as `missing`, and the page gives the focus to the open tab, as
    before. `rowRef` and `control` of `useFocusTarget` stay the same from render to render, and `focusLater`
    changes only with the place, so an effect can name them.
  - As built: `useThawFocus` keeps the same return shape, with `thaw` and `editButton` as refs of
    `useFocusTarget`, so the two panels of a zone do not change.
  - As built: the tests are the rendered focus tests of the Rules and Blocklists pages (the "Undo" after a
    removal, the menu after "Undo" and after a question with no removal), `tests/features/rules/rule-list.test.tsx`
    (a row that shows, a row far down the list, and a row that is not there or has no control), and
    `tests/features/zones/use-thaw-focus.test.tsx`. Two source tests of the Blocklists page now match the new
    lines. Task 4b adds the rendered focus return after an add, an edit and a delete.

The Minor findings:

- [x] 8. `hooks/use-node-name.ts`, `lib/api/keys.ts` and `features/settings/form.tsx`: a save of `node.toml` marks
      `keys.info` in `afterChange`, and the window event, its counter and the effect on the path go, with the row of
      the table "Changes" of `07-server-state.md`. The target of the focus of the settings form is computed in render,
      and one effect moves the tab and the focus. Tests: `afterChange` of a `node` save marks `info`; a refusal moves
      to its field, and a merge to its first field. (UI-6, UI-10, `console.md`) [about 150]
  - As built: `afterChange` of a `node` save adds `invalidate(["info"])` exact, and `07-server-state.md` has its
    row. `nodeSaved`, the window event and the effect on the path are gone, so `useNodeName` takes no parameter.
    The info query now reads again after a save of `node.toml`, after a rollback, when the overview opens and on
    its poll, but not at each move. `01-shell.md` says so for the name and for the version line.
  - As built: the target of the focus does not come from render alone. A target of
    `refusal?.field ?? merged[0]` stays the same after the focus moves. Then a later click on another tab
    would open the tab of the field again. So `focusTarget` of the new pure file `features/settings/focus.ts`
    takes the refusal and the merge of now, and the ask that took the focus last. Only a new refusal or a new
    merge gives a key, and a new merge comes first. One effect of `form.tsx` runs it, opens the tab, moves the
    focus, and keeps the ask in a ref that only that effect reads and writes. No effect copies a prop into a
    ref any more. The rendered test of the effect is task 3a, after the runner of task 3.
- [x] 9. `features/zones/zone-page.tsx`: `ZoneBody` reads the records query, and passes the data down. No effect
      pushes the tag up. Tests: a save right after a new page of records sends the new tag in `If-Match`. (UI-7,
      `console.md`) [about 150]
  - As built: `ZoneBody` calls `useInfiniteQuery(recordsQuery(id))` with the same key, on while the zone has loaded,
    is no stub and is not gone. It gives `recordsView` of the data to `Records`, and its tag to `useRecordsSave`.
    The read of the draft goes into the state in the same render, through `withShownRead` of
    `features/zones/records-save.ts`, so the second effect (`onRead`) goes too, and the tag and the draft always
    come from one read. `withShownRead` gives the same state for the read that the state holds, so the render that
    sets it ends. The tests hold the pure parts that the page wires. `tests/features/zones/reads.test.ts` holds
    `withShownRead` and the tag of the view: after a new first page, the view gives the new tag, and a save with it
    sends that tag in `If-Match`. `tests/features/zones/records-save.test.ts` holds `withShownRead` alone. Neither
    runs `ZoneBody` or `useRecordsSave`, so neither fails where the page gives the save an old tag. The rendered
    test of the page is task 9a, after the runner of task 3 (decision 898).
- [ ] 10. `hooks/`: `useKept`, used in each place that updates state during render to keep a value while a drawer
      closes. Tests: the hook; a drawer that closes keeps its form until its animation ends. (UI-8, `console.md`)
      [about 400]
- [x] 11. `lib/pages.ts`: `pagePlace`, `pageMoves` and `pageOfStart` from the devices and zones features, with their
      tests. (UI-3, `console.md`) [about 250]
  - As built: `lib/pages.ts` holds `PagePlace`, `pagePlace`, `pageMoves` and `pageOfStart`, and
    `tests/lib/pages.test.ts` holds their tests from both features. `pageOfRecord` of the zones was the same
    function, so the records table calls `pageOfStart`. `features/devices/search.ts` and
    `features/zones/record-pages.ts` keep what differs: the sizes, the rows of a page, `pagerShows`,
    `placePhrase` and `changedPages`. The shared pager went to task 11b (decision 890).
- [ ] 11b. The pagers of the devices and of the records of a zone use `components/tables/pager.tsx`, or an extension
      of it. The screen changes, so the commit carries screenshots. (UI-3, `console.md`, decision 890)
- [x] 12. `components/tables/`: `DataTable`, used by the ten tables of the report. Tests: rendered, header, rows, the
      phone layout. Two commits if it passes 600 lines. (UI-4, `console.md`) [about 600]
  - As built: `components/tables/data-table.tsx` takes the table, the label, the phone layout (`stack` or `keep`),
    the class of the header and of the cells of each column, and a size (`row`, `list` or `line`). It draws the
    box, the header row and the rows, and each cell through `FlexRender`. A table of row groups gives `group`: the
    attributes of the `<tbody>` of a row, the lines under the row, its own rows after it, and a class per cell.
    The query log gives its sort buttons and filters through `heading` and `sortOf`, the rows near the view
    through `rows`, its state line and spacers through `top` and `bottom`, and the click on a row through
    `onRowClick`. The ten files of the report draw their eleven tables through it, and each keeps its columns.
  - As built: the look does not change. Shots of the eleven tables with fixed rows, in both themes at 1280 and
    360 px, match before and after, pixel for pixel. The top lists of the overview now name their table with the
    title of their panel, and the full text of a cut name is the title of the text, not of the cell.
  - As built: the tables of zones, accounts and tokens read their row actions through a context, as the devices
    tables do. Their columns followed `onRemove`, the actions or `waiting`, so each new render of the page drew
    each cell again and closed an open menu. The scan of `tests/components/phone-label.test.ts` reads the props of
    each `<DataTable`: `phone="stack"`, or a `withHead` that is not always true, hides the header row, and a
    `phone` that is not the word `stack` or `keep` fails. The scan of the virtual tables takes the box of
    `boxRef`. The tests are `tests/components/tables/data-table.test.tsx`, `tests/features/zones/table.test.tsx`,
    `tests/features/accounts/tables.test.tsx`, `tests/features/overview/top-table.test.tsx`, and the heads of the
    query log in `tests/features/query-log/table.test.tsx`. The moves passed 600 lines, so the task is three
    commits: the component, then two commits of tables.
- [ ] 13. The four tables of UI-5 move to `DataTable`, the shared TanStack table, with no exception in the style
      guide (decision 884): `features/server-log/table.tsx` (its rows wrap, and it shows 500 lines a page),
      `features/zones/records-table.tsx`, `features/zones/aname-table.tsx` and `features/settings/review.tsx`. Tests:
      rendered, each table with its rows and its phone layout; the server log rows still wrap. (UI-5, `console.md`)
      [about 400]
- [x] 14. `eslint.config.mjs`, `package.json` and `features/query-log/table.tsx`: `jsx-a11y` recommended at `error`,
      unused names at `error`, and `eslint --max-warnings 0`, with the faults it finds fixed in the same commit. A row
      of the query log opens the path panel through a button in its first cell, or as a named button with Space, as
      the design system says. Tests: rendered, Enter and Space open the panel, and the row has a name for a screen
      reader. (UI-12, UI-19, `console.md`) [about 300]
  - As built: the lint runs `jsxA11y.flatConfigs.recommended`, `no-unused-vars` and `no-unused-expressions` at
    `error`, and `pnpm lint` is `eslint --max-warnings 0`. Two choices of the config differ from the set: a `<ul>`
    or an `<ol>` may say `role="list"`, because some browsers drop the role of a list with a style, and a named
    region may take `tabIndex={0}`, so the keyboard can scroll it. The rules read `Button`, `Input` and
    `Textarea` as the element that each draws. `Label` is left out: the cache page has its own `Label` of a
    value, and a `Label` of a choice holds a radio of Base UI, which the rule cannot see. The shadcn CLI owns
    `components/ui/`, so the rules of accessibility skip it. The set found 17 faults: 3 in `components/ui/`, 5
    that the two choices allow, 6 that the code fixes, and 3 that keep their code with a comment that says why.
    The fixes: the tooltips of the node name and of three parts of the blocking switch are on a `<button>` in
    place of a `<span>` with `tabIndex`, with `closeOnClick={false}`, so Enter or Space keeps the tooltip open;
    the scroll box of the roll back is a `<div role="region">`; the frame of the search box has
    `role="presentation"`. The comments: the link of the help, whose content `SidebarMenuButton` gives; the
    status line of the search box, whose press only keeps the focus in its input; and `autoFocus` of the pager,
    which gives the focus back after a remount. Two tests lost an unused name. In the query log, `OpenButton` in
    the first cell of each row is the stop of the keyboard. After the text of the cell, a screen reader hears
    "Show the path of the answer to example.com". A click on the row opens the panel too, and the focus comes
    back to the button. `tests/features/query-log/table.test.tsx` and `tests/components/blocking-tips.test.tsx`
    hold the rendered tests.
- [x] 15. Comments and docs: the two comments that name a React Compiler (`features/query-log/table.tsx:320`,
      `features/rules/rule-list.tsx:66`) say what is true, and the compiler stays off (decision 886). The list of
      features in `01-architecture.md` names `dns-client` and `server-log`. (UI-13, `console.md`) [about 30]
  - As built: the comments of `features/query-log/table.tsx` and `features/rules/rule-list.tsx` now say that the
    `react-hooks` lint warns about TanStack Virtual, and that the build runs no React Compiler. The lint
    suppression stays. The third point of UI-13, the count of source scans in `06-typescript-style.md`, falls to
    the tasks that change "Tests" there (tasks 2 to 5).
- [ ] 16. `features/zones/`: the rule of `06-typescript-style.md` allows a subfolder per part of a feature (decision
      885), then the files are grouped into `records/`, `stub/`, `transfers/` and `import/`, with no change inside
      them. Move-only, after tasks 9, 12 and 13. (UI-18, `console.md`) [about 40, plus the move]

The manual and the README of the console:

- [x] 17. `console/manual/` and `console/README.md`: the notes about the state of a design review go from the ten
      pages, or become "This page can change", and the README links `console/manual/README.md` in place of its
      copied table. (DOC-16, DOC-17, `manual.md`) [about 60]
  - As built: the notes go from the ten pages, with no "This page can change" in their place, because every page
    can change and a reader cannot act on the line. The marks "(first draft)" go from the index in
    `manual/README.md` for the same reason. The README keeps its link to the index and loses the copied table. The
    link of `manual/README.md:38` of the server to `../console/README.md` is in the server tree, so this task
    leaves it.
- [x] 18. `console/manual/`: the server terms "config root" and "state root" in place of "configuration folder" and
      "state folder", one sentence that a device is an entry of `clients.toml` (decision 876), the link texts that
      match their titles, and the quoted section names that become links. (DOC-11, DOC-12, DOC-21, `manual.md`)
      [about 250]
  - As built: "configuration folder", "configuration directory", "state folder" and "runtime folder" become "config
    root", "state root" and "runtime root". Each root gets a short meaning once on each page that names it. The state
    root is the directory that holds the revisions, the databases and the secrets of the server, and the runtime root
    is the directory that holds the socket of the server. `devices.md` says once that a device is an entry of
    `clients.toml`, which the server manual calls a client, and links its page Clients. Each link text is now the
    title of the page or section that it opens, 17 links in all. Where the title does not fit the sentence, the
    sentence names the page and the link follows in parentheses, as in "on the Accounts page
    ([The Accounts](accounts.md))". Each quoted section name with "below" or "above" is now a link to its section, 27
    in all, and so are seven sections of the server manual. A quoted name of a button, a field or a tab stays in
    quotes. The screen then still said "configuration folder" and "state folder" in eight strings. Task 18a changed
    them to "config root" and "state root", with the quotes of `blocklists.md` and `setup.md`. No link goes to the
    glossary of the server yet.
- [x] 18a. `i18n/locales/en/common.json`: the words of decision 876 on the screen: "config root" for "configuration
      folder" in `blocklists.dialog.path`, `dialog.help.path`, `dialog.help.pathUpload`, `dialog.help.upload`,
      `upload.conflictAdds` and the help of `min_rules`, and "state root" for "state folder" in `setup.tokenHelp` and
      `setup.newToken`, with the manual lines that quote them and the words tests. (DOC-12, `manual.md`) [about 60]
  - As built: eight texts change: `setup.tokenHelp` and `setup.newToken`, the help of "Fewest rules"
    (`settingsFields.blocking.min_rules.help`), and `blocklists.dialog.path`, `dialog.help.path`,
    `dialog.help.pathUpload`, `dialog.help.upload` and `upload.conflictAdds`. The help of the token and the two
    helps of the place of a file also say what the root is. The words tables of `01-foundation/03-session.md`,
    `03-filter/02-blocklists.md` and `07-parity/03-blocklists.md` follow, with the quotes of the label and of the
    conflict line in their designs. The help of "HTTP on a Unix socket" (`settingsFields.node.http_socket.help`)
    says "runtime root" in place of "runtime directory". A test of `tests/features/settings/words.test.ts` finds the
    old words, "runtime directory" with them, in no text of `common.json`.

Suggestions:

- [x] 19a. `hooks/use-lists-edit.ts`: `useReducer` over the step functions of `lib/drafts/lists-draft.ts`, with one
      ref for the async readers, after task 3. Tests: the tests of task 3 pass unchanged. (UI-11, `console.md`,
      decision 899) [about 360]
  - As built: the steps are `listsStep` of the new pure file `lib/drafts/lists-steps.ts`. They hold the draft, the
    keys that it made, the check that the review shows, and whether the review is open. The hook sends each step
    to its one ref and to `useReducer`. A step is pure, so the ref and React hold the same state, and a read, a
    check or a save that answers before the next render reads the ref. No random key reaches the state of a step:
    the hook makes the start of a check or a save, and the step takes it. The keys of the entries come from a count
    in the state, so the same step gives the same keys. The hook lost the refs of the shown check, of the open
    review and of the two callbacks that its read effect ran. Tests: `tests/lib/drafts/lists-steps.test.ts` holds
    each step, and each test fails against a break of its step. `tests/hooks/use-lists-edit.test.tsx` passes
    unchanged.
- [x] 19b. `features/settings/use-settings-form.ts`: `useReducer` over the step functions of `lib/drafts/` and
      `features/settings/`, with one ref for the async readers, after task 4a. Tests: the tests of task 4a pass
      unchanged. (UI-11, `console.md`, decision 899) [about 400]
  - As built: the steps are `formStep` of the new pure file `features/settings/form-steps.ts`. They call `takeRead`
    and the rule of the addresses, so they stay in the feature (ADR-048). Each step takes the file, the fields and
    the rules that it needs, so the reducer holds no value of the page. The hook sends each step to its one ref and
    to `useReducer`, as in task 19a, and a new token of the run stops the check that runs. The hook lost its five
    setters, the effects that copied `t` and the fields into the ref, and the ref of the action of the toast. A
    toast of a save now takes the words of the language at the click, not at the answer. Tests:
    `tests/features/settings/form-steps.test.ts` holds each step, and each test fails against a break of its step.
    `tests/hooks/use-settings-form.test.tsx` passes unchanged.
- [x] 20. The capability probes: a probe stays only where a build feature of the server can turn its route off, and
      the other probes, their waiting lines and the `offers*` gates go (decision 883). Tests: the pure rules hold
      their cases without the document, and the rendered tests are task 20d (decision 898). (UI-14, `console.md`)
      [about 300]
  - [x] 20a. The overview: its seven waiting panels, the probes of `features/overview/waiting.ts`, the words of
        the waiting line, and the console ADR of the rule. [about 450]
    - As built: no Cargo feature of the server turns a route of the API off. The feature `console` only adds the
      files of the console, and the others are hooks of tests. So no probe stays, and ADR-089 records the rule.
      `features/overview/waiting.ts`, `features/overview/waiting-panel.tsx`, their test, the words
      `overview.waiting` and `overview.donut.waitingParts`, and `answeredDonut` and `donutParts`, which only the
      old donut of an older server used, go. The seven panels draw at once, and the reads of the top blocked
      names and of the response times start with the page. The pure rules keep their tests without the
      document. The design file, the manual page and `server-requests.md` drop the sentences about an older
      server.
  - [x] 20b. The other pages: the `offers*` gates, `showsNextRead`, the items of a list file, the rows of the two
        panels of a zone, and `lib/api/capabilities.ts`. [about 480]
    - As built: `offersCatalog`, `offersUpload`, `offersAction`, `offersImport`, `offersExport` and
      `showsNextRead` go, and `offersPicker`, `rowMenu`, `nsTtlRow` and the rows of the transfers lose their
      `spec`. `lib/api/capabilities.ts`, its test and the helper `withProbe` of `tests/helpers.ts` go. The panels
      of a zone still wait for the document, because the limits of their drawers come from it, and so does
      `rulesOf` of the settings forms. The rendered tests are task 20d, after the runner of task 3. No probe is
      left whose waiting line a test could hold. A route that the generated SDK loses fails `pnpm type-check`. The
      design files and the manual page of the blocklists drop the sentences about an older server.
  - [x] 20d. Tests, after task 3: the overview, the blocklists, the rules, the settings and the zones pages
        render with the fixture document, and with a document whose read failed. Each panel, button and column that
        a probe held shows in both, except the two panels of a zone, which wait for the limits of the document
        (ADR-089 point 3). (decision 898) [tests only]
    - As built: `DOCUMENT_READS` of `tests/render-page.tsx` gives three reads of the document: the fixture, a read
      that never answers, and a read that failed. `documentSettled` waits until the cache holds the state of the
      test, so no test reads a page in between. Each page renders through its route component: `Overview`,
      `Blocklists`, `Rules`, `SettingsForm` of the DNS page and `ZonePage`. In each read, the overview draws the
      data of the response times, the top blocked names, the active devices per hour and the parts of its four
      donuts. The blocklists page shows "Add a known list", the column "Next read", "Download the file", "Upload a
      new version" and "Delete" of an uploaded list file, and "What the list does" and "A file from this
      computer" in "Add a list". The rules page shows "Import from a file", and "Export" with its two items. The
      DNS page shows "Add a public forwarder" in the row of Forwarders. The panels "NS records" and "Transfers and
      NOTIFY" show with the fixture, show gray rows while the document loads, and do not show after the failed
      read. A break check brought a probe back for one part at a time, for 12 parts: four panels of the overview,
      the five parts of the blocklists page, the two of the rules page and the picker. Each failed the tests of the
      read that loads and of the failed read, and passed the test of the fixture. The zone tests fail where "NS
      records" shows after the failed read or shows no gray row while the document loads, and where "Transfers and
      NOTIFY" hides after the fixture.
- [x] 21. `eslint.config.mjs`: the option `allowlist` of the rule `@tanstack/query/exhaustive-deps` skips the test
      parameters `send`, `now` and `deadline`, and the comments that turned the rule off for them go (decision
      891). `docs/05-cluster/` gets a task line that adds the node to each per-node key when the node selector
      lands. (UI-17, UI-16, `console.md`) [about 260]
  - As built: the plan was a helper `queryOf(key, run)`. The rule reads only an object whose `queryFn` is a
    function written in place, so the helper would have hidden every read from the rule, and a key that misses a
    real part of its read would pass the lint. The option of the rule keeps the check, so Zeus chose it in place
    of the helper (decision 891). 27 of the 28 comments go, from 18 files. `now` and `deadline` join `send`
    because they are the clock and the deadline of a test in the same way. The search of the lists keeps one comment with its own
    reason: its key holds each part of the ask as `by` and `device`, which the rule cannot follow back to `ask`. A
    key of the overview without its range fails the lint, so the rule still checks. `07-server-state.md` says the
    same in "Versions".

UI-15 (`gcTime: 0`) is closed with no task. The maintainer keeps `gcTime: 0`, as ADR-046 point 8 says, so a page
opened again shows its loading state until its new read lands (decision 882).

Notes for Zeus:

- 26 task lines, and seven sub-lines of task 5. No task needs a server change, so none adds a row to `server-requests.md`.
- Risk, by the server rubric: no console task crosses a high-risk boundary. Task 2 is a console ADR, whose
  choice the maintainer made (decision 881). Tasks 3 to 16 and 18 to 21 are medium: one Athena review each, and the four sides of the
  console workflow. Tasks 1 and 17 are low. Task 16 is a move, reviewed with `git diff --color-moved`.
- The Majors and their tasks: UI-1 2 to 5; UI-2 6 and 7. Task 3 brings new dev dependencies and a change of
  `pnpm-lock.yaml`.
- No line waits for a decision. Tasks 2, 8, 9, 11, 15, 17, 18, 20 and 21 can start now. Tasks 4 to 7, 10, 12 to 14,
  19 and 20d have rendered tests, so they start after task 3.
- Order: the runner before the shared parts, so tasks 6 and 7 land with tests that render them, and task 4b holds the
  focus return across the move of tasks 6 and 7.
- Files that several tasks touch: the three list pages (tasks 4b, 6, 7, 10), `features/zones/` (9, 12, 13, 16), and
  `common.json` (6, 14). Task 16 moves the zones files, so it lands after 9, 12 and 13.
- `console/AGENTS.md` moves to "about 600 changed lines" (decision 871). It is untracked steering, so the edit is
  local to Zeus.
- Task 1 is done in part by `3926f41b7`: the entry of `00-phase.md` landed, but the exit criterion and the row of
  `docs/README.md` did not, so task 1 stays open until they land.
