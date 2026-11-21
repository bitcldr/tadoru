# The Rules Page

## What

The Rules page shows the names that an operator blocks or allows, and the patterns that match a name
by its shape. These are the `[[block]]`, `[[allow]]` and `[[regex]]` entries of `blocking.toml`. An
`operator` or an `admin` adds, changes and removes an entry, and saves the change after a review. A
`viewer` reads the lists.

## Why

A user who finds a name that the lists block by mistake needs to allow it. A user who finds a
tracker that no list holds needs to block it. Without this page, the user edits `blocking.toml` on
the server by hand.

## Routes

| Route                      | Role                  | What the page does with the answer       |
| -------------------------- | --------------------- | ---------------------------------------- |
| `GET /api/blocking`        | Any role              | Shows the three lists, with the `ETag`   |
| `PATCH /api/blocking`      | `operator` or `admin` | Saves the lists that changed             |
| `POST /api/blocking/check` | `operator` or `admin` | Checks the change in the review          |
| `GET /api/clients`         | Any role              | Gives the groups that a pattern can name |

- `block` and `allow` are lists of `BlockingEntry`: `name`, required, 1 to 253 characters, and
  `note`. Each list holds 10,000 entries at most. An allowed name wins over every block.
- `regex` is a list of `BlockingRegex`, 200 at most:
  - `pattern`, required, 1 to 1,024 characters. It matches the name in lower case with no trailing
    dot, anywhere in the name.
  - `action`: `block`, the default, or `allow`.
  - `invert`: the rule fires for the names that the pattern does not match. Off by default.
  - `mode`: `zero`, `nodata`, `nxdomain` or `address`. With no `mode`, the answer of the group
    applies. `block_v4` and `block_v6` need the mode `address`. An allow rule takes no mode and no
    address.
  - `groups` and `qtype`: lists with one entry at least where present. An absent key means every
    group or every type. `qtype` holds 16 types at most.
- The `PATCH` takes each list whole and replaces every block of it (ADR-040). Its answers are those
  of the settings forms (`04-server/01-forms.md`).
- A refusal names a place, such as `regex[0].pattern`, a member alone, such as `mode`, or the list
  alone, such as `block`. The live check of 2026-10-25 saw `block` for a name with two dots
  together, and `regex[0].pattern` for a pattern that does not compile.
- A list that the file writes on one line, or a block with a table under it, cannot be replaced in
  place. The server refuses the change with 422 and the name of the list, with words such as "is
  written in this file as something other than [[regex]] blocks, so it is not replaced here. Send
  the whole file". There are two ways out. `tadoru config edit` of `blocking.toml` works with the
  server stopped. On a running server, it waits for the server task of `05-blocking-and-clients.md`
  that gives `config apply`, `config edit` and `config show` of the two files. The other way is a
  `PUT /api/blocking` of the whole file, which the server builds as task 7 of its feature 10.05. The
  console sends no file (ADR-008).
- A body over the limit of the route gets a 413 `body-too-large`. The limit is 1 MiB on the server
  of today. From the server release with task 7 of its feature 10.05, it is the limit of one file of
  `blocking.toml`, 4 MiB. The console regenerates its types after that release.
- `POST /api/blocking/check` is the dry run, which the server builds as task 8 of its feature 10.05.
  A 404 or a 405 means that the server has no dry run yet (ADR-036.6).
- The server has no change of one name (`server-requests.md`).

## Design

```
+----------------------------------------------------------------------------+
| Rules            12 blocked names, 3 allowed names, 2 patterns             |
+----------------------------------------------------------------------------+
| [Blocked names 12] [Allowed names 3] [Patterns 2]                          |
| [Find a name...                    ]                 [Add a blocked name]  |
| ads.example.com            the banner of the news site            [...]    |
| tracker.example.net  (new)                                        [...]    |
+----------------------------------------------------------------------------+
| 1 change                                         [Discard]  [Review and save] |
+----------------------------------------------------------------------------+
```

### The page

- Three tabs, one for each list, with the active tab in `?tab=` (ADR-024.7). A tab with a change or
  an error shows the mark of ADR-024.5.
- The draft is the draft of lists of `lib/drafts/lists-draft.ts`, with the lists `block`, `allow`
  and `regex` (ADR-040). Each list has its own conflict and its own pick, under one tag (ADR-043). One save
  sends each list that changed, and one review lists every change.
- A list is virtual (`lib/virtual.ts`), because it can hold 10,000 names. "Find a name" filters the
  rows of the draft by text, in the browser. The read holds the whole list, so the filter is
  complete.
- Each entry of the draft has a key of the console, set at the read or at the add, and never sent
  (ADR-040.3). The marks, the review and the virtual rows follow that key, not the place. A read
  again keeps the keys of a list that equals the old base by value. So after a 409, or a read during
  the review, the review does not show every entry as removed and added again.
- Each tab has one add button: "Add a blocked name", "Add an allowed name" or "Add a pattern".
- The lists keep the order of the file. A new entry goes at the end, and an entry has no move
  (ADR-040.4). The review searches no move in these lists (ADR-041).

### A name

- A row: the name in the mono face, its note, and a menu with "Edit" and "Remove".
- "Remove" asks first, as on the Blocklists page: "Remove ads.example.com?". Then the row stays,
  struck out, with "Undo", until the save. A pattern is removed the same way.
- The form of a name opens in the form drawer (ADR-049), from "Add a blocked name", "Add an
  allowed name" or "Edit". It has "Name" and "Note". It refuses a name that its list holds
  already. Where the other list holds the name, a line says which name wins. The form of a blocked
  name says "The allowed names hold ads.example.com too, and an allowed name wins.". The form of
  an allowed name says "The blocked names hold ads.example.com too. This allowed name wins.".

### A pattern

- A row: the pattern in the mono face, and one line that says what it does, such as "Blocks A and
  AAAA for kids, as NXDOMAIN" or "Allows every type for every group".
- The form of a pattern opens in the form drawer (ADR-049):
  - "Pattern", in the mono face. The help says that it matches anywhere in the name.
    - "What a match does": "Block" or "Allow". A change to "Allow" takes `mode`, `block_v4` and
      `block_v6` out of the entry, because the server refuses them on an allow rule.
  - "Answer", right under "What a match does": "The answer of the group", with no `mode`, or one
    of the four modes. The two addresses show only for `address`, and another mode leaves them out
    of the entry. For "Allow", the answer and the addresses are grayed out in place (disabled)
    (07.04 task 8i, decision 841). The form keeps what the user typed, so a switch back to
    `address` or to "Block" loses nothing.
  - "Match the names that the pattern does not match": the switch `invert`. Its help says that an
    inverted block blocks every other name.
  - "Types": the query types, one on each line. Empty means every type.
  - "Groups": a check box for each group of `GET /api/clients`. None checked means every group, and
    the entry then leaves out `groups`. A group that the entry names and the read does not hold
    stays, checked. If `GET /api/clients` fails, the field shows only the groups that the entry
    names, checked. It adds "The groups did not load." and the words of the server.
  - "Note".
- Each form tells the drawer whether it holds a change: `nameEdited` of `lib/blocking/names.ts`
  and `patternEdited` of `features/rules/entries.ts` compare it with what it opened with. A change
  that the user takes back is no change: a switch to "Allow" and back, or a group checked off and
  on, also where the group comes back at another place. With a change, the first Cancel, Escape
  or click outside arms "Discard changes", as "The form drawer" of `04-feedback.md` says. A form
  keeps the entry that it opened with, also while its drawer slides out (`nextShown`), so its
  title does not change. "Done" adds or edits only in the open form of its kind (`ruleDone` of
  `features/rules/edits.ts`): a click on "Done" while the drawer slides out does nothing.
- The limits and the closed choices come from the schema `BlockingRegex`. A test holds the members
  to it.

### Review, save and refusals

- The review matches the entries by their keys, and lists each change by entry: an add, a change and
  a removal. A name shows by its `name`, and a pattern by its pattern. Under a changed list is the
  line about comments of ADR-040.3.
- A refusal at a place, such as `regex[0].pattern`, marks that row and opens its tab. Every other
  refusal shows above the tabs with the words of the server (ADR-040.6). That covers a list alone,
  such as `block`, and a member alone. A member of a pattern can have the name of a single setting,
  such as `mode`, `block_v4` or `block_v6`. It still goes above the tabs.
- A 413 `body-too-large` shows the words of the server above the tabs.
- A place in a refusal of the check, such as `regex[1].pattern`, marks the line of that entry in the
  review (ADR-040.6). The review shows in the form drawer, with "Back". "Back" then opens the tab of
  the entry, marks its row and moves the focus to its menu button. Every other refusal of the check shows above the list of the review.
- A refusal above the list of the review also shows the `file` and the `setting` that it names, each
  with its label "File" and "Setting" (`placeOfProblem` of `lib/drafts/problems.ts`). The review is
  `ListsReview`, which the Blocklists page shares.
- After "Back", a refusal of "Save changes" that names no row shows above the tabs with the same
  lines, through `RefusalLines` of `components/forms/list-parts.tsx`. `refusalAbove` of
  `lib/drafts/lists-draft.ts` picks it: a refusal with no key, or with a key that names no row of
  the three lists, such as after "Take the list of revision N" of its list. A refusal of the check
  that names no row goes when the review closes (ADR-040.6).
- A refusal that names a row shows under that row. If "Find a name" hides the row, the words of the
  server show above the list of its tab, through `RefusalLines`, also above the empty state.
  `hiddenRefusal` of `features/rules/entries.ts` picks it from the rows before and after the filter.
  A refusal of a row of another tab shows in that tab only. These lines come and go as the user
  types, so they have no alert role (`live` false), and a screen reader does not read them out.
- A 409 reads the lists again and keeps the edits. A conflict is on a whole list (ADR-033).

### The states of the page

- Loading: gray rows. An error: the words of the server and "Try again".
- The empty state of a tab says what goes there: "No blocked names yet.", "No allowed names yet.",
  "No patterns yet.". It has words only, and the add button of the tab stays above the list.
- A viewer sees the lists and the filter, with no add button, no menu and no save bar (ADR-007).

### Words on the screen

| Key                              | Text                                                                                        |
| -------------------------------- | ------------------------------------------------------------------------------------------- |
| `rules.title`                    | Rules                                                                                       |
| `rules.totalBlock`               | {{count, number}} blocked names                                                             |
| `rules.totalAllow`               | {{count, number}} allowed names                                                             |
| `rules.totalRegex`               | {{count, number}} patterns                                                                  |
| `rules.tab.block`                | Blocked names                                                                               |
| `rules.tab.allow`                | Allowed names                                                                               |
| `rules.tab.regex`                | Patterns                                                                                    |
| `rules.tabs`                     | Lists of rules                                                                              |
| `rules.find`                     | Find a name                                                                                 |
| `rules.addBlock`                 | Add a blocked name                                                                          |
| `rules.addAllow`                 | Add an allowed name                                                                         |
| `rules.addRegex`                 | Add a pattern                                                                               |
| `rules.edit`                     | Edit                                                                                        |
| `rules.remove`                   | Remove                                                                                      |
| `rules.askRemove`                | Remove {{entry}}?                                                                           |
| `rules.undo`                     | Undo                                                                                        |
| `rules.emptyBlock`               | No blocked names yet.                                                                       |
| `rules.emptyAllow`               | No allowed names yet.                                                                       |
| `rules.emptyRegex`               | No patterns yet.                                                                            |
| `rules.noMatch`                  | No entry holds {{text}}.                                                                    |
| `rules.dialog.name`              | Name                                                                                        |
| `rules.dialog.note`              | Note                                                                                        |
| `rules.dialog.nameTaken`         | This list holds this name already.                                                          |
| `rules.dialog.nameRemoved`       | This list holds this name, struck out. Click "Undo" on its row to keep it.                  |
| `rules.dialog.allowWins`         | The allowed names hold {{name}} too, and an allowed name wins.                              |
| `rules.dialog.blockedToo`        | The blocked names hold {{name}} too. This allowed name wins.                                |
| `rules.dialog.pattern`           | Pattern                                                                                     |
| `rules.dialog.action`            | What a match does                                                                           |
| `rules.dialog.invert`            | Match the names that the pattern does not match                                             |
| `rules.dialog.answer`            | Answer                                                                                      |
| `rules.dialog.groupAnswer`       | The answer of the group                                                                     |
| `rules.dialog.types`             | Types                                                                                       |
| `rules.dialog.groups`            | Groups                                                                                      |
| `rules.dialog.groupsUnread`      | The groups did not load.                                                                    |
| `rules.dialog.actionOf.block`    | Block                                                                                       |
| `rules.dialog.actionOf.allow`    | Allow                                                                                       |
| `rules.dialog.modeOf.zero`       | The zero address                                                                            |
| `rules.dialog.modeOf.nodata`     | No data                                                                                     |
| `rules.dialog.modeOf.nxdomain`   | NXDOMAIN                                                                                    |
| `rules.dialog.modeOf.address`    | The addresses below                                                                         |
| `rules.dialog.block_v4`          | IPv4 address                                                                                |
| `rules.dialog.block_v6`          | IPv6 address                                                                                |
| `rules.dialog.help.action`       | An allow rule takes no answer and no address.                                               |
| `rules.dialog.help.answer`       | What a blocked name gets. With the answer of the group, the group decides.                  |
| `rules.dialog.help.address`      | Give one address or both. A question of the other type gets an empty answer.                |
| `rules.dialog.help.types`        | One query type on each line, such as A or AAAA. Empty means every type.                     |
| `rules.rowActions`               | Actions of {{entry}}                                                                        |
| `rules.mark.new`                 | new                                                                                         |
| `rules.mark.changed`             | changed                                                                                     |
| `rules.mark.removed`             | removed                                                                                     |
| `rules.conflict`                 | Another change of blocking.toml came first, in revision {{revision}}.                       |
| `lists.keepMine`                 | Keep your list                                                                              |
| `lists.takeTheirs`               | Take the list of revision {{revision}}                                                      |
| `rules.pickFirst`                | Pick a list first in each tab that shows a newer revision.                                  |
| `rules.reviewAbout`              | "Save changes" sends each list that changed to the server.                                  |
| `rules.dialog.about`             | Nothing goes to the server before "Save changes".                                           |
| `rules.dialog.editTitle`         | Change {{name}}                                                                             |
| `rules.dialog.help.name`         | It covers the names under it too, so ads.example.com also covers img.ads.example.com.       |
| `rules.dialog.help.note`         | Why you added the name, for whoever reads blocking.toml later. The server does not read it. |
| `rules.summary.block`            | Blocks {{types}} for {{groups}}                                                             |
| `rules.summary.blockAs`          | Blocks {{types}} for {{groups}}, as {{answer}}                                              |
| `rules.summary.blockInverted`    | Blocks {{types}} for {{groups}} where the pattern does not match                            |
| `rules.summary.blockInvertedAs`  | Blocks {{types}} for {{groups}} where the pattern does not match, as {{answer}}             |
| `rules.summary.allow`            | Allows {{types}} for {{groups}}                                                             |
| `rules.summary.allowInverted`    | Allows {{types}} for {{groups}} where the pattern does not match                            |
| `rules.summary.everyType`        | every type                                                                                  |
| `rules.summary.everyGroup`       | every group                                                                                 |
| `rules.summary.mode.zero`        | the zero address                                                                            |
| `rules.summary.mode.nodata`      | no data                                                                                     |
| `rules.summary.mode.nxdomain`    | NXDOMAIN                                                                                    |
| `rules.summary.mode.address`     | {{addresses}}                                                                               |
| `rules.summary.mode.addressNone` | an address, with none set                                                                   |

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                         | Text                                                                                                                                                                                                                                                                                                                                          |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rules.dialog.help.pattern` | A regular expression, a short text that describes the shape of a name. It matches anywhere in the name, in lower case and with no dot at the end. A dot alone matches any character, so write \. for a dot. For example, ads\. matches img.ads.example.com, and ^ads\. matches only a name whose first label is ads, such as ads.example.com. |
| `rules.dialog.help.invert`  | An inverted block blocks every name that the pattern does not match, and an inverted allow allows every such name. For example, an inverted block of ^school\. for the group kids blocks every name whose first label is not school.                                                                                                          |
| `rules.dialog.help.groups`  | The groups of the Devices page that the rule applies to. None checked means every group. For example, check only kids to block a pattern for the devices of that group alone.                                                                                                                                                                 |

A text with a count also has a form for one, in the key that ends in `_one`. In a summary line,
`{{types}}`, `{{groups}}` and `{{addresses}}` are lists that join in the form of the language, and
`{{answer}}` is the text of one `rules.summary.mode` key. The help of each member is finished in its
task.

## Tasks

- [x] Write the members of a name and of a pattern with their schema tests, the summary line of a
      pattern and the filter of the rows. Write the rule that takes the mode and the addresses out
      of an allow rule. All go in `features/rules/`, with their tests. About 350 lines.
- [x] Move the draft of the Blocklists page into a draft of lists in `lib/drafts/lists-draft.ts`,
      with its hook `hooks/use-lists-edit.ts`. Each list has its own base, conflict and pick, under
      one tag, one save and one review (ADR-043). The sources are the case of one list. The tests of the
      draft move to `tests/lib/drafts/lists-draft.test.ts`, with tests of two lists at once.
- [x] Build the page with the names, read-only: the route, the row of Rules in the sidebar table
      of `05-page-map.md`, `nav.rules` in `common.json`, and the counts of
      `tests/lib/navigation.test.ts`. Build the three tabs, the virtual list, the filter and the
      empty states. About 350 lines.
- [x] Build the dialog of a name, the question of a removal with "Undo", the save bar and the
      review. Test that an added entry changes the totals. Add the edits of a name to
      `manual/rules.md`. About 350 lines.
- [x] Build the dialog of a pattern, with the groups of `GET /api/clients`. Add the words test of
      the page. Extend `manual/rules.md` with the edits of a pattern. About 350 lines.
- [x] When "Find a name" hides the row that a refusal names, show the words of the server above
      that list. Write a pure helper in `features/rules/`, with Node tests for a row that the
      filter hides, a row that it keeps, and a row of another list.
- [x] Say in the help of "Pattern" what a regular expression is and that a dot needs a backslash,
      give "Match the names that the pattern does not match" an example, and name the Devices page
      in the help of "Groups" (the maintainer, 2026-11-06, decision 241).

## Testing

- `tests/features/rules/page.test.tsx` renders the page under Vitest (ADR-088), with the OpenAPI
  document of the fixture, while it loads and after its read failed. In each, the page shows
  "Import from a file", and "Export" with "Export blocked names" and "Export allowed names"
  (ADR-089).
- `tests/features/rules/entries.test.ts`: the members against the fixture. A pattern with no groups and no types, and a mode that leaves the
  addresses out of the entry. The action allow leaves `mode`, `block_v4` and `block_v6` out of the
  entry. A switch to allow and back gives the read, and so does a group checked off and on.
  `patternEdited`: no change after a switch to allow and back, or a group checked off and on. The
  groups compare as a set, both ways, so a group named twice counts once.
- `tests/features/rules/entries.test.ts` also holds `hiddenRefusal`: a row that the filter hides
  gives the refusal, and a row that it keeps, a row of another list and no row give none.
- `tests/features/rules/page-screen.test.tsx`, rendered: a refusal of a save under a row that the
  filter hides shows once, above the rows, and above the empty state where no row is left. "Export" shows for every role, and "Import from a file"
  for a writer alone. The import waits while the draft holds a change, sends the text of the file
  with the tag of the read, and opens the tab of its list. A refusal of the import shows its line,
  its file and its setting in the review.
- `tests/features/rules/edits.test.ts`: `ruleDone` adds or edits only in the open form of its
  kind, and does nothing with no open form, as while a drawer slides out.
- `tests/lib/blocking/names.test.ts`: a name taken in its list, a name struck out, and a name in
  the other list. `nameEdited`: a change taken back is no change, and the name that the query log
  fills in is none (`nameOpened`). The form of a name is `components/forms/name-dialog.tsx`, and its rules are
  in `lib/blocking/names.ts`, in the core, so the query log can open it too (ADR-048).
- `tests/lib/drafts/lists-draft.test.ts`, shared with `02-blocklists.md`: two lists at once. A
  save sends only the lists that changed. A refusal at a place in the second list marks its entry.
  A read over the edit of one list is a conflict of that list alone, and the other list takes the
  read. Each list takes its own pick, and the last pick brings the tag of the new read.
- `tests/lib/drafts/list-changes.test.ts`, shared with `02-blocklists.md`: the removal of the
  first of three patterns gives exactly one removal. Two patterns with the same text stay apart by
  their keys.
- `tests/lib/drafts/problems.test.ts`, shared with `02-blocklists.md`: `fieldOfProblem` with the
  scope `regex` gives null for `mode`. `entryOfProblem` of `regex[0].pattern` gives the first
  pattern. A refusal of the check at `regex[1].pattern` gives the key of the second sent pattern,
  for the line of the review.
- `tests/features/rules/summary.test.ts`: the line of a block, an allow, an inverted rule, a rule with
  types and groups, and a rule with an address.
- `tests/features/rules/words.test.ts`: holds `common.json` to the table above.
- `tests/features/rules/page-focus.test.tsx`, rendered: the "Undo" of a removed name takes the
  focus, and after "Undo" the menu of its row. A question that closes with no removal gives the focus
  back to the menu. An add gives the focus back to its button, and an edit to the menu of its row.
- By hand, against a scratch server: an add, an edit and a removal in each tab, and the filter with
  10,000 names. A refused pattern, a 409, and a 413 from long names and long notes. A viewer, the
  keyboard, both themes and 360 px.
