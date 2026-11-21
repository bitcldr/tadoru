# The Devices

## What

The devices page shows each device that `clients.toml` names on the server, with its group and
the addresses that pick it. It also shows each group and its policy: whether it blocks, which
lists it uses, its own rules and its answer to a blocked name. It does not poll.

An operator or an admin adds, edits and removes a device and a group on the page. Each change
goes into a draft. The review checks the draft with the server, and "Save changes" sends one
`PATCH /api/clients`. A viewer sees the same tables with no edit control (ADR-007).

## Why

A user who sees a blocked query on the query log needs to know which group the device is in, and
what that group blocks. Without this page, the user must read `clients.toml` on the server. To
name a new device or to change a group, the user had to edit that file on the server too.

## Routes

| Route                     | Role               | What the page does with the answer                            |
| ------------------------- | ------------------ | ------------------------------------------------------------- |
| `GET /api/clients`        | Any role           | Shows the two tables, and starts the draft from `file`        |
| `POST /api/clients/check` | Operator and admin | Checks the draft as the review opens (ADR-036)                |
| `PATCH /api/clients`      | Operator and admin | Saves the lists of the draft that changed                     |
| `GET /api/blocking`       | Any role           | Gives the ids of the lists and the patterns that name a group |

- `GET /api/clients` answers `ClientPolicy`, with an `ETag` of the revision. It has three parts:
  - `clients`: `[{ name, group, addresses, subnets, arrived_on }]`, `default` first. `default` is
    every device that no entry of `clients.toml` names. Its three lists of selectors are empty.
    A selector is an address, a subnet or a listening address that picks the device.
  - `groups`, `default` first. Each group has `name`, `sources` (`all` or `named`),
    `resolved_sources`, `blocking`, `blocks` and `allows`. A group can also have `mode`:
    `zero`, `nodata`, `nxdomain` or `address`. The other optional parts are `block_v4`,
    `block_v6`, `cname_blocking`, `canary` and `private_relay`. An absent part means that
    `blocking.toml` decides.
  - `file`: `clients.toml` as the running revision holds it, in the shape that `PATCH` takes back.
    It holds the lists `client` (`ClientsClient`) and `group` (`ClientsGroup`). A key that an entry
    leaves out is `null`, and a list that the file leaves out is absent.
- `readDevices(signal?, send?)` in `lib/api/devices.ts` reads it. `devicesQuery()` there is its
  query, under `["settings", "clients"]`, with the tag of the read in its data
  (`07-server-state.md`). The devices page, the dialog of a pattern and the question before the
  removal of a blocklist watch it.
- `PATCH /api/clients` takes `ClientsPatch`: `client`, `group`, or both. Each list goes whole and
  replaces every block of it. A list that the body leaves out stays as it is. A `null` member is
  left out of the file, so an entry of the read sent back as it came changes nothing. The comment
  lines above each block stay at their place in the list, and the comment lines inside a block are
  lost. The server checks the two lists together and against `blocking.toml`.
- `POST /api/clients/check` takes the same JSON body with the same `If-Match` and
  `Idempotency-Key`, and answers `CheckedChange`. It changes nothing.
- A stale `If-Match` answers 409 `stale-revision`, on the save and on the check. This server sends
  no 412. A refusal is 422, with `file`, `setting` and `line`. "Review, save and refusals" below
  says where each refusal shows.
- `PUT /api/clients` replaces the file with TOML text, and `GET /api/clients` with
  `Accept: text/plain` answers that text. The page uses neither, because the console edits
  configuration in forms with `PATCH` only (ADR-008).
- `GET /api/blocking` is `settingsQuery("blocking")` of `lib/api/settings.ts`. The form of a group
  takes the ids of `source` from it, and the question before the removal of a group takes the
  patterns of `regex` that name the group.

## Design

```
+------------------------------------------------------------------------------------+
| Devices                                                               [Read again] |
| The devices that the server names, and the policy of each group.                   |
|                                                                                    |
| [ Devices 128 (pencil) | Groups 4 ]                                                |
|                                                                                    |
| [(search) Name, address or group   (x)]  [Group: kids x]           [Add a device]  |
| The search hides 1 device with changes or a refusal.  [Show it]                    |
+------------------------------------------------------------------------------------+
| Device               Group     Picked by                                           |
| kids-tablet   (new)  kids      192.168.1.20                                  [...] |
| guest-network        default   192.168.20.0/24  2001:db8:20::/64             [...] |
| iot                  default   Arrived on 10.0.5.53                          [...] |
+------------------------------------------------------------------------------------+
| 1–50 of 128                      Rows per page [50 v]  [< Previous]  [Next >]      |
| Changes on page [3]                                                                |
+------------------------------------------------------------------------------------+
| 1 change                                             [Discard]  [Review and save]  |
+------------------------------------------------------------------------------------+

The tab "Groups":

| [ Devices 128 (pencil) | Groups 4 ]                                                |
|                                                                     [Add a group]  |
+------------------------------------------------------------------------------------+
| Group     Devices  Blocking  Lists        Own rules             Answer             |
| default   3        On        All lists    None                  Default      [...] |
| kids      1        On        hagezi-pro   2 blocked, 1 allowed  NXDOMAIN     [...] |
|           Also: Tests the names inside an answer. Blocks Private Relay.            |
+------------------------------------------------------------------------------------+
```

The design stays small, so a change after the review is cheap. The two tables are two tabs, so a
long list of devices does not push the groups out of sight (decision 487).

### The tabs

- The tabs "Devices" and "Groups" sit under the header, in that order, with `PageTab` of
  `components/shell/page-tab.tsx`, as on the Rules page. `DEVICE_TABS` of `features/devices/tabs.ts`
  lists them. Each tab shows its count in gray tabular figures (`tabCounts`): the devices of the
  draft, and the rows of the groups table, the built-in `default` too. A removed entry does not
  count, because the save takes it out, and "Every other device" is not one device.
- The page keeps one draft, one save bar and one review for both tabs. A tab with a change, a
  conflict or a refusal shows the mark of `TabMarkIcon` of `components/forms/tab-mark.tsx`, as the
  tabs of the settings pages and of the Rules page do (ADR-024.5), with the words "Has changes",
  "Has a conflict" or "Has an error" for a screen reader. `deviceTabMarks` gives one mark a tab:
  the refusal of an entry of its list first, then a list that waits for a pick, then a change.
- The route reads `tab`, `q`, `group`, `page` and `size` of the query string as text
  (`devicesSearch`, the `validateSearch` of the route). `viewOf` turns them into the view: a value
  that the page does not know gives the default, which is the tab "Devices", no search, every group,
  the first page and 50 rows. Any whole number from 1 is a page, and a page past the end shows the
  last page. `devicesHref` leaves each default out of the address.
- A click on a tab, a letter of the search, the cross of the group, a page and a size replace the
  address, as the tabs of ADR-024.7 do. So Back leaves the page, and a link, a reload and Back to
  the page keep the view. The five keys are view keys of the leave guard (`lib/leave-guard.ts`), so
  a move between them does not ask "Leave this page?".
- The tab "Groups" holds "Add a group" on the right, for an operator and an admin, then the groups
  table. "The search and the pages" below gives the tab "Devices".
- A refusal above the tabs, the problem of a failed read and the save bar belong to both tabs. The
  line of a conflict shows at the top of the tab of its list.
- A refusal that names an entry opens the tab of that entry when the review closes with "Back"
  (`tabOfKey`), also the refusal of a save. On the tab "Devices", it opens the page of the entry
  (`placeOfKey` of `features/devices/search.ts`). The search and the group stay where they keep
  the entry, and go else. The focus then moves to the menu button of the row, or its "Undo", once
  the row is drawn. A row with neither, such as a row of a viewer, gives the focus to its first link,
  and else to the table. Where the row already shows on the open tab and page, the focus goes to
  it at once, and a row with no control leaves the focus on "Review and save".

### The search and the pages

- The tab "Devices" opens with a toolbar: the search field and the chip of a group on the left, and
  "Add a device" on the right, for an operator and an admin. The table follows, then the pager.
- The search is one field, "Find a device by its name, an address or its group", with the
  placeholder "Name, address or group" and a button "Clear the search" while it holds text. It
  keeps the rows whose name, address, subnet, listening address or group holds the text, in any
  case (`matches` and `searchRows` of `features/devices/search.ts`). The row "Every other device"
  matches its words and `default`. The search runs in the browser over the rows of the draft,
  because `GET /api/clients` gives the whole list, and the list is small. The server has no search.
- The field keeps the text that the user types, and the address follows it. A new `q` of the
  address, such as Back, takes the field. A new search goes to the first page. The cross of the
  field gives the focus back to the field.
- The count of devices of a group in the groups table is a link (`groupDevicesHref`). It opens the
  tab "Devices" with `?group=` and no search, and keeps the rows a page. The table then keeps
  exactly the devices of that group, by its name, before the text of the search (`inGroup`): a
  group `kids-teen` and a device `kids-laptop` of another group stay out. "Every other device" is a
  device of `default`. A removed device is no longer in its group, so the view of the group leaves
  it out, and the line of hidden changes counts it. So the rows match the count of the link. A count
  of 0 is no link. The table takes the focus after the link.
- The group shows as a chip beside the field: "Group: kids" with a cross. The cross shows every
  group again, and gives the focus to the field.
- The filter and the pages are pure functions of `search.ts`, so a test of Node reaches them.
  TanStack Table draws the rows of the page that they give.
- A page holds 50 named devices (`PAGE_SIZE`), and the user can pick 25, 50 or 100. The row "Every
  other device" follows the last device of the last page, and does not count. The pager says
  "51–100 of 128", with "Rows per page", "Previous" and "Next", as the records table of a zone
  does. It shows only when more than 25 devices show after the search (`pagerShows`). A new size
  keeps the first device of the page on the screen (`pageOfStart`). `pagePlace`, `pageMoves` and
  `pageOfStart` are in `lib/pages.ts`, which the records table of a zone uses too.
- After "Previous", "Next", a page of the line of changes and a new size, the top of the table
  comes into view where the page had scrolled past it, and the box of the table takes the focus,
  because the button that moved can be disabled or gone. The records of a zone do the same.
- A line under the pager offers each other page that holds a change or a refusal
  (`changedPages`), as the records table of a zone does.
- A new device goes to the end of the list. When its form closes after "Done", the page opens the
  page of the new device, drops the search and the group where they hide it, and moves the focus to
  its menu (`placeOfKey`).
- When the form of an edit closes after "Done", the focus goes back to the menu button of its row.
  Where the search or the group now hides the row, the box of the table takes the focus, and where
  no row is left, the open tab does.
- A search that keeps no row says so: "No device matches kids.", "No device is in the group kids."
  or "No device of the group kids matches tv." (`noMatchPhrase`), with "Clear the search", which
  clears the text and the group and gives the focus to the field. A device with a change or a
  refusal that the search or the group hides counts in a line above the table (`hiddenChanges`),
  such as "The search hides 2 devices with changes or a refusal.", with "Show them". The button
  clears the search and the group, opens the page of the first such device, and moves the focus to
  its row.

### The draft

- The draft is the draft of lists of `lib/drafts/lists-draft.ts` (ADR-043), with two lists:
  `client` and `group`. Each list has its own base, conflict and pick, under one tag, one save
  and one review. A save sends each list that changed, and only those.
- The bases come from `file` of the read, not from `clients` and `groups`. The page shows what the
  file says, and edits that. `groups` gives only what the file does not hold: `resolved_sources`
  of a group on `all`, and the policy of the built-in group `default`.
- Each entry has a key of the console, set at the read or at the add, and never sent (ADR-040.3).
  The marks, the "Undo" of a removal and the review follow that key.
- `useListsEdit` of `hooks/use-lists-edit.ts` runs the draft, with `useReducer` over `listsStep` of
  `lib/drafts/lists-steps.ts`. It takes the file as a parameter,
  `ListsFile` of `lib/drafts/lists-save.ts`. The parameter holds the name of the file, the query
  with the tag, the change and the check. It also holds the place of the lists in the read:
  `settings` for `blocking.toml`, and `settings.file` for `clients.toml`. `CLIENTS_LISTS` reads
  with the query of `devicesQuery`, with no `select`, and saves with `changeDevices` and
  `checkDevices` of `lib/api/devices.ts`. The Blocklists and Rules pages pass `BLOCKING_LISTS`, and
  do not change otherwise. The draft keeps the name of the file in its state, for the refusals and
  the check.
- The lists keep the order of the file. A new entry goes at the end. An entry has no move, because
  the order of `[[client]]` and of `[[group]]` changes no answer, and the review searches no move
  (ADR-041).
- The save bar, the leave guard, the resends and the key of a save are those of the lists of
  `blocking.toml` (ADR-023, ADR-040).

### The devices table

- `deviceRows(draft, read)` in `features/devices/view.ts` gives the devices of the draft in the
  order of the file, each removed device at its place. The table shows a page of them, after the
  search. The row "Every other device" comes last, with the group `default`, because it is not one
  device. Its menu holds "Search lists for this device" alone (decision 181).
- "Device": the name in the mono face. A changed row has a mark at its left edge, with the word
  "new", "changed" or "removed" for a screen reader, as on the Blocklists page.
- "Group": the `group` of the entry, or `default` where the entry names none.
- "Picked by": each address and each subnet in the mono face, in the order of the entry, then each
  listening address after the words "Arrived on". The values wrap. On a narrow screen the column
  goes, and the values take a line of their own under the row, after the words "Picked by".
- Each address that the read holds for the device is a link to the query log with `?device=` and
  that address, in the form of the read. Two texts are one address where `addressForm` of
  `lib/address-form.ts` gives them one form, such as `2001:0DB8::7` and `2001:db8::7`. Its label
  for a screen reader is "Show the queries of 192.168.1.20". A subnet and a listening address are
  no link, because the query log filters by one address. A new or changed entry has no link until
  the save, because the server does not use it yet. A removed entry keeps its links, because the
  server still uses it.
- The menu of a row holds "Edit", "Search lists for this device" and "Remove". The search item
  opens Search lists with `?client=` and the name of the device. A new or changed device gets it
  after the save, because the server does not know it before. "Remove" asks first: "Remove kids-tablet?", with
  "After the save, the queries of this device show as Every other device.". The row then stays,
  struck out, with "Undo", until the save.
- After a removal, the focus moves to the "Undo" of the row. After "Undo", it moves to the menu
  button of the row.

### The form of a device

```
+----------------------------------------+
| Add a device                       [x] |
+----------------------------------------+
| Name                                   |
| [kids-tablet                         ] |
| Lower case letters, digits and         |
| hyphens. The query log shows it.       |
|                                        |
| Group                                  |
| [kids                              v ] |
|                                        |
| Addresses                              |
| [192.168.1.20                        ] |
| [                                    ] |
| One address on each line.              |
|                                        |
| Subnets                                |
| [                                    ] |
| One subnet on each line, such as       |
| 192.168.20.0/24.                       |
|                                        |
| > Listening addresses of this server   |
+----------------------------------------+
|                    [Cancel]  [Done]    |
+----------------------------------------+
```

- "Add a device" and "Edit" open the form in the form drawer (ADR-049). The title is "Add a
  device" or "Edit kids-tablet".
- "Name" (`name`), in the mono face. The help says that the query log shows the name. In the form
  of "Edit", a second help line says: "A new name shows on new queries only. The query log keeps
  the old name on the old ones."
- "Group" (`group`): a select of the groups of the draft, `default` first. `default` leaves
  `group` out of the entry. A removed group is not in the select. The entry can name a group that the
  draft does not hold. That group stays in the select, with "(not in this file)", and the server
  names the refusal.
- "Addresses" (`addresses`) and "Subnets" (`subnets`): one value on each line, in the mono face.
  The form takes out the spaces at the ends and the empty lines.
- "Listening addresses of this server" (`arrived_on`) is a disclosure, closed unless the entry
  holds one. Its help says: "A query that arrives on one of these addresses of this server is this
  device. Use it to name a network rather than a machine."
- "Done" refuses these inputs, with the words under the field:
  - An empty name, the name `default`, or a name that another entry of the draft holds.
  - A name that does not match the rule of the schema `ClientsClient`.
  - A device with no address, no subnet and no listening address.
  - More than 64 values in the three fields together.
- The server checks each address and each subnet. The form does not parse them, so the words of
  the server show on a refusal.
- The form of a group refuses more than 1000 names in a field, and "Address" with no address.
  "Words on the screen" holds the words of each check of "Done".
- An entry keeps the members that the console does not know (ADR-033.4). An empty field is left
  out of the entry. An entry of the read keeps a `null` member as the read gave it. So an entry
  that the user did not change equals the read.
- `deviceEdited` of `features/devices/entries.ts` compares the inputs with those that the form
  opened with. With a change, Cancel arms "Discard changes", as "The form drawer" of
  `04-feedback.md` says. While the drawer slides out, the page keeps the entry that the form opened
  with (`nextShown`). "Done" adds or edits only while the form is open (`takesDone`).
- A failed "Done" moves the focus to the first input with an error.

### The groups table

`groupRows(draft, policy)` gives one row for each group, `default` first, then the groups of the
draft in the order of the file. Each text is a `Phrase`.

- Where the file holds no group `default`, the row `default` takes the policy of `groups[0]` of
  the read, the built-in group.
- Devices: the count of the devices of the draft in the group. The row "Every other device"
  counts as one device of `default`.
- Blocking: "On", or "Off" in `ochre`. Off means that the group blocks nothing.
- Lists: "All lists" for `sources` `all`. For a group of the read, the ids of `resolved_sources`
  show in small text under it. For `named`, the ids. An empty list says "No lists".
- Own rules: "2 blocked, 1 allowed", from the lengths of `block` and `allow`, or "None".
- Answer: with no `mode`, "Default". Else "Zero address", "No data", "NXDOMAIN", or "Address" with
  `block_v4` and `block_v6` in the mono face. Another mode shows the word of the server.
- A line "Also" names each extra part that the group sets: `cname_blocking`, `canary` and
  `private_relay`. An absent part is left out, because `blocking.toml` decides it.
- The menu of a group holds "Edit" and "Remove". The menu of `default` holds "Edit", and also
  "Use the built-in policy" where the file holds a group `default`.
- A changed row has the mark of a changed row, as in the devices table.

### The form of a group

```
+----------------------------------------+
| Edit kids                          [x] |
+----------------------------------------+
| Name                                   |
| kids                                   |
|                                        |
| [x] Block for this group               |
|                                        |
| Lists                                  |
| ( ) Every list, also the ones added    |
|     later                              |
| (o) Only these lists                   |
|     [x] hagezi-pro                     |
|     [ ] oisd-small                     |
|                                        |
| Blocked names                          |
| [games.example.net                   ] |
| [video.example.net                   ] |
| One name on each line. A name covers   |
| the names under it.                    |
|                                        |
| Allowed names                          |
| [school.example.org                  ] |
|                                        |
| Answer to a blocked name               |
| [NXDOMAIN, the name does not exist v ] |
|                                        |
| > More of the answer                   |
+----------------------------------------+
|                    [Cancel]  [Done]    |
+----------------------------------------+
```

- "Add a group" and "Edit" open the form in the form drawer (ADR-049). The title is "Add a group"
  or "Edit kids".
- "Name" (`name`), in the mono face, is an input only for a new group. The name of a group does
  not change after its add (decision 156). The form refuses an empty name and a name that
  another group of the draft holds. It also refuses `default` for a new group, and a name that
  does not match the rule of the schema `ClientsGroup`.
- "Block for this group" (`blocking`): a switch, on by default. Off writes `false`. On leaves the
  member out for a new group, and keeps it as the read gave it for a group of the read. The help
  of off says: "The server blocks nothing for the devices of this group, also not the names
  below."
- "Lists" (`sources`, required by the server):
  - "Every list, also the ones added later" writes `"all"`.
  - "Only these lists" writes a list of ids. It shows a check box for each id of `source` of
    `GET /api/blocking`, in the order of that file. None checked writes `[]`, and a line says "No
    lists. The server still blocks the names below and those of the Rules page."
  - The ids keep the order of the entry. A newly checked id goes at the end.
  - An id that the entry names and the read does not hold stays, checked.
  - A word of `sources` other than `all`, from a later server, stays as the read gave it until the
    user picks one of the two choices.
  - If `GET /api/blocking` fails, the field shows only the ids that the entry names, checked. It
    adds "The lists did not load." and the words of the server.
- "Blocked names" (`block`) and "Allowed names" (`allow`): one name on each line, in the mono
  face, 1000 at most each. The form takes out the spaces at the ends and the empty lines. An empty
  field leaves the member out. These names have no note, unlike the names of the Rules page.
- "Answer to a blocked name" (`mode`): "The answer of blocking.toml", which leaves `mode` out, or
  one of the four modes, each with its plain words, such as "NXDOMAIN, the name does not exist".
  The two addresses, "IPv4 address" (`block_v4`) and "IPv6 address" (`block_v6`), show only for
  "Address". A change away from "Address" takes both out of the entry, because the server refuses
  an address with another mode (ADR-040.7). The form keeps what the user typed, so a switch back
  loses nothing. "Done" refuses "Address" with no address.
- "More of the answer" is a disclosure, closed unless the entry sets one of its parts. It has three
  selects. Each one offers "As blocking.toml says", which leaves the member out, and two values:
  - "Test the names inside an answer" (`cname_blocking`): "Yes" or "No".
  - "Tell Firefox that this network filters DNS" (`canary`): "Yes" or "No".
  - "Private Relay of Apple" (`private_relay`): "Block" or "Allow".
- An entry keeps the members that the console does not know, and an entry that the user did not
  change equals the read, as for a device.
- `groupEdited` of `features/devices/entries.ts` tells the drawer whether the form holds a change.
  A change that the user takes back is no change, also a list checked off and on that comes back
  at another place. The checked lists count only under "Only these lists", and the two addresses
  only under "Address", because the entry leaves them out under another choice.
- The form of the built-in `default` opens with the values of `groups[0]` of the read: `sources`
  `all`, blocking on, no names and no answer of its own. "Done" adds an entry `default` to the list
  `group` only where the inputs differ from those values.

### The removal of a group

- "Remove" on a group that devices of the draft are in shows a dialog with no removal: "kids still
  has 2 devices", with "Move kids-tablet and kids-phone to another group first. The server refuses
  a device whose group is gone." and "Close" (decision 155).
- "Remove" on a group with no device asks first: "Remove kids?", with "After the save, the
  policy of this group is gone.". Where a pattern of `blocking.toml` names the group, the question
  also says: "A pattern of the Rules page names kids. The server refuses the save until the pattern
  stops naming it." with the pattern in the mono face. If `GET /api/blocking` fails, the question
  has no line about patterns, and the server still refuses such a save.
- "Use the built-in policy" on `default` asks first: "Use the built-in policy for default?", with
  "After the save, the group default uses every list and the answer of blocking.toml.". It
  removes the entry `default` from the list `group`.
- A removed row stays, struck out, with "Undo", until the save. The focus moves as for a device.
- A removed group leaves the select "Group" of the form of a device. "Undo" puts it back.

### Review, save and refusals

- "Review and save" opens the review in the form drawer, with "Back" (`ListsReview` of
  `components/forms/list-parts.tsx`). The review sends `POST /api/clients/check` as it opens
  (ADR-036). It lists each change by entry: "Add kids-tablet", "Change kids: block, mode",
  "Remove old-laptop". It names a device and a group by `name`. Under a changed list is the line
  about comments of ADR-040.3.
- The check and the save find the entry of a refusal by its `setting` (`entryOfProblem` of
  `lib/drafts/problems.ts`, which takes the name of the file):
  - A place, such as `client[2].subnets` or `group[0].nosuch`, names the entry at that place of
    the sent list (ADR-040.6).
  - `group.kids.sources` and each `group.<name>.<member>` name the group of that name in the sent
    list. The server writes the name, and a name is unique, so the console guesses nothing.
- A refusal that names an entry marks its row with the words of the server, and an error mark at
  its left edge. In the review, it marks the line of that entry, and "Back" moves the focus to the
  menu button of its row.
- Every other refusal shows above the tabs with the words of the server, and with the
  lines "File" and "Setting" (`RefusalLines`). That covers the list alone, such as `client` or
  `group`, and a member alone, such as `name` or `subnets`. The `detail` then names the entry.
  Most refusals of a device are of this kind today. The row "The place of an entry, such as
  `client[2].subnets`" of `docs/99-reference/server-requests.md` asks the server for the place. A
  refusal whose `file` is `blocking.toml`, such as `regex[0].groups`, adds a link to the Rules page.
- A 409 `stale-revision` reads the file again and keeps the edits. A list with no edit takes the
  new read at once. A list with edits waits for a pick, with "Keep your list" and "Take the list of
  revision N" at the top of its tab (ADR-042, ADR-043). The review shows the line of a stale check.
- A 413 `body-too-large` shows the words of the server above the tabs.
- After `saved`, the page reads `GET /api/clients` again, and the draft starts from the new read.

### The states of the page

- The page reads on open and on "Read again". It does not poll, because ADR-009 names only the
  overview and the query log.
- Loading: gray rows. An error: the words of the server and "Try again".
- If the draft holds no device, `isUnnamed(draft)` is true. In place of the search and the devices
  table, the tab "Devices" shows "No devices are named yet." For an operator, "Add a device" is
  under the line. For a viewer, a second line says "An operator or an admin can name them on this
  page." The tab "Groups" still shows the groups table.
- A viewer sees "Read again" and the two tabs with the search and the pages, with the links of the
  addresses and of the counts of devices, and no add button and no save bar (ADR-007). The menu of
  a device holds "Search lists for this device" alone, because the item writes nothing.

### Words on the screen

| Key                          | Text                                                                                                               |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `devices.title`              | Devices                                                                                                            |
| `devices.intro`              | The devices that the server names, and the policy of each group.                                                   |
| `devices.readAgain`          | Read again                                                                                                         |
| `devices.addDevice`          | Add a device                                                                                                       |
| `devices.addGroup`           | Add a group                                                                                                        |
| `devices.useBuiltIn`         | Use the built-in policy                                                                                            |
| `devices.editTitle`          | Edit {{name}}                                                                                                      |
| `devices.edit`               | Edit                                                                                                               |
| `devices.remove`             | Remove                                                                                                             |
| `devices.undo`               | Undo                                                                                                               |
| `devices.rowActions`         | Actions of {{name}}                                                                                                |
| `devices.searchLists`        | Search lists for this device                                                                                       |
| `devices.tabs`               | Devices and groups                                                                                                 |
| `devices.find`               | Find a device by its name, an address or its group                                                                 |
| `devices.findHint`           | Name, address or group                                                                                             |
| `devices.clearSearch`        | Clear the search                                                                                                   |
| `devices.noMatch`            | No device matches {{text}}.                                                                                        |
| `devices.noneInGroup`        | No device is in the group {{group}}.                                                                               |
| `devices.noMatchInGroup`     | No device of the group {{group}} matches {{text}}.                                                                 |
| `devices.groupChip`          | Group: {{group}}                                                                                                   |
| `devices.clearGroup`         | Show the devices of every group                                                                                    |
| `devices.hidden`             | The search hides {{count, number}} devices with changes or a refusal.                                              |
| `devices.showHidden`         | Show them                                                                                                          |
| `devices.pages.label`        | Pages of devices                                                                                                   |
| `devices.pages.place`        | {{first, number}}–{{last, number}} of {{total, number}}                                                            |
| `devices.pages.size`         | Rows per page                                                                                                      |
| `devices.pages.previous`     | Previous                                                                                                           |
| `devices.pages.next`         | Next                                                                                                               |
| `devices.pages.changed`      | Changes on pages                                                                                                   |
| `devices.pages.goTo`         | Go to page {{page}}                                                                                                |
| `devices.groups.devicesOf`   | {{count, number}} devices in {{name}}                                                                              |
| `devices.mark.new`           | new                                                                                                                |
| `devices.mark.changed`       | changed                                                                                                            |
| `devices.mark.removed`       | removed                                                                                                            |
| `devices.device`             | Device                                                                                                             |
| `devices.group`              | Group                                                                                                              |
| `devices.pickedBy`           | Picked by                                                                                                          |
| `devices.arrivedOn`          | Arrived on                                                                                                         |
| `devices.queriesOf`          | Show the queries of {{address}}                                                                                    |
| `devices.everyOther`         | Every other device                                                                                                 |
| `devices.unnamed`            | No devices are named yet.                                                                                          |
| `devices.unnamedViewer`      | An operator or an admin can name them on this page.                                                                |
| `devices.groupsTable`        | Groups                                                                                                             |
| `devices.groups.devices`     | Devices                                                                                                            |
| `devices.groups.blocking`    | Blocking                                                                                                           |
| `devices.groups.lists`       | Lists                                                                                                              |
| `devices.groups.rules`       | Own rules                                                                                                          |
| `devices.groups.answer`      | Answer                                                                                                             |
| `devices.blockingOn`         | On                                                                                                                 |
| `devices.blockingOff`        | Off                                                                                                                |
| `devices.allLists`           | All lists                                                                                                          |
| `devices.noLists`            | No lists                                                                                                           |
| `devices.ownRules`           | {{blocks, number}} blocked, {{allows, number}} allowed                                                             |
| `devices.noRules`            | None                                                                                                               |
| `devices.mode.default`       | Default                                                                                                            |
| `devices.mode.zero`          | Zero address                                                                                                       |
| `devices.mode.nodata`        | No data                                                                                                            |
| `devices.mode.nxdomain`      | NXDOMAIN                                                                                                           |
| `devices.mode.address`       | Address                                                                                                            |
| `devices.mode.other`         | {{mode}}                                                                                                           |
| `devices.answer.zero`        | Zero address, the address 0.0.0.0 or ::                                                                            |
| `devices.answer.nodata`      | No data, the name has no address of that type                                                                      |
| `devices.answer.nxdomain`    | NXDOMAIN, the name does not exist                                                                                  |
| `devices.answer.address`     | Address, the addresses below                                                                                       |
| `devices.also`               | Also:                                                                                                              |
| `devices.part.cnameOn`       | Tests the names inside an answer.                                                                                  |
| `devices.part.cnameOff`      | Does not test the names inside an answer.                                                                          |
| `devices.part.canaryOn`      | Tells Firefox that this network filters DNS.                                                                       |
| `devices.part.canaryOff`     | Does not tell Firefox that this network filters DNS.                                                               |
| `devices.part.relayBlock`    | Blocks Private Relay.                                                                                              |
| `devices.part.relayAllow`    | Allows Private Relay.                                                                                              |
| `devices.part.relayOther`    | Private Relay: {{value}}                                                                                           |
| `devices.form.name`          | Name                                                                                                               |
| `devices.form.nameHelp`      | Lower case letters, digits and hyphens. The query log shows it.                                                    |
| `devices.form.renameHelp`    | A new name shows on new queries only. The query log keeps the old name on the old ones.                            |
| `devices.form.addresses`     | Addresses                                                                                                          |
| `devices.form.subnets`       | Subnets                                                                                                            |
| `devices.form.subnetsHelp`   | One subnet on each line, such as 192.168.20.0/24.                                                                  |
| `devices.form.arrivedOn`     | Listening addresses of this server                                                                                 |
| `devices.form.notInFile`     | {{name}} (not in this file)                                                                                        |
| `devices.form.blocking`      | Block for this group                                                                                               |
| `devices.form.blockingOff`   | The server blocks nothing for the devices of this group, also not the names below.                                 |
| `devices.form.lists`         | Lists                                                                                                              |
| `devices.form.allLists`      | Every list, also the ones added later                                                                              |
| `devices.form.namedLists`    | Only these lists                                                                                                   |
| `devices.form.noLists`       | No lists. The server still blocks the names below and those of the Rules page.                                     |
| `devices.form.listsFailed`   | The lists did not load.                                                                                            |
| `devices.form.blocked`       | Blocked names                                                                                                      |
| `devices.form.allowed`       | Allowed names                                                                                                      |
| `devices.form.answer`        | Answer to a blocked name                                                                                           |
| `devices.form.answerFile`    | The answer of blocking.toml                                                                                        |
| `devices.form.block_v4`      | IPv4 address                                                                                                       |
| `devices.form.block_v6`      | IPv6 address                                                                                                       |
| `devices.form.more`          | More of the answer                                                                                                 |
| `devices.form.asFile`        | As blocking.toml says                                                                                              |
| `devices.form.cname`         | Test the names inside an answer                                                                                    |
| `devices.form.canary`        | Tell Firefox that this network filters DNS                                                                         |
| `devices.form.relay`         | Private Relay of Apple                                                                                             |
| `devices.form.choice.yes`    | Yes                                                                                                                |
| `devices.form.choice.no`     | No                                                                                                                 |
| `devices.form.choice.block`  | Block                                                                                                              |
| `devices.form.choice.allow`  | Allow                                                                                                              |
| `devices.form.nameRule`      | Use lower case letters, digits and hyphens, 40 characters at most.                                                 |
| `devices.form.nameDefault`   | The name default is for every other device. Pick another name.                                                     |
| `devices.form.nameTaken`     | Another device has this name. Pick another name.                                                                   |
| `devices.form.noSelector`    | Give the device an address, a subnet or a listening address.                                                       |
| `devices.form.tooMany`       | A device takes {{most, number}} addresses, subnets and listening addresses at most. Remove some, or name a subnet. |
| `devices.form.groupDefault`  | The group default is always there. Edit its row instead.                                                           |
| `devices.form.groupTaken`    | Another group has this name. Pick another name.                                                                    |
| `devices.form.tooManyNames`  | A field holds {{most, number}} names at most. Remove some names.                                                   |
| `devices.form.addressNeeded` | Give the answer an IPv4 address, an IPv6 address or both.                                                          |
| `devices.removeDevice`       | Remove {{name}}?                                                                                                   |
| `devices.removeDeviceLine`   | After the save, the queries of this device show as Every other device.                                             |
| `devices.removeGroup`        | Remove {{name}}?                                                                                                   |
| `devices.removeGroupLine`    | After the save, the policy of this group is gone.                                                                  |
| `devices.groupInUse`         | {{name}} still has {{count, number}} devices                                                                       |
| `devices.groupInUseLine`     | Move {{devices}} to another group first. The server refuses a device whose group is gone.                          |
| `devices.patternNames`       | A pattern of the Rules page names {{name}}. The server refuses the save until the pattern stops naming it.         |
| `devices.builtIn`            | Use the built-in policy for default?                                                                               |
| `devices.builtInLine`        | After the save, the group default uses every list and the answer of blocking.toml.                                 |
| `devices.conflict`           | Another change of clients.toml came first, in revision {{revision}}.                                               |
| `lists.keepMine`             | Keep your list                                                                                                     |
| `lists.takeTheirs`           | Take the list of revision {{revision}}                                                                             |
| `devices.pickFirst`          | Pick a list first above each table that shows a newer revision.                                                    |
| `devices.reviewAbout`        | "Save changes" sends each list of clients.toml that changed to the server.                                         |
| `devices.comments`           | Comments of the file stay in place. A removal can leave one above another entry. Comments in an entry are lost.    |
| `devices.toRules`            | Open the Rules page                                                                                                |

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                          | Text                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `devices.form.addressesHelp` | One address on each line, such as 192.168.1.42. A query from one of these addresses is this device. For a device that gets its address from the router, reserve that address on the router first, so that it does not change.                                                                                                                                                    |
| `devices.form.arrivedOnHelp` | A query that arrives on one of these addresses of this server is this device. Use it to name a whole network rather than a machine. For example, give the guest network a DNS address of its own under "Listeners" on This node, such as 10.0.5.53, and write that address here. An address or a subnet of another device still wins for its machine.                            |
| `devices.form.namesHelp`     | The names that this group blocks or allows for its devices alone, one on each line. A name covers the names under it, so example.com also covers www.example.com. An allowed name wins over every block of a list, of the Rules page and of this group. For example, write example.com under "Allowed names", and the devices of this group reach it also when a list blocks it. |

### Decisions

The maintainer chose these on 2026-11-04, each as the design proposed.

1. The page edits the devices and the groups in this phase (decision 154).
2. A group that devices are in cannot go until they move to another group. The dialog of its
   removal names those devices (decision 155).
3. The name of a group does not change after its add, as the id of a blocklist (ADR-040.5). A
   rename is a new group, an edit of each device and a removal, in one save (decision 156).
4. Each address of a device links to the query log with `?device=`. A subnet and a listening
   address have no link (decision 157).
5. The form of a group edits its own names in two text areas, one name on each line
   (decision 158).

## Tasks

- [x] Write `deviceRows`, `groupRows` and `isUnnamed`, with their tests.
- [x] Build the page with "Read again", the two tables, and the loading, empty and error states.
      Write `manual/devices.md`.
- [x] Write ADR-062 from the decisions 154 to 158. The devices page edits both lists of
      `clients.toml` through one draft of lists, and never uses `PUT /api/clients`. A group keeps
      its name. A group with devices is not removed. A refusal `group.<name>.<member>` marks the
      group of that name (extends ADR-040.6). Update the line of this feature in
      `docs/03-filter/00-phase.md`.
- [x] Regenerate `lib/api/gen/` and `tests/fixtures/openapi.json` with `pnpm api:types`, against
      the server `main` that writes `clients.toml`. Write `changeDevices` and `checkDevices` in
      `lib/api/devices.ts`, with tests in `tests/lib/api/devices.test.ts`. Give
      `listsSave` and `listsCheck` of `lib/drafts/lists-save.ts`, and `useListsEdit` of
      `hooks/use-lists-edit.ts`, the file as a parameter. Give `entryOfProblem` of
      `lib/drafts/problems.ts` the name of the file, and the rule of `group.<name>.<member>`. The
      Blocklists and Rules pages pass `blocking.toml`. Test both files in
      `tests/lib/drafts/lists-save.test.ts` and `tests/lib/drafts/problems.test.ts`, and keep the
      tests of the two pages as they are. About 300 lines, the generated lines on top.
- [x] 3a. Write `features/devices/entries.ts`. It holds the members of a device and of a group,
      with tests that hold them to `ClientsClient` and `ClientsGroup`. It also holds the inputs
      and the entry of each form, the lines of the text fields, the checks of "Done" and their
      words, `deviceEdited` and `groupEdited`. Tests in `tests/features/devices/entries.test.ts`.
- [x] 3b. Change `deviceRows`, `groupRows` and `isUnnamed` of `features/devices/view.ts` to take
      the draft, and the first two the read too. Add `devicesOf` and `patternsNaming` there for
      the questions of a removal. The page makes a draft of each read. Tests in
      `tests/features/devices/view.test.ts`.
- [x] Show the selectors: the column "Picked by", the words "Arrived on" and the links of the
      addresses to the query log. The page starts the draft with no edit control yet. Update
      `manual/devices.md`: the addresses show, and an address opens its queries. Remove the row
      "The addresses that pick each device, in `GET /api/clients`" of
      `docs/99-reference/server-requests.md`. Extend `tests/features/devices/words.test.ts`. About
      250 lines.
- [x] 5a. Give the devices the path of a save: "Remove" with its question and "Undo", the marks,
      the save bar, the review with the check, the refusals and the merge after a 409. Test that a
      refusal `client[1].subnets` marks the second device, and that a 409 with an unchanged list
      `group` gives no conflict. Update `manual/devices.md` with the removal of a device and the
      review, and the 409 and the refusals under "Errors". About 400 lines.
- [x] 5b. Give the devices "Add a device", the form of a device in the form drawer, and "Edit".
      Show the new `devices.intro` and `devices.unnamed`, which stop telling the user to edit
      `clients.toml` on the server, and `devices.unnamedViewer`. Update `manual/devices.md` with
      the add and the edit of a device. About 300 lines. Task 5 was one line of about 700 lines,
      so it is two steps.
- [x] 6a. Give the groups "Add a group" and the form of a group with its name, "Block for this
      group", the lists of `GET /api/blocking` and the two text areas of decision 158. Give the
      rows of the groups table their marks and their refusals. Test that a refusal
      `group.kids.sources` marks the group `kids`. Update `manual/devices.md` with the add of a
      group. About 400 lines.
- [x] 6b. Give the form of a group "Answer to a blocked name", its two addresses and "More of the
      answer". Give the groups "Edit", "Remove" with its two dialogs, the patterns that name the
      group, and "Use the built-in policy" on `default`. Test that a removal of a group with a
      device does not go into the draft. Test that the form of `default` with no change adds no
      entry. Update `manual/devices.md` with the answer, the edit and the removal of a group, and
      `manual/rules.md` where it says to edit `clients.toml` on the server. Remove the row "Reads
      and writes of `clients.toml`" of `docs/99-reference/server-requests.md`, and its paragraph.
      About 400 lines. Task 6 was one line of about 800 lines, so it is two steps.
- [x] Give the helps of "Addresses", "Listening addresses of this server" and the names of a group
      an example each: an address that the router reserves, a guest network with its own listening
      address, and an allowed name that wins over a list (the maintainer, 2026-11-06, decision
      241).
- [x] 9a. Put the devices and the groups in two tabs, "Devices" first, each with its count and the
      mark of a change, a conflict or a refusal, and the tab in `?tab=`. Keep one draft, one save
      bar and one review. A refusal opens the tab of its row when the review closes, also the
      refusal of a save. Pure rules in `features/devices/tabs.ts`, with tests. Update
      `manual/devices.md` (the maintainer, 2026-11-10, decision 487).
- [x] 9b. Give the devices table a search over the name, the addresses and the group, pages of 25,
      50 or 100 rows, and the search and the page in `?q=`, `?page=` and `?size=`. Make the count
      of devices of a group a link to exactly its devices, with `?group=` and a chip. The leave
      guard counts the four keys as view keys. Say how many changed rows the search hides, with
      "Show them". A refusal and a new device open the page of their row, and a move to another
      page gives the focus to the table. Pure rules in `features/devices/search.ts`, with tests.
      Update `manual/devices.md`. Task 9 was one line of about 800 lines, so it is two steps.

## Testing

- `tests/features/devices/view.test.ts`: `deviceRows` keeps the order of the draft and puts
  "Every other device" last. `groupRows` gives the count of devices of the draft, blocking on and
  off, all lists and named lists, and the own rules. It gives the built-in `default` where the
  file has none. The answer of each `mode`, with the addresses for `address`. The "Also" line names
  only the parts that a group sets. `isUnnamed` with no device, and with a named device.
  `devicesOf` and `patternsNaming` with a group that devices and patterns name, and with one that
  none names.
- `tests/features/devices/entries.test.ts`: the members of both entries match the schemas. An
  entry of the read with `null` members comes back equal from its inputs. The lines of a text
  field lose their spaces and their empty lines. Each check of "Done". A change away from
  "Address" takes out both addresses, and a change back keeps what the user typed. `groupEdited`
  sees no change for a list checked off and on.
- `tests/lib/drafts/problems.test.ts`: a place of `client` and of `group`, a group by its name, a
  member alone and a list alone, for `clients.toml`. A refusal of `blocking.toml` still marks no
  entry of `clients.toml`.
- `tests/features/devices/tabs.test.ts`: the default view, each key of the address, the default
  for a value that the page does not know, and a page of any size. `devicesHref` leaves the
  defaults out, and the link of a group writes the group and the size. The counts leave out
  removed entries and every other device. The mark of each tab: none, a change on one tab or on
  both, a refusal over a change, a conflict.
- `tests/features/devices/search.test.ts`: the search over the name, each kind of address and the
  group, in any case, and every other device. The group of a link keeps exactly its devices, and
  leaves out a removed one. The page size of 50, every other device on the last page, a page past
  the end, the bounds of "Previous" and "Next", the pager over more than 25 rows, a new size. The
  changes and refusals that the search hides, the other pages with a change, the place of a row
  with and without the search and the group, and the words of a search with no match.
- `tests/lib/leave-guard.test.ts`: a move that changes only `q`, `group`, `page` or `size` does not
  ask.
- `tests/features/devices/words.test.ts`: holds `common.json` to the table above, and the keys of
  `parts.tsx` and of the helpers of the tabs and the search to their texts.
- `tests/features/devices/page-screen.test.tsx`, rendered: the texts of the screen and the row
  "Every other device", the link of an address that the server names to its queries of the last
  hour, the form of a device with its name, its group, its addresses and its subnets, and the form
  of a group with each answer, the addresses of the answer "Address" and each choice. An add, an edit
  and a removal go to the server as one PATCH of the list of devices, and never as a PUT. A group that
  a device is in cannot be removed and sends nothing. A removed device whose group is removed too has
  no "Undo". The pager of 60 devices, the line of a change on another page, and the page of a viewer.
- `tests/features/devices/page-focus.test.tsx`, rendered: the "Undo" of a removed device and of a
  removed group takes the focus, and after "Undo" the menu of its row. A question that closes with no
  removal gives the focus back to the menu. A new device opens the page that holds it, and its menu
  takes the focus. An edit of a device or of a group gives the focus back to the menu of its row. An
  edit that the search now hides gives the focus to the table, and one that leaves no row to the
  open tab. An open menu of a device and of a group stays open while the page renders again. After
  "Next", the table takes the focus once the address has moved.
- By hand: the page at 360 px and wide, in both themes, and with the keyboard only. Check the
  loading, empty and error states, and the page of a viewer.
- By hand, against a scratch server with `pnpm serve:csp`: add a device and a group in one save,
  edit both, remove both. A save after a change on another tab answers 409, and the merge keeps
  the edits. A group that names a source that `blocking.toml` does not define marks the group row.
  A removal of a group that a pattern names shows the line about the pattern, and the refusal
  links to the Rules page. The browser console shows no policy violation.
- Task 15 of the plan checked the read-only page in headless Chrome, against a scratch server with
  two named devices and a group `kids`, and `pnpm serve:csp`. All checks passed:
  - The devices table showed `laptop` and `kids-tablet` in the mono face, then "Every other
    device" last.
  - The groups table showed `kids` with "NXDOMAIN", "2 blocked, 1 allowed", the list `ours`, and
    "Also: Tells Firefox that this network filters DNS."
  - The page had only "Read again", and no control that edits. "Read again" read once.
  - The loading state, the empty state of a policy with only `default`, and a 500 with "Try
    again" each showed as designed.
  - The page had no sideways scroll at 360 px, in both themes. A viewer saw the same tables.
  - The browser console showed no policy violation and no error, other than the forced answers.
