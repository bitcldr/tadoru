# The Tools

The Tools group of the sidebar holds two pages: Search lists and DNS client (ADR-028.4). Search
lists comes first, ahead of the rest of this phase. The maintainer chose this on 2026-11-05
(decision 175). Its route is in the server now, and server phase 10 needs a console that uses it.
The route of the DNS client came with server feature 11.03, and its design is in "DNS client"
below. "Decisions" at the end of this file gives what the maintainer decided about the pages. Task
3a gave the page map the row of Search lists.

## What

Search lists says what the blocking test does with one name for one device. The user types a name,
picks a device by its address or by its name, and can give a record type. The page then shows the
path of the test: the device, its group and policy, the rule that decides, and what a query gets
now. Under the path, two tabs list each rule that covers the name and what it did: the rules of
the blocklists, and every other rule. Every role can search. The page writes nothing, and it does
not poll.

## Why

A user whose device cannot reach a name needs to know which list or rule blocks it, and for which
group. A user who sees an ad needs to know why no rule blocks it. The query log answers only for a
query that came in, with the rules of that time. Without this page, the user waits for a query,
or reads every list and `blocking.toml` by hand.

## Routes

| Route                      | Role     | What the page does with the answer                     |
| -------------------------- | -------- | ------------------------------------------------------ |
| `GET /api/blocking/search` | Any role | Shows the path of the test and the rules that matched  |
| `GET /api/clients`         | Any role | Gives the devices that the device field offers by name |

- `GET /api/blocking/search` takes four query parameters. The generated function is `search` of
  `lib/api/gen/sdk.gen.ts`, with the types `SearchData` and `Search`.
  - `name`, required: the name in ASCII. An internationalized name goes as its A-label.
  - `client`: an address. It picks the device as a query from it does: its exact addresses, then
    its subnets. It does not read an `arrived_on` selector, because that needs the listener that a
    query came to.
  - `client_name`: a device of `clients.toml`, or `default`. It has no address, so the server does
    not test `bypass`.
  - `qtype`: a type by name, as `TYPE` and its number, or as a number. `A` by default. A pattern
    rule reads it.
- Exactly one of `client` and `client_name` goes. The console never sends both.
- It answers `Search`:
  - `name`, as the server read it, and `qtype`, as a number.
  - `client`, the name of the device, and `default` where no selector picks it. `group`, the group
    of that device.
  - `bypass`: `listed`, `not-listed`, or `not-tested` for a search by `client_name`.
  - `policy`: what a query gets now, in the words of the query log: `applied`, `bypassed`,
    `disabled` or `group-off`. The schema gives a string, so the page has a word for an unknown
    value too.
  - `decision`: `blocked`, `allowed` or `unlisted`. It is what the rules answer, also where
    `policy` says that they did not run.
  - `by`, the rule that decided, absent for `unlisted`: `action`, `origin`, `list` and `rule`.
  - `matches`, the rules that cover the name, in the order of the test. Each has `action`,
    `origin`, `list`, `rule` and `effect`. Exactly one has the effect `decides` where `decision`
    is not `unlisted`, and it equals `by`.
- `origin` is one of `source`, `baseline`, `group`, `regex`, `canary` and `private-relay`. `list`
  is absent for an entry of `blocking.toml`, a pattern and a built-in name. `rule` is absent for
  `canary` and `private-relay`. `effect` is one of `decides`, `cancelled`, `cancels` and `unused`.
  The schema gives each as a string, so each has a word for an unknown value.
- The search reads only the lists of the group of the device. It tests the name alone, and does
  not resolve it, so a block that the target of an alias causes is not in the answer. The query
  log row of such a query holds it.
- A 400 `bad-request` names a parameter that the server cannot read, such as an unknown type. A
  404 `no-client` means that `client_name` names no device of the running revision.
- A 429 `search-busy` means that another search runs. It carries `Retry-After: 1`. A 429 of the
  credential limit has another type.
- A 503 `search-unavailable` means that nothing answers searches, the search failed, or it did not
  answer in time.
- `GET /api/clients` is `devicesQuery()` of `lib/api/devices.ts`. The device field takes the names
  of `clients` from it.

`docs/99-reference/server-requests.md` had the row "Which list or rule blocks a name for a device
(10.05)". Task 3a, which builds the page, removed it.

## Design

```
+----------------------------------------------------------------------------+
| Search lists                                                               |
| Which rule blocks or allows a name for a device, as the server tests it now|
+----------------------------------------------------------------------------+
| Name                    Device                         Type                |
| [ads.example.com    ]   [192.168.1.20            v]    [A     ]  [Search]  |
+----------------------------------------------------------------------------+
| Name     ads.example.com                                                   |
| Type     A      IPv4 address                                               |
|                                                                            |
|  o  Device                                                                 |
|  |  kids-tablet, picked by the address 192.168.1.20                        |
|  |  The address is not on the bypass list.                                 |
|  o  Group and policy                                                       |
|  |  Group kids. Blocking runs                                              |
|  *  Decision  (crimson)                                                    |
|  |  The rules block this name                                              |
|  |  A rule on a list. Rule ads.example.com. List hagezi-pro                |
|  o  What a query gets now                                                  |
|     Blocked                                                                |
|                                                                            |
| The search tests the rules for this name alone. ...                        |
+----------------------------------------------------------------------------+
| Rules that cover the name                                                  |
| Only the lists that group kids uses are searched.                          |
| [ Rules 2 ] [ Blocklists 3 ]                                               |
| +------------------------------------------------------------------------+ |
| | > Rule ^ads\.  Action Block  Effect Changes nothing  Where Patterns     | |
| +------------------------------------------------------------------------+ |
| +------------------------------------------------------------------------+ |
| | v Rule ads.example.com  Action Block  Effect Changes nothing           | |
| |   Where Own rules of group kids                                        | |
| |   Effect        Changes nothing                                        | |
| |   Action        Block                                                  | |
| |   Rule          ads.example.com                                        | |
| |   Kind of rule  An own rule of the group                               | |
| |   Where         Own rules of group kids  (a link)                      | |
| +------------------------------------------------------------------------+ |
+----------------------------------------------------------------------------+
```

The answer and the cards take the full width of the content area, and both tabs have the same
width. On a phone, the three fields stack, and "Search" takes the full width under them. The
button of each card puts the list or the rule on its first line, and the rest of the line under
it:

```
+------------------------------------+
| > List hagezi-pro                  |
|   Action Block  Effect Decides     |
|   Rule ads.example.com             |
+------------------------------------+
```

The design stays small, so a change after the review is cheap.

### The address

- The route is `/tools/search-lists/`. Its view stays in the query string (ADR-047.2), because a
  DNS name holds dots:
  - `?name=`: the name as the user typed it.
  - `?device=`: an address, which goes as `client`. The query log uses the same key for an address,
    so a link from a row keeps it.
  - `?client=`: a device of `clients.toml` by its name, or `default`, which goes as `client_name`.
  - `?type=`: the record type as the user typed it, which goes as `qtype`. Absent means `A`.
  - `?tab=`: the tab of the rules that shows, `rules` or `lists`. Absent means the tab of the rule
    that decides. A change of the tab replaces the address, as on the Rules page, so Back leaves
    the search and does not walk through the tabs. A new search leaves the key out. A search of
    the same fields replaces the address without the key, so its answer opens on its own tab.
- `searchParams(search)` of `features/search-lists/ask.ts` parses the query string, as ADR-045.4
  asks. It gives only these keys. Where the address holds both `device` and `client`, it keeps
  `device` and drops `client`, so the console never sends both. It drops a tab that the page does
  not have. The form and the search do not read the tab, so a change of the tab searches nothing.
- When the address holds a name and a device, the page searches at once. So a link from another
  page, or a reload, shows the answer. A change of only these keys asks nothing before it leaves
  (ADR-045.9), because the page holds no draft.

### The form

- One row of three fields and the button "Search", in a `<form>`, so Enter searches. Under 40rem,
  the fields stack. Each field shows its label, its help and its error, in that order.
- "Name", in the mono face. `toAsciiName` turns a Unicode name into its A-label, with the edges
  that the cache page tests. An empty name gives "Type a name.", and a broken one gives "This is
  not a DNS name. Type a name such as ads.example.com.". Neither sends a request.
- "Device" is a combobox, as the device filter of the query log is. The user types an address, or
  picks a device of `GET /api/clients` by its name. The list shows each name in the mono face, and
  `default` as "Every other device".
  - A pick of a device puts `?client=` in the address. A typed text that `isAddress` takes puts
    `?device=`. A typed text that equals the name of a device of the list puts `?client=` too.
  - An empty field gives "Type an address, or pick a device.". Any other text gives "Type an IPv4
    or IPv6 address, or pick a device from the list.". Neither sends a request. An IPv4 address
    in the compatible IPv6 form, such as `::192.0.2.1`, gets the second error too, because the
    server refuses it. `::ffff:192.0.2.1` passes, and the server reads it as IPv4.
  - The help says that an address picks the device as a query from it does. A device that only
    its listening address picks needs a pick by its name, because a search has no listener.
  - While `GET /api/clients` reads, the list is empty and the field takes an address. If the read
    fails, the list says "The devices did not load. You can still type an address.".
- "Type", in the mono face, with the placeholder `A`. The console does not check it, because the
  server reads a type by name, as `TYPE` and its number, or as a number. Its refusal shows under
  the form.
- "Search" writes the address with `navigate`, so Back goes to the search before. The same inputs
  a second time read again, because a list can change between two searches.

### The read

- `searchLists(ask, signal?, send?)` in `lib/api/search.ts` calls `search` through `call`. `ask` is
  `{ name, device }` or `{ name, client }`, with an optional `type`. It sends `client` or
  `client_name` by the kind of `ask`, so the type of `ask` cannot hold both.
- `searchQuery(ask)` in `features/search-lists/reads.ts` is the query, as `cacheQuery` is for the
  cache page. Its key is `["blocking", "search", name, "address" or "name", device or client,
type]` (`keys.blockingSearch`). The word "address" or "name" keeps an address and a device of
  the same text apart. The defaults of `07-server-state.md` hold: no read on focus, and `gcTime`
  0, so a page that opens again searches again.
- After the first 429 `search-busy`, the query waits one second and searches once more, as the
  cache page does (`busyRetryMs`). The server asks for that second in `Retry-After`. A second one
  shows. A 429 of the credential limit has another type, so it shows at once, with no second
  search. `isSearchBusy(problem)` in the same file tells the page which 429 it has.
- A change of the blocking switch, and a switch that fails, mark every search stale, because the
  `policy` of a search follows the switch.
- The page does not poll (ADR-009). The server runs one search at a time. So a poll of one user
  gets in the way of the search of another user.

### The answer

- At the top, a list of labeled facts, as in the path of one answer on the query log: "Name", the
  `name` of the answer in the mono face, and "Type", the name of the type with its plain
  description beside it. The device and the group are in the stops, so the facts do not repeat
  them.
- Under the facts, the path of the test, as the design system asks for one answer in detail. It
  is the line of stops of the query log, from top to bottom, with a label on each stop:
  - "Device": how the device was picked, such as "kids-tablet, picked by the address
    192.168.1.20", or "kids-tablet" for a pick by name. `default` is "Every other device". The
    name of a device is in the mono face. Under it, one line on `bypass`, with the words of the
    keys `search.bypass` below.
  - "Group and policy": one line by `policy`, such as "Group kids. Blocking runs" or "Group kids.
    The device skips blocking".
  - "Decision": "The rules block this name", "The rules allow this name" or "No rule covers this
    name". Under it, the origin in words, then "Rule" and "List" of `by` where it has them. A
    rule and a list are in the mono face.
  - "What a query gets now": "Blocked" where `policy` is `applied` and `decision` is `blocked`.
    Else "Answered as usual".
- The stop of the decision is `crimson` for `blocked` and `pine` for `allowed`, only where
  `policy` is `applied`. Where `policy` is another word, the rules did not run, so the stop keeps
  the neutral dot. It adds "Blocking does not run for this query now, so this decision waits until
  it does.". A user who turned blocking off still learns what blocks the name.
- Under the path, one line in small gray type: "The search tests the rules for this name alone. If
  the answer holds an alias, the name that it leads to can still be blocked. The query log shows
  such a block.".

### The rules that cover the name

- A section "Rules that cover the name", with the line "Only the lists that group kids uses are
  searched.".
- Two tabs split `matches`, and each label gives its count, as on the Rules page:
  - "Blocklists": each match with the origin `source`, which is a rule of a blocklist.
  - "Rules": every other match. These are an entry of `blocking.toml`, a pattern, an own rule of
    the group and a built-in name. An origin of a later server goes here too, because the page
    cannot say that it is a list.
- The tab of `?tab=` shows. Without it, the tab of the match whose effect is `decides` shows
  (decision 214). So the page opens on the rule that decides the answer. Where no rule decides,
  the first tab that has a match shows, and "Rules" comes first where both have one. A tab of the
  address wins also where it has no match, so a link and Back show what they named.
- A tab with no match says "No rule outside the blocklists covers this name." or "No blocklist of
  group kids covers this name.".
- Each tab holds a card for each of its matches, in the order of the answer, which is the order
  of the test. The button of a card is one line:
  - On "Blocklists": the list, such as "List hagezi-pro", then the action, the effect, and the
    rule, such as "Rule ads.example.com".
  - On "Rules": the rule, such as "Rule ads.example.com", or the origin in words for a built-in
    name. Then the action, the effect, and the place, such as "Own rules of group kids".
  - The line has no header, so each value that does not name itself has a short gray label, with
    the words of the open card: "Action Block", "Effect Changes nothing" and "Where Patterns"
    (decision 215). "List hagezi-pro", "Rule ads.example.com" and the words of a built-in name
    name themselves. The values are not joined with a dot. At 360 px the line wraps.
- A tab with one match shows its card open. A tab with several shows each card closed, so the
  user sees all of them at once. A click, Enter or Space on the button opens or closes the card,
  and the focus stays on the button. The button has `aria-expanded` and `aria-controls`. The
  arrow turns. Its motion stops under `prefers-reduced-motion`. The cards keep their state when
  the tab changes, and a new answer closes them again.
- The open card lists the details, each with its label:
  - "Effect": "Decides", "Cancelled by an allow on its own list", "Cancels a block on its own
    list" or "Changes nothing".
  - "Action": "Block" or "Allow".
  - "Rule": the rule in the mono face. `canary` and `private-relay` have no rule.
  - "Where": the place of the rule, as a link to the page that changes it. A rule of a source is
    "List hagezi-pro", to `/blocklists/`. An entry of `blocking.toml` is "Blocked names" or
    "Allowed names", to `/rules/?tab=block` or `/rules/?tab=allow`. A pattern is "Patterns", to
    `/rules/?tab=regex`. A rule of the group is "Own rules of group kids", to `/devices/`.
  - `canary` and `private-relay` are "A built-in name", with no link. A group can turn each on,
    and a group that leaves it out takes the setting of `blocking.toml`. The answer does not say
    which of the two applied, so the page names no place.
  - "Kind of rule": the origin in words, such as "A pattern on the Rules page".
  - A match with no rule leaves "Rule" out of the open card, because "Kind of rule" names it.
- The card that decides has a mark at its left edge, with the word "decides" for a screen reader.
  The cards carry no state color, because the stop of the decision carries it.
- With no match, the section says "No rule on the lists of group kids covers this name.", and
  shows no tab.
- At 360 px, the button of a card wraps, and the details keep their two columns.

### The states of the page

- Before a search: the form, and under it the line "Type a name and pick a device, then click
  Search.". There is no empty box.
- Loading: the facts and the stops show gray rows (`Loading`). "Search" is off until the answer
  comes.
- An answer that blocks, allows, is bypassed or has no rule: the answer above, by `policy` and
  `decision`.
- A refusal of the form: the error under its field, with no request.
- A 400: the words of the server under the form, in `crimson`, with the form as it was.
- A 404 `no-client`: under "Device", "clients.toml has no device kids-tablet now. Pick another
  device.". The page reads `GET /api/clients` again, so the list loses that device.
- A 429 `search-busy` after the second try: "Another search is running on the server. Try again in a moment.",
  with "Try again".
- A 503 `search-unavailable`: "The server cannot search now.", the words of the server, and "Try
  again". Any other problem shows through `Failure`, with the words of the server and "Try
  again". Each of these states is a `Failure`, so "Try again" is its key `feedback.tryAgain`.
- A 401 ends the session, as on every page.
- Each role sees the same page. There is no control that writes (ADR-007).

### The links into the page

The maintainer chose two links (decision 181):

- The path of one answer on the query log gets "Search lists for this name"
  (`queries.path.searchLists`), beside "Show queries of this device". It fills `?name=`,
  `?device=` with the address of the row, and `?type=`. A row of a device that its own address does
  not pick, such as one that only its listening address picks, gets `?client=` and the name of the
  device in place of `?device=`, because a search has no listener (decision 192). A row whose name
  or address privacy hides gets no link.
- The menu of each device row on the Devices page gets "Search lists for this device"
  (`devices.searchLists`), with `?client=` and the name of the device. The row "Every other
  device" gets a menu with that item alone, and `?client=default`.
- The item writes nothing, so a viewer sees a menu with that item alone too (ADR-007). A new or
  changed device gets the item after the save, because the server does not know it before.

### The code

- `features/search-lists/ask.ts`: `searchParams`, and `askOf(fields, devices)`, which checks the
  three fields and gives the `ask`, or the error of each field. `fields` has the keys of the
  address: the typed text of the device field is `device`, and a pick is `client`. A pick goes as
  it is, also where the list does not hold it, so the server can answer `no-client`.
  `searchMove(view, target)` says whether "Search" goes to a new address or searches the same
  fields again, and whether that search drops the tab.
- `features/search-lists/reads.ts`: `searchQuery`, `isSearchBusy`, and `searchFailure`, which
  names the place of each refusal on the page.
- `features/search-lists/answer.ts`: `stopsOf(answer, ask)` gives the two facts and the four stops as
  phrases. `matchRows(answer)` gives the rules that the cards show, with their words and their
  links. Each string of the schema has a word for an unknown value. `matchTabs(answer)` splits
  the rows into the two tabs, and `shownTab(tab, tabs)` gives the tab that shows.
  `cardLine(row, tab)` gives the list or the rule that leads the button of a card, its key fact,
  and the label of that fact. `cardOpen(count, turned)` says whether a card is open.
- `features/search-lists/page.tsx`: the page, its read and its states. `form.tsx`: the form and
  the device field. `path.tsx`: the facts and the stops. `matches.tsx`: the tabs and the cards.
- `searchHref(target)` of `lib/navigation.ts` gives the address of a search. The form uses it, and
  so do the links into the page.
- The feature imports no other feature (ADR-048). The first task moves the parts that the cache
  page and the query log hold, and that this page needs, to the core.

### Words on the screen

| Key                           | Text                                                                                                                                                            |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nav.tools`                   | Tools                                                                                                                                                           |
| `nav.searchLists`             | Search lists                                                                                                                                                    |
| `search.title`                | Search lists                                                                                                                                                    |
| `search.intro`                | Which rule blocks or allows a name for a device, as the server tests it now.                                                                                    |
| `search.name`                 | Name                                                                                                                                                            |
| `search.nameHelp`             | A name such as ads.example.com.                                                                                                                                 |
| `search.nameMissing`          | Type a name.                                                                                                                                                    |
| `search.nameInvalid`          | This is not a DNS name. Type a name such as ads.example.com.                                                                                                    |
| `search.device`               | Device                                                                                                                                                          |
| `search.devicePlaceholder`    | An address, or a device by name                                                                                                                                 |
| `search.deviceMissing`        | Type an address, or pick a device.                                                                                                                              |
| `search.deviceInvalid`        | Type an IPv4 or IPv6 address, or pick a device from the list.                                                                                                   |
| `search.devices.label`        | Devices of clients.toml                                                                                                                                         |
| `search.devices.none`         | No device matches.                                                                                                                                              |
| `search.devices.open`         | Show the devices                                                                                                                                                |
| `search.devices.unread`       | The devices did not load. You can still type an address.                                                                                                        |
| `search.everyOther`           | Every other device                                                                                                                                              |
| `search.type`                 | Type                                                                                                                                                            |
| `search.typeHelp`             | A record type, such as A, AAAA or HTTPS, or its number. Empty means A. A pattern can apply to some types only.                                                  |
| `search.submit`               | Search                                                                                                                                                          |
| `search.before`               | Type a name and pick a device, then click Search.                                                                                                               |
| `search.picked.address`       | {{client}}, picked by the address {{address}}                                                                                                                   |
| `search.picked.name`          | {{client}}                                                                                                                                                      |
| `search.picked.otherAddress`  | Every other device, for the address {{address}}                                                                                                                 |
| `search.picked.other`         | Every other device                                                                                                                                              |
| `search.stop.device`          | Device                                                                                                                                                          |
| `search.stop.group`           | Group and policy                                                                                                                                                |
| `search.stop.decision`        | Decision                                                                                                                                                        |
| `search.stop.answer`          | What a query gets now                                                                                                                                           |
| `search.bypass.listed`        | The address is on the bypass list.                                                                                                                              |
| `search.bypass.not-listed`    | The address is not on the bypass list.                                                                                                                          |
| `search.bypass.not-tested`    | A search by name does not test the bypass list.                                                                                                                 |
| `search.policy.applied`       | Group {{group}}. Blocking runs                                                                                                                                  |
| `search.policy.bypassed`      | Group {{group}}. The device skips blocking                                                                                                                      |
| `search.policy.group-off`     | Group {{group}}. The group blocks nothing                                                                                                                       |
| `search.policy.other`         | Group {{group}}. Policy {{policy}}                                                                                                                              |
| `search.decision.blocked`     | The rules block this name                                                                                                                                       |
| `search.decision.allowed`     | The rules allow this name                                                                                                                                       |
| `search.decision.unlisted`    | No rule covers this name                                                                                                                                        |
| `search.decision.notRun`      | Blocking does not run for this query now, so this decision waits until it does.                                                                                 |
| `search.decision.other`       | {{decision}}                                                                                                                                                    |
| `search.rule`                 | Rule {{rule}}                                                                                                                                                   |
| `search.list`                 | List {{list}}                                                                                                                                                   |
| `search.origin.source`        | A rule on a list                                                                                                                                                |
| `search.origin.baseline`      | A name on the Rules page                                                                                                                                        |
| `search.origin.group`         | An own rule of the group                                                                                                                                        |
| `search.origin.regex`         | A pattern on the Rules page                                                                                                                                     |
| `search.origin.canary`        | The Firefox canary name                                                                                                                                         |
| `search.origin.private-relay` | A Private Relay name                                                                                                                                            |
| `search.origin.other`         | Origin {{origin}}                                                                                                                                               |
| `search.outcome.blocked`      | Blocked                                                                                                                                                         |
| `search.outcome.answered`     | Answered as usual                                                                                                                                               |
| `search.aliasNote`            | The search tests the rules for this name alone. If the answer holds an alias, the name that it leads to can still be blocked. The query log shows such a block. |
| `search.answer`               | The answer of the search                                                                                                                                        |
| `search.matches.title`        | Rules that cover the name                                                                                                                                       |
| `search.matches.intro`        | Only the lists that group {{group}} uses are searched.                                                                                                          |
| `search.matches.empty`        | No rule on the lists of group {{group}} covers this name.                                                                                                       |
| `search.matches.tabs`         | Where the rules are                                                                                                                                             |
| `search.matches.rulesTab`     | Rules                                                                                                                                                           |
| `search.matches.listsTab`     | Blocklists                                                                                                                                                      |
| `search.matches.noRules`      | No rule outside the blocklists covers this name.                                                                                                                |
| `search.matches.noLists`      | No blocklist of group {{group}} covers this name.                                                                                                               |
| `search.matches.effect`       | Effect                                                                                                                                                          |
| `search.matches.action`       | Action                                                                                                                                                          |
| `search.matches.rule`         | Rule                                                                                                                                                            |
| `search.matches.where`        | Where                                                                                                                                                           |
| `search.matches.kind`         | Kind of rule                                                                                                                                                    |
| `search.matches.decides`      | decides                                                                                                                                                         |
| `search.effect.decides`       | Decides                                                                                                                                                         |
| `search.effect.cancelled`     | Cancelled by an allow on its own list                                                                                                                           |
| `search.effect.cancels`       | Cancels a block on its own list                                                                                                                                 |
| `search.effect.unused`        | Changes nothing                                                                                                                                                 |
| `search.effect.other`         | {{effect}}                                                                                                                                                      |
| `search.action.block`         | Block                                                                                                                                                           |
| `search.action.allow`         | Allow                                                                                                                                                           |
| `search.action.other`         | {{action}}                                                                                                                                                      |
| `search.where.list`           | List {{list}}                                                                                                                                                   |
| `search.where.baselineBlock`  | Blocked names                                                                                                                                                   |
| `search.where.baselineAllow`  | Allowed names                                                                                                                                                   |
| `search.where.regex`          | Patterns                                                                                                                                                        |
| `search.where.group`          | Own rules of group {{group}}                                                                                                                                    |
| `search.where.builtIn`        | A built-in name                                                                                                                                                 |
| `search.where.other`          | {{origin}}                                                                                                                                                      |
| `search.busy`                 | Another search is running on the server. Try again in a moment.                                                                                                 |
| `search.unavailable`          | The server cannot search now.                                                                                                                                   |
| `search.noClient`             | clients.toml has no device {{client}} now. Pick another device.                                                                                                 |

Task 9 of `03-blocklists.md` changes `search.policy.disabled`, because the setting Blocking of
`blocking.toml` gives it too, so its row is in the words table of that file now.

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                 | Text                                                                                                                                                                                                                                                                            |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `search.deviceHelp` | Type the address of a device, such as 192.168.1.20, to test the rules as for a query from that address. The address picks the device by its addresses, then by its subnets. A device that only its listening addresses pick, such as a guest network, needs a pick by its name. |

The plain description of a type comes from the keys `queries.path.typeInfo` of the query log. The
helper that gives the key moves to the core in the first task. The manual names each control by
these words.

## DNS client

The DNS client (`/tools/dns-client/`) asks one DNS server one question, and shows what the server
answered and how long it took. The user names the server, picks a transport and types the name.
The page shows the path of the query: the server, each attempt and the reply. Under the path, it
shows the header of the message and its four sections. "Add to a zone" takes the records that a
zone can hold to the page of a zone. Only an operator and an administrator see the page, because
the route takes those two roles alone. Server feature 11.03 added the route.

A user who wants to know what a forwarder answers needs this page. Without it, the user needs a
shell and a tool that speaks the transport, and few machines have a client for DoQ. A record of
another server goes into a zone by hand.

The words table of the DNS client is the last part of this section. `wordsTable` of
`tests/helpers.ts` reads the first table under the heading "Words on the screen". So the words
test of Search lists keeps its table. The words test of the DNS client gives `wordsTable` the text
of this section only, through its second parameter.

### The routes of the DNS client

| Route                          | Role              | What the page does with the answer                         |
| ------------------------------ | ----------------- | ---------------------------------------------------------- |
| `POST /api/dns-client`         | Operator or admin | Shows the outcome, the path, the header and the sections   |
| `GET /api/zones`               | Operator or admin | Gives the zones that "Add to a zone" offers (`zonesQuery`) |
| `POST /api/zones/{id}/records` | Operator or admin | The page of the zone sends the records, as its draft does  |

- `POST /api/dns-client` takes `DnsClientQuery`. `server` and `name` are required. `transport`,
  `type`, `class`, `recursion`, `checking_disabled`, `dnssec`, `edns`, `payload_size`,
  `tcp_after_truncation` and `timeout_ms` are optional. A session sends `x-csrf-token`, as for
  every change. `askDnsServer(query, signal?, send?)` of `lib/api/dns-client.ts` calls the
  generated function through `call`. The generated names come from `pnpm api:types`: the
  operation of the server is `ask_server`.
- It answers `200` with `DnsClientReply` whatever the server answered:
  - `server`: `address` and `port` that the query went to, `host_name`, `resolved` (each address
    that the lookup of a host name gave), `certificate_name` and `path`. `address` is absent
    where no query left.
  - `outcome`: `answered`, `timeout`, `unreachable`, `refused`, `tls`, `http`, `malformed`,
    `local`, `unresolved` or `too-large`. The set is closed for this version, so a newer word
    shows with the words of `other`.
  - `problem`: the words of the server about the query itself, such as why a host name gave no
    address.
  - `attempts`: each exchange, with `transport`, `outcome`, `elapsed_us`, and where they apply
    `handshake_us`, `size`, `status`, `content_type`, `age`, `dropped_datagrams` and `problem`.
    `elapsed_us` of the last attempt is the time that the query took.
  - `message`: the reply of the last attempt that answered, or absent. It holds `id`, `opcode`,
    `rcode`, `flags`, `counts`, `edns`, and the records of `question`, `answer`, `authority` and
    `additional`. For `too-large`, it holds the header and the counts alone.
  - Each record holds `owner`, `ttl`, `class`, `type` and `data`, and `wire_ttl` where the wire
    held a TTL with its top bit set. A record that a zone can hold has `zone_line`, the line of
    `add` of the record change. Every other record has `not_addable`: `class`, `soa`,
    `signer-type`, `opt`, `not-data` or `data`.
- The refusals:
  - `422 unusable-query`: `setting` names the field, one of `server`, `transport`, `name`,
    `type`, `class`, `dnssec`, `payload_size` and `timeout_ms`.
  - `422 target-refused`, with `setting` `server`: the rule of the target refuses each address
    that the user wrote in `server`. Nothing was sent, and the query does not count. A host name
    whose every address the rule refuses is not this answer. It is a `200` with the outcome
    `refused`.
  - `422 unreadable-body`, `400`, `408`, `413` and `415`: a body that the console did not build
    as the schema says. The page shows the words of the server.
  - `429 dns-client-busy`, with `Retry-After: 1`: another query of the DNS client runs on the
    server, from any account.
  - `429 dns-client-rate`: the server took 60 queries of the DNS client in the last minute, from
    every account. Its detail names the seconds to wait. A `429` of the guard has another type.
  - `503 dns-client-unavailable`: nothing answers the DNS client, or the query failed in its task.
    `503 busy` and `503 accounts-busy` are the answers of the guard.
- `GET /api/zones` is `zonesQuery()` of `lib/api/zones.ts`, under the key that the Zones page
  reads.
- A query ends 15 seconds after the server took it, whatever it waits for.

`docs/99-reference/server-requests.md` has no row left for this page. Task 6a1 removed the
three rows of the route, the attempts and the refusals, and task 7b the row of the line for a
zone.

### What the page never keeps

The answer shows `server.host_name`, `server.certificate_name` and `server.path` as the user wrote
them. A DoH path can hold a token (`manual/dns-client.md` of the server). So the page treats
the text of "Server" and these three fields as it treats a password that the user types (ADR-003):

- They show only on the page that asked, in the session that asked. The form and the answer live
  in the state of the page. A move to another page, a reload or a log out loses them.
- No part of the query goes into the address. The page has no query string, and no link leads
  into it with a server. This is an exception to ADR-047.2, because a view in the address goes
  into the history of the browser.
- The ask is a mutation of TanStack Query, not a query, so no part of it is in a query key. The
  mutation has `gcTime` 0. The cache drops it as soon as the page goes.
- No toast, no `console` call and no storage. The words of a refusal show on the page alone.
- "Server" has `autoComplete="off"` and `spellCheck={false}`, so the browser keeps no list of
  what the user typed in it. The list of known servers is static data and the listeners of the
  node. It never takes in what the user typed, so a typed server never shows in it later. The
  root of `Autocomplete` has no `name`, so no hidden input of the form holds the text.
- "Add to a zone" hands on the `zone_line` of each record that the user picks, and nothing of
  `server`.
- The words test of the page scans each file under `features/dns-client/`, and the files of the
  handoff, `contexts/records-handoff.tsx` and `lib/records-handoff.ts`, for a toast, a
  `console` call, web storage, a cookie, the cache storage, a broadcast channel, a read or a write
  of the query string, a query key and a mutation key. A self-test shows that each pattern catches
  its lines. Task 6a1 adds a check that the route has no `validateSearch` and that "Server" has
  `autoComplete="off"` and `spellCheck={false}`. Task 7b adds a check that the handoff carries the
  lines for a zone alone.

### The layout of the DNS client

```
+----------------------------------------------------------------------------+
| DNS client                                                                 |
| Ask a DNS server one question, and see what it answers.                    |
+----------------------------------------------------------------------------+
| Name (i)                                 Server (i)                        |
| [example.com                        ]    [tls://dns.quad9.net (9.9.9.9) v] |
| The name to ask, such as example.com.    Pick a known server, or type an   |
|                                          address or a form with a scheme.  |
| Transport (i)                            Type (i)                          |
| [From the server                  v]     [A                       ]  [Ask] |
| How the query reaches the server.        A type such as AAAA, or empty     |
|                                          for A.                            |
| v Options (2 changed)                                                      |
| The question                             Extensions (EDNS)                 |
| (on)  RD: resolve the name (i)           (on)  Send EDNS (i)               |
|       Its short help.                          Its short help.             |
| (on)  CD: do not check signatures (i)          (on)  DO: DNSSEC records (i)|
|       Its short help.                                Its short help.       |
| Class (i)                                      Payload size (i)            |
| [IN, the usual class               v]          [1232                     ] |
| Its short help.                                Its short help.             |
| Attempts                                                                   |
| (on)  TCP after a cut reply (i)                                            |
|       Its short help.                                                      |
| Time of one attempt (i)                                                    |
| [3000                              ]                                       |
| Its short help.                                                            |
+----------------------------------------------------------------------------+
| Answered in 23 ms NOERROR (tip)                                            |
|                                                                            |
|  o  Server                                                                 |
|  |  dns.quad9.net, looked up as 9.9.9.9 and 2620:fe::fe                    |
|  |  Asked 9.9.9.9 on port 853                                              |
|  |  The certificate must hold the name dns.quad9.net.                      |
|  o  Attempt 1, DNS over TLS (DoT)                                          |
|  |  Answered in 23 ms                                                      |
|  |  The handshake took 12 ms of it. The reply has 512 bytes.              |
|  *  Reply  (pine)                                                          |
|     NOERROR                                                                |
|     The server answered with no error.                                     |
+----------------------------------------------------------------------------+
| Header                                                                     |
| ID 0   Opcode QUERY   Response code NOERROR (tip)                          |
| Flags  QR RD RA AD (each with a tip)                                       |
| Counts Question 1  Answer 2  Authority 0  Additional 1                     |
| EDNS   Version 0  Payload size 1232 bytes  DNSSEC OK Set                   |
|        Extended error 18: Prohibited                                       |
+----------------------------------------------------------------------------+
| Records                                              [Add to a zone]       |
| Question                                                                   |
|   Name example.com.  Type A                                                |
| Answer 2                                                                   |
|   Name example.com.  TTL 300  Type A  Data 93.184.215.14                   |
|   Name example.com.  TTL 300  Type A  Data 93.184.215.15                   |
| Authority 0                                                                |
|   No record in this section.                                               |
| Additional 0                                                               |
|   No record in this section.                                               |
+----------------------------------------------------------------------------+
```

- The path is the one bold element of the page, as the design system asks for one answer in
  detail. The rest stays quiet: labeled facts, and record lines in `LabeledRecord`.
- The main fields take two rows of two columns where the form is 56rem wide or more, as
  "Options" does (the maintainer, 2026-11-18, ADR-083). The first row holds "Name", what the user
  tests, and "Server", what the user tests it against. The second row holds "Transport" and
  "Type", with "Ask" at its end (decision 787). "Options" opens under the two rows, so "Ask" never
  moves. Task 8e replaced the rows of decision 740, where "Transport", "Name", "Type" and "Ask"
  filled the first row and "Server" the second.
- The main fields and Options are each a `ColumnLayout` of two columns
  (`components/forms/column-layout.tsx`, ADR-085). From 56rem of the form, the two columns are
  equal and share the full width of the form, as the answer under them does, so the right edge
  of "Server", "Ask" and Options is the right edge of the answer (the maintainer, 2026-11-18,
  decisions 800 and 802). Each field fills its column. Task 8g removed the cap of 64rem.
- Options has no border and no indent, and the gap of 3rem of the main fields, so its two columns
  are the two main columns: "Class" starts and ends on the lines of "Name" and "Transport", and
  the second column starts on the line of "Server" and "Type" (the maintainer, 2026-11-19,
  ADR-086). Task 8h replaced the border, the indent of 1rem and the gap of 2rem of task 8d.
- "Ask" shares the second column with "Type", and "Type" takes the rest of it. "Ask" sits on the
  line of the input of "Type", not on the line of its label. The order of the source is Name,
  Server, Transport, Type, Ask, Options, so the eye, the keyboard and a screen reader meet the
  four fields before "Ask", in one order. No class moves a field out of it.
- "Options" opens in two columns where the form is 56rem wide or more, so the page uses its width
  (the maintainer, 2026-11-18, ADR-082). 56rem is the width of the two columns of the settings
  forms (ADR-025), and the longest label of a switch fits on one line there.
- The width that counts is the width of the form, not of the screen. The form is a container, so
  the columns of the main fields and of Options follow the width of the content area. At 1280 px
  with the sidebar open, both have two columns of about 28rem, at 1920 px of about 48rem, and at
  2560 px of about 68rem. At 1024 px with the sidebar open, both have one column, at most 42rem
  wide, and there "Class" is 20rem wide and the two numbers 10rem. A phone has one column, also
  held sideways: at 932 px with the sidebar folded to its rail, the form is about 49rem wide. A
  tablet held sideways can reach 56rem, such as at 1180 px with the rail, and then both have two
  columns.
- The options stand in three groups, in a fixed order, each a `FieldSet` with its heading in a
  `FieldLegend` of shadcn (the maintainer, 2026-11-19, ADR-086): "The question" (RD, CD,
  "Class"), "Extensions (EDNS)" ("Send EDNS", DO, "Payload size") and "Attempts" (the switch of
  TCP, "Time of one attempt"). Each cell of the grid is one whole group, so the fields that belong
  together stay together. The grid reads across: "The question" and "Extensions (EDNS)" share the
  first row, and "Attempts" takes the first column of the second. The eye, the Tab key and a
  screen reader meet the groups in one order. Task 8h replaced the flow of single fields of task
  8d, which put "Payload size" far from "Send EDNS" and left holes in the columns.
- In each group, the switches come first, then the field with an input. So the switches form one
  list with one edge, and the two groups of the first row line up row by row: RD beside "Send
  EDNS", CD beside DO, "Class" beside "Payload size".
- Each switch sits in the middle of a box as high as the first line of its label (`h-6`, the line
  of `FieldHead`), so the switch, its label and its info button share that line. A label that
  wraps on a phone keeps the switch on its first line. The short help starts under the label.
  Task 8h fixed a switch that sat 3 px above the line of its label.
- DO and "Payload size" stand under "Send EDNS", on its edge with no indent, so the switch of DO
  and the input of "Payload size" line up with the switch of "Send EDNS" (task 8j, ADR-087). The
  group and their place under "Send EDNS" say that they need EDNS. While "Send EDNS" is off they
  stay in place, disabled, so no field moves (task 8h, ADR-086).
- The groups start at the top of their row. The sketch shortens the labels of the switches.
- The result, the header and the records take the full width of the content area, as on Search
  lists. Where the form is under 56rem wide, the main fields stand in one column in the order of
  the source, at most 42rem wide, as Options does, and "Ask" comes under "Type" and above
  "Options". So an open of Options does not move "Ask" there either. Under 40rem of the screen,
  "Ask" takes the full width.
- At 360 px, each stop and each record line wraps (`LabeledRecord` wraps each value anywhere), and
  the facts of the header go one under the other.

### The form of the DNS client

- One `<form>`, so Enter asks. Each field shows its label, its short help and its error, in that
  order. The values are in the mono face.
- The help under a field is one short sentence. It takes the whole width of its field, with no
  `max-w-prose` and no cut. The whole help, with its context and its example, opens from the info
  button beside the label. This is the button of the settings pages (`03-design-system.md`,
  "Layout"): `HelpTip` of `components/forms/help-tip.tsx`. Task 8a moves it to the core from
  `features/settings/field.tsx`. Every field of the form and of Options has both, the switches
  too. The name of the button is "About" and the label. The button is not part of the label, so a
  click on the name still focuses the input.
- "Server", required, in the second column of the first row. It is a field of free text with a
  list of known servers under it ("The known servers"). The console does not read the text,
  because the server owns the syntax of a target. It reads one part alone: the scheme at its
  start, for "Transport" (ADR-084). An empty field gives "Type a server." and sends nothing. The
  field has `autoComplete="off"` and `spellCheck={false}`.
- "Transport", a `ChoiceBox` (ADR-076). "From the server" is the default, and sends no
  `transport`: a plain address then goes over UDP, and a form with a scheme over its own
  transport. The other choices are UDP, TCP, DoT, DoH, DoH3 and DoQ, each by its full name.
- While the text of "Server" starts with a scheme that the server reads, `tcp://`, `tls://`,
  `https://`, `quic://` or `h3://`, "Transport" follows it (task 8f, decisions 792 and 794,
  ADR-084). The box shows the transport of the scheme, such as "TCP" for `tcp://1.1.1.1`, and it
  is disabled, so neither a click nor the keyboard opens it. The line under it names the scheme
  and its transport at full contrast, such as "Set by the scheme tcp:// of Server: TCP.", in place
  of its short help. The body sends no `transport`, so a choice can never disagree with the
  scheme. `schemeTransport(server)` of `ask.ts` gives the transport, or null. It reads the scheme
  alone, after the trim of `queryOf`, and never the rest of the text. `shownTransport(fields)`
  gives what the box shows.
  - The box is the `ChoiceBox` with `disabled`, and a disabled button leaves the order of the Tab
    key. So Tab goes from "Server" to the info button of "Transport", then to "Type". `ChoiceBox`
    takes no `aria-disabled`, and the `readOnly` of the Combobox of Base UI still opens the list,
    so the box cannot stay in the order with the parts of today. A screen reader in browse mode
    still reads the box, its value and the line under it.
  - The server reads a scheme in lower case alone. So `TCP://1.1.1.1` and `udp://1.1.1.1` keep
    the choices, and the server refuses their scheme under "Server". A row of
    `docs/99-reference/server-requests.md` asks the server to read a scheme in any case.
  - The choice of the user stays in the form. When the scheme goes, such as when the user
    deletes `tcp://`, "Transport" shows that choice again. A pick of a known server with a scheme
    keeps the choice too (`transportAfterPick`).
  - With a scheme, a refusal of "Transport" can only come from an ask before it, so it does not
    show under the disabled box. It shows again when the scheme goes, until the next ask.
  - A plain address, a host name with no scheme, and any other text keep the choices. A choice
    that does not agree with them, such as DoT for a plain address, gets the refusal of the server
    under "Transport".
- "Name", required. An ASCII name goes trimmed and in the case that the user typed, because the
  server keeps that case in the question and checks the name itself. Its refusal shows under
  "Name". A name with a character outside ASCII goes as its A-label, which `toAsciiName` of
  `lib/dns-name.ts` makes, as on Search lists. An empty name gives "Type a name.", and a name that
  has no A-label gives "This is not a DNS name. Type a name such as example.com.". Neither sends
  a request.
- "Type", with the placeholder `A`. The console does not check it, because the server reads a type
  by name, as `TYPE` and its number, or as a number. An empty field sends no `type`.
- "Options" is a button with `aria-expanded` that opens the eight other fields under the two rows,
  as a card of Search lists opens, in two columns where the form is wide ("The layout of the DNS
  client"). It starts closed. A refusal can name one of these fields, from
  the server or from the form. It then opens Options, and the focus goes to that field
  (`placeOf`, `opensOptions`).
- The button says how many options differ from the defaults: "Options (2 changed)", and
  "Options" where none does. `changedOptions(fields)` of `ask.ts` counts each option that differs
  from its default. A switch and "Class" count where they are not at the value of `NEW_FIELDS`.
  "Payload size" and "Time of one attempt" count where they hold a whole number other than the
  default of the server, `PAYLOAD_SIZE_DEFAULT` (1232) and `TIMEOUT_DEFAULT_MS` (3000), which
  their placeholders show too. An empty field, the default typed, and text that is no whole
  number do not count. While "Send EDNS" is off, "Ask for DNSSEC records" and "Payload size"
  are disabled and the query does not send them, so they do not count. "Send EDNS" itself then
  counts.
  - "Class", a `ChoiceBox` of IN and CH. IN is the default and sends nothing.
  - Four switches: "Ask the server to resolve the name (RD)", on. "Ask for DNSSEC records (DO)",
    off. "Ask the server not to check signatures (CD)", off. "Send EDNS (an OPT record)", on.
  - "Payload size", in bytes, empty by default.
  - "Ask again over TCP when a UDP reply is cut short", a switch, on.
  - "Time of one attempt", in milliseconds, empty by default.
  - While "Send EDNS" is off, "Ask for DNSSEC records" and "Payload size" stay on the screen,
    disabled, and the query does not send them (task 8h, in place of a hide). The DO bit and the
    payload size live in the OPT record, so the server refuses them without it. Their values stay,
    and go again when EDNS comes back on. `lockedFields(fields)` of `ask.ts` names each field that
    another field sets: "Transport" under a scheme, and these two without EDNS. Each one is
    disabled, and `shownErrors` drops its error, which can only come from an ask before the lock.
    A disabled switch and input leave the order of the Tab key. Their info buttons stay in it.
    While locked, DO and "Payload size" name the short help of "Send EDNS" in their
    `aria-describedby`, so a screen reader says why they are disabled.
  - The user can lock a field while a query runs, such as by a switch of EDNS to off. A refusal of
    that field then shows under the form, in place of under the disabled field, and the focus goes
    there. The form tells the page each change of its lock (`onLockChange`), and the page keeps the
    lock that held as the problem landed, so a later change does not move it (`placeOf`).
  - "Payload size" and "Time of one attempt" take a whole number. Any other text, and a number
    too large to send exactly, gives "Type a whole number." and sends nothing. The server checks the range, and its refusal shows under
    the field.
- `queryOf(fields)` of `features/dns-client/ask.ts` gives the body, or the error of each field.
  RD, CD, EDNS and the switch of TCP after a cut reply always go, with their values. The DO bit
  goes only with EDNS. A text field that is empty does not go.
- "Ask" sends the body. While the query runs, "Ask" says "Asking" and is off. The form keeps its
  values after an answer, so the user changes one field and asks again.
- The form holds no change to save, so it tells the leave guard nothing (`useUnsaved` stays 0).

### The known servers

"Server" is a combobox with free text: an input with a list of suggestions under it, which the
user can pick or ignore (decision 740). The ARIA role of the input is `combobox`, with
`aria-autocomplete="list"`.

- The part is `Autocomplete` of Base UI, not the `Combobox` of `components/ui/combobox.tsx`. The
  docs of Base UI 1.9 say that `Combobox` "does not allow free-form text input", and send a field
  of free text to `Autocomplete`. The shadcn registry has no part for it (`base-nova` has
  `combobox` alone). So `features/dns-client/server-box.tsx` builds the field from the parts of
  `@base-ui/react/autocomplete`. It takes the classes of `components/ui/combobox.tsx` and
  `components/ui/input-group.tsx`. `HelpTip` builds its popup from the parts of Base UI in the
  same way. ADR-081 records this.
- The input keeps every rule of the text field before it: the mono face, `autoComplete="off"`,
  `spellCheck={false}`, the trim of `queryOf`, the error under it and its id for the focus. The
  root has no `name`, so no hidden input holds the text.
- A button with the arrow at the end of the input opens the whole list. Its name is "Show the
  known servers". A click in the input opens nothing, so the list does not cover the form while
  the user edits the text. Typing opens the list with the matches. Escape closes it.
- The list has one group for each provider, in this order: Cloudflare, Quad9, Google, This server.
  The label of the group is the name of the provider. Each entry is two lines. The first line is
  the text that the entry puts in "Server", in the mono face. The second line, in gray, gives its
  transport, its port and what it does, such as "DoT on port 853. Blocks malware, checks
  DNSSEC.". An entry has no check mark, because the field keeps text, not a choice.
- A pick puts the text of the entry in "Server", and the text of the entry names its transport.
  An entry with a scheme locks "Transport" to it, and the choice of the user stays under the lock,
  so an edit of the text back to an address shows that choice again. An entry of UDP, an address
  alone, sets "Transport" to "From the server", so an older choice such as TCP does not change
  the transport of the entry. `transportAfterPick(choice, picked)` of `ask.ts` gives the choice
  after a pick. The user can then change any part of the text.
- `serverMatches(groups, typed, wordsOf)` of `features/dns-client/servers.ts` gives the entries to
  show. An empty text gives the whole list. The text of an entry gives the whole list too, so a
  user who picked an entry can still pick another. Every other text gives each entry whose text,
  provider, transport or words hold it, without case. A group with no match does not show. With
  no match at all, the list says "No known server matches. Ask sends the server that you typed."
- The list is about 65 entries, and it scrolls inside its popup, as the list of `ChoiceBox`
  does. At 360 px, the popup is as wide as the screen allows, and each line wraps.

The public entries are static data in `PUBLIC_SERVERS` of `features/dns-client/servers.ts`. Each
service gives its first IPv4 address and its first IPv6 address, each over each transport that
the provider offers. Google gives both of its addresses of each family, as decision 740 asks. An
entry names one address, so the query goes to that address alone. The words of each entry go
through i18next. `tests/features/dns-client/servers.test.ts` holds each entry to its form, as the
server reads it (`manual/dns-client.md` of the server, "Ask a server"). The scheme agrees with
the transport. The text holds the address of the entry. The port is the default of the
transport. Each address is in the table below, and no text stands twice.

| Provider   | Service, its words                                                                         | IPv4             | IPv6                                       | DoT and DoQ name            | DoH and DoH3 URL                              | Transports               |
| ---------- | ------------------------------------------------------------------------------------------ | ---------------- | ------------------------------------------ | --------------------------- | --------------------------------------------- | ------------------------ |
| Cloudflare | 1.1.1.1: "No filter, checks DNSSEC."                                                       | 1.1.1.1          | 2606:4700:4700::1111                       | one.one.one.one             | https://cloudflare-dns.com/dns-query          | UDP, TCP, DoT, DoH, DoH3 |
| Cloudflare | 1.1.1.1 for Families, Block malware: "Blocks malware."                                     | 1.1.1.2          | 2606:4700:4700::1112                       | security.cloudflare-dns.com | https://security.cloudflare-dns.com/dns-query | UDP, TCP, DoT, DoH       |
| Cloudflare | 1.1.1.1 for Families, Block malware and adult content: "Blocks malware and adult content." | 1.1.1.3          | 2606:4700:4700::1113                       | family.cloudflare-dns.com   | https://family.cloudflare-dns.com/dns-query   | UDP, TCP, DoT, DoH       |
| Quad9      | Recommended: "Blocks malware, checks DNSSEC."                                              | 9.9.9.9          | 2620:fe::fe                                | dns.quad9.net               | https://dns.quad9.net/dns-query               | UDP, TCP, DoT, DoH       |
| Quad9      | Unsecured: "No blocking."                                                                  | 9.9.9.10         | 2620:fe::10                                | dns10.quad9.net             | https://dns10.quad9.net/dns-query             | UDP, TCP, DoT, DoH       |
| Quad9      | Secured w/ECS: "Blocks malware, checks DNSSEC, passes on the client subnet."               | 9.9.9.11         | 2620:fe::11                                | dns11.quad9.net             | https://dns11.quad9.net/dns-query             | UDP, TCP, DoT, DoH       |
| Google     | Google Public DNS: "No filter, checks DNSSEC, passes on the client subnet."                | 8.8.8.8, 8.8.4.4 | 2001:4860:4860::8888, 2001:4860:4860::8844 | dns.google                  | https://dns.google/dns-query                  | UDP, TCP, DoT, DoH       |

The ports are those of each transport: 53 for UDP and TCP, 853 for DoT, 443 for DoH and DoH3.
No provider of the list says on its pages that it offers DoQ, so no public entry is DoQ. An entry
of DoT is `tls://<name> (<address>)`, of DoH `https://<name>/dns-query (<address>)`, of DoH3
`h3://<name>/dns-query (<address>)`, of TCP `tcp://<address>`, and of UDP the address alone. The
form puts an IPv6 address in brackets only where a port follows it, so UDP and TCP of IPv6 are
`2606:4700:4700::1111` and `tcp://2606:4700:4700::1111`.

The sources, read on 2026-11-17:

- Cloudflare, the addresses of the three services:
  <https://developers.cloudflare.com/1.1.1.1/ip-addresses/>. DoT on port 853 by the name
  one.one.one.one: <https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-tls/>. The DoH
  URL `https://cloudflare-dns.com/dns-query`:
  <https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/>. "DoH
  supports the HTTP, HTTP/2, and HTTP/3 protocols":
  <https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/>. The DoT names and DoH
  URLs of the two services of 1.1.1.1 for Families, and what they block:
  <https://developers.cloudflare.com/1.1.1.1/setup/>. "1.1.1.1 is a DNSSEC-validating resolver"
  and "It does not send the EDNS Client Subnet (ECS) header":
  <https://developers.cloudflare.com/1.1.1.1/faq/>. The pages of Families do not name HTTP/3, so
  the list gives DoH3 for 1.1.1.1 alone.
- Quad9, the addresses, the DoT names, the DoH URLs and the features of the three services
  ("Recommended: Malware Blocking, DNSSEC Validation", "Secured w/ECS: Malware blocking, DNSSEC
  Validation, ECS enabled", "Unsecured: No Malware blocking"):
  <https://quad9.net/service/service-addresses-and-features/>. The page gives HTTPS and TLS alone,
  so the list gives no DoH3.
- Google, the addresses: <https://developers.google.com/speed/public-dns/docs/using>. DoT by the
  name dns.google on port 853: <https://developers.google.com/speed/public-dns/docs/dns-over-tls>.
  The DoH URL `https://dns.google/dns-query`:
  <https://developers.google.com/speed/public-dns/docs/doh>. The validation of DNSSEC, and the use
  of EDNS Client Subnet: <https://developers.google.com/speed/public-dns/faq>. The DoH page does
  not state HTTP/3, so the list gives no DoH3 (decision 741). A user can still type `h3://`.
- The forwarder catalog of the server (`crates/config/src/catalog/forwarders.rs`, read on
  2026-11-15) agrees with each address and name above, and it uses `one.one.one.one` for the DoH
  of 1.1.1.1. Both names are on the certificate of 1.1.1.1.

The group "This server" comes from `GET /api/node`, which every role can read, through
`settingsQuery("node")` of `lib/api/settings.ts`, the read of the settings page. No new route is
needed. `localServers(node)` of `servers.ts` gives its entries:

- Each entry of `listen` gives a UDP entry and a TCP entry. Each entry of `tls_listen`,
  `https_listen`, `http3_listen` and `quic_listen` gives one entry of its transport. `http_listen`
  gives none, because it serves plain HTTP to a proxy, and the DNS client asks DoH over TLS alone.
- The address of a listener goes in as the gate of the server reads it
  (`crates/core/src/destination.rs`, `DnsListener::answers`). A port left out takes the default
  of its list: 5300 for `listen`, 853 for `tls_listen` and `quic_listen`, and 443 for
  `https_listen` and `http3_listen`. A port 0 gives no entry, because no client knows the port of
  each worker.
- An entry on a device, such as `192.168.1.2:53@eth0`, gives no entry. The query of the DNS
  client goes out of this host and comes back on `lo`, not on that device, so the listener does
  not see it. An entry on `@lo` stays, without its device.
- A link-local address, in `169.254.0.0/16` or `fe80::/10`, gives no entry, because the rule of
  the target refuses it in every case, also for a listener of this server.
- The configuration refuses a wildcard address in each of these lists. `listenerOf` still reads
  one as the loopback address of its family, as the gate does, for the answer of an older server.
- An encrypted entry needs the name on the certificate. It takes `tls_server_name`. Where that is
  empty, it takes the first entry of `acme_names` that is not a wildcard. Where both are empty,
  the encrypted listeners give no entry. A gray line at the end of the list then says "Set
  "Server name" on the page This node to list the encrypted listeners here.". The path of DoH and
  DoH3 is `http_path`.
- The words of each entry are its transport, its port and "A listener of this server.".
- While the read loads, and where it fails, the group does not show. A failed read adds the gray
  line "The listeners of this server did not load." at the end of the list. A node with no
  listener in these lists has no group.

### The ask

- `useAsk()` of `features/dns-client/use-ask.ts` holds the mutation. It runs
  `askWithRetry(query, { ask, wait, signal })` of `features/dns-client/asking.ts`. After the first
  `429 dns-client-busy`, it waits one second and asks once more (`busyRetryMs` of
  `lib/busy-retry.ts`). A second busy answer shows. `isClientBusy(problem)` tells the busy answer
  from `dns-client-rate` and from the `429` of the guard, which show at once.
- A move away from the page aborts the request. The server still runs the query to its end, and
  it still counts in the 60.
- The page does not poll and does not ask again by itself (ADR-009). Each ask counts in the limit
  of the whole server.
- When the answer lands, the focus moves to the result. A refusal of a field moves the focus to
  that field, and a refusal that names no field moves it to its words under the form. The focus
  moves after React shows the end of the ask, so its target is in the page. "Try again" moves the
  focus to the result before it asks, so the focus stays on the result while it loads.
  `placeOf(problem, locked)` of `features/dns-client/states.ts` gives the place of the end of an
  ask. A refusal of a field that is locked as it lands ends under the form (task 8h).

### The result

The result has three parts: the outcome, the path and the message.

- The outcome is one line at the top, in body text with its word:
  - `answered`: "Answered in 23 ms", then the response code in the mono face, with its plain
    description in `CodeTip` (`responseCodeInfoKey` of `lib/query-rows.ts`). The time is
    `elapsed_us` of the last attempt, through `formatDuration`.
  - Every other outcome: its title in `crimson`, such as "No answer in time", with its help under
    it in gray. The help says what to do, in the words of the table "The answer" of
    `manual/dns-client.md` of the server. The `problem` of the reply shows under the help, as the
    server wrote it.
  - A word of a newer server: "Outcome {{outcome}}", with no help.
- The path is the line of stops of `components/path/stops.tsx`, from top to bottom:
  - "Server": for a host name, "dns.quad9.net, looked up as 9.9.9.9 and 2620:fe::fe". Then "Asked
    9.9.9.9 on port 853", or "No query left this server." where `address` is absent. Then "The
    certificate must hold the name dns.quad9.net." where the answer has `certificate_name`, and
    "Path /dns-query" where it has `path`. Names and addresses are in the mono face, and a host name
    whose lookup gave no usable address says "dns.example gave no address that the DNS client
    asks".
  - One stop for each attempt: "Attempt 1, DNS over TLS (DoT)". Its first line gives its outcome
    and its time in one line, such as "Answered in 23 ms" or "No answer after 3.0 s". The lines under it
    give each fact that the attempt holds: the time of the handshake and the size of the reply.
    For DoH, they also give the HTTP status, the content type and the `Age` header. For UDP, they
    give the datagrams that did not answer. The `problem` of the attempt comes last. A UDP
    attempt before a TCP attempt adds the line `cutShort`. A stop of an attempt that did not
    answer has a dot in `crimson`.
  - "Reply": the response code, such as NOERROR, with its description on the line under it, or
    "No message came back." The dot is `pine` where the outcome is `answered`, and
    `crimson` for every other outcome. A response code such as SERVFAIL is still an answer, so the
    dot stays `pine` and the code says the rest.
  - Where the outcome is `unresolved` or `refused`, the answer has no attempt. The stop "Server"
    then has a `crimson` dot, and the path goes from it to "Reply".
- The message, where the answer has one:
  - "Header": labeled facts. "ID", "Opcode" with its tip, "Response code" with its tip, "Flags"
    and "Counts". An opcode with no name, such as `OPCODE7`, has no tip.
    "Flags" gives each flag that is set, in capitals in the mono face, each with its tip in
    `CodeTip`, such as "AA: the server holds the zone of the name, so the answer is
    authoritative.". With no flag set, it says "None". "Counts" gives the four counts of the
    header, each with its label.
  - "EDNS": "Version", "Payload size" and "DNSSEC OK (DO)", then each Extended DNS Error, with its
    code, its name where the server knows it, and its text after "The server says:". Only the text
    of the server goes in `<bdi>`. Then each other option, by its code and its length, with the
    name of Client subnet (8), Cookie (10) and Padding (12). A reply without an OPT record says
    "The reply has no OPT record.". The answer of a `too-large` reply holds no OPT record, so it
    says "The reply is too large to show its OPT record." in its place (`ednsShown`).
  - "Records": the four sections in their order, "Question", "Answer", "Authority" and
    "Additional", each with the count of its records in its heading. A record is a
    `LabeledRecord`: "Name", "TTL", "Type" and "Data". A class other than IN goes before the type,
    such as "CH TXT", as `splitRecord` gives it. A question has no TTL and no data. A section with
    no record says "No record in this section.". The TTL tip says that it is the TTL that the
    server sent. The count of "Additional" in the header holds the OPT record, which shows under
    "EDNS". Where the two counts differ by it, a gray line under the heading "Additional" says so.
  - A record with `wire_ttl` adds a gray line under it: "The server sent the TTL 2147483648 with
    its top bit set, which reads as 0."
  - For `too-large`, "Records" says "The reply is too large to show its records. The counts of
    the header give their number, and the count of Additional can hold the OPT record." and
    shows no section.
- `features/dns-client/reply.ts` gives each part as phrases: `outcomeOf(reply, lang)`,
  `stopsOf(reply, lang)`, `headerFacts(message)`, `ednsFacts(edns)`, `ednsShown(reply,
message)` and `sectionsOf(reply)`. A time goes through `formatDuration`, such as "23 ms" or
  "3.0 s", and the addresses of a lookup through `Intl.ListFormat`, such as "9.9.9.9 and
  2620:fe::fe". The size of a reply and its `Age`
  are exact counts, with a form for one. `headerFacts` gives the key of the description of the
  response code (`rcodeInfo`) and of each flag (`dnsClient.flags.*`). Each string of the schema has
  a word for an unknown value.
- Each text that the other server wrote, and the path that the user wrote, shows each control
  character and each invisible format character as an escape, such as `\u{202E}` for a mark of
  text direction (`visibleText` of `lib/visible-text.ts`). These are `problem` of the reply and of
  an attempt, the content type, the text of an Extended DNS Error and the path. A text that the
  page draws on its own, not through a stop, also goes in `<bdi>`. A stop of the path never meets
  NUL, which its marks of the mono face use.
- A host name whose lookup gave no address says so only where the outcome is `unresolved`. For a
  `timeout` or a `local` query with no address, the stop names the host name alone.

### Add to a zone

- "Add to a zone" is a button in the heading of "Records", where at least one record of the
  message has `zone_line`. A reply with no such record has no button.
- It opens a form drawer (ADR-049), "Add records to a zone":
  - "Records": a checkbox for each record that has `zone_line`, by its section, as a
    `LabeledRecord`. The records of "Answer" start picked, and the others start not picked.
  - "Zone": a `ChoiceBox` of the zones that can take a change of their records
    (`canChangeRecords`), from `zonesQuery`. Until the user picks a zone, it takes the zone with
    the longest name that holds every picked name, where one does. The server judges each line
    all the same.
  - "These records cannot go into a zone": each record with `not_addable`, gray, with its reason
    in words, such as "A zone has one SOA record, which the server writes.".
  - The footer has "Cancel" and "Open the zone with 3 records". The drawer holds no change that a
    close loses, because the result still holds the records. So Cancel closes it at once.
  - No zone that can take a change: the field says "No zone of this server can take records now.
    A primary zone that is on and not frozen can.", with a link to Zones, and the button does not
    show. A failed read of the zones shows `Failure`, with "Try again".
- The button takes the picked lines to the page of the zone (`/zones/<id>/`). The lines go
  through `RecordsHandoff`, a context of the core in memory, not through the address. The page of
  the zone takes them once, as adds of its draft, under "New records". The user then reviews and
  saves them as any change of the records (ADR-038): the review, the key, `If-Match` and each
  refusal of the record change stay those of the zone page. A refusal such as `outside-zone` or
  `lifetime-differs` names its line there.
- The lines keep the TTL that the reply gave. A resolver gives the time left in its cache, so the
  user who wants the TTL of the source asks the authoritative server, with "Ask the server to
  resolve the name" off.
- Back from the zone page shows an empty form, because the page keeps nothing (see "What the page
  never keeps").

### The states of the DNS client

- Before an ask: the form, and under it the line "Type a name and a server, then click Ask.".
- Loading: the result shows gray rows (`Loading`), and the line "Asking the server. A query ends
  within 15 seconds.". "Ask" says "Asking" and is off.
- An answer: the outcome, the path and the message, as above.
- A refusal of the form: the error under its field, with no request.
- `422 unusable-query`: the words of the server under the field that `setting` names. A field of
  "Options" opens the options. A `setting` that the form does not have shows the words under the
  form, in `crimson`.
- `422 target-refused`: the words of the server under "Server". They name each address and its
  rule.
- `429 dns-client-busy` after the second try: "Another query of the DNS client is running on the
  server. Try again in a moment.", with "Try again".
- `429 dns-client-rate`: the title and the detail of the server, which name the seconds to wait,
  with "Try again". The line "The limit counts the queries of every account of this server."
  follows them.
- `503 dns-client-unavailable`: "The server cannot ask now.", the words of the server, and "Try
  again". Any other problem shows through `Failure`, with the words of the server and "Try again".
  Each of these states is a `Failure`, so "Try again" is its key `feedback.tryAgain`. It sends the
  same body again.
- A 401, and a 403 of the forgery token, end the session, as on every page.
- A viewer does not see the page in the sidebar, and `canOpen` refuses its path, as for the
  Server log.

### The code of the DNS client

- `lib/api/dns-client.ts`: `askDnsServer`, and the names of the types: `DnsClientQuery`,
  `DnsClientReply`, `DnsClientMessage`, `DnsClientRecord`, `DnsClientAttempt`.
- `features/dns-client/ask.ts`: the fields, `queryOf(fields)`, `fieldOf(problem)`, which gives
  the field that a refusal names, or null, and `opensOptions(errors)`, which says whether an error
  names a field under "Options". `firstError(errors)` gives the field of the first error in
  `FORM_ORDER`, the order of the screen. That field takes the focus after a refusal of the form,
  so Name comes before Server. `changedOptions(fields)` counts the options that differ from
  the defaults, for the words of the button "Options". `schemeTransport(server)` gives the
  transport of the scheme at the start of "Server", or null. `shownTransport(fields)` gives what
  "Transport" shows, and `transportAfterPick(choice, picked)` the choice after a pick.
- `features/dns-client/servers.ts`: `PUBLIC_SERVERS`, `localServers(node)`, `serverGroups(node)`
  and `serverMatches(groups, typed, wordsOf)` ("The known servers"). `server-box.tsx`: the field
  "Server" and its list. `components/forms/help-tip.tsx`: `HelpTip`, the info button and its
  popup, which the settings pages use too.
- `features/dns-client/asking.ts`: `askWithRetry` and `isClientBusy`. `use-ask.ts`: the mutation.
- `features/dns-client/states.ts`: `placeOf(problem, locked)`, the place where a problem shows and
  where the focus goes, `refusalOf(problem, locked)`, the error of the field that a refusal names,
  and
  `shownProblem(problem, t)`, the words of a problem in the result.
- `features/dns-client/reply.ts`: the phrases of the result. `features/dns-client/zone-pick.ts`:
  the records that the drawer offers, the reasons, and `zoneFor(names, zones)`.
- `features/dns-client/page.tsx`: the page and its states. `form.tsx`: the form and its
  options, in two `ColumnLayout` of `components/forms/column-layout.tsx`, with the classes of
  `columnClasses` of `lib/columns.ts`. `path.tsx`: the outcome and the stops. `message.tsx`: the header, EDNS and the
  sections. `add-drawer.tsx`: "Add to a zone".
- The feature imports no other feature (ADR-048). `canChangeRecords` and `canChangeZone` move from
  `features/zones/view.ts` to `lib/zone-rights.ts`, so both features read one rule.
  `contexts/records-handoff.tsx` holds the lines between the two pages, with the rules of who
  holds them and when the page of a zone takes them in `lib/records-handoff.ts`.

### Words on the screen

| Key                                     | Text                                                                                                                                                                             |
| --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `nav.dnsClient`                         | DNS client                                                                                                                                                                       |
| `dnsClient.closed`                      | Only an operator or an administrator can ask a DNS server.                                                                                                                       |
| `dnsClient.title`                       | DNS client                                                                                                                                                                       |
| `dnsClient.intro`                       | Ask a DNS server one question, and see what it answers.                                                                                                                          |
| `dnsClient.server`                      | Server                                                                                                                                                                           |
| `dnsClient.serverPlaceholder`           | tls://dns.quad9.net (9.9.9.9)                                                                                                                                                    |
| `dnsClient.serverMissing`               | Type a server.                                                                                                                                                                   |
| `dnsClient.transport`                   | Transport                                                                                                                                                                        |
| `dnsClient.transports.auto`             | From the server                                                                                                                                                                  |
| `dnsClient.transports.udp`              | UDP                                                                                                                                                                              |
| `dnsClient.transports.tcp`              | TCP                                                                                                                                                                              |
| `dnsClient.transports.tls`              | DNS over TLS (DoT)                                                                                                                                                               |
| `dnsClient.transports.https`            | DNS over HTTPS (DoH)                                                                                                                                                             |
| `dnsClient.transports.h3`               | DNS over HTTPS on HTTP/3 (DoH3)                                                                                                                                                  |
| `dnsClient.transports.quic`             | DNS over QUIC (DoQ)                                                                                                                                                              |
| `dnsClient.transports.other`            | {{transport}}                                                                                                                                                                    |
| `dnsClient.name`                        | Name                                                                                                                                                                             |
| `dnsClient.nameMissing`                 | Type a name.                                                                                                                                                                     |
| `dnsClient.nameInvalid`                 | This is not a DNS name. Type a name such as example.com.                                                                                                                         |
| `dnsClient.type`                        | Type                                                                                                                                                                             |
| `dnsClient.options.title`               | Options                                                                                                                                                                          |
| `dnsClient.options.class`               | Class                                                                                                                                                                            |
| `dnsClient.classes.IN`                  | IN, the usual class                                                                                                                                                              |
| `dnsClient.classes.CH`                  | CH, questions about the server itself                                                                                                                                            |
| `dnsClient.options.recursion`           | Ask the server to resolve the name (RD)                                                                                                                                          |
| `dnsClient.options.dnssec`              | Ask for DNSSEC records (DO)                                                                                                                                                      |
| `dnsClient.options.checkingDisabled`    | Ask the server not to check signatures (CD)                                                                                                                                      |
| `dnsClient.options.edns`                | Send EDNS (an OPT record)                                                                                                                                                        |
| `dnsClient.options.payloadSize`         | Payload size                                                                                                                                                                     |
| `dnsClient.options.tcpAfterTruncation`  | Ask again over TCP when a UDP reply is cut short                                                                                                                                 |
| `dnsClient.options.timeout`             | Time of one attempt                                                                                                                                                              |
| `dnsClient.options.groups.question`     | The question                                                                                                                                                                     |
| `dnsClient.options.groups.edns`         | Extensions (EDNS)                                                                                                                                                                |
| `dnsClient.options.groups.attempts`     | Attempts                                                                                                                                                                         |
| `dnsClient.wholeNumber`                 | Type a whole number.                                                                                                                                                             |
| `dnsClient.submit`                      | Ask                                                                                                                                                                              |
| `dnsClient.asking`                      | Asking                                                                                                                                                                           |
| `dnsClient.before`                      | Type a name and a server, then click Ask.                                                                                                                                        |
| `dnsClient.loading`                     | Asking the server. A query ends within 15 seconds.                                                                                                                               |
| `dnsClient.result`                      | The answer of the server                                                                                                                                                         |
| `dnsClient.outcome.answered`            | Answered in {{time}}                                                                                                                                                             |
| `dnsClient.outcome.timeout.title`       | No answer in time                                                                                                                                                                |
| `dnsClient.outcome.timeout.help`        | Nothing that answers came back in time. Make sure that the server listens on that port, or give each attempt more time in Options.                                               |
| `dnsClient.outcome.unreachable.title`   | The server cannot be reached                                                                                                                                                     |
| `dnsClient.outcome.unreachable.help`    | The connection was refused, or the network has no route to the server. Look at the address and the port.                                                                         |
| `dnsClient.outcome.refused.title`       | The DNS client does not ask these addresses                                                                                                                                      |
| `dnsClient.outcome.refused.help`        | The host name gave only addresses that the DNS client does not ask, such as loopback or link-local addresses. The words below name each one.                                     |
| `dnsClient.outcome.tls.title`           | The TLS handshake failed                                                                                                                                                         |
| `dnsClient.outcome.tls.help`            | The handshake failed, or the certificate does not hold the name. Look at the name before the parentheses in Server.                                                              |
| `dnsClient.outcome.http.title`          | The DoH server did not answer with DNS                                                                                                                                           |
| `dnsClient.outcome.http.help`           | It answered with another HTTP status or content type. The attempt shows both.                                                                                                    |
| `dnsClient.outcome.malformed.title`     | The reply does not read                                                                                                                                                          |
| `dnsClient.outcome.malformed.help`      | The reply is not an answer to this query. The words below say why.                                                                                                               |
| `dnsClient.outcome.local.title`         | The query did not start                                                                                                                                                          |
| `dnsClient.outcome.local.help`          | This server did not start the query, for example because no socket was free. Ask again, and read the Server log.                                                                 |
| `dnsClient.outcome.unresolved.title`    | The host name gave no address                                                                                                                                                    |
| `dnsClient.outcome.unresolved.help`     | This server looked up the host name and found no address that it can use. To ask such a server, write its address in parentheses, such as tls://dns.home.example (192.168.1.53). |
| `dnsClient.outcome.too-large.title`     | The reply is too large to show                                                                                                                                                   |
| `dnsClient.outcome.too-large.help`      | It passed 4,096 records or 1 MiB of text. Only its header and its counts show.                                                                                                   |
| `dnsClient.outcome.other`               | Outcome {{outcome}}                                                                                                                                                              |
| `dnsClient.serverWords`                 | {{words}}                                                                                                                                                                        |
| `dnsClient.stop.server`                 | Server                                                                                                                                                                           |
| `dnsClient.stop.attempt`                | Attempt {{place}}, {{transport}}                                                                                                                                                 |
| `dnsClient.stop.reply`                  | Reply                                                                                                                                                                            |
| `dnsClient.target.lookedUp`             | {{name}}, looked up as {{address}}                                                                                                                                               |
| `dnsClient.target.noAddress`            | {{name}} gave no address that the DNS client asks                                                                                                                                |
| `dnsClient.target.host`                 | {{name}}                                                                                                                                                                         |
| `dnsClient.target.asked`                | Asked {{address}} on port {{port}}                                                                                                                                               |
| `dnsClient.target.notAsked`             | No query left this server.                                                                                                                                                       |
| `dnsClient.target.certificate`          | The certificate must hold the name {{name}}.                                                                                                                                     |
| `dnsClient.target.path`                 | Path {{path}}                                                                                                                                                                    |
| `dnsClient.attempt.handshake`           | The handshake took {{time}} of it.                                                                                                                                               |
| `dnsClient.attempt.size_one`            | The reply has {{count}} byte.                                                                                                                                                    |
| `dnsClient.attempt.size`                | The reply has {{count}} bytes.                                                                                                                                                   |
| `dnsClient.attempt.status`              | HTTP status {{status}}                                                                                                                                                           |
| `dnsClient.attempt.contentType`         | Content type {{type}}                                                                                                                                                            |
| `dnsClient.attempt.age_one`             | The Age header says {{count}} second. The TTLs are as the server sent them.                                                                                                      |
| `dnsClient.attempt.age`                 | The Age header says {{count}} seconds. The TTLs are as the server sent them.                                                                                                     |
| `dnsClient.attempt.dropped_one`         | {{count}} datagram came back that did not answer this query.                                                                                                                     |
| `dnsClient.attempt.dropped`             | {{count}} datagrams came back that did not answer this query.                                                                                                                    |
| `dnsClient.attempt.cutShort`            | The reply was cut short, so the query asked again over TCP.                                                                                                                      |
| `dnsClient.attempt.outcome.answered`    | Answered in {{time}}                                                                                                                                                             |
| `dnsClient.attempt.outcome.timeout`     | No answer after {{time}}                                                                                                                                                         |
| `dnsClient.attempt.outcome.unreachable` | Not reached, after {{time}}                                                                                                                                                      |
| `dnsClient.attempt.outcome.refused`     | Refused after {{time}}                                                                                                                                                           |
| `dnsClient.attempt.outcome.tls`         | The TLS handshake failed after {{time}}                                                                                                                                          |
| `dnsClient.attempt.outcome.http`        | No DNS answer over HTTP, after {{time}}                                                                                                                                          |
| `dnsClient.attempt.outcome.malformed`   | A reply that does not read, after {{time}}                                                                                                                                       |
| `dnsClient.attempt.outcome.local`       | Did not start, after {{time}}                                                                                                                                                    |
| `dnsClient.attempt.outcome.other`       | Outcome {{outcome}}, after {{time}}                                                                                                                                              |
| `dnsClient.reply.code`                  | {{code}}                                                                                                                                                                         |
| `dnsClient.reply.none`                  | No message came back.                                                                                                                                                            |
| `dnsClient.header.title`                | Header                                                                                                                                                                           |
| `dnsClient.header.id`                   | ID                                                                                                                                                                               |
| `dnsClient.header.opcode`               | Opcode                                                                                                                                                                           |
| `dnsClient.header.rcode`                | Response code                                                                                                                                                                    |
| `dnsClient.header.flags`                | Flags                                                                                                                                                                            |
| `dnsClient.header.noFlags`              | None                                                                                                                                                                             |
| `dnsClient.header.counts`               | Counts                                                                                                                                                                           |
| `dnsClient.flags.qr`                    | QR: this message is a reply.                                                                                                                                                     |
| `dnsClient.flags.aa`                    | AA: the server holds the zone of the name, so the answer is authoritative.                                                                                                       |
| `dnsClient.flags.tc`                    | TC: the reply was cut short.                                                                                                                                                     |
| `dnsClient.flags.rd`                    | RD: the query asked the server to resolve the name.                                                                                                                              |
| `dnsClient.flags.ra`                    | RA: the server resolves names for its clients.                                                                                                                                   |
| `dnsClient.flags.ad`                    | AD: the server checked the signatures of the answer with DNSSEC.                                                                                                                 |
| `dnsClient.flags.cd`                    | CD: the query asked the server not to check signatures.                                                                                                                          |
| `dnsClient.opcodes.QUERY`               | QUERY: a usual question.                                                                                                                                                         |
| `dnsClient.opcodes.IQUERY`              | IQUERY: an inverse query, which servers no longer answer.                                                                                                                        |
| `dnsClient.opcodes.STATUS`              | STATUS: a question about the state of the server.                                                                                                                                |
| `dnsClient.opcodes.NOTIFY`              | NOTIFY: a primary server says that a zone changed.                                                                                                                               |
| `dnsClient.opcodes.UPDATE`              | UPDATE: a dynamic update, which changes the records of a zone.                                                                                                                   |
| `dnsClient.edns.title`                  | EDNS                                                                                                                                                                             |
| `dnsClient.edns.version`                | Version                                                                                                                                                                          |
| `dnsClient.edns.payloadSize`            | Payload size                                                                                                                                                                     |
| `dnsClient.edns.bytes`                  | {{size}} bytes                                                                                                                                                                   |
| `dnsClient.edns.dnssecOk`               | DNSSEC OK (DO)                                                                                                                                                                   |
| `dnsClient.edns.set`                    | Set                                                                                                                                                                              |
| `dnsClient.edns.notSet`                 | Not set                                                                                                                                                                          |
| `dnsClient.edns.error`                  | Extended error {{code}}: {{name}}                                                                                                                                                |
| `dnsClient.edns.errorUnknown`           | Extended error {{code}}                                                                                                                                                          |
| `dnsClient.edns.errorText`              | The server says:                                                                                                                                                                 |
| `dnsClient.edns.option_one`             | Option {{code}}, {{count}} byte                                                                                                                                                  |
| `dnsClient.edns.option`                 | Option {{code}}, {{count}} bytes                                                                                                                                                 |
| `dnsClient.edns.clientSubnet_one`       | Client subnet, option {{code}}, {{count}} byte                                                                                                                                   |
| `dnsClient.edns.clientSubnet`           | Client subnet, option {{code}}, {{count}} bytes                                                                                                                                  |
| `dnsClient.edns.cookie_one`             | Cookie, option {{code}}, {{count}} byte                                                                                                                                          |
| `dnsClient.edns.cookie`                 | Cookie, option {{code}}, {{count}} bytes                                                                                                                                         |
| `dnsClient.edns.padding_one`            | Padding, option {{code}}, {{count}} byte                                                                                                                                         |
| `dnsClient.edns.padding`                | Padding, option {{code}}, {{count}} bytes                                                                                                                                        |
| `dnsClient.edns.none`                   | The reply has no OPT record.                                                                                                                                                     |
| `dnsClient.edns.tooLarge`               | The reply is too large to show its OPT record.                                                                                                                                   |
| `dnsClient.sections.title`              | Records                                                                                                                                                                          |
| `dnsClient.sections.question`           | Question                                                                                                                                                                         |
| `dnsClient.sections.answer`             | Answer                                                                                                                                                                           |
| `dnsClient.sections.authority`          | Authority                                                                                                                                                                        |
| `dnsClient.sections.additional`         | Additional                                                                                                                                                                       |
| `dnsClient.sections.optCounted`         | The header counts the OPT record here too. It shows under EDNS.                                                                                                                  |
| `dnsClient.sections.empty`              | No record in this section.                                                                                                                                                       |
| `dnsClient.sections.tooLarge`           | The reply is too large to show its records. The counts of the header give their number, and the count of Additional can hold the OPT record.                                     |
| `dnsClient.ttlInfo`                     | The TTL that the server sent, in seconds. A resolver gives the time that is left in its cache.                                                                                   |
| `dnsClient.wireTtl`                     | The server sent the TTL {{ttl}} with its top bit set, which reads as 0.                                                                                                          |
| `dnsClient.add.open`                    | Add to a zone                                                                                                                                                                    |
| `dnsClient.add.title`                   | Add records to a zone                                                                                                                                                            |
| `dnsClient.add.intro`                   | Pick the records and the zone. The page of the zone opens with them under New records, and you review and save them there.                                                       |
| `dnsClient.add.records`                 | Records                                                                                                                                                                          |
| `dnsClient.add.zone`                    | Zone                                                                                                                                                                             |
| `dnsClient.add.zoneHelp`                | A primary zone that is on and not frozen. Each name must be in the zone.                                                                                                         |
| `dnsClient.add.noZone`                  | No zone of this server can take records now. A primary zone that is on and not frozen can.                                                                                       |
| `dnsClient.add.zones`                   | Zones                                                                                                                                                                            |
| `dnsClient.add.pickOne`                 | Pick at least one record.                                                                                                                                                        |
| `dnsClient.add.pickZone`                | Pick a zone.                                                                                                                                                                     |
| `dnsClient.add.notAddable`              | These records cannot go into a zone                                                                                                                                              |
| `dnsClient.add.reason.class`            | Only records of class IN go into a zone.                                                                                                                                         |
| `dnsClient.add.reason.soa`              | A zone has one SOA record, which the server writes.                                                                                                                              |
| `dnsClient.add.reason.signer-type`      | The server makes these records when it signs a zone.                                                                                                                             |
| `dnsClient.add.reason.opt`              | An OPT record belongs to a message, not to a zone.                                                                                                                               |
| `dnsClient.add.reason.not-data`         | This type is not data that a zone holds.                                                                                                                                         |
| `dnsClient.add.reason.data`             | A zone file cannot hold this data as the server sent it.                                                                                                                         |
| `dnsClient.add.reason.other`            | Reason {{reason}}                                                                                                                                                                |
| `dnsClient.add.submit_one`              | Open the zone with {{count}} record                                                                                                                                              |
| `dnsClient.add.submit`                  | Open the zone with {{count}} records                                                                                                                                             |
| `dnsClient.busy`                        | Another query of the DNS client is running on the server. Try again in a moment.                                                                                                 |
| `dnsClient.rateNote`                    | The limit counts the queries of every account of this server.                                                                                                                    |
| `dnsClient.unavailable`                 | The server cannot ask now.                                                                                                                                                       |
| `dnsClient.about`                       | About {{label}}                                                                                                                                                                  |
| `dnsClient.options.changed_one`         | Options (1 changed)                                                                                                                                                              |
| `dnsClient.options.changed`             | Options ({{count}} changed)                                                                                                                                                      |
| `dnsClient.servers.open`                | Show the known servers                                                                                                                                                           |
| `dnsClient.servers.cloudflare`          | Cloudflare                                                                                                                                                                       |
| `dnsClient.servers.quad9`               | Quad9                                                                                                                                                                            |
| `dnsClient.servers.google`              | Google                                                                                                                                                                           |
| `dnsClient.servers.local`               | This server                                                                                                                                                                      |
| `dnsClient.servers.via`                 | {{transport}} on port {{port}}.                                                                                                                                                  |
| `dnsClient.servers.transport.udp`       | UDP                                                                                                                                                                              |
| `dnsClient.servers.transport.tcp`       | TCP                                                                                                                                                                              |
| `dnsClient.servers.transport.tls`       | DoT                                                                                                                                                                              |
| `dnsClient.servers.transport.https`     | DoH                                                                                                                                                                              |
| `dnsClient.servers.transport.h3`        | DoH3                                                                                                                                                                             |
| `dnsClient.servers.transport.quic`      | DoQ                                                                                                                                                                              |
| `dnsClient.servers.does.open`           | No filter, checks DNSSEC.                                                                                                                                                        |
| `dnsClient.servers.does.malware`        | Blocks malware.                                                                                                                                                                  |
| `dnsClient.servers.does.family`         | Blocks malware and adult content.                                                                                                                                                |
| `dnsClient.servers.does.secure`         | Blocks malware, checks DNSSEC.                                                                                                                                                   |
| `dnsClient.servers.does.secureSubnet`   | Blocks malware, checks DNSSEC, passes on the client subnet.                                                                                                                      |
| `dnsClient.servers.does.noBlocking`     | No blocking.                                                                                                                                                                     |
| `dnsClient.servers.does.openSubnet`     | No filter, checks DNSSEC, passes on the client subnet.                                                                                                                           |
| `dnsClient.servers.does.local`          | A listener of this server.                                                                                                                                                       |
| `dnsClient.servers.none`                | No known server matches. Ask sends the server that you typed.                                                                                                                    |
| `dnsClient.servers.noName`              | Set "Server name" on the page This node to list the encrypted listeners here.                                                                                                    |
| `dnsClient.servers.unread`              | The listeners of this server did not load.                                                                                                                                       |

Each help of the table below says what its field means for a user who does not know DNS
well. It ends with an example where that helps (decision 241).

| Key                                 | Text                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `dnsClient.serverHelp`              | The server to ask, as in the forwarders of the DNS page. Pick one from the list, or type your own. 192.0.2.53 asks over UDP, and tcp://192.0.2.53 over TCP. tls://dns.quad9.net (9.9.9.9) asks over DNS over TLS, and https://, h3:// and quic:// work the same way. A host name alone, such as dns.google, is looked up first. |
| `dnsClient.transportHelp`           | A server with a scheme, such as tls://, asks over that transport, and this field then shows it and cannot change. A plain address asks over UDP. Pick TCP to ask it over TCP.                                                                                                                                                   |
| `dnsClient.classHelp`               | IN for every usual question. CH asks a server about itself, such as the name id.server with the type TXT.                                                                                                                                                                                                                       |
| `dnsClient.recursionHelp`           | Turn this off to ask an authoritative server for its own records only, with the TTLs of the source.                                                                                                                                                                                                                             |
| `dnsClient.dnssecHelp`              | The server sends the signatures of the answer, where it has them.                                                                                                                                                                                                                                                               |
| `dnsClient.checkingDisabledHelp`    | A server that checks signatures sends the answer even where they fail. Use it to tell a DNSSEC failure from a missing name.                                                                                                                                                                                                     |
| `dnsClient.ednsHelp`                | Turn this off to ask as an old client does. DNSSEC records and the payload size need EDNS.                                                                                                                                                                                                                                      |
| `dnsClient.payloadSizeHelp`         | The largest UDP reply that this query takes, from 512 to 4096 bytes. Empty means 1232.                                                                                                                                                                                                                                          |
| `dnsClient.tcpAfterTruncationHelp`  | A UDP reply that is too large comes back cut short. With this on, the query asks the same server again over TCP.                                                                                                                                                                                                                |
| `dnsClient.timeoutHelp`             | How long one attempt waits, in milliseconds, from 100 to 5000. Empty means 3000.                                                                                                                                                                                                                                                |
| `dnsClient.serverShort`             | Pick a known server, or type an address or a form with a scheme.                                                                                                                                                                                                                                                                |
| `dnsClient.transportShort`          | How the query reaches the server.                                                                                                                                                                                                                                                                                               |
| `dnsClient.transportSet`            | Set by the scheme {{scheme}} of Server: {{transport}}.                                                                                                                                                                                                                                                                          |
| `dnsClient.nameShort`               | The name to ask, such as example.com.                                                                                                                                                                                                                                                                                           |
| `dnsClient.nameHelp`                | The name to ask about, such as example.com. A name with letters outside ASCII, such as bücher.example, goes as its A-label, xn--bcher-kva.example. The server keeps the case that you typed.                                                                                                                                    |
| `dnsClient.typeShort`               | A type such as AAAA, or empty for A.                                                                                                                                                                                                                                                                                            |
| `dnsClient.typeHelp`                | A record type by its name, such as A, AAAA, MX or TXT, or by its number, such as 65. Empty means A. AXFR, IXFR and the other types that are not one question are refused.                                                                                                                                                       |
| `dnsClient.classShort`              | IN for every usual question.                                                                                                                                                                                                                                                                                                    |
| `dnsClient.recursionShort`          | Turn it off to ask a server for its own records only.                                                                                                                                                                                                                                                                           |
| `dnsClient.dnssecShort`             | The server sends the signatures of the answer.                                                                                                                                                                                                                                                                                  |
| `dnsClient.checkingDisabledShort`   | The server sends the answer even where its signatures fail.                                                                                                                                                                                                                                                                     |
| `dnsClient.ednsShort`               | DNSSEC records and the payload size need it.                                                                                                                                                                                                                                                                                    |
| `dnsClient.payloadSizeShort`        | The largest UDP reply, from 512 to 4096 bytes.                                                                                                                                                                                                                                                                                  |
| `dnsClient.tcpAfterTruncationShort` | A UDP reply that comes back cut short is asked again over TCP.                                                                                                                                                                                                                                                                  |
| `dnsClient.timeoutShort`            | How long one attempt waits, in milliseconds.                                                                                                                                                                                                                                                                                    |

The plain description of a response code comes from the keys `queries.path.rcodeInfo` of the
query log, through `responseCodeInfoKey`. That of a record type comes from `recordTypeInfoKey`. The
manual names each control by these words.

## Tasks

- [x] 1a. Move to the core the path that the page shares with the query log (ADR-048.3). `Stop`
      and `Line` of the path panel go to `components/path/stops.tsx`. Its pure parts go to
      `lib/path-line.ts`: `PathLine`, `PathStop`, `splitMarks`, `markValues` and `typeInfoKey`.
      The tests move with them, and the query log does not change. A `refactor` commit.
- [x] 1b. Move to the core the rest that the page shares with two other pages (ADR-048.3).
      `toAsciiName` and its rules go from `features/cache/view.ts` to `lib/dns-name.ts`. It gives
      no key of the cache page, so each page gives its own words. `isAddress` goes from
      `features/query-log/address.ts` to `lib/address-form.ts`. `isBusy` and `busyRetryMs` go
      from `features/cache/view.ts` to `lib/busy-retry.ts`. The tests move with them, and the two
      pages do not change. A `refactor` commit. Task 1 was about 250 lines of moves, so it is two
      commits.
- [x] Write `lib/api/search.ts` with `searchLists`, `searchQuery` in
      `features/search-lists/reads.ts`, and the pure rules of `features/search-lists/ask.ts` and
      `features/search-lists/answer.ts`. Add the words of the
      table to `i18n/locales/en/common.json`, with the words test. About 350 lines.
- [x] 2b. A save of `clients.toml` and a refresh or an accept of a blocklist mark every search
      stale, as the blocking switch does. A small commit of `lib/api/keys.ts`, its test and the
      table "Changes" of `07-server-state.md`.
- [x] 3a. Build the page: the route in `app/router.tsx`, the group Tools with Search lists in
      `lib/navigation.ts`, its icon in `components/nav/page-icons.ts`, and the row in the sidebar
      table of `05-page-map.md`. Build the form, the facts, the stops and each state. Write
      `manual/search-lists.md`, add it to `manual/README.md`, and add the group to the table of
      `manual/the-console.md`. Remove the row of the search from `server-requests.md`. About 400
      lines.
- [x] 3b. Build the table "Rules that cover the name", with the link of each row and its two
      lines on a phone. Add it to `manual/search-lists.md`. About 200 lines. Task 3 was about 600
      lines, so it is two steps.
- [x] Add the two links into the page (decision 181). `searchHref` of `lib/navigation.ts`, a pure
      helper of the core, builds each, so no feature imports this one. Update the words tables
      of `02-monitor/03-query-log.md` and `03-filter/03-devices.md`, and `manual/query-log.md`
      and `manual/devices.md`. About 150 lines. "The links into the page" above gives the design.
- [x] 4a. Split "Rules that cover the name" into two tabs, "Rules" and "Blocklists", each with
      its count, and keep the tab in `?tab=` (the maintainer's feedback, 2026-11-05). The page
      opens on the tab of the rule that decides, else the rules first. The answer and the rules
      take the full width of the content area. A search of the same fields drops the tab. Update
      `manual/search-lists.md`. About 250 lines.
- [x] 4b. Show each rule of a tab as a card in place of a row of the table (the maintainer's
      feedback, 2026-11-05). With several rules in a tab, each card is one line until a click,
      Enter or Space opens it. A single rule opens at once. The button of the card has
      `aria-expanded`. Update `manual/search-lists.md`. About 250 lines.
- [x] Rewrite the help of "Device" of Search lists in plain words, with an example address and the
      case of a guest network that only its listening address picks (the maintainer, 2026-11-06,
      decision 241).

The tasks of the DNS client follow. "DNS client" above gives the design.

- [x] 5a. Regenerate `lib/api/gen/` and `tests/fixtures/openapi.json` from a server of `main`,
      which has `POST /api/dns-client`. Write `askDnsServer` in `lib/api/dns-client.ts`. Write the
      pure rules of `features/dns-client/ask.ts` and `features/dns-client/asking.ts`, with their
      tests. About 300 lines, and the generated files on top.
- [x] 5b. Write the pure rules of the result in `features/dns-client/reply.ts`: the outcome, the
      stops, the header, EDNS and the sections. Add the words of the table to
      `i18n/locales/en/common.json`, with the words test and its source scan of
      `features/dns-client/`. `visibleText` of `lib/visible-text.ts` shows the hidden characters
      of a text of the other server. About 600 lines.
- [x] 6a1. Build the page: the route in `app/router.tsx`, the item DNS client in the group Tools
      of `lib/navigation.ts` for an operator and an administrator, its icon in
      `components/nav/page-icons.ts`, and its row in the sidebar table of `05-page-map.md`, out of
      "Not in the map yet". Build the form with Server, Transport, Name and Type, `use-ask.ts`,
      each state with `states.ts`, the outcome and the path. Append ADR-079: the page keeps
      nothing of a query outside its own state (see "What the page never keeps"). Write
      `manual/dns-client.md`, and add it to `manual/README.md` and to the group Tools of
      `manual/the-console.md`. Remove the three rows of the route, the attempts and the refusals
      from `server-requests.md`. The source scan also holds that the route has no
      `validateSearch`, and that "Server" has `autoComplete="off"` and `spellCheck={false}`. About
      580 lines.
- [x] 6a2. Add "Options" to the form: the button that opens it, Class, the four switches,
      Payload size and Time of one attempt, and the open of Options by a refusal of one of its
      fields. Add the section "Options" to `manual/dns-client.md`. About 150 lines. Task 6a was
      about 725 lines, so it is two commits (decision 623).
- [x] 6b. Build the message: the header, EDNS, and the four sections with their records, in
      `message.tsx`. Tick the exit criterion of the DNS client in `00-phase.md`. Update
      `manual/dns-client.md`. The words test also holds each word of the message in the table to
      `message.tsx`, which shows it, or to `reply.ts`, which gives it. About 300 lines.
- [x] 7a. Move `canChangeZone` and `canChangeRecords` from `features/zones/view.ts` to
      `lib/zone-rights.ts`, with their tests (ADR-048.3). The Zones page does not change. A
      `refactor` commit of about 80 lines.
- [x] 7b. Build "Add to a zone": the drawer, `zone-pick.ts`, `contexts/records-handoff.tsx` and its
      provider, and the take of the lines as adds of the draft of the page of a zone. Append
      ADR-080 for the handoff. Update "Change the records" of `06-serve/01-zones.md`,
      `manual/zones.md` and `manual/dns-client.md`. Remove the row of the line for a zone from
      `server-requests.md`. The source scan also holds that the handoff carries the lines for a
      zone alone. About 450 lines.

The maintainer gave feedback on the page on 2026-11-17 (decision 740). The tasks that follow
build it. "The form of the DNS client" and "The known servers" give the design.

- [x] 8a. Move `HelpTip` from `features/settings/field.tsx` to `components/forms/help-tip.tsx`,
      so two features use one info button (ADR-048.3). The caller gives the name of the button,
      so the settings page keeps the key `settings.about`. The test of the button moves from
      `tests/features/settings/field.test.ts` to `tests/components/help-tip.test.ts`. The
      settings pages do not change. A `refactor` commit of about 120 lines.
- [x] 8b. Lay out the form again: Transport, Name, Type and Ask in the first row, and Server in
      the second. Options opens under the two rows. Give each field, Options included, its short
      help at the whole width and its whole help in `HelpTip`. Write `changedOptions(fields)` in
      `ask.ts`, with its test, and show the count on the button "Options". Add the words of the
      table, and update `manual/dns-client.md`. About 350 lines.
- [x] 8c. Make "Server" a combobox with free text and the list of known servers. Write
      `features/dns-client/servers.ts` with `PUBLIC_SERVERS`, `localServers`, `serverGroups` and
      `serverMatches`, and its test. Build `server-box.tsx` on `Autocomplete` of Base UI, with
      the read of `GET /api/node` for the group This server. Append ADR-081: a field of free text
      with suggestions is an `Autocomplete` of Base UI, wrapped outside `components/ui/`. Add
      the words of the table, and the section "Known servers" to `manual/dns-client.md`. About
      550 lines.
- [x] 8d. Lay out the fields of Options in two columns where the form is wide, and in one
      column at 360 px, so the page uses its width (the maintainer, 2026-11-18). The order of
      the source and of the keyboard stays, and each field keeps its short help and its
      `HelpTip`. Update the sketch of the form and `manual/dns-client.md`. About 120 lines.
  - As built: the part of Options is a container (`@container`), and the panel is a grid that
    takes two columns from `@4xl`, 56rem of the form, at most 64rem wide (`@4xl:max-w-5xl`)
    (decisions 779 and 781, ADR-082). The grid reads across, so no class changes the order of
    the source. Narrower, the panel is one column at most 42rem wide, as before. A first build
    took two columns from 48rem, where the label of the switch of TCP wrapped. The review moved
    it to 56rem and added the cap. No field, word or help changed.
- [x] 8e. Lay out the main fields in two columns where the form is wide: Name and Server in the
      first row, Transport and Type in the second, with Ask at the end of the second row; one
      column at 360 px (the maintainer, 2026-11-18). The order of the source and of the keyboard
      follows the rows: Name, Server, Transport, Type, Ask. This replaces the rows of task 8b
      (decision 740). Update ADR-082, the sketch of the form and `manual/dns-client.md`. About
      150 lines.
  - As built: the form is the container now, in place of the part of Options, so the main fields
    and Options read one width. The main fields are a grid of the widths of Options: one column at
    most 42rem wide, and two columns from `@4xl`, at most 64rem wide. Its gap of columns is 3rem,
    the gap of Options and its indent, so the columns are as wide as those of Options, and the
    second columns start on one line at every width. The first column of Options starts after its
    border and its indent. "Type" and "Ask"
    share the last cell, and "Ask" keeps its size (decision 787). `FORM_ORDER` follows the new
    order, so a refusal focuses the first field on the screen. The log of decisions changes no
    old entry except the title notes, so ADR-083 supersedes point 6 of ADR-082 and the container
    of its point 1 in place of an edit. The button of each info tip sits at the top of its line
    (`align-top`), so "Ask" and the input of "Type" start on one line. No field, word or help
    changed.
- [x] 8f. Make "Transport" follow the scheme of "Server" (the maintainer, 2026-11-18: UDP could be
      picked beside `tcp://1.1.1.1`). Where the text of "Server" starts with a scheme that the
      server reads (`tcp://`, `tls://`, `https://`, `quic://`, `h3://`), "Transport" shows
      that transport, cannot be changed, and says that the scheme of "Server" sets it. A plain
      address keeps the choices. The request sends no `transport` beside a scheme. The console
      reads only the scheme, never the rest of the text (a new ADR). Tests of each scheme, a
      plain address, a scheme typed after a choice, and a pick. About 150 lines.
  - As built: the server reads five schemes, in lower case alone, and refuses `udp://` and
    `TCP://` as a scheme that it does not know (`Forwarder::parse` and `Scheme::read` of
    `crates/core/src/forwarder.rs`). The task first named `udp://` too, and decision 794 dropped
    it. So `schemeTransport(server)` of `ask.ts` reads `tcp://`, `tls://`, `https://`, `quic://`
    and `h3://`, in lower case, and every other text keeps the choices. A row of
    `server-requests.md` asks the server to read a scheme in any case. The box of "Transport" is
    the `ChoiceBox` with `disabled`, so the field keeps its place and its size. The line under it
    names the scheme and the transport, because the word in a disabled box is dim. The form keeps
    the choice of the user in its fields, and shows the transport of the scheme over it
    (`shownTransport`), so the choice comes back when the scheme goes. A pick of an entry with a
    scheme keeps the choice too, and a pick of an entry with no scheme sets "From the server"
    (`transportAfterPick`). A refusal of "Transport" does not show while the box is disabled,
    because the body then sends no transport. The disabled box leaves the order of the Tab key,
    because `ChoiceBox` takes no `aria-disabled`, and the manual says so. ADR-084 records the
    exception to "the console does not read the text". The review (decision 795) asked for the
    pick that keeps the choice, the transport in the line, and the words of the Tab key.
- [x] 8g. Let the two columns of the main fields, and of Options, stretch evenly to the width of the
      form, as the answer below them does, with no cap of 64rem (the maintainer, 2026-11-18: the
      space at the right of Server and Ask stays empty). Build the columns as a shared
      `ColumnLayout` of `components/forms/`, which takes a count of columns, makes them equal,
      lets each field fill its column, falls back to one column under a width of the container
      (56rem for two columns), and keeps the order of the source (decision 802). The columns keep their line-up with Options,
      and "Ask" stays at the end of the second row. The short help stays under the input. Write a
      new ADR that amends ADR-082 and ADR-083, say in `03-design-system.md` when a form may use
      the layout, and update the sketch and `manual/dns-client.md`. About 150 lines.
  - As built: `ColumnLayout` of `components/forms/column-layout.tsx` takes 2, 3 or 4 columns, and
    `columnClasses(count)` of `lib/columns.ts` gives its classes from one table, so a test reaches
    them: a grid, the columns, and `max-w-none`, which lifts the cap of the one column that the
    caller sets. Each count has its own width: two from `@4xl` (56rem), three from `@6xl` (72rem)
    and four from `@7xl` (80rem). The review asked for those widths, a test that each file that
    renders the layout has a container, and a test that the classes of the DNS client leave the
    columns and the lifted cap in place (decision 803). The layout reads the width of the form, which is the container, so the main
    fields and Options change at one width. Both are a `ColumnLayout` of two columns now, with
    their gaps and their cap of 42rem in one column, as before. "Class" and the two numbers of
    Options fill their column from 56rem (`@4xl:w-full`), and keep 20rem and 10rem in one column
    from 40rem of the screen. The first column of Options starts and ends 1rem and 1 px to the
    right of the first main column, so "Class" does not end on the line of "Name".
    At 1920 px, the columns are 772 px wide in place of 488 px, and the right edge of the fields
    is the right edge of the answer, at every width from 56rem up. The labels of the switches
    stay on one line. ADR-085 records the layout and supersedes the cap of ADR-082 and ADR-083.
    The sketch needed no change, because it drew the fields to the right edge already. No field,
    word or help changed.
- [x] 8h. Lay out Options again (the maintainer, 2026-11-19: the labels of the switches are not
      aligned, and the fields are placed at random). Put each switch on the line of its label,
      with its short help under the label. Group the options by meaning, each group with a heading,
      in a fixed order: the question, EDNS and the attempts. Put "Payload size" and DO under "Send
      EDNS", and show that they need it. Each column holds whole groups, and one column at 360 px.
      Align the edges of Options with the main fields. Keep every field, rule and word, and add the
      words of the headings. Update the sketch, ADR-082 and ADR-085 with a new ADR,
      `03-design-system.md` and `manual/dns-client.md`. About 400 lines, most of them the fields of
      Options that move into their groups.
  - As built: three `FieldSet` groups with a `FieldLegend` of shadcn, "The question" (RD, CD,
    "Class"), "Extensions (EDNS)" ("Send EDNS", DO, "Payload size") and "Attempts" (the switch of
    TCP, "Time of one attempt"), are the three cells of the `ColumnLayout` of Options. So from
    56rem the first row holds the question and EDNS, and the attempts fill the first column of the
    second row. The brief put DO in the question. It moved to EDNS, because the DO bit lives in
    the OPT record and the server refuses it without EDNS. In each group the switches come first,
    so the two groups of the first row line up row by row, and `FORM_ORDER` moves "Class" after CD.
    The switch sits in a box of `h-6`, the line of `FieldHead`, so its middle is 0.4 px from the
    middle of its label at 1280 px, where it was 3.2 px above it. DO and "Payload size" stand in
    a block indented by `pl-10` under "Send EDNS". Without EDNS they are disabled in place of
    hidden, so a switch of EDNS moves no field. `lockedFields` and `shownErrors` of `ask.ts` give
    the locked fields and drop their errors, and they replace the rule of the transport error in
    the form. Options lost its border and its indent and takes the gap of 3rem of the main fields,
    so "Class" is as wide as "Name" and starts on its line. Three keys of headings are new. ADR-086
    records the layout. The review (C88-A-001 to 007) added the short help of EDNS to the
    description of the two locked fields, a refusal under the form for a field that is locked as
    the reply lands (`placeOf(problem, locked)`, with the lock that the form reports through
    `onLockChange`), `disabled={locked.has("transport")}`, and task 8i for the other forms.
- [x] 8i. Hold the other forms with a switch to the rule of switches of `03-design-system.md`
      (ADR-086, the maintainer, 2026-11-19): the source form of Blocklists
      (`features/blocklists/source-dialog.tsx`), the group form of Devices
      (`features/devices/group-form.tsx`) and the pattern form of Rules
      (`features/rules/pattern-dialog.tsx`). Each switch sits on the first line of its label, and
      its help starts under the label. A field that needs another one is disabled, not hidden,
      such as "Exceptions" of the source form for an allowlist. Tests of each form. About 60 lines.
  - As built: `SwitchField` of `components/forms/switch-field.tsx` draws the switch of the three
    forms: the switch in a box of `h-5` beside a label of `leading-5`, both in a horizontal `Field`
    with `FieldContent`, so the help starts under the label. Before, the switch stood in the middle
    of the label and its help, 13 to 75 px below the middle of the first line of the label. Now
    it is within 0.1 px at 1280 and 360 px, also where the label of the pattern form wraps.
    "Its allow rules cancel" of the source form moves right under "What the list does", and it is
    disabled for an allowlist, with the help of the action in its description (`Row` of
    `features/blocklists/form-row.tsx` takes `disabled`). The same holds for "Answer" of the
    pattern form, which moves right under "What a match does". The two addresses of the pattern
    form still show only for the answer "address", and are disabled for an allow rule. The lists of
    the group form, which show only for "Only these lists", stay as they were. The maintainer chose
    this split (decision 841): a field that an on/off choice controls, a switch or block or allow,
    is grayed out in place where that choice makes the server drop or refuse it, and a field that
    belongs to one value of a choice among several shows only while that value is picked. The
    lists and names of a group stay enabled while its "Block for this group" is off, because the
    server keeps them and they apply again when blocking turns back on. "What a match does" of the
    pattern form gets the short help `rules.dialog.help.action`, "An allow rule takes no answer and
    no address.", which the answer and the addresses name in their description while disabled, as
    "Its allow rules cancel" names the help of the action (review SR-A-001 to 007). The inputs
    keep each disabled value, and `sourceOf` and `patternOf` already leave them out, so no rule of
    a body changed. The help of the action is the one new word.
- [x] 8j. Line up DO and "Payload size" with "Send EDNS" (the maintainer, 2026-11-19: the two are
      not aligned with "Send EDNS"). The block under "Send EDNS" loses its indent of `pl-10`, so
      the three share one edge (ADR-087). `tests/features/dns-client/form.test.ts` refuses an
      indent on the block.

## Testing

- `tests/lib/dns-name.test.ts`, `tests/lib/address-form.test.ts` and `tests/lib/busy-retry.test.ts`:
  the tests that move, with no change of what they hold.
- `tests/lib/api/search.test.ts`: an `ask` by address sends `client` and no `client_name`. An `ask`
  by name sends `client_name` and no `client`. An absent type sends no `qtype`.
- `tests/features/search-lists/reads.test.ts`: the key holds "address" or "name". The first 429
  `search-busy` searches once more after one second, and a second one gives the problem. A 429 of
  the guard gives the problem with no second search.
- `tests/features/search-lists/ask.test.ts`: `searchParams` keeps `device` over `client`, keeps a
  tab of the page, and drops every other key and every other tab. `searchMove` searches the same
  fields again and drops the tab, and goes to the address of other fields. `askOf` gets these
  names: an empty name, a broken name, and a Unicode name that becomes its A-label. It gets these
  devices: an empty field, an IPv4 address, an IPv6 address, an IPv4 address written as IPv6 and
  in the compatible form, the name of a device of the list, `default`, and a text that is
  neither.
- `tests/features/search-lists/answer.test.ts`: the stops of each `policy` with each `decision`.
  The stop of the decision is red only for `applied` and `blocked`. It is green only for `applied`
  and `allowed`. It adds the line `notRun` for every other `policy`. The device line of a pick by
  address, by name and of `default`. The rows of `matches` for each `origin`, with their links. A
  match with no rule. An unknown `policy`, `decision`, `effect`, `action` and `origin`. The tab of
  each origin, in the order of the test. The tab that shows with a tab in the address. Without
  one: the tab of the rule that decides, on each tab. Where no rule decides: rules alone,
  blocklists alone, both and none. The line of a card on each tab, with a rule and with no rule,
  and the label of each value that does not name itself. A card that is open for one match and
  closed for several, and a turn of each.
- `tests/features/search-lists/words.test.ts`: holds `common.json` to the table above, with the
  checks of the other words tests.
- `tests/lib/navigation.test.ts`: the group Tools and its page against the sidebar table.
- By hand, against a server with lists and groups, search these names:
  - A name that a list blocks, and a name whose block an allow of the same list cancels.
  - A name that a pattern blocks for one type only, and a name that no rule covers.
- Then search with these devices: a device on the bypass list, a group with blocking off, and the
  blocking switch off. Search by name, and for a device that only its listening address picks.
- Then make each refusal: a removed device (404), two searches at once (429), and a server with
  no search task (503).
- Look at the page as a viewer, with the keyboard, in both themes and at 360 px. Open each tab,
  reload, and go Back. Open and close a card with Enter and with Space, and with a screen reader.

The tests of the DNS client:

- `tests/lib/api/dns-client.test.ts`: the request goes to `POST /api/dns-client` with
  `x-csrf-token` and the body as it is. A refusal comes back as a problem with its `setting`.
- `tests/features/dns-client/ask.test.ts`: `queryOf` with an empty server, an empty name, an
  ASCII name that keeps its case, a Unicode name that becomes its A-label, and one that has none. "From the server" sends no `transport`, and
  each other choice sends its word. An empty type, payload size and time send nothing. A number
  that is not whole, or too large, gives its error. With EDNS off, the body has no `dnssec` and no
  `payload_size`. `fieldOf` for each `setting` of the server, for `target-refused`, and for a
  `setting` that the form does not have. The fields of the body, the settings of `fieldOf` and the
  transports of the field match `DnsClientQuery` and `DnsClientTransport` of the fixture.
- `tests/features/dns-client/asking.test.ts`: the first `dns-client-busy` asks once more after one
  second, and a second one gives the problem. `dns-client-rate` and a `429` of the guard give the
  problem with no second ask. An abort stops the wait, also an abort before the call.
- `tests/features/dns-client/reply.test.ts`: the outcome of each of the ten words and of an
  unknown word. The stop of the server for an address and for a host name, with and without
  `address`, `certificate_name` and `path`. One attempt, two attempts after a cut reply, and an
  attempt with each optional fact. The dot of each stop for each outcome. The header with no flag
  and with each flag. EDNS with an extended error that has a name, one without, and an option.
  The sections of a message, of a message with an empty section, and of `too-large`. A record of
  class CH, and a record with `wire_ttl`.
- `tests/lib/records-handoff.test.ts`: a log out drops the lines also for the same account, a
  newer hand-over survives the release of an older one, and the page of a zone takes the lines of
  its own zone once, after it loaded, or lets them go with the reason.
- `tests/features/dns-client/zone-pick.test.ts`: the records that the drawer offers and the
  reasons of the others. `zoneFor` picks the longest zone that holds every name, and none where
  no zone holds them all. An apex and a name compare without case and without a final dot.
- `tests/features/dns-client/words.test.ts`: holds `common.json` to the table of the DNS client,
  with the checks of the other words tests. Its scan of `features/dns-client/` finds no toast
  helper, no `sonner`, no `console.`, no storage, no `useSearch` and no `queryKey`.
- `tests/lib/navigation.test.ts`: the item DNS client for an operator and an administrator alone,
  against the sidebar table.
- `tests/lib/zone-rights.test.ts`: the tests of the two rules, which move.
- `tests/components/forms/help-tip.test.tsx` (task 8a, rendered since task 5b of
  `07-parity/07-audit-fixes.md`): the button takes its name from the page, a resting pointer opens
  nothing, a click, Enter or Space opens the help in a popup named by the label, Escape gives the
  focus back, the popup is 24rem wide and scrolls inside, and on a phone it opens above the button.
- `tests/features/dns-client/ask.test.ts` (task 8b): `changedOptions` is 0 for `NEW_FIELDS`. It
  counts each switch away from its default, and a class of CH. It counts a payload size or a
  time that is a whole number other than the default. It does not count an empty field, 1232,
  3000, `abc` or `12.5`. With EDNS off, it counts EDNS. It then does not count the DO bit or the
  payload size. A change of Server, Transport, Name or Type does not count.
- The same file: `firstError` gives the first field with an error in `FORM_ORDER`, so a form
  with no server and no name puts the focus on Name. `FORM_ORDER` holds each field once.
- `tests/features/dns-client/form.test.ts` (task 8b), a scan of `form.tsx`: each field has its
  short help and its whole help in the info button. No whole help shows under a field. The first
  `fieldId` of each field comes in the order of `FORM_ORDER`, and `onSubmit` focuses
  `firstError`. Options is outside the grid of the main fields, and the button "Options" gives
  `changedOptions`. The placeholders show the two defaults.
- The same file (task 8d): the form is a container, and the panel of Options has its classes: one
  column at most 42rem wide, and two columns from `@4xl`, across the full width since task 8g. No
  class of the panel, of `Toggle`, of `NumberField` or of `FieldHead` moves a field out of the
  order of the source: no flow by column or dense flow, no CSS columns, no `order-`, no start, end or span of
  a column or a row, and no reverse. Until task 8h, "Ask for DNSSEC records" and "Payload size"
  were the fifth and sixth options, so they hid as one row without EDNS. Task 8h holds the groups
  in place of that row.
- The same file (task 8e): the source keeps the order Name, Server, Transport, Type, Ask,
  Options. The grid of the main fields holds the four fields in that order, with "Type" and
  "Ask" in its last cell, and the empty line above "Ask" shows from `@4xl`. The grid has the
  widths of Options: one column at most 42rem wide, and two from `@4xl`, across the full width
  since task 8g. Its gap of columns was the gap of Options and its indent, so the columns were as
  wide as those of Options and the second columns started on one line. Since task 8h, both have
  the gap of 3rem and Options has no indent. No class of the grid moves a
  field out of the order of the source. `FieldHead` is as high as the empty line above "Ask": its line is
  `min-h-6 leading-6`, and the label and the button sit at the top of it (`align-top`).
- `tests/lib/columns.test.ts` (task 8g): `columnClasses` gives a grid as wide as its container,
  with 2 equal columns from `@4xl`, 3 from `@6xl` and 4 from `@7xl` and no other count, one
  column under that width, no cap from it (`max-w-none` at the same width), and no class that
  moves a cell out of the order of the source. `cn` of `columnClasses(2)` with each set of
  classes of the DNS client keeps `@4xl:max-w-none`, `@4xl:grid-cols-2` and `max-w-2xl`.
  `ColumnLayout` takes its classes from `columnClasses`, with the classes of the caller last. Each
  `.tsx` file that renders `<ColumnLayout` has `@container` or a `FieldGroup`.
- `tests/features/dns-client/form.test.ts` (task 8g): the main fields and Options are the two
  `ColumnLayout` of two columns of the form, each with the cap `max-w-2xl` of one column and no
  cap from `@4xl`. "Class" and the two numbers of Options fill their column from `@4xl`, and the
  inputs of "Name", "Type" and "Transport" add no width of their own.
- By hand (task 8g): at 1280, 1440, 1920 and 2560 px with the sidebar open, in both themes, the
  right edge of "Server", "Ask" and Options is the right edge of the answer, the second columns
  start on one line, and each label of a switch is one line. At 360 px, the form is one column.
- `tests/features/dns-client/ask.test.ts` (task 8h): `FORM_ORDER` follows the groups of Options:
  RD, CD, "Class", then "Send EDNS", DO, "Payload size", then the switch of TCP and "Time of one
  attempt". `lockedFields` gives DO and "Payload size" without EDNS, "Transport" under a scheme
  that the server reads, both together, and nothing for `udp://`. `queryOf` sends no locked field.
  `shownErrors` drops the error of each locked field alone, and shows it again when the lock goes.
- `tests/features/dns-client/form.test.ts` (task 8h), a scan of `form.tsx`: the panel of Options
  holds three `OptionGroup` cells and nothing else, with the headings of the question, EDNS and
  the attempts in that order, and the fields of each group in their order. A group is a
  `FieldSet` with its `FieldLegend`. The panel has no border and no indent, and the gap of the main
  fields. No part of the form hides without EDNS: DO and "Payload size" take
  `disabled={locked.has(...)}`, in one block after "Send EDNS" with no indent (task 8j), and `Toggle`
  and `NumberField` pass `disabled` to the control and to `data-disabled`. While locked, the two
  name the short help of EDNS in `aria-describedby` too (`lockedBy`). The switch sits in a box of
  `h-6`, the first line of `FieldHead`, and the label and the short help come after it.
  `Transport` takes `disabled={locked.has("transport")}`. The page keeps the lock that held as the
  last problem landed (`onLockChange`, `placeOf(problem, landed.locked)`).
- `tests/features/dns-client/states.test.ts` (task 8h): a refusal of a field that is locked as it
  lands ends under the form, and `refusalOf` gives it no field. A lock of another field changes
  nothing, and a problem of the result stays in the result.
- By hand (task 8h): at 1280 px and 360 px, in both themes, with Options open and with EDNS off,
  the middle of each switch is on the middle of the first line of its label, "Class" starts and
  ends on the lines of "Name", and no field moves when EDNS goes off. At 360 px the label of the
  switch of TCP wraps, and the switch stays on its first line.
- `tests/components/forms/switch-field.test.tsx` and `switch-field-forms.test.tsx` (task 8i,
  rendered since task 5b of `07-parity/07-audit-fixes.md`): `SwitchField` puts the switch in a box
  of `h-5` beside a label of `leading-5`, with the help under the label. The source form, the group
  form and the pattern form draw each switch named by its label. "Its allow rules cancel" and
  "Answer" stand under their action, are disabled for allow, and name the help of the action. The
  two addresses are disabled for allow and name it too. The field of a disabled row has
  `data-disabled`.
- `tests/features/dns-client/ask.test.ts` (task 8e): `FORM_ORDER` starts with Name, Server,
  Transport and Type, so an error of Server comes before one of Transport, and one of Transport
  before one of Type.
- `tests/features/dns-client/ask.test.ts` (task 8f): `schemeTransport` gives the transport of
  each of the five schemes, also after a space, and null for a plain address, a host name, an
  empty text, `udp://`, each scheme in capitals or in mixed case, a scheme with one slash, and a
  scheme that is not at the start. `queryOf` sends no `transport` beside each scheme, whatever the
  choice, and sends the choice beside a plain address and beside `TCP://`.
- `tests/features/dns-client/ask.test.ts` (task 8f): `shownTransport` gives the transport of the
  scheme over each choice, and the choice where the text has no scheme. `transportAfterPick` keeps
  the choice for an entry with a scheme, and gives "From the server" for an entry with none. The
  path of a pick: 1.1.1.1 with TCP, a pick of `tls://one.one.one.one (1.1.1.1)` shows DoT, and an
  edit back to 1.1.1.1 shows TCP again.
- `tests/features/dns-client/form.test.ts` (task 8f), a scan of `form.tsx`: the box of
  "Transport" shows `shownTransport(fields)`, is disabled while a scheme shows, and its short help
  gives way to the line of the scheme and its transport. The form sets the transport in two
  places alone: a choice in the box and `transportAfterPick` on a pick. No `setFields` call names
  the transport, and the input of "Server" sets the server alone.
- `tests/features/dns-client/servers.test.ts` (task 8c): each public entry against its form, its
  port and the table of the sources, and no text twice.
- `localServers` in the same file: each list of listeners, a device, and a wildcard of each
  family. A port left out of each list, a port 0, and an IPv6 address with a port. A name from
  `tls_server_name`, a name from `acme_names` after a wildcard, and no name. The path of
  `http_path`.
- `serverMatches` in the same file: an empty text, the text of an entry, and a part of a text. A
  provider, a transport word, a case that differs, and no match.
- `tests/features/dns-client/words.test.ts`: the words of the new keys, and the scan finds the
  new files. It also holds that "Server" keeps `autoComplete="off"` and `spellCheck={false}` in
  `server-box.tsx`, and that its root has no `name`.
- By hand, against a server of `main`, ask these servers:
  - A plain address over UDP and over TCP, and a public server over DoT, DoH, DoH3 and DoQ, by
    its address and by its host name.
  - A name with a large TXT answer over UDP, so the query asks again over TCP.
  - A closed port (`timeout` or `unreachable`), a wrong name of a certificate (`tls`), and a host
    name that gives no address (`unresolved`).
  - A loopback address that is no listener (`422 target-refused`), and a field out of its range
    (`422 unusable-query`) in Options.
  - Two queries at once from two tabs (`429 dns-client-busy`), and 61 in one minute
    (`429 dns-client-rate`).
  - Each public entry of the list once, and each entry of the group This server on a node with
    listeners of each kind (task 8c).
  - Pick UDP, then type `tcp://1.1.1.1`: "Transport" shows TCP and is disabled, and Ask sends no
    `transport`. Delete the scheme: UDP shows again. `TCP://1.1.1.1` keeps the choices and gets
    the refusal of its scheme under "Server" (task 8f).
- Then add the records of an answer to a zone, save them on the zone page, and make a refusal of
  a line, such as `outside-zone`.
- Look at the page with the keyboard, in both themes and at 360 px. Open Options with Enter and
  with Space. Log in as a viewer, and make sure that the page is not in the sidebar and that its
  path does not open. Reload after an answer, and make sure that the form and the answer are gone.

## Decisions

The maintainer decided these on 2026-11-05, each with the option that this design recommended.

1. A new Tools group comes after Serve and before Settings: Monitor, Filter, Serve, Tools,
   Settings. It holds Search lists alone for now, and the DNS client joins it later. The path
   `/tools/search-lists/` does not change then (decision 180).
2. Two pages link into Search lists: the path of one answer on the query log, and the menu of a
   device on the Devices page (decision 181).
3. The answer offers no "Allow this name" and no "Block this name" for now (decision 182). The
   "Where" cell of each rule links to the page that changes it, and the page stays read-only.
4. The page keeps the name "Search lists" (decision 183).
5. The link of the query log searches a device that its own address does not pick by its name
   (decision 192).

The maintainer gave feedback on the page on 2026-11-05, with tasks 4a and 4b. The maintainer
asked for two tabs, for the full width, and for compact cards that open. Then the maintainer and
Zeus, the main agent, chose these:

6. The maintainer chose the split of the tabs (decision 213). "Blocklists" holds the matches of
   the list files, and "Rules" holds every other match. No match shows twice.
7. The maintainer chose the tab that opens (decision 214): the tab of the rule that decides, and
   "Rules" first where no rule decides.
8. Zeus chose that the label of each tab gives its count, and that a tab with one match opens its
   card at once (decision 209).
9. The answer, the tabs and their rules take the full width of the content area, as the
   maintainer asked.
10. Each rule is a card, as the maintainer asked. With several in a tab, each card is one line
    that opens on a click, Enter or Space. Zeus chose that each value of that line has its label,
    as the rule of labels asks (decision 215).

Zeus, the main agent, decided these for the DNS client on 2026-11-17 (decision 727), each with
the option that this design recommended.

11. "Add to a zone" hands the picked lines to the page of the zone, through
    `contexts/records-handoff.tsx`, a context of the core in memory. The page of the zone takes
    them as adds of its draft. The user reviews and saves them there, with the key, `If-Match` and
    refusals of the record change that exist (ADR-080). The drawer does not send the record change
    itself, because the DNS client then needs a copy of the rules of the key and of the refusals.
12. An added line keeps the TTL that the reply gave. The help of RD says how to get the TTL of the
    source. No switch drops the TTL.
13. No link leads into the page for now, because the page keeps nothing in the address (ADR-079).
    A link that fills only the name and the type can come later.

The maintainer gave feedback on the DNS client on 2026-11-17 (decision 740), with tasks 8a to 8c.

14. The first row is Transport, Name and Type, then Ask, and the Server row comes second, because
    the name is what the user tests. Options opens under the rows, and Ask never moves. Item 22
    replaces these rows.
15. The help under a field is one short sentence at the whole width, and the whole help opens
    from the info button of the settings pages, for every field.
16. Server is a combobox with free text and a list of known servers by provider: Cloudflare,
    Quad9, Google and This server. Each entry shows its transport, its port and what it does.
    The user can still type any server.
17. The button "Options" gives the count of the options that differ from the defaults.

Zeus, the main agent, decided these on 2026-11-17 (decision 741), each with the option that this
design recommended.

18. The field Server wraps `Autocomplete` of Base UI in the feature, because the Combobox of
    shadcn takes no free text (ADR-081).
19. The public list stays static data in the feature. It agrees with the forwarder catalog of the
    server.
20. The list gives an entry only where the page of the provider states it. So DoH3 is for
    Cloudflare 1.1.1.1 alone.

The maintainer gave feedback on the DNS client on 2026-11-18, with tasks 8d and 8e. Zeus decided
the place of Ask (decision 787).

21. Options takes two columns where the form is wide, so the page uses its width (ADR-082).
22. The main fields take two rows of two columns where the form is wide: Name and Server, then
    Transport and Type, with Ask at the end of the second row, so the keyboard reaches Ask last
    (ADR-083).

The maintainer found on 2026-11-18 that UDP could be picked beside `tcp://1.1.1.1`, with task 8f.
Zeus decided it (decisions 792 and 794).

23. "Transport" follows the scheme of "Server": it shows the transport of the scheme and cannot
    change, and the body sends no transport beside it. The other options were a refusal of the
    form before "Ask", and a rewrite of the scheme when a transport is picked (ADR-084).
24. The scheme locks "Transport" only where the server reads it: `tcp://`, `tls://`, `https://`,
    `quic://` and `h3://`, in lower case. The console never says that a scheme sets the transport
    where the server refuses that scheme.

The maintainer found on 2026-11-18 that the space at the right of "Server" and "Ask" stays empty
on a wide screen, and asked for the layout of task 8g. Decisions 800 and 802 record it.

25. The main fields and Options stretch evenly to the width of the form, with no cap, in a shared
    `ColumnLayout` where each field fills its column. The short help stays under the input. A
    wider cap was the other option (ADR-085).

The maintainer found on 2026-11-19 that the switches of Options sat above the line of their
labels, and that the options were placed at random, and asked for a better layout of Options with
task 8h.

26. Options stands in three groups with headings, in a fixed order, and each cell of its two
    columns is one whole group. DO and "Payload size" stand under "Send EDNS", disabled while it is
    off. Options has the columns of the main fields, with no border and no indent (ADR-086).
