# The Tools

The Tools group of the sidebar holds two pages: Search lists and DNS client (ADR-028.4). Search
lists comes first, ahead of the rest of this phase. The maintainer chose this on 2026-11-05
(decision 175). Its route is in the server now, and server phase 10 needs a console that uses it.
The DNS client waits for server feature 11.03, and its design joins this file then. "Decisions"
at the end of this file gives what the maintainer decided about the page. Task 3a gave the page
map the row of Search lists.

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
| `search.policy.disabled`      | Group {{group}}. Blocking is off for now                                                                                                                        |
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

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                 | Text                                                                                                                                                                                                                                                                            |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `search.deviceHelp` | Type the address of a device, such as 192.168.1.20, to test the rules as for a query from that address. The address picks the device by its addresses, then by its subnets. A device that only its listening addresses pick, such as a guest network, needs a pick by its name. |

The plain description of a type comes from the keys `queries.path.typeInfo` of the query log. The
helper that gives the key moves to the core in the first task. The manual names each control by
these words.

## DNS client

The DNS client (`/tools/dns-client/`) asks a server that the user names, over a transport that
the user picks, with server feature 11.03. When that feature has its route, its design joins this
file. `00-phase.md` gives its scope.

Its table of words goes in this section, after the table of Search lists. `wordsTable` of
`tests/helpers.ts` reads the first table under "### Words on the screen", so the words test of
Search lists keeps its table. The words test of the DNS client gives `wordsTable` the text of
this section only, through its second parameter.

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
