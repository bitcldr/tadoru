# Search

## What

A search box finds a page, a tab or a setting of the console, or a zone of the server, and opens
it. The user presses Cmd+K on a Mac, or Ctrl+K on another computer, or clicks "Search" in the top
bar. A box opens in the middle of the screen, as on the documentation site of shadcn. Each result
shows its label and the places above it, such as "DNS > Zones". So two results with the same
label, such as the page Zones and the tab Zones of the DNS page, look different. A choice opens the page and the tab. A
setting also scrolls into view, takes the focus, and shows a short mark.

## Why

The DNS page, the This node page and the Blocking page hold about 120 settings on 11 tabs. A user can
know the name of a setting, or its key in the file, such as `zones.ns_ttl`. Without the box, the
user must open each tab to find it. The maintainer asked for the box on 2026-11-06, because the number of settings
grows.

## Routes

The box reads the session for the role, the sidebar of `lib/navigation.ts`, and the table of
settings of `lib/drafts/fields.ts`. It calls one route, `GET /api/zones`, which each role can read,
for the zones (see "The zones").

## Design

### The places

A place is one result: a page, a tab of a page, a setting, or a zone (see "The zones").
`placesFor(role, t)` in `lib/places/table.ts` gives the places that the role can open, in the
order of the sidebar and of each page. Each place has these parts:

- The kind: `page`, `tab` or `setting`. A zone has the kind `zone`, but it is not in the table
  (see "The zones").
- The label, from the key that the page itself shows. A page takes its key of the sidebar, such
  as `nav.zones`. A tab takes the key of its tab, such as `settingsTabs.server.zones`. A setting
  takes `settingsFields.<file>.<key>.label`. So a label never says one thing in the box and
  another on the page.
- The trail: the labels of the places above it. A page has its group of the sidebar, such as
  "Serve". A tab has the group and the page, such as "Settings > DNS". A setting has the page and
  the tab, such as "DNS > Zones", because all settings are in the group "Settings" of the box.
  Your account is in the user menu, not in the sidebar, so its trail is "User menu".
- The help of a setting and its key in the file, such as `zones.ns_ttl`. A page and a tab have
  neither. The help is the short text under the label, `settingsFields.<file>.<key>.short`, then
  the whole help of the popup, `settingsFields.<file>.<key>.help`, so the box finds a word of
  either (ADR-067).
- The address: the path, `?tab=` for a tab, and `?setting=` for a setting (see "The move to a
  place"). A tab that the page opens first, such as "Resolving", has no `?tab=`, as each link of
  the console leaves a default out.

The places are:

| Kind    | Places                                                                                        |
| ------- | --------------------------------------------------------------------------------------------- |
| Page    | Each page of the sidebar, and Your account                                                    |
| Tab     | The tabs of DNS, This node and Blocking, the three tabs of Rules, and the two of Your account |
| Setting | Each field of `FIELDS`, on the page and the tab that show it                                  |

The table holds no zone, because the zones are data of the server.

The tabs of Rules and Your account are data of their features, and the core cannot import a
feature (ADR-048). So the table copies their ids and keys, and a test holds the copy to
`RULE_TABS` of `features/rules/view.ts` and `ACCOUNT_TABS` of `features/accounts/tabs.ts`.

### The zones

The box reads the list of zones each time it opens, with the query `zonesQuery` of
`lib/api/zones.ts`, under the key `["zones", "list"]` (ADR-066). The Zones page reads the same
query, so the query is in the core and gives one shape of answer (ADR-048). The part of the box
that reads it mounts only while the box is open. So the cache drops the list when the box closes,
unless the Zones page reads it too. While the Zones page holds a list, the box uses that list as
it is, with no new read (`refetchOnMount` only where the cache has no list).

`zonePlaces(zones, role, t)` in `lib/places/table.ts` makes a place of kind `zone` for each zone
of the list:

- The label is the name of the zone with no final dot, such as "home.lan". The root zone keeps its
  dot, ".", as on the Zones page (`zoneName` of `lib/record-line.ts`). The label is data, so it is
  no key of `common.json`, and the box shows it in the mono face, as the Zones page does.
- The trail is the group and the label of the Zones page, "Serve > Zones".
- The address is the page of the zone, `/zones/<id>/`.
- The zones sort by name, as on the Zones page. The box shows each zone that the rules of the
  words match, with no limit, because the list scrolls. A zone that matches only fuzzily counts
  in the limit of the fuzzy matches of its group (see "The match").

While the first read runs, the pages and the settings match as before. Under the list, a line says
"Reading the zones", in place of the line of no result. If the read fails and the box has no list,
the line says "The console could not read the zones. Open the search again to try again." in
`crimson`, and the pages and the settings still match. Then the line of no result says "No page
or setting matches "...".", because the box searched no zone. A read that fails while the Zones
page holds a list keeps that list, with no line. `zonesNote(read, query)` in
`lib/places/match.ts` gives the line, and `noneKey(note)` gives the key of the line of no result.
With no query, the box lists the pages only, so it gives no line.

### The roles

The box lists only the places that the role can open. `canOpen(role, path)` of
`lib/navigation.ts` decides, as it does for the sidebar. Today, it removes Accounts for an
operator and a viewer, and the Server log for a viewer. A viewer cannot open the Server log. A viewer sees each setting, because a viewer can open each settings page
and reads the values there as text (ADR-007). Each role reads the zones and opens the page of a
zone, so each role gets the zones. `seesZones(role)` asks `canOpen` for the Zones page, and a role
that cannot open it reads no list.

### The match

`searchPlaces(places, query)` in `lib/places/match.ts` gives the results in three groups, "Pages",
"Settings" and "Zones". "Pages" holds the pages and the tabs. The groups keep that order, and a
group with no result goes. The zones come last, so the list never moves the results above it
when it comes in, and the first result keeps the highlight.

- With no query, the box lists the pages of the sidebar and Your account, under "Pages".
- The query splits into words at each space. If each word of the query matches a part of a
  place, the place matches. The words can come in any order.
- Case and accents do not count. "Zone" matches "zones", and "e" matches "é".
- Each word of the query scores the best part that it matches:

  | Part                                                 | Score |
  | ---------------------------------------------------- | ----- |
  | The key in the file is the word, such as `retry`     | 8     |
  | A word of the label starts with the word             | 8     |
  | A part of the key starts with the word, such as `ns` | 6     |
  | The label holds the word inside a word               | 4     |
  | The key holds the word, such as `ns_ttl`             | 4     |
  | A word of the trail starts with the word             | 3     |
  | A word of the help starts with the word              | 1     |

  The parts of a key are split at `.` and `_`. The help counts only at the start of its words,
  because a long help holds most short strings inside a word. A word of the query with fewer
  than three letters does not look in the help, because most help texts hold a word that starts
  with any one or two letters.

- A label that starts with the whole query adds 4. A label that is the whole query adds 8 more.
  A key that is the whole query adds both, so the query `name` puts the setting `name` before
  a label such as "Name minimization".
- The results of a group sort by the score, highest first. A tie keeps the order of the table.
- A word that no part matches by these rules can still match fuzzily (ADR-077). The function
  `single` of [fuzzysort](https://github.com/farzher/fuzzysort) 4 looks for the letters of the
  word, in their order, in the label and in the key. So "sl" finds "Server log", and "qlog" finds
  "Query log". The help and the trail do not match fuzzily, because a long text holds most
  letters in some order. A place with no key, such as a page or a zone, matches by its label
  alone.
- fuzzysort gives a score from 0 to 1, where 1 is the whole text. A fuzzy match counts from 0.5.
  It adds its score to the place, as a word of the rules adds its score.
- In each group, the places that the rules match come first, by their score. After them come the
  places where at least one word matched only fuzzily, by their score, and at most ten of them.
  A tie keeps the order of the table. So an exact name and a label that starts with the query
  always rank above a fuzzy match, and a zone never moves a page or a setting.

A zone scores with the same rules, by its label and its trail. So "home.lan" and "home" find the
zone home.lan, a zone that is the whole query comes first, and "zones" lists each zone. A word of
the query loses its final dot, so "home.lan." finds home.lan too (decision 294). The word "."
alone keeps its dot, so it finds the root zone first.

The threshold and the limit come from the real places of an admin, 174 of them, for each query
of two letters and each of three letters that ends in "e", 1352 queries in all. For a place that
the rules do not match, fuzzysort gave no score between 0.40 and 0.55. A score of 0.55 or more
came where each letter starts a word or the letters run together, such as "sl" in "Server log"
(0.72). A score of 0.4 or less came where the letters hide inside words, such as "sl" in
"Resolving" (0.35), and 23,338 of the 24,378 fuzzy scores were there. So 0.5 sits in the gap. At 0.5,
963 of the 1352 queries add no fuzzy match, and 1338 add 8 or fewer.
Only 7 queries add more than 10, at most 21 for "aa". The limit of ten cuts that tail and keeps
the list short.

So a word of the label always ranks above a word of the help alone. A key typed whole, such as
`zones.ns_ttl`, puts its setting first. A one-letter query matches many places, and the list
scrolls.

### The box

`SearchBox` in `components/shell/search-box.tsx` is the button of the top bar and the box. The
shell owns it, as it owns the sidebar. It is a `Dialog` of `components/ui/dialog.tsx` with an
inline `Combobox` of `components/ui/combobox.tsx` inside (decision 254). The combobox gets the
groups of `searchPlaces` as its items and does no filter of its own (`filter={null}`).

- The box sits near the top of the screen, 36rem wide at most, so the input does not move while
  the list changes. On a phone, it is 1rem from each edge. The page behind it gets a light dim
  with no blur, as behind a drawer (decision 264).
- The panel of the box sits in a thick gray frame, 0.375rem wide, with the `2xl` radius and a
  large soft shadow (decision 323). The frame is darker than the panel in the light theme and
  lighter in the dark theme, as the frame of the page is. In the light theme, it is `border`
  with 8 percent of `foreground`, one step darker than the dim page, so it shows as a surface
  of its own. In the dark theme, it is `muted`. The panel has the `xl` radius and a thin ring.
- The first row is the input, in a field of its own: 2.5rem high, with the `lg` radius, a light
  gray fill and a thin border. A search icon is at its start, and the close button at its end.
  The input has the focus while the box is open, so the field shows no ring.
- Under it, the list scrolls, at most 24rem high, or 60 percent of the screen on a phone.
- Each group has its name, "Pages", "Settings" or "Zones", in small gray type.
- Each result starts with the icon of its kind: an arrow for a page or a tab, a gear for a
  setting, and the icon of the Zones page for a zone. In a long list, the icon tells the kind of
  a result after the name of its group scrolls away. Then comes its label. Under the label, the
  trail is in small gray type, with an arrow icon between two parts. A setting also shows its key
  in the mono face at the right end of the first line. Under 40rem the key hides, and the trail
  says where the setting is. A screen reader hears the parts of the trail with a comma between
  them, from `searchBox.trailSeparator`.
- Each result has 0.625rem of space above and under it. The result with the highlight has the
  gray of `accent`, a thin border and the `lg` radius.
- A footer is at the bottom of the box, in a shade of `muted`. At its start, it shows a small key
  cap with the Enter sign and the words of what Enter does for the result with the highlight:
  "Open the page", "Open the tab", "Open the setting" or "Open the zone". `enterKey(kind)` in
  `lib/places/match.ts` gives the key of the words. At its end, it shows the key cap "Esc" and
  "to close", so it does not repeat the name of the close button. The footer shows while the
  list has results. When no result has the highlight, such as before the first word or after
  the pointer leaves the list, the footer keeps its height and shows only the part of Escape.
  A screen reader skips the footer, because it repeats what the keys of the list do, as it
  skips the keys on the button.
- With no result, the list says "No page, setting or zone matches "...".", with the query, and a
  screen reader hears it. While the zones read, the line of the zones says so in its place. After
  a failed read, it says "No page or setting matches "...".".
- The line of the zones is under the list, in a status region, so a screen reader hears it.
- The first result has the highlight while the user types. Arrow Up and Arrow Down move the
  highlight, Enter opens the result, and Escape closes the box. A click or a tap opens a result.
  A click outside the box closes it. A press on the name of a group, on the space between two
  results, on the frame, on the margin around the input, on the footer or on a line under the
  list keeps the focus in the input, so the user can type on. The frame and the panel keep the
  focus only for a press on themselves, so the input and the close button inside them act as
  they do.
- When the box closes with no choice, the focus goes back to where it was: the button, or the
  part of the page that had it before the shortcut. After the choice of a page or a tab, the
  focus goes back there too, before the move. Where that part leaves the page with the move, the
  focus goes to the page. After the choice of a setting, the focus does not go back, and the
  settings form gives it to the setting (see "The move to a place"). The box keeps the kind of
  the choice until it opens again, because the dialog asks for the focus after the box is closed.
- The box opens empty each time.

### The button and the shortcut

- The button "Search" is in the top bar, before the blocking switch. It shows a search icon, the
  word and the keys of the shortcut: the Command sign and K on a Mac, and "Ctrl K" elsewhere.
  Under 48rem, the button shows the icon alone, and a screen reader still hears "Search". The
  button gives the shortcut in `aria-keyshortcuts`.
- `isApple(platform)` in `lib/places/shortcut.ts` reads `navigator.platform`. A Mac, an iPhone
  and an iPad are Apple computers.
- `opensSearch(press, apple, modal)` tells whether a key press opens or closes the box. On an
  Apple computer, it takes Cmd+K and leaves Ctrl+K alone. A text field on a Mac uses Ctrl+K to
  remove the text to the end of the line. Elsewhere it takes Ctrl+K. These presses do not count:
  a press with Shift or Alt, a press that a field already handled (`defaultPrevented`), a repeat
  of a key that is held down, and a press inside the composition of an input method. A press
  that counts toggles the box, and the browser does not act on it.
- The letter of the key decides on a Latin layout, so a layout that puts K on another key keeps
  it. A layout with no Latin letters, such as a Russian one, gives another letter, so there the
  key K of the keyboard counts (`code` is `KeyK`).
- The shortcut works on each page of the frame, also inside a text field (decision 263). The
  login and setup pages have no box.
- While another modal part is open, such as a drawer, the review before a save, the sheet of the
  sidebar or the question "Leave this page?", the shortcut does nothing. The box never opens over
  it (decision 267). `MODAL_PARTS` names those parts by their `data-slot`. When the box itself is
  open, the shortcut closes it.

### The move to a place

A choice closes the box first. When the box is closed, the console moves to the address of the
place with `navigate({ href })`. The leave guard asks as for any other move. A move to another
page with changes asks "Leave this page?". A move on the same settings page changes only view
keys, so it does not ask. A move to the page that shows, such as another tab of it, replaces the
entry of the history, as a click on a tab does. So Back leaves the page.

A setting opens with `?setting=<key>` in the address, such as
`/settings/dns/?tab=zones&setting=zones.ns_ttl`. The three settings routes read the key, and the
leave guard counts it as a view key (ADR-064). The form of a settings page acts on it once the
read of its file is in:

1. `settingStep(file, key, active)` in `features/settings/find.ts` gives the step. A key that no
   field of the file holds gives `drop`. A setting on another tab than the open tab gives `open`
   with that tab. Else it gives `show`, with the ids of the input, the row and the section.
2. On `open`, the form opens the tab and keeps `?setting=` in the address.
3. On `show`, the form takes `?setting=` out of the address with `replace`, so Back does not come
   back to it. When that move ends, and one frame later, it gives the focus to the input of the
   setting, then scrolls the setting into the middle of the screen. The wait is there because the
   router puts the scroll of the page back when a move ends. A switch hands the focus from its
   hidden input to the visible switch, so a focus anywhere in the row counts. A setting with no
   input, for a viewer or a read-only setting, gives the focus to its row, which its label names.
   A setting that the draft hides, such as an address of `blocking.toml` while the mode is not
   `address`, shows its section in its place. The row and the section get `tabIndex` -1 only
   then, so Tab never stops on them.
4. The row of the setting, or the section, gets the attribute `data-found` for 1.6 seconds. Its
   background starts in `accent` and fades out. Under `prefers-reduced-motion`, the background
   stays in `accent` with no fade for the same time, then goes. A second pick before the end
   takes the old mark away and starts the new one from the start.
5. On `drop`, the form takes `?setting=` out of the address and does nothing more.

The mark is the neutral `accent`, because a state color marks a state and nothing else.

### The code

| File                              | Holds                                                                |
| --------------------------------- | -------------------------------------------------------------------- |
| `lib/places/table.ts`             | `Place`, `placesFor`, `zonePlaces` and each address                  |
| `lib/places/match.ts`             | `searchPlaces`, the scores, the fuzzy match, `zonesNote`, `enterKey` |
| `lib/api/zones.ts`                | `zonesQuery`, the list of zones with the time of read                |
| `lib/places/shortcut.ts`          | `isApple`, `opensSearch` and `MODAL_PARTS`                           |
| `components/shell/search-box.tsx` | The button, the shortcut and the box                                 |
| `features/settings/find.ts`       | `settingStep` and the ids of a setting                               |
| `features/settings/use-find.ts`   | The hook that acts on `?setting=` in the settings form               |

`settingId` moves from `features/settings/field.tsx` to `features/settings/find.ts`, because a
pure file gives the ids, and a pure file cannot import a component.

### Words on the screen

| Key                          | Text                                                                      |
| ---------------------------- | ------------------------------------------------------------------------- |
| `searchBox.button`           | Search                                                                    |
| `searchBox.title`            | Search the console                                                        |
| `searchBox.placeholder`      | Search pages, settings and zones                                          |
| `searchBox.pages`            | Pages                                                                     |
| `searchBox.settings`         | Settings                                                                  |
| `searchBox.zones`            | Zones                                                                     |
| `searchBox.zonesReading`     | Reading the zones                                                         |
| `searchBox.zonesFailed`      | The console could not read the zones. Open the search again to try again. |
| `searchBox.none`             | No page, setting or zone matches "{{query}}".                             |
| `searchBox.noneWithoutZones` | No page or setting matches "{{query}}".                                   |
| `searchBox.close`            | Close the search                                                          |
| `searchBox.keys`             | Ctrl K                                                                    |
| `searchBox.userMenu`         | User menu                                                                 |
| `searchBox.openPage`         | Open the page                                                             |
| `searchBox.openTab`          | Open the tab                                                              |
| `searchBox.openSetting`      | Open the setting                                                          |
| `searchBox.openZone`         | Open the zone                                                             |
| `searchBox.escape`           | Esc                                                                       |
| `searchBox.escapeHint`       | to close                                                                  |

`searchBox.keysMac` is the Command sign and K, which this file cannot write.
`searchBox.trailSeparator` is a comma and a space, which a cell of the table cannot hold. The labels of the
places come from the keys of the pages, as "The places" says. The title of the box is for a
screen reader only.

## Tasks

- [x] The places and the match: `lib/places/table.ts` and `lib/places/match.ts`, with their
      tests.
- [x] The box, the shortcut and the button of the top bar, with the manual section.
- [x] The move to a setting: `?setting=` on the settings routes, the view key of the leave guard,
      the step of the form, the focus and the mark.
- [x] The zones as places, from the list of zones, once the box can read a list of the server.
      The maintainer chose to keep this task (decision 262).
- [x] The look of the box, after a picture of the maintainer: the frame, the field of the input,
      the icon of each kind, the result with the highlight and the footer (decision 323).
- [x] The fuzzy match of fuzzysort, so "sl" finds "Server log" (decision 684, ADR-077). As
      built: `searchPlaces` keeps the rules of the words, and a word that no rule matches gets the
      score of `single` of fuzzysort 4.0.2 in the label or the key, from 0.5. The fuzzy matches
      come after the matches of the rules in each group, at most ten, as "The match" says. The
      box itself did not change.

## Testing

- `tests/lib/places/table.test.ts`: each setting of `FIELDS` has one place, on the page and the
  tab that `tabOf` gives. Each label, trail and help key has a text. The help of a setting is its
  short text, then its whole help. A viewer and an operator get no
  Accounts, and an admin gets it. A viewer gets no Server log, and an operator and an admin get it. The copies of the tabs of Rules and Your account are the tabs of
  those features. The address of a field is `/settings/dns/?tab=zones&setting=zones.ns_ttl`, and
  a field of a first tab has no `?tab=`.
- `tests/lib/places/match.test.ts`: a word of the label ranks before a word of the help. A key
  typed whole puts its setting first, also before a label that starts with it. A word of one or
  two letters does not look in the help. The words of a query match in any order. A query with no
  match gives no group. No query gives the pages only. The query "zones" gives two results with
  the label "Zones" and two trails.
- `tests/lib/places/shortcut.test.ts`: Cmd+K on a Mac and Ctrl+K elsewhere open the box. Ctrl+K
  on a Mac, Cmd+K elsewhere, a press with Shift or Alt, a handled press, a repeat, a composition
  and a press while another modal part is open do not. On a layout with no Latin letters, the key
  K counts.
- `tests/lib/places/table.test.ts` also holds the zones: each role gets them, sorted by name with
  no final dot, with the trail "Serve > Zones" and the address `/zones/<id>/`. The root zone is
  ".".
- `tests/lib/places/match.test.ts` also holds the match of a zone: by its name whole, with or
  without its final dot, or by a word of it, the root zone for ".", a zone that is the whole query
  first, the group Zones after the others, no zone with no query, and no move of a page or a
  setting. `zonesNote` gives "reading", "failed" or nothing, and nothing with no query. `noneKey`
  names the zones in the line of no result only where the box searched them.
- `tests/lib/api/zones.test.ts`: `zonesQuery` reads the list under its key, with the time of the
  read.
- `tests/features/settings/find.test.ts`: the step of a setting on the open tab, on another tab,
  and of an unknown key.
- `tests/features/settings/find.test.tsx`, rendered: the DNS page at `?setting=` opens the tab of
  the setting, focuses its input, marks its row until the timer of the mark ends, and takes the
  key out of the address. Each
  settings route keeps `tab` and `setting` in the address.
- `tests/lib/leave-guard.test.ts`: a move that adds or takes out `?setting=` does not ask.
- `tests/lib/places/words.test.ts` holds `common.json` to the table of words.
- `tests/lib/places/match.test.ts` also holds the fuzzy match: "sl" finds Server log and Search
  lists, after the setting whose label has a word that starts with "sl". A match of the rules and
  an exact name rank before a fuzzy match. A fuzzy score under 0.5 gives no group, so the box shows
  the line of no result. Each word of the query must match, by the rules or fuzzily. A group keeps its
  ten best fuzzy matches, in the order of the table for a tie, with no limit on the matches of
  the rules. A place with no key, such as a zone, matches by its label alone.
- `tests/lib/places/match.test.ts` also holds the words of the footer: `enterKey` gives "Open
  the page", "Open the tab", "Open the setting" or "Open the zone" by the kind of the result.
- `tests/components/shell/search-box.test.tsx`, rendered: the frame and its shadow with no blur,
  the field of the input, the groups of the results, the icon of each kind, the border of the
  result with the highlight, the trail with its commas for a screen reader, and the footer with
  its words. A press on the frame, the panel, the list, the footer, the note or the line of no
  result keeps the focus in the input. The note says that the zones read, and after a failed read
  the line of no result names no zone.
- `tests/components/search-box-blur.test.ts` holds the rule of `app/globals.css` that turns off
  the blur of the dim, outside the layers.
- By hand, at 1366 px and 360 px, in both themes: the box with the query "zones", the keyboard
  path (Arrow Down, Enter, Escape), the focus back after Escape, and the mark of a setting with
  and without reduced motion. Also: the focus on the switch of `hedge`, the focus in the input
  after a press on a group name, the length of the history after a move on the same page, and a
  second pick before the mark ends. For the look, the query "zone", with the highlight on a
  page, a setting and a zone, the line of a failed read, and the line of no result. Also: a
  press on the frame, on the margin around the input and on the footer keeps the focus and the
  caret in the input.

## Decisions

1. The maintainer chose the shortcut on 2026-11-06: Cmd+K on a Mac, Ctrl+K elsewhere, and a
   button in the top bar that shows the shortcut and opens the box with a click or a tap. Not
   Cmd+P (decision 253).
2. Zeus, the main agent, chose to build the box on the installed `Dialog` and `Combobox` of Base
   UI, with no new package (decision 254).
3. ADR-064 records the address `?setting=` and the table of places.
4. The maintainer chose to keep the task of the zones as places (decision 262).
5. The maintainer chose that the shortcut works inside a text field too, as built (decision 263).
6. The maintainer chose that the page behind the box gets the dim of a drawer, with no blur
   (decision 264).
7. Zeus chose that the shortcut does nothing while another dialog, question or drawer is open
   (decision 267).
8. While the maintainer was away on 2026-11-06, the lane of the zones chose the plain path, which
   Zeus logs for the maintainer, and ADR-066 records it: the box reads the list at each open
   through the query of the Zones page, the zones come last with no limit, they score with the
   rules of the other places, and a failed read shows a line and no button.
9. Zeus chose on 2026-11-06, while the maintainer was away, that a query with a final dot, such as
   "home.lan.", finds the zone, and that the groups keep the fixed order Pages, Settings, Zones
   (decision 294).
10. The maintainer asked on 2026-11-06 for the look of a picture: the input in a field of its
    own, an icon at the start of each result, a soft gray result with the highlight, a footer
    that says what Enter does, and a thick frame with a soft shadow (decision 323). The
    maintainer chose an icon by the kind of the result in place of one arrow for all (decision
    327), and the part of Escape in the footer, so the footer is never empty (decision 328).
11. The maintainer asked on 2026-11-16 for a fuzzy match with fuzzysort, so that "sl" finds
    "Server log" (decision 684). ADR-077 records the new package. The lane kept the rules of the
    words and added fuzzysort for a word that they do not match. So each choice of decisions 262,
    294 and ADR-067 stays as it was.
