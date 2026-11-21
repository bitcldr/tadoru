# The Shell

## What

The shell is the frame around every page of the console. It has a sidebar with the groups of the
page map and the user menu, and a top bar with the name of the current page. A line at the top
names a contract mismatch. This feature also adds an empty page for each path of the map, so a
user can move between them.

## Why

Without the shell, a user cannot move between pages, change the theme or log out. Every later
phase puts its pages inside this frame.

## Routes

The shell calls one route of its own, `GET /api/info`, for the node name of the top bar and the
version of the sidebar. It
also reads two things that other features supply:

- The session context of `03-session.md`. It gives the identity and the role of the user.
- The schema that the `ApiProvider` of `02-api-client.md` reads from `GET /api/openapi.json`. The
  contract line compares its `info.version` with the supported contract.

## Design

### The navigation

The navigation is data in `lib/navigation.ts`, so a test can hold it to the sidebar of
`docs/00-project/05-page-map.md`. `navigation` lists the groups and their pages.
`visibleNavigation(role)` removes Accounts for a user who is not an administrator. Each path ends
in `/`, because the router uses `trailingSlash: "always"`.

| Group    | Page       | Path                  |
| -------- | ---------- | --------------------- |
| Monitor  | Overview   | `/`                   |
| Monitor  | Query log  | `/queries/`           |
| Monitor  | Cache      | `/cache/`             |
| Filter   | Blocklists | `/blocklists/`        |
| Filter   | Devices    | `/devices/`           |
| Settings | DNS        | `/settings/dns/`      |
| Settings | This node  | `/settings/node/`     |
| Settings | Accounts   | `/settings/accounts/` |
| Settings | History    | `/settings/history/`  |

Your account (`/account/`) is in the user menu, not in the sidebar.

### The layout

- `components/shell/dashboard-frame.tsx` holds the sidebar and the top bar around each page. The
  route `dashboard` of `app/router.tsx` draws it.
- While the console reads the session back after a load, the layout shows the gray bars of the
  loading state (ADR-030). If
  the visitor has no session, the layout opens `/login/`. If the read did not reach the server, or the server failed, the layout opens no page. It shows "Tadoru does not answer", the problem and "Try again".
- When a session ends, the layout opens the login page with a `replace` of `useNavigate`. No other place opens
  it. After a 401, `next` holds the current page. After Log out, the login page opens
  with no `next`. `03-session.md` has the details.
- The frame is the inset sidebar of shadcn, as in its dashboard block (`dashboard-01`). The
  maintainer chose it on 2026-11-01. On 2026-11-06 the maintainer asked for the fold to icons
  again (decision 319, ADR-068). `ShellSidebar` passes `variant="inset"` and `collapsible="icon"`,
  and the page sits in `SidebarInset`. On a wide screen, the wrapper takes the `sidebar` gray, and the panel of the
  page has a margin of 0.5rem, the `xl` radius and a small shadow. The sidebar keeps the width of
  the primitive, 16rem. The block sets 18rem with a `style` property, which no file of the console
  writes, and the tagline fits in 16rem. The contract line and the top bar are the first rows of the
  panel. The contract line gets the round top corners of the panel there.
- The sidebar is the shadcn `sidebar` primitive. At the top, it
  shows the Tadoru mark, the name of the console, and the line "辿る, to trace a path to its
  end". Tadoru (辿る) is Japanese for following a path to its end. The word 辿る sits in a
  `span` with `lang="ja"`, so a screen reader says it in Japanese, and the browser picks a
  Japanese font for it. The fonts of the build hold only Latin letters, so the word comes from a
  font of the system. The mark and the browser icons come from `site/assets/` of the server
  repository. Each page has an icon, and the sidebar marks the current page. The link to the
  help is a group of its own at the bottom of the list, as the secondary links of the block are.
  The footer holds the user menu.
- On a wide screen, the sidebar folds to a rail of icons, 3rem wide, and the panel takes the rest
  of the width. On a narrow screen, it opens as a `sheet`. The button in the top bar does both,
  and so does Ctrl+B or Cmd+B. That shortcut of the primitive does not clash with the shortcut of
  the search box, Ctrl+K or Cmd+K (`09-search.md`). The name of the button is "Sidebar", and
  `aria-expanded` gives its state: on a wide screen it is true while the names show, and on a
  phone while the sheet is open. The sidebar has no rail at its edge, as in the block.
- The folded rail is the `icon` state of the primitive. The header shows the Tadoru mark alone,
  and the mark still opens the overview. Each page shows its icon, and `tooltip` of
  `SidebarMenuButton` gives its name on a hover or a focus. The primitive shows the tooltip only
  on the folded rail, and never in the sheet. The link "Help" shows its icon, and its tooltip
  "Help" carries the arrow of a new tab. The user menu shows the first letter of the user, and it
  opens the same menu at the side. The group labels fade out, and the version line hides. A
  faded label slides up over the lower half of the icon above it, so it takes no pointer
  (`pointer-events-none`), and a click there reaches the link. A screen reader still reads the
  name of the group. The current page keeps the
  `sidebar-accent` gray and `aria-current`. Each link keeps its name in the page, clipped, so a
  screen reader reads the same name as before. The rail stays in the Tab order. If the rail is
  taller than the window, its list scrolls, where the primitive clips it. The rail is 4rem wide
  with its margin, and each icon has 1rem of room on each side: the panel drops the left margin
  that the primitive gives it for a sidebar that hides fully.
- The sidebar primitive keeps its open or folded state in a cookie named `sidebar_state`. The
  cookie holds no secret (ADR-003). It is a choice of the browser, as the theme is, and the
  primitive writes it on each toggle, for 7 days. The console keeps the cookie of the primitive,
  in place of a key of its own in `localStorage`, so a later update of the primitive keeps
  working. The primitive does not read the cookie. The dashboard layout reads it in the browser
  with `sidebarOpenFromCookie` in `lib/sidebar-state.ts`, and gives the result to
  `SidebarProvider` as `defaultOpen`. The sidebar shows only with a session, so it never draws
  before the read of the cookie, and there is no flash. A cookie of `false` from the time when
  the sidebar hid fully now opens the console with the sidebar folded. The sheet of a phone
  always starts closed.
- The link "Help" opens <https://tadorudns.com/> (`HELP_URL` in `lib/help.ts`) in a new tab, with
  `rel="noopener noreferrer"`. It is above the user menu, so every role sees it on every page. A
  second icon shows that it leaves the console,
  and a screen reader hears "Help (opens in a new tab)". The page stays open in its own tab, so
  the link does not ask "Leave this page?". The login and setup pages have no sidebar, and no
  link. The content security policy limits what a page loads, not where a link goes, so it lets
  the link through.
- The last line of the sidebar, in its footer under the user menu, gives the version of the
  server: "Version 0.1.0 (build c1847881)" (`VersionLine` in `components/shell/version-line.tsx`).
  The version and the build are on one line. The line is apart from "Help", and its gray type
  (`text-xs`, 12 px, weight 400) is smaller than the items of the sidebar (`text-sm`, 14 px). The
  maintainer chose this on 2026-11-04 (decision 147, ADR-061). The build is the first 8
  characters of the commit, and a server that did not know its commit gives no build
  (`versionPhrase` in `lib/version.ts`). The line reads `infoQuery`, which reads again after a
  save of `node.toml`, after a rollback and on the poll of the overview. Before the answer, the
  line keeps its height and shows nothing, so the user menu does not move. A failed read, or an
  older server with no route, shows no version. The folded rail hides the line
  (`group-data-[collapsible=icon]:hidden`). On a phone, the line is the last line of the sheet.
- The user menu is a shadcn `dropdown-menu` with three items: Your account, the theme, and Log out.
  Above them, a line says when the server ends the session, as "Logged in until 16:32" (ADR-030).
  An end on another day comes with its date, as "Logged in until 2026-10-24 04:30".
  If the server gives no end, the line is not there.
  Its button shows the first letter of the user name, the name, the role and three dots. The top
  of the menu shows the same three, with the line of the end under them. On a wide screen, the
  theme is a submenu at the side. On a phone, the menu fills the sheet, and a submenu at its side
  has no room. So there the three themes show in the menu itself, under the label "Theme".
- The top bar is 3rem high, with a line under it. It holds the button of the sidebar, a short
  line, and the group and name of the current page.
  `findPage(path)` in `lib/navigation.ts` finds them. A page of one object, such as a zone, gives
  the name of the object with `useCrumb` of `contexts/crumb.tsx`. Then `topCrumbs` makes the
  name of the page a link back to its list, and adds the name of the object as the current page
  (`docs/06-serve/01-zones.md`). The blocking switch is at the right end
  (`docs/03-filter/01-blocking-switch.md`). Just before it is the button "Search" of the search
  box (`09-search.md`). Before them, the top bar shows the name of the node as
  plain text, such as "Node dns1" (`NodeName` in `components/shell/node-name.tsx`). A node with
  no name shows nothing there. The name takes only the room that the page name and the switch
  leave, at most 16rem, so in a full bar it gives up its width first and ends in an ellipsis. The
  page name ends in an ellipsis too, if the switch alone fills the bar. The keyboard and a tap
  reach the name, a plain button that only shows its tooltip, and the tooltip holds the whole
  text. Enter or Space keeps the tooltip open (task 14 of `docs/07-parity/07-audit-fixes.md`). `useNodeName` reads `infoQuery`. A save
  of `node.toml` marks it stale (`afterChange` of `lib/api/keys.ts`), so a new name shows at
  once. A failed read keeps the last name. The node selector arrives in phase 05, in the
  place of the name (ADR-005).
- The contract line is at the top of every page, the login and setup pages too. It shows on a
  mismatch, and it names both contract numbers. If the console cannot read the schema, the line
  says so too. The `ApiProvider` reads the schema again after the next login.
  `contractMessage(state, t)` in `lib/feedback/contract-message.ts` picks the words.
- The sheet of the shadcn `sidebar` primitive has screen reader text in English: "Sidebar" and
  "Displays the mobile sidebar.". This text does not go through i18next, because nobody edits
  `components/ui/`. This is a known gap for the maintainer.

### The empty pages

Each path of the map has a route in `app/router.tsx`, under the route `dashboard`. Each page shows its title and an
empty state that says what goes there. The shared `EmptyPage` component in
`components/shell/empty-page.tsx` draws both. The empty state offers no button, because the action
does not exist yet (ADR-007).

Accounts tells a user who is not an administrator that the page is closed to them. The page asks
`canOpen(role, path)` in `lib/navigation.ts`, which reads the roles of the navigation item. It reads
a path with or without its last slash. A path that is not in the navigation, such as Your
account, is open to every role.

### The content security policy

The server sends `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`.
`scripts/serve-csp.ts` is a small `node:http` server that serves `out/` with the policy, so a
person can read each violation in the browser console. Run `pnpm build`, then `pnpm serve:csp`, and
open <http://127.0.0.1:3100/>. The `PORT` variable changes the port. Without
`out/csp-hashes.json`, the script stops, because the build is broken. If `TADORU_API_URL` is set,
the script forwards `/api` to it with `request` of `node:http`, and keeps each header of the answer,
`set-cookie` too. The pages then read a live Tadoru. Without the variable, `/api` answers 404.

The first check read the built files, not a browser console. It found these styles that the policy
blocks:

- When its code loads, Sonner adds a `<style>` element with the styles of its toasts. This happens
  on every page, so toasts show without their styles.
- The theme library of that time added a `<style>` element that stops transitions while the theme
  changes, when the provider asked for it with `disableTransitionOnChange`.
- The default "not found" page of Next.js (`out/404.html` and `out/_not-found/index.html`) has a
  `<style>` element and four `style` attributes.
- When the console fails, the default error page of Next.js adds a `<style>` element.

The maintainer chose the fix (ADR-017, ADR stands for architecture decision record):

- The build writes the SHA-256 of the CSS text of Sonner under `"style-src"` in
  `out/csp-hashes.json` (task 12). The server adds it to the policy. The list also holds the
  SHA-256 of the empty string. Sonner adds its `<style>` element empty first, and adds the CSS text
  after, so the browser checks the empty element once.
- The theme provider does not stop transitions during a switch. Since task 2 of
  `06-single-page-app.md`, the provider is the console's own, in `contexts/theme.tsx`, and it adds
  no `<style>` element.
- `app/not-found.tsx`, `app/error.tsx` and `app/global-error.tsx` replaced the default pages. They
  used Tailwind classes and i18next strings, with no inline style. Since task 4 of
  `06-single-page-app.md`, the router draws the same pages of `components/feedback/` as its
  defaults and on the root route (ADR-045).

A new scan of `out/` found no `<style>` element and no `style` attribute in the HTML. In the script
files, only the `<style>` element of Sonner remains. The code of React that can add a `<style>`
element is still in the files, but the console does not call it.

The sidebar sets its style properties from script after the page loads. The policy does not block
a style that script sets this way, so the sidebar is not on the list.

### Record lines

A record that shows as a line of a zone file labels each part, as `03-design-system.md` asks under
"Words". `LabeledRecord` of `components/records/labeled-record.tsx` draws the labels "Name", "TTL",
"Type" and "Data" (`recordLine.*`), and `splitRecord` and `labeledParts` of `lib/record-line.ts`
give the parts. The page gives the description of the TTL as `ttlInfo`, because the TTL means
another thing on each page. The Zones page and the Cache page use them. The maintainer asked for
the labels on 2026-11-04.

### The states

The pages of this phase show no server data, so each one has only its empty state. The layout
shows nothing while it opens `/login/` for a visitor without a session.

### Words on the screen

| Key                     | Text                                                                                                                     |
| ----------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `app.name`              | Tadoru                                                                                                                   |
| `app.description`       | The console of a Tadoru DNS and DHCP server                                                                              |
| `nav.monitor`           | Monitor                                                                                                                  |
| `nav.filter`            | Filter                                                                                                                   |
| `nav.settings`          | Settings                                                                                                                 |
| `nav.overview`          | Overview                                                                                                                 |
| `nav.queries`           | Query log                                                                                                                |
| `nav.cache`             | Cache                                                                                                                    |
| `nav.blocklists`        | Blocklists                                                                                                               |
| `nav.devices`           | Devices                                                                                                                  |
| `nav.dns`               | DNS                                                                                                                      |
| `nav.node`              | This node                                                                                                                |
| `nav.accounts`          | Accounts                                                                                                                 |
| `nav.history`           | History                                                                                                                  |
| `shell.toggleSidebar`   | Sidebar                                                                                                                  |
| `shell.node`            | Node {{node}}                                                                                                            |
| `shell.version`         | Version {{version}}                                                                                                      |
| `shell.versionBuild`    | Version {{version}} (build {{build}})                                                                                    |
| `shell.help`            | Help                                                                                                                     |
| `shell.newTab`          | (opens in a new tab)                                                                                                     |
| `shell.unreachable`     | Tadoru does not answer                                                                                                   |
| `shell.unreachableHelp` | The console did not get your session from the server. The session can still be open. When the server answers, try again. |
| `app.tagline`           | `<ja>辿る</ja>, to trace a path to its end`                                                                              |
| `role.admin`            | Administrator                                                                                                            |
| `role.operator`         | Operator                                                                                                                 |
| `role.viewer`           | Viewer                                                                                                                   |
| `userMenu.theme`        | Theme                                                                                                                    |
| `userMenu.themeLight`   | Light                                                                                                                    |
| `userMenu.themeDark`    | Dark                                                                                                                     |
| `userMenu.themeSystem`  | System                                                                                                                   |
| `userMenu.logOut`       | Log out                                                                                                                  |
| `userMenu.until`        | Logged in until {{time}}                                                                                                 |
| `contract.mismatch`     | This console supports API contract {{supported}}. The server sends contract {{actual}}.                                  |
| `contract.missing`      | This console supports API contract {{supported}}. The server sends no contract number.                                   |
| `contract.unreadable`   | The console cannot read the API contract of the server. It reads it again after the next login.                          |
| `accounts.adminOnly`    | Only an administrator can see this page                                                                                  |
| `page.account`          | Your account                                                                                                             |
| `emptyPage.title`       | This page is not ready yet                                                                                               |
| `emptyPage.<page>`      | "It will show ..." and what the page map names for the page. One key for each page.                                      |
| `notFound.title`        | This page does not exist                                                                                                 |
| `notFound.description`  | The address is not a page of the console.                                                                                |
| `notFound.home`         | Go to the overview                                                                                                       |
| `crash.title`           | The console failed                                                                                                       |
| `crash.description`     | Something in the console broke. Try again. If it fails again, reload the page.                                           |
| `recordLine.owner`      | Name                                                                                                                     |
| `recordLine.ttl`        | TTL                                                                                                                      |
| `recordLine.type`       | Type                                                                                                                     |
| `recordLine.data`       | Data                                                                                                                     |

`app.name` and `app.description` are the title and the description of the page. `index.html` has
no i18next, so `vite.config.ts` reads them from `i18n/locales/en/common.json` directly.

## Tasks

- [x] Write `navigation` and `visibleNavigation(role)` in `lib/navigation.ts`.
- [x] Add the shadcn `sidebar`, `dropdown-menu` and `sheet` primitives with the shadcn CLI.
- [x] Write the sidebar from `visibleNavigation`, with the current page marked.
- [x] Write the top bar and the user menu.
- [x] Write the contract line, shown only on a mismatch.
- [x] Make the layout open `/login/` for a visitor without a session.
- [x] Write `scripts/serve-csp.ts`, and list each violation of the policy.
- [x] Replace the default not-found and error pages of Next.js, and remove
      `disableTransitionOnChange` (ADR-017).
- [x] Write the empty page of each path, with its title and its empty state.
- [x] Make Accounts say "Only an administrator can see this page" to a user who is not an
      administrator.
- [x] Show "辿る, to trace a path to its end" under "Tadoru", with `lang="ja"` on the word in
      Japanese, and move the name of the node to the top bar, as "Node dns1".
- [x] Add the link "Help" to <https://tadorudns.com/> above the user menu, in a new tab.
- [x] Move the version line to the bottom of the sidebar, under the user menu, apart from "Help",
      in gray type that is smaller than the items of the sidebar (decision 147, ADR-061).
- [x] Fold the sidebar to a rail of icons on a wide screen. Each icon shows the name of its page
      in a tooltip, and the cookie `sidebar_state` keeps the choice (decision 319, ADR-068).
- [x] Audit every page against the labels rule of `03-design-system.md`, and fix the values that
      stand without a label.
  - [x] Label the cells of the tables that hide their header row on a phone, with one
        `PhoneLabel` of `components/tables/phone-label.tsx`: the accounts, the tokens, the history
        of the accounts, the revisions, the blocklists, the devices groups, the zones and the
        ANAME records.
        (about 250)
  - [x] Label the bare values of the headers and the cards. These are the overview cards, the
        totals of the blocklists and of the cache, the file of a settings form, the note of a rule,
        and the time left, the SOA record and the addresses of the cache and of the stub panel.
        (about 300)
  - [x] Describe the record types and the codes of the column headers in `CodeTip` of
        `components/feedback/code-tip.tsx`, a popup that a tap, a click, Enter and a resting
        pointer open: the cache and the records of a zone, and the labels Type and TTL of a
        record on a phone. A row of the query log opens the path sheet, which describes its type
        and its code, so its cells hold no second control. (about 250)
  - [x] Audit the pages that came after the first three lines: the pages and the pager of the
        query log, the device field, the panel "Transfers and NOTIFY" and its drawer, the
        retention settings and the account drawers. Label the token that "New token" shows, the
        TTL of each line of "New TTLs" on the page of a zone, and the data of a record on a phone.
        Give the titles of the questions and of the thaw dialog the weight 600 of a heading,
        because the shadcn files give them 500. `tests/components/labels.test.ts` holds both.
        (about 150)
- [x] Take the screenshots of the labels audit, before and after, in both themes and at 360 px:
      the token of "New token", "New TTLs" and the records of a zone on a phone, a question such
      as "Remove the account bob?", and the blocking switch on and off at 360 px.
      The maintainer takes them by hand, so they moved to `99-reference/manual-tests.md` (the
      maintainer, 2026-11-04).
- [x] Give each place of `font-medium` (500) the weight 400 or 600, as the rule of type says. The
      maintainer chose on 2026-11-04 that emphasis gets no exception.
  - [x] Change the places outside `features/overview/`. The title of an empty state, and the
        title of a problem while its detail shows, act as headings at 600. A column header, a
        status line, a line in a box and a name in a table take 400. A part of `components/ui/`,
        such as a button, a field label, a tab or a menu label, keeps the weight of shadcn, and
        the console sets no weight on it, except on the title of a dialog, a sheet, a drawer or
        a popover. `tests/components/font-weight.test.ts` holds both rules, and looks for 500 in
        the style sheets of `app/` too. It skips `components/ui/` and, for now, the one line of 500 in each of
        `queries-chart.tsx` and `donut.tsx` of the overview. (about 200)
  - [x] Give the overview 400 and 600 in place of 500, and remove its two files from `WAITING`
        in the test. The overview steps did it. The chart of devices gave the title of the tip of
        `queries-chart.tsx` the weight 600, and the donut of record types did the same in
        `donut.tsx` and removed `WAITING`. So `tests/components/font-weight.test.ts` now skips
        only `components/ui/` and `app/fonts.css`.
  - [x] Take the screenshots of the weights, before and after, in both themes and at 360 px: a
        table with its column headers, an empty state, a problem in a dialog, and the save bar.
        The maintainer takes them by hand, so they moved to `99-reference/manual-tests.md` (the
        maintainer, 2026-11-04).
- [x] Open each form that adds or edits an item in a drawer, and keep each question a dialog
      (ADR-049). The design is in "The form drawer" of `04-feedback.md`.
  - [x] Add the shared form drawer, `components/forms/form-drawer.tsx`, from the shadcn drawer:
        the right side from 768 px, a bottom sheet above the keyboard below, the sticky footer, the
        backdrop with no blur, and a Cancel that a change arms as "Discard changes". Its rules go in
        `lib/form-close.ts`, with their tests. (about 400)
  - [x] Move the record form of a zone to the form drawer, with `formEdited`, its tests and the
        manual page. (about 250)
  - [x] Move "Add zone" and "Replace records from a file" to the form drawer. (about 300)
  - [x] Show the review of the records of a zone in a form drawer, with "Back" in place of
        "Cancel". (about 200)
  - [x] Move the name form and the pattern form of the Rules page to the form drawer. Check the
        name form opened from the path panel of the query log: Escape and a click outside close
        the name form only, and the focus goes back to "Allow this name". Move the path panel to
        the drawer primitive if Base UI does not stack a drawer on a sheet. (about 300)
  - [x] Move the source form of the Blocklists page to the form drawer, and show the review of
        the lists of Blocklists and Rules in a form drawer with "Back". (about 300)
  - [x] Move the entry form of a list of tables in a settings form to the form drawer, and show
        the review of a settings form in a form drawer with "Back". (about 300)
  - [x] Move the four account forms to the form drawer: New account, Edit, Set password and New
        token. New token counts a token that it shows as a change, so a close asks before it drops
        the token. (about 300)
  - [x] Remove the word "dialog" for a form or a review from the manual pages, and check the
        design system. (about 100)
- [x] Pick from a closed list in a Combobox, never in a native select (decision 620, ADR-076).
      Leave out the query log, which moves to the Combobox with its column filters.
  - [x] Add `ChoiceBox` of `components/forms/choice-box.tsx`, and use it in the settings forms: a
        word of a setting, a word of an entry of a table, and Allow or Deny of an access list. A
        choice box takes the first focus of a form drawer. `tests/components/choice-box.test.ts`
        holds the pages to it. (about 350)
  - [x] Use it in the zones: the type and the registry numbers of a record, the tag of CAA, the
        key of SVCB, and the size of a page of records. (about 150)
  - [x] Use it in the rest: the level of the server log, the role of an account, the action and
        the answer of a pattern, the answer and the choices of a group, the group of a device,
        the place and the action of a source of a blocklist, and the size of a page of the shared
        pager and of the devices. (about 250)
  - As built: every box keeps its search box, also a box of two choices such as Allow or Deny.
    The Base UI docs say to use a Select, not a Combobox, where no input shows, and one part for
    every list keeps one set of keys. The search marks its first match, so Enter picks it. The
    list of the shadcn popup is 1.75rem wider than its button, and on a phone at 360 px it made
    the page wider, so the drawer around it drifted. The list of `ChoiceBox` is never wider
    than the screen. A click on the label opens the list, where a select only took the focus.
    The member word of a table that is empty shows "Not set", where the select showed its first
    word.

## Testing

- `tests/lib/navigation.test.ts`: the groups and paths match the sidebar of the page map, and each
  path ends in `/`. Accounts is in the list for `admin` and not for another role.
  `visibleNavigation` removes a group with no item left. `canOpen` reads a path without its last
  slash.
- `tests/lib/tagline.test.ts`: the tagline and the node name of the top bar match their rows of
  the words table, and the tagline marks the word in Japanese.
- `tests/app/router.test.tsx`, rendered: each path and each child path of the navigation, and
  Your account, has a route in the frame of the dashboard of `app/router.tsx`, and the route of a
  zone sends an old address to the path of its zone.
- `tests/lib/help.test.ts`: the words of the help link match the words table.
- `tests/lib/version.test.ts`: `versionPhrase` with and without a build, and its words match the
  words table.
- `tests/components/sidebar.test.ts`: the name of the button of the top bar, the read of the
  cookie, and that Ctrl+B does not open the search box.
- `tests/components/shell/sidebar.test.tsx`, rendered in the frame of the dashboard: the button of
  the top bar folds the sidebar to icons and back, with `aria-expanded`, and Ctrl+B and Cmd+B do too.
  The fold goes to the cookie, and a new frame reads it back. No part of the rail is `inert`, and a
  tall rail scrolls. The group labels take no pointer on the rail, and keep their name for a screen
  reader. The current page has `aria-current`. On the rail, each page and the link "Help" give
  their name as a tooltip, and an open sidebar shows none. The help link opens `HELP_URL` in a new
  tab with `rel="noopener noreferrer"`. The version line is the last line of the footer, under the
  user menu, in small gray type at weight 400 that the rail hides. It shows nothing without an
  answer, and it shares one read of `GET /api/info` with the name of the node.
- `tests/lib/sidebar-state.test.ts`: `sidebarOpenFromCookie` reads the open and the folded state,
  and keeps the sidebar open with no cookie or an unknown value.
- `tests/lib/query-rows.test.ts`: `recordTypeInfoKey` gives the key of a type by its name, in
  any case.
- `tests/components/phone-label.test.ts`: each table that hides its header row on a phone, or
  leaves it out (`phone ? null`), imports `PhoneLabel` and uses it, and no file keeps a copy of
  its own. The query log keeps its own labels in its phone row for now.
- `tests/components/feedback/code-tip.test.tsx`, rendered: `CodeTip` is a button of
  `type="button"` that opens on a click, Enter and a resting pointer, and names its popup by the
  code with the description as its text. A code without a description is plain text. A phone label
  with info opens its tip, `RecordType` describes a type that the console knows, also after its
  class, and `LabeledRecord` labels its parts and opens the tips of its TTL and its type. The type
  cells of the cache and of the records of a zone come with tasks 5d and 5f of
  `07-parity/07-audit-fixes.md`.
- After `pnpm build`, each path is a folder with `index.html` in `out/`.
- By hand: 360 px and wide, both themes, the keyboard only, and the focus ring on each control.
  The sidebar opens as a sheet on a narrow screen. On a wide screen it folds to icons, each icon
  shows its tooltip on a hover and on a focus, and a reload keeps the fold. On the rail, a click
  on the lower edge of an icon above a group label, such as Cache above "Filter", opens its page.
