# Moving Around the Console

After you log in, each page of the console has the same frame. The sidebar is on the left. On a
wide screen, the page sits beside it in a panel with round corners, and the top bar is the first
row of the panel. Use the sidebar to open a page, change the theme and log out.

## The sidebar

The top of the sidebar shows "Tadoru" and "辿る, to trace a path to its end". Tadoru (辿る) is
Japanese for following a path to its end. Click it to open the overview.

The pages are in five groups:

| Group    | Pages                                                       |
| -------- | ----------------------------------------------------------- |
| Monitor  | Overview, Query log, Cache, Server log                      |
| Filter   | Blocklists, Rules, Devices                                  |
| Serve    | Zones, Shared keys                                          |
| Tools    | Search lists, DNS client                                    |
| Settings | DNS, This node, Blocking, Accounts, Sign-in, Secrets, Audit |

Each group shows its pages when you open the console for the first time. To close a group, click its
name. To open it again, click the name again. The console keeps your closed groups in this browser
for a year after your last change. If you go to a page of a closed group, for example from the
search, the group opens.

The sidebar marks the page that is open. Only an administrator sees Accounts, Sign-in and Secrets. An operator
sees every other page. A viewer does not see Server log, Shared keys and DNS client.

### What you see with other rights

An administrator can give an account a right on a part of the server, or on one zone. The sidebar then
shows the pages that the account can open, and no other:

| Page                                         | The right that opens it                         |
| -------------------------------------------- | ----------------------------------------------- |
| Overview                                     | `view` on `queries`, on `blocking` or on `node` |
| Query log                                    | `view` on `queries`                             |
| Cache                                        | `view` on `cache`                               |
| Server log                                   | `view` on `logs`                                |
| Blocklists, Rules, Search lists and Blocking | `view` on `blocking`                            |
| Devices                                      | `view` on `clients`                             |
| Zones                                        | `view` on `zones`, or on one zone               |
| Shared keys                                  | `modify` on `node`                              |
| DNS client                                   | `modify` on `dns_client`                        |
| DNS                                          | `view` on `resolver`                            |
| This node                                    | `view` on `node`                                |
| Audit                                        | `view` on `history`                             |
| Accounts, Sign-in and Secrets                | None. They need the role administrator          |

[Rights](../server/accounts.md) says what each right gives on the server. With a right on one zone, the
page Zones lists that zone alone.

If you cannot open Overview, the console starts with the first page of your sidebar. An account with no
right starts with Your account, and has no other page.

If you open the address of a page that you cannot see, the page says "This account cannot open this
page" and "An administrator can give you rights.". It reads nothing from the server.

The console reads your rights when it loads, and again when the server refuses a request because a right
is missing. So a page that you lost goes away at the next refusal. To see a page that an administrator
just gave you, reload the console.

A settings form can hold changes that you did not save. Then the links of the sidebar,
"Your account" in the user menu, and the Back and Forward buttons of the browser ask "Leave this
page?" first. Click "Leave" to go and lose the
changes. On a phone, the sidebar stays open after "Cancel". [The Settings](settings.md) tells more.

## Fold the sidebar

On a wide screen, you can fold the sidebar to a narrow row of icons, so the page gets more width:

1. In the top bar, click the sidebar button. Its screen reader name is "Sidebar".
2. To open the sidebar again, click the same button.

You can also press Ctrl+B, or Cmd+B on a Mac. The console keeps your choice for 7 days after your
last change.

The folded sidebar shows the Tadoru mark, the icon of each group, the icons of "Help" and
"Feedback", and the first letter of your user name. The group of the page that is open keeps its
gray mark. To see the name of a group, put the pointer on its icon, or move to it with the Tab key.
Click the icon of a group to open a menu of its pages, then click a page. Click the letter to open
the user menu.

On a narrow screen, such as a phone, the sidebar is hidden. Click the sidebar button to open it
over the page. Click a page, or press Escape, to close it.

## The top bar

The top bar shows where you are, such as "Settings > DNS". On a narrow screen, it shows only the
name of the page.

On the page of one zone, the top bar also names the zone, such as "Serve > Zones > home.arpa".
Click "Zones" to go back to the list of zones. Until the zone loads, and when it does not load,
the top bar shows "Serve > Zones" alone. A long name ends in "...". The title of the page
shows the whole name.

At the right end, the top bar shows the name of the node, then the button "Search" (see
[Search the console](#search-the-console)), then the blocking switch. The name of the node reads
such as "Node dns1". After you save a new name on the This node page, the new name shows at once. A node
with no name shows no name there. A long name ends in "...". To see the whole name, put the
pointer on it, tap it, or move to it with the Tab key.

### The blocking switch

The blocking switch is at the right end of the top bar on every page. An account without the right
`view` on `blocking` does not see it. It shows whether the server blocks names now:

- "Blocking on", with a green shield: the server blocks names.
- "Blocking off", with a yellow-brown shield with a cross: the server blocks nothing. If the off
  has an end, the switch counts down, such as "4:32 left", and shows the time at which blocking
  turns on again, such as "Turns on at 21:40".
- "Blocking" and another word, with a yellow-brown shield with a cross and "Turn on": a newer
  server sent a state that this console does not know.
- "Blocking off" and "Set in blocking.toml", with a yellow-brown shield with a cross: the setting
  Blocking turns blocking off. Read
  [When the setting turns blocking off](#when-the-setting-turns-blocking-off).
- A gray bar: the console did not read the state yet.

To turn blocking off, you must be an operator or an administrator, or have the right `modify` on
`blocking`:

1. Click "Blocking on".
2. Click one choice: "Turn off for 5 minutes", "Turn off for 30 minutes", "Turn off for 1 hour" or
   "Turn off until you turn it on".

A message shows the change, such as "Blocking is off for 5 minutes". When the time ends, the
server turns blocking on by itself, and the switch shows "Blocking on" again.

To turn blocking on before the end, click "Turn on". The message "Blocking is on" shows.

The state on the screen can be up to 15 seconds old. If somebody turned the setting Blocking off in
that time, the message of your change says so. "Turn on" gives "The switch is on. blocking.toml
still turns blocking off.". A choice of the menu gives "The switch is off. blocking.toml also turns
blocking off, so blocking stays off after the switch turns on.".

A viewer sees the state and the countdown, but no menu and no "Turn on" button. So does each account that
can only view blocking.

A restart of the server turns blocking on, also after "Turn off until you turn it on". If you want
blocking to stay off, look at the switch after a restart.

The switch reads the state from the server every 15 seconds while the tab is on the screen. So a
change from another browser, or from the command line of the server, shows within 15 seconds. If
the first read fails, the switch shows "Blocking state unknown". If a later read fails, the switch
keeps the last state, with a gray warning icon before it, because the state can be old. Put the
pointer on the text or the icon to see the problem. The console tries again by itself.

After you change the state with the keyboard, the focus moves to the new button: "Turn on" after a
choice, and "Blocking on" after "Turn on". If the answer says that the setting Blocking is off, the
focus moves to "Blocking off".

On a narrow screen, such as a phone, the words "Blocking on" and "Blocking off" are hidden, and the
shield shows the state: a plain shield when blocking is on, and a shield with a cross when it is
off. The countdown and "Turn on" stay. To see the time at which blocking turns
on, put the pointer on the countdown, or move to it with the Tab key.

#### When the setting turns blocking off

The setting Blocking of the Blocking settings page turns blocking off for every device. It is a
saved change, so the Audit page lists it and a restart keeps it. The switch of the top bar cannot turn it
on. While the setting is off, the switch shows "Blocking off" and "Set in blocking.toml", with no
countdown and no menu.

Click the switch to open a small panel with the title "blocking.toml turns blocking off". It says
why, and it has the link "Open the setting", which opens the Blocking settings page at the setting.
If the switch is off too, the panel says until when, such as "The switch of this bar is off too,
until 21:40.". A person who can change blocking then gets "Turn the switch on". Click it, and
blocking runs again as soon as the setting turns on. The message "The switch is on. blocking.toml
still turns blocking off." shows. A viewer sees the same panel with no button.

On a narrow screen, the two words are hidden, and the shield with a cross shows. Tap it to open the
panel.

## Search the console

The search box finds a page, a tab of a page, a setting or a zone, and opens it. To open the box,
do one of these:

- Press Cmd+K on a Mac, or Ctrl+K on another computer. This works on each page, also while you type
  in a field. While a panel or a question is open, such as "Leave this page?", the keys do
  nothing.
- Click "Search" in the top bar. On a narrow screen, the button shows only a magnifying glass.

Then type a part of what you look for. The box finds a setting by the words of its label, by the
words of the short text under the label and of the help that its info button opens, and by its
name in the file, such as `zones.ns_ttl`. The words can come in any order. Case and accents do
not count. A word of one or two letters does not search the short text or the help. The box finds
a zone by its name, such as `home.lan` or `home.lan.`, and opens the page of the zone.

The box also finds a label or a name in the file that holds the letters of a word in the order
that you type them, where each letter starts a word, or follows the letter before it. So `sl` finds
"Server log" and `qlog` finds "Query log", but `fwd` does not find "Forwarders". These results come
after the results that match the words, at most ten in each group.

The results are in three groups, "Pages", "Settings" and "Zones". "Pages" holds the pages and
their tabs. The
best match of each group comes first. Under each result, a gray line names the places above it,
such as "Settings > DNS" for the tab Zones of the DNS page. So you can tell it from the page Zones,
whose line says "Serve". A setting also shows its name in the file at the right end. On a narrow
screen, that name is hidden. With no text, the box lists the pages of the sidebar and Your
account.

Each result starts with an icon of its kind: an arrow for a page or a tab, a gear for a setting,
and the icon of Zones for a zone. The result that Enter opens has a gray background. The bar at
the bottom of the box says what Enter does for that result, such as "Open the setting", and that
Esc closes the box.

- To open a result, click it, or move to it with Arrow Down and Arrow Up and press Enter.
- To close the box with no choice, press Escape, click the cross at the end of the field ("Close
  the search"), or click outside the box. The focus goes back to where it was.

The box lists only the pages that your account can open, the same as the sidebar. It finds only the zones
that you can view.

The box reads the list of zones each time it opens. While it reads, the line under the results
says "Reading the zones", and the pages and the settings still show. If the read fails, the line
says "The console could not read the zones". To try again, close the box and open it again.

If no page, no setting and no zone matches, the box says "No page, setting or zone matches", with
your text.

When you open a page with changes that you did not save, the console asks "Leave this page?"
first, as the sidebar does.

## Pick from a list

A field that offers a fixed list of choices, such as the level of the server log or the type of a
record, is a button that shows the current choice. To change it, do one of these:

- Click the button or its label. Or move the focus to it and press Enter, Space, Arrow Down or
  Arrow Up. The list opens with a search box at the top. Type a part of a choice to narrow the
  list, and press Enter to pick the first one that is left. Or move with Arrow Down and Arrow Up,
  or click a choice. If nothing matches, the list says "No choice matches."
- With the focus on the closed button, type the first letter of a choice to pick it at once.

Escape closes the list with no change, and the focus goes back to the button.

## Help and feedback

Two links are at the bottom of the sidebar, above the user menu. Each one opens in a new tab. The
console stays open in its own tab, with your changes.

- "Help" opens the Tadoru site, <https://tadorudns.com/>.
- "Feedback" opens the discussions of the project on GitHub,
  <https://github.com/bitcldr/tadoru/discussions>. You can ask a question there, or share an idea.

## The user menu

The user menu is at the bottom of the sidebar. Its button shows your
user name and your role: "Administrator", "Operator", "Viewer" or "Limited". When the sidebar is folded, the
button shows the first letter of your user name. Click it to open the menu. Its top shows your name and
your role again, and when your session ends, such as "Logged in until 16:32". Then:

- "Your account" opens the page of your own account.
- "Theme" sets the colors: "Light", "Dark" or "System". "System" follows the setting of your
  computer. On a phone, the three choices are in the menu itself, under "Theme".
- "Log out" ends your session. With changes in a settings form, it asks "Leave this page?"
  first. [Logging In and Out](logging-in.md) tells more.

## The version

The version of the Tadoru server is beside the name "Tadoru" at the top of the sidebar, in small gray
type, for example "0.1.0". Put the pointer on it to see the build too: "Version 0.1.0 (build c1847881)".
The build is the first 8 characters of the commit that the server was built from. Give both to
report a problem. An older server does not give its version, and nothing shows there.

When you fold the sidebar, the version hides. On a phone, open the sidebar to see it.

## A newer release

While "Check for updates" is on, a toast at the edge of the screen names a newer release. It
comes after you log in, for example "Tadoru 1.2.0 is out". Its link "Release notes of 1.2.0" opens
the page of the release in a new tab. The toast goes after 10 seconds. It stays while the pointer
rests on it, or after you press Alt+T, which moves the focus to it.

The toast comes once for each release in a browser tab, also after a reload or a new login in that
tab. A new tab shows it once more. A failed check that keeps a newer release from an earlier check
shows it too. For a pre-release, the toast says so. The server decides that, by the tag or by the
pre-release mark of GitHub. After the toast goes, the badge beside the version still names the release.
So does the panel of the status icon on the Overview
([What the update check found](overview.md#what-the-update-check-found)).

## Pages that are not ready

Some pages are not ready yet. Each one shows "This page is not ready yet" and says what it will
show.

If you are not an administrator and you open the address of Accounts, Sign-in or Secrets, the page says
"Only an administrator can see this page".

## The contract line

The console and the server agree on an API contract, with a number. If the numbers differ, a line
at the top of each page says so, for example: "This console supports API contract 5. The server
sends contract 4." Pages can then fail. Install the console that comes with your server.

The line can also say "The server sends no contract number." Then the server is too old or too new
for this console.

The line can also say "The console cannot read the API contract of the server". At the start, the
console did not reach the server. The console reads the contract again after your next login.

## Errors

- "This page does not exist" opens for an address that is not a page of the console. Click "Go to
  the overview".
- If a part of the console breaks, "The console failed" opens. Click "Try again". If it fails
  again, reload the page. A reload keeps your session.
