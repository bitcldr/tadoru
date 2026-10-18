# Moving Around the Console

After you log in, each page of the console has the same frame. The sidebar is on the left, and a
top bar is above the page. Use the sidebar to open a page, change the theme and log out.

## The sidebar

The top of the sidebar shows "Tadoru" and "DNS server". Click it to open the overview.

The pages are in three groups:

| Group    | Pages                             |
| -------- | --------------------------------- |
| Monitor  | Overview, Query log, Cache        |
| Filter   | Blocklists, Devices               |
| Settings | DNS, This node, Accounts, History |

The sidebar marks the page that is open. Only an administrator sees Accounts.

## Fold the sidebar

On a wide screen, you can fold the sidebar to a row of icons:

1. In the top bar, click the sidebar button. Its screen reader name is "Show or hide the sidebar".
2. To open the sidebar again, click the same button.

You can also press Ctrl+B, or Cmd+B on a Mac. When the sidebar is folded, put the pointer on an
icon to see the name of its page. The console keeps your choice for the next visit.

On a narrow screen, such as a phone, the sidebar is hidden. Click the sidebar button to open it
over the page. Click a page, or press Escape, to close it.

## The top bar

The top bar shows where you are, such as "Settings > DNS". On a narrow screen, it shows only the
name of the page.

## The user menu

The user menu is at the bottom of the sidebar. Its button shows your user name and your role:
"Administrator", "Operator" or "Viewer". Click it to open the menu:

- "Your account" opens the page of your own account.
- "Theme" sets the colors: "Light", "Dark" or "System". "System" follows the setting of your
  computer. On a phone, the three choices are in the menu itself, under "Theme".
- "Log out" ends your session. [Logging In and Out](logging-in.md) tells more.

## Pages that are not ready

Most pages are not ready yet. Each one shows "This page is not ready yet" and says what it will
show.

If you are not an administrator and you open the address of Accounts, the page says "Only an
administrator can see this page".

## The contract line

The console and the server agree on an API contract, with a number. If the numbers differ, a line
at the top of each page says so, for example: "This console supports API contract 1. The server
sends contract 2." Pages can then fail. Install the console that comes with your server.

The line can also say "The server sends no contract number." Then the server is too old or too new
for this console.

The line can also say "The console cannot read the API contract of the server". At the start, the
console did not reach the server. The console reads the contract again after your next login.

## Errors

- "This page does not exist" opens for an address that is not a page of the console. Click "Go to
  the overview".
- If a part of the console breaks, "The console failed" opens. Click "Try again". If it fails
  again, reload the page. After a reload, you must log in again.
