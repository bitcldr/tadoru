# The Accounts

The Accounts page shows every account of the server. An account is a name and a role that a person
or a script uses to log in. On this page, an administrator makes new accounts, changes them, sets
their passwords and removes them. The page also holds the groups of accounts, and shows the tokens of every account, where every
account is logged in, and the history of the accounts. To open the page, click "Accounts" in the sidebar, under "Settings".

The page reads the accounts, the groups, the tokens, the sessions and the history at three times: on open, after a
click on "Read again", and after each change. It does not read again by itself.

## Who can open the page

Only an administrator sees "Accounts" in the sidebar, by the role of the account or of a group. No right
gives the page. Another person who opens the address of the page sees "Only an administrator can see this
page".

The four roles are:

- "Administrator": can do everything, and can change the accounts.
- "Operator": can change the settings, but not the accounts.
- "Viewer": can read the pages, but cannot change anything. A viewer cannot open the Server log,
  because its lines can name accounts.
- "Limited": can do nothing by itself. It gets only the rights that you give the account or its groups.

## The header

The header says "Accounts". The button "Read again" at the right reads all five lists again, for
example after another administrator changed an account.

## The tabs

Under the header are five tabs:

- "Accounts": the accounts, with "New account".
- "Groups": the groups of accounts, with "Add group".
- "Tokens": the tokens of every account, with "Revoke".
- "Sessions": where every account is logged in, with "End session".
- "History": each change of the accounts and the groups.

The page opens on "Accounts". When you click a tab, the address of the page changes, such as
`/settings/accounts/?tab=sessions`. So a reload, or a link with that address, opens the same tab.
"Back" in the browser leaves the page, and does not go back to an earlier tab. When you change the
tab, the page does not read the lists again.

## The table

The tab "Accounts" has the button "New account" at the right, and one row for each account, sorted by
name:

- "Name": the name that the account uses to log in. Your own row says "(you)" after the name, such
  as "dana (you)". An account that is off has the badge "Off", and nobody can use it
  ([Turn an account off](#turn-an-account-off)).
- "Shown as": the shown name of the account, such as "Bob Smith". An account with no shown name
  has an empty cell.
- "Role": "Administrator", "Operator", "Viewer" or "Limited". Another word comes from a newer server, with a
  role that this console does not know.
- "Password": "Set" or "None". An account with "Set" has a password and can log in. An account
  with "None" has no password yet and cannot log in.
- "Changed": the date and the time of the last change of the account, in the time zone of your
  browser.

At the end of each row is a menu button with three dots. It holds "Edit", "Rights", "Set password", "New token",
"Show sessions", "End all sessions", "Turn off" and "Remove". For an account that is off, "Turn on" takes
the place of "Turn off". An account with a second factor also has "Remove the second factor". Your own row
has no menu. It has the link "Your account" instead. There you change your own password.

On a phone, the name and the menu are on the first line of each row. The shown name, the role, the
password and the time of the last change are on the second line. Each one has its label, such as
"Role Admin" or "Password Set".

## Make a new account

1. On the tab "Accounts", click "New account". A panel opens at the right side of the page, beside the table. On a phone,
   it rises from the bottom.
2. Type the name in "Name". The name holds lower case letters, digits, `-`, `_` and `.`, and at
   most 64 characters.
3. If you want a shown name, type it in "Shown as". It holds at most 128 characters.
4. Pick the role in "Role". The role is "Viewer" until you change it. After "Limited", give the account a
   right or add it to a group: see [The rights of an account](#the-rights-of-an-account).
5. Type the password of the new account in "Password", and again in "Password again".
6. Type the password that you log in with in "Your password". See [Your password](#your-password).
7. Click "Make account", or "Cancel" to stop.

The console first makes sure that the password holds at least 12 characters and that the two
passwords are the same. If not, a line under the field says "At least 12 characters" or "The two
passwords do not match", and the console sends nothing.

The console then sends one request. The server makes the account with its password, or it makes no
account. When it works, a message says "Made the account bob".

## Edit an account

1. Click the row of the account, or open its menu and click "Edit".
2. Change the name, the shown name or the role.
3. If you change the role to "Administrator", the field "Your password" shows. Type the password that
   you log in with. See [Your password](#your-password).
4. Click "Save", or "Cancel" to stop.

The console sends only the fields that you changed. If you changed nothing, it sends nothing and
closes the panel. To remove the shown name, empty the field "Shown as". When the change works, a
message says "Changed the account bob".

Under the fields, "Second factor" says whether the account has one: "On since" with the time, or "Off". You
cannot change it here. See [Remove the second factor of an account](#remove-the-second-factor-of-an-account).

## The rights of an account

In the menu of the row, click "Rights". A panel opens. It shows:

- "Role" and "Groups": the role of the account, and the groups that it is in.
- "What bob can do": each part of the server and each single zone that the account can use, with the level.
  "From" says what gives it: "Role Viewer", "Group dns-team" or "Own right". Rights add up, so more than one
  can stand there. One that gives less than the row says has its level after it, such as "Role Viewer: View".
- "Own rights": how many rights the account has of its own, with "Edit own rights".

A right on "Every zone" also holds for each single zone. If the account has that right, the row of a single
zone names "Every zone" too, and shows the higher level of the two. With more than 25 rows, the list has a
search and pages.

If the account is off, the panel says "This account is off. It can do none of this until you turn it on." The
list then shows what the account can do again after "Turn on".

For an administrator, the panel says "bob is an administrator and can do everything.", and it names the role
or the group that makes it so.

### Edit the own rights of an account

1. In the menu of the row, click "Rights".
2. Click "Edit own rights". A form opens with the own rights alone.
3. Pick the levels and the zones. The form is the one of a group: see
   [Edit the rights of a group](#edit-the-rights-of-a-group).
4. Click "Save".

A message says "Changed the rights of bob". The rights count at once. The panel then shows the new list.

The form does not change what the role or a group gives. To take such a right away, change the role, or take
the account out of the group. Your own row has no menu, so another administrator changes your own rights.

## Set the password of an account

1. Open the menu of the row, and click "Set password". The panel opens with the name of the account
   in its title, such as "Set the password of bob".
2. Type the new password in "Password", and again in "Password again".
3. Type the password that you log in with in "Your password". See [Your password](#your-password).
4. Click "Set password", or "Cancel" to stop.

The panel says "Every session and every token of this account ends." A session is one login. So
the person who uses the account must log in again with the new password. A script that uses a
token of the account stops too, and needs a new token. The console makes the same checks as for a
new account. When the change works, a message says how many tokens ended, such as "Set the password
of bob, and ended its 2 tokens". With no token to end, it says "Set the password of bob". The row
shows "Set", the tokens of the account go from the tab "Tokens", and the tab "History" shows a
row "Revoked a token of bob" for each token that ended.

## Your password

These changes need your own password again, although you are logged in:

- A new account.
- A new password for another account.
- A new token for another account.
- The role "Administrator" for an account that did not have it.
- A new group with the role "Administrator", or a group that gets this role.
- A new member of a group with the role "Administrator".
- "Turn on" for an account that is an administrator, by its own role or by a group.
- "Remove the second factor" of another account.

They last after your session ends. So a person who finds your browser open cannot make them.

The field "Your password" takes the password that you log in with, not the one of the account that you
change. The console sends it with the change. After each answer, the console clears the field, so you
type it again for the next try. Only a refused code leaves the password there. The console does not keep
the password in the browser, in the address or in a message.

If the password is wrong, the words of the server show under the field, such as "That is not the
password of your account". Nothing changed, and your session goes on. Type the password again. A wrong
password counts as a failed login. After too many wrong passwords, the server refuses for some time, and
its message says how long to wait.

### The code beside your password

If your account has a second factor, the server needs a code too. The field "Code" then stands under "Your
password". Type the code that the app on your phone shows, or one of your recovery codes. Each code works
once, also the one that you logged in with. So for a second change, wait for the next code.
When you leave the page, the console forgets your password, the code and a new password that you typed.
When the server refuses the code, the words show under "Code" and nothing changed. The messages are the
same as at the login ([Log in with a code](logging-in.md#log-in-with-a-code)).

## Remove the second factor of an account

A second factor is a code that an app on the phone of the person shows. The login asks for it after the
password. If a person lost the phone and the recovery codes, an administrator takes the second factor away.
To see whether an account has one, click its row: the panel "Edit" says "Second factor" with "On since" and the
time, or "Off".

First make sure that the person who asks is the person of the account. Somebody who has only the password gets
into the account after this change. If somebody else can have the password, set a new one before you start
([Set the password of an account](#set-the-password-of-an-account)). A new password also ends the API tokens of
the account, and it ends the wait after too many wrong codes.

1. Open the menu of the row, and click "Remove the second factor". An account with no second factor does not
   have this item.
2. Read the text under the title, such as "A login as bob then asks for the password alone." For an
   account that is off, the text also says "This account stays off."
3. Type the password that you log in with in "Your password", and your own code if the panel asks for it. See
   [Your password](#your-password).
4. Click "Remove the second factor", or "Cancel" to stop.

A message says how many sessions ended, such as "Removed the second factor of bob, and ended its 2 sessions".
If somebody else took the second factor away before you, the message says "bob has no second factor now".
All sessions of the account end, and its recovery codes stop working. Its password, its role and its API tokens
stay.

If no answer comes in 40 seconds, or the connection breaks, the panel closes and a message says "It is not
known if the second factor of bob is off". If the server took too long, the panel stays open and says the same.
The server can still remove the second factor then, so "On since" right after such a message can be old. Close
the panel, click "Read again", and look at "Second factor" in the panel "Edit". If it still says "On since" after a
minute, try again.

If no administrator can log in, use the command on the host of the server
([Take a second factor away](../server/accounts.md#take-a-second-factor-away)).

## Close a panel

"Cancel" closes the panel of "New account", "Edit", "Set password", "Remove the second factor" or "Turn on".
Escape, a click outside the panel, the close button at the top and a swipe close it too. If you changed the form, the panel does
not close at once. "Cancel" turns red and says "Discard changes", and a line beside it says "Click
again to close without your changes." Click it again, or press Escape again, to close the panel
and drop what you typed. To keep the form, click a field: the button says "Cancel" again.

## Remove an account

1. Open the menu of the row, and click "Remove".
2. Read the question, such as "Remove the account bob?". The text under it says "Its tokens and its
   sessions end too."
3. Click "Remove account" to remove it, or "Cancel" to stop.

When the removal works, a message says "Removed the account bob". A token is a key that a script
uses in place of a password. The tokens of the account stop working.

## Turn an account off

An account that is off stays, with its password, its tokens, its groups and its history. But nobody can log in
to it, and a request with one of its tokens fails. Turn an account off if a person is away for a long time, or
if you think that another person knows its password.

1. Open the menu of the row, and click "Turn off".
2. Read the question, such as "Turn off the account bob?". The text under it says "Its sessions end now. Its
   tokens stop working, and work again when you turn it on."
3. Click "Turn off". To keep the account on, click "Cancel".

A message says how many sessions ended, such as "Turned off the account bob, and ended its 2 sessions". The
row shows the badge "Off".

The server does not turn off the last administrator who can log in. The question then stays open and shows
the words of the server. Give another account the role "Administrator" and a password first.

Your own row has no "Turn off", because your session would end at once. Another administrator can turn your
account off.

### Turn an account on

1. Open the menu of the row, and click "Turn on".
2. If the account is not an administrator, read the question and click "Turn on".
3. If the account is an administrator, by its own role or by a group, a panel opens. Type the password that
   you log in with in "Your password", and click "Turn on". See [Your password](#your-password).

The tokens of the account work again at once. If the account has a password, that works again too. A
message says how many tokens work again, such as "Turned on the account bob, and its 2 tokens work again".

A person can log in at a login provider and have no password here. If the last login there is too old, the
tokens of the account wait for the next one. The message then says so, such as "Turned on the account bob. Its
2 tokens wait for a login of the person at the login provider".

Did you turn the account off because another person knew its password or a token? Then set a new password
before you turn it on. A new password ends every token of the account, and the account stays off until you
turn it on.

If another administrator put the account into a group of administrators after this page read the groups, the
question shows first. The server then asks for your password, and the panel opens in place of the question.

## The groups

A group of accounts gives the same role and the same rights to each of its members. Use it for a team,
so that you set the rights once. An account can be in more than one group. It can do what its own role
gives and what each of its groups gives. The tab "Groups" is about accounts. The groups of devices are on
the page Devices ([The Devices](devices.md)).

The tab has one row for each group, sorted by name:

- "Name": the name of the group.
- "Role": the role that each member gets beside its own. "Limited" gives nothing by itself: the members
  get only the rights of the group.
- "Members": how many accounts are in the group.
- "Rights": what the group gives beside its role, such as "Blocking, 2 zones", or "None". A narrow window
  leaves this column out.

To find a group, type a part of its name, its role or its rights in "Find a group". With more than 25
groups, the list has pages.

Click a row to open the group in a panel. It shows the role, the members and each right with its level,
such as "Blocking: Change". The levels are "View", "Change" and "Change and delete", and each level holds
the ones before it. For the query log, the highest level is "View and clear", and for the DNS client it is
"Use". To change them, see [Edit the rights of a group](#edit-the-rights-of-a-group).

### Add a group

1. On the tab "Groups", click "Add group". A panel opens.
2. Type the name in "Name": lower case letters, digits, `-`, `_` and `.`, at most 64 characters.
3. Pick the role in "Role". "Limited" is the first choice.
4. If you picked "Administrator", type the password of your account in "Your password". Each member of the
   group is an administrator then ([Your password](#your-password)).
5. Click "Add group".

A message says "Added the group dns-team". The new group has no members and no rights. To put accounts
into it, see [Add a member](#add-a-member).

### Edit a group

In the menu of the group, click "Edit". Change the name or the role, and click "Save". If the group becomes
one of administrators, the panel also asks for your password. The members and the rights stay.

### Delete a group

1. In the menu of the group, click "Delete group".
2. Read the question. It says how many accounts lose what this group gave them. The accounts stay.
3. Click "Delete group". To keep the group, click "Cancel".

A message says "Deleted the group dns-team".

### Add a member

1. Click the row of the group. Its panel opens.
2. Click "Add member".
3. Pick the account in "Account". The list has only the accounts that are not in the group.
4. If the role of the group is "Administrator", type the password of your account in "Your password". The
   new member becomes an administrator ([Your password](#your-password)).
5. Click "Add member".

A message says "Added grace to the group dns-team". The panel of the group comes back, so you can add the
next account at once. The account keeps its own role and also gets what the group gives. If every account is
in the group already, the panel says so.

With more than 25 members, the panel has the search "Find a member" and pages.

### Take a member out

1. Click the row of the group. Its panel opens.
2. In the row of the account, click "Take out".
3. Read the question, and click "Take out". To keep the member, click "Cancel".

A message says "Took grace out of the group dns-team". The account stays, but it loses what the group gave
it.

### Edit the rights of a group

1. Click the row of the group. Its panel opens.
2. Click "Edit rights". A form opens with the rights that the group has now.
3. Under "Parts of the server", pick a level for each part. "Nothing" gives no right. A line under a part
   says what the role of the group gives already, so a lower level there changes nothing.
4. To give a right on one zone, click "Add zone". Pick a zone or type its name, and pick the level.
5. To take a right on a zone away, click the cross at the end of its row.
6. Click "Save".

A message says "Changed the rights of the group dns-team". The rights count at once, for each member.

The parts have the names of the pages. "Every zone" is a right on all zones, also on new ones. "Query log" and
"Server log" show the names of every zone, so think of that before you give them.

A right on one zone says nothing about the zones below it. "Change" lets a person change the records of the
zone and freeze it. The settings of the zone need the part "Every zone". A zone does not have to exist: the form
says "No zone has this name now", and the right counts when a zone gets that name. With more than 25 zones,
the form has a search and pages.

If the group has the role "Administrator", the role gives everything, and these rights change nothing.

If somebody else changed the rights while your form was open, the server saves nothing. The form then lists what
changed, and it keeps your edits. Look at the list, and click "Save" again.

If the console gets no answer to a save, it does not know whether the server made the change. The form stays
open. Click "Save" again to send the rights as the form shows them.

If you are a member of the group, the console reads your own rights again after each change of the group. A
page or a button that you can no longer use then goes away.

## The tokens

A token is a key that a script uses in place of a password. It acts as its account, with the role
of that account. The tab "Tokens" shows the tokens of every account,
newest first:

- "Token": the public part of the token, such as `7a9282af6cc6`. The server shows the full token
  only once: at the time it makes the token. This page never shows it.
- "Label": the words that the maker gave the token, such as "a dashboard". A token with no label
  has an empty cell. A window under 1024 pixels leaves this column out.
- "Account": the name of the account that the token acts as.
- "Made": the date and the time of the new token. A window under 1536 pixels leaves this column out.
- "Ends": the date and the time from which the server refuses the token, or "No end". The badge "Ends soon"
  marks a token that ends within 14 days. The badge "Ended" stands in place of the time of a token that
  ended.
- "Last used": the date and the time of the last request with the token, or "Not used yet". The server
  writes this time about once an hour, so it can be an hour too old. A window under 1280 pixels leaves this
  column out.

The tokens that end soon come first, the first end at the top, and then the others, newest first.

On a phone, the token and its menu are on the first line of each row, and the other parts are under it. If
no account has a token, the tab says "No tokens yet."

Click a row to see the token in full in a panel. The panel also has "Made by": "The account itself", or the
name of the administrator who made the token for the account. If the account of that administrator is gone,
it says "An account that is gone". Such a token still works.

A token that ended stays in the list until somebody revokes it. The console compares the end with the clock
of your computer. If that clock is wrong, a badge can be wrong too.

Each user makes their own tokens on "Your account" ([Your account](your-account.md)). There you also make a
token for yourself.

### Make a token for another account

A script can have an account of its own, with only the role and the rights that it needs. You make its token
here, so the account needs no password. But "New account" of the console asks for a first password. To make
an account that nobody can log in to, use the API ([Accounts](../server/accounts.md#a-token-for-another-account)).

1. On the tab "Accounts", open the menu of the row, and click "New token". A panel opens with the name of the
   account in its title, such as "New token for backup-script". It says "Anybody with this token can do what
   backup-script can do."
2. Optional: in "Label", type some words that tell what the token is for.
3. In "Ends", choose when the token stops working. The panel opens with "In 90 days".
4. Type the password that you log in with in "Your password". See [Your password](#your-password).
5. Click "Make token", or "Cancel" to stop.

The panel then shows the token only once. Copy it before you close the panel, as
[Make a token](your-account.md#make-a-token) tells. If you lose the token, revoke it and make a new one.

The token acts with the role and the rights of the account, and not with yours. It ends when the account gets
a new password. It works on when you change your own password, and also when your own account goes. So when an
administrator leaves, look at "Made by" of the tokens, and revoke each one that you do not want.

If the account is off, the server makes no token, and the panel says "Turn the account on first". If the
account is gone, a message says so, the panel closes and the page reads the lists again.

If no clear answer comes, the panel stays open and says "The server can have made the token." Look in the list of
tokens. If a new one is there, revoke it, because nobody can see its secret again. Then make a new one.

### Revoke a token

1. Open the menu at the end of the row of the token, and click "Revoke". The panel of the token has the
   same item under "Actions".
2. Read the question, such as "Revoke the token 7a9282af6cc6?".
3. Click "Revoke token" to revoke it, or "Cancel" to stop.

When the revoke works, a message says "Revoked the token 7a9282af6cc6", and the row goes. A script
that uses the token stops working. A revoke that fails shows a message with the words of the
server, and the token stays.

## The sessions

A session is one login. It starts when a person logs in, and it ends when they log out or when its time
is over. The tab "Sessions" shows the sessions of every account, newest first. Use it to find a login
that nobody knows, or a browser that a person left logged in.

Each row shows the address of the login, the account, the browser, the time of the login and of the last
use, and the time at which the session ends. [Your sessions](your-account.md#your-sessions) tells what
each column means. The badge "This session" marks the session of the browser that you use now. It has no
menu, because "Log out" ends it.

In a narrow window, the tables of the accounts and of the sessions leave out the columns that do not fit, and
cut a long name or address. The panel of a session, and "Edit" of an account, show the whole text.

Click a row to open the session in a panel, with the whole text that the browser sent.

- To find a session, type in "Find a session". The list follows while you type. It finds a part of the
  address, of the account and of the browser. A line says how many sessions match.
- To see the sessions of one account, open the menu of the account on the tab "Accounts", and click "Show
  sessions". The tab "Sessions" opens, and beside the search is a button such as "Account: bob". Click
  that button to see every account again.
- With more than 25 sessions, the list has pages. Click "Next" and "Previous" under it.

### End a session

1. In the row of the session, open the menu with the three dots, and click "End session". The panel of
   the session has the same menu.
2. The console asks "End this session?", with the account, the address, the browser and the time of the
   login.
3. Click "End session". To keep the session, click "Cancel".

A message says "Ended the session". The next request of that browser gets the login page. The tokens of
the account stay. "That session ended already" means that the session was over before your click.

### End all sessions of an account

1. On the tab "Accounts", open the menu of the account, and click "End all sessions".
2. Read the question, such as "End all sessions of bob?". The text under it says how many sessions end, or that no
   session is known now.
3. Click "End sessions". To keep them, click "Cancel".

A message says "Ended the sessions of bob". The person can log in again with the same password. If
another person knows the password, set a new one instead: that ends every session and every token of the
account. To end the other sessions of your own account, open
[Your Account](your-account.md#end-all-other-sessions).

## The history

The tab "History" shows each change of the accounts, newest first. The table
has three columns:

- "When": the date and the time of the change.
- "Who": the name of the account that made the change. "Setup" means the first setup of the
  server. "Command line" means the command line of the server.
- "What": the change, such as:
  - "Made the account bob, as Operator"
  - "Renamed bob to robert"
  - "Changed the role of bob to Viewer"
  - "Changed the shown name of bob"
  - "Set the password of bob"
  - "Turned off the account bob"
  - "Turned on the account bob"
  - "Turned on the second factor of bob"
  - "Took the second factor of bob away", for the removal on this page, for `tadoru accounts totp-off`
    on the host of the server, or for a setup token that gave bob a new password
  - "Made new recovery codes for bob"
  - "Removed the account bob"
  - "Made a token for bob: a dashboard", or "Made a token for bob" for a token with no label
  - "Revoked a token of bob"
  - "Made the group dns-team, as Limited"
  - "Renamed the group dns-team to names"
  - "Changed the role of the group dns-team to Viewer"
  - "Changed the rights of the group dns-team"
  - "Deleted the group dns-team"
  - "Added grace to the group dns-team"
  - "Took grace out of the group dns-team"
  - "Mapped a group of the login provider to the group dns-team"
  - "Took a group of the login provider out of the map to the group dns-team"
  - "Took a link of bob to a login provider away"
  - "Linked bob to a login provider"
  - "A login changed the groups of bob from the login provider: +family -guests", with a "+" before each
    group that came and a "-" before each one that went
  - "Changed the rights of bob"
  - "Changed bob in a way that this server does not know", for a change that a newer server wrote
    before you went back to this version

Each person turns the second factor on and off on the own page, and makes new recovery codes there
([Turn on a second factor](your-account.md#turn-on-a-second-factor)).

If the server is newer than this console, a change that the console does not know shows the word of
the server, then the name, such as "lock: bob". On a phone, the time and who are on the first line of each row, and the change is on
the second line. If the server has no changes to show, the tab says "No changes yet."

### Older changes

The history shows the newest 200 changes first. To see older ones, click "Load older changes"
under the table. The page adds the next 200 changes under the rows that it shows. Click the
button again to go further back. When no older change is left, the button goes, and the line "No
older changes." shows in its place.

An older Tadoru server does not give the history in parts. With such a server, the page shows only
the newest 200 changes, and there is no "Load older changes".

If the older changes do not load, the words of the server show above the button. The rows that
the page shows stay. Click "Load older changes" again to try again.

"Read again" and each change read the newest 200 changes again. The older rows go from the page.
After a restore of a backup, click "Read again", because the server then holds the history of the
backup.

## When a change fails

A panel that the server refuses stays open. It shows the words of the server at the top, and it
keeps what you typed, and the cursor moves to the words. Fix the values and try again. While a
panel waits for the server, it stays open, and "Cancel" is gray. The back gesture of a phone still
closes the panel then. The request still goes to the server, and if the change works, its message
shows as usual. The server gives these refusals:

- "That name is taken": another account or another group already has that name. Pick another name. For a
  group, the words show under "Name".
- For a new account, another message with the name in it: another account has that name. Pick
  another name.
- "That is not an account this server can carry": the name, the shown name or the role breaks a
  rule of the server. The words under it say which rule.
- "That is not a group that this server can make": the role breaks a rule of the server. A name that breaks a
  rule shows its words under "Name".
- Too many groups: a server has 256 groups at most. Delete a group that you do not need.
- "The account is in too many groups": one account can be in 64 groups at most. Take the account out of
  another group first.
- "This server cannot read the rights of the group, so it takes no new member.": a newer version of the
  server wrote the group, or its data is damaged. Delete the group, or start the newer version. If you
  read the page again before that, the tab "Groups" shows no group. See
  [When a list does not load](#when-a-list-does-not-load).
- "The server holds too many rights on zones": all accounts and groups together have 10,000 rights on zones at
  most. Give a right on "Every zone" in place of many single zones.
- A zone that has no valid name shows the words of the server under its row.
- "That is the last administrator who can log in": after the change, no
  administrator can log in. Give another account the role "Administrator" and a password first.
- "That account is gone": another administrator removed the account before your "Turn off" or "Turn on". The
  list reads again.
- "That password is too short": the server needs at least 12 characters.

A refusal of your own password or of your code shows under its field, not at the top. See
[Your password](#your-password). If your session ended, or your account changed while the server made the
change, nothing changed. The "Log in to Tadoru" page opens. Log in, and try again.

A removal that fails shows a message with the words of the server, and the account stays. The last
administrator who can log in cannot be removed.

"That group is gone" means that another administrator deleted the group. "That group or that account is
gone" and "That account is not in the group any more" mean that another administrator made a change before
you. The list reads again after each of them.

Another message with the words of the server, for example that the server is busy, means that
nothing changed. Wait a moment, then try again.

## When a list does not load

The page reads the accounts, the groups, the tokens, the sessions and the history in five requests. If the page
cannot read one of them, its tab shows the words of the server and "Try again". Click "Try again" to read
that list again. Did the list load before? Then the page keeps it and shows the error above it.

If the server cannot read one group, the tab "Groups" shows no group at all. The words of the server name that
group by its identifier. A newer version of the server wrote it, for example before you went back to this
version, or its data is damaged. There are two ways out:

- Start the newer version of the server again.
- Delete the group with the API: `DELETE /api/account-groups/{group}`, with the identifier in the place of
  `{group}` ([The API](../server/api.md)). Its accounts stay, but they lose what the group gave them. Then
  click "Try again".
