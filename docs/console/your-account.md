# Your Account

Your account is the page of the account that you logged in with. On this page, you change your own
password, you turn a second factor on or off, you make and revoke your own tokens, and you see where you are
logged in. Every account can open it, also one with no right. To open the page, click your user name at
the bottom of the sidebar, or its first letter when the sidebar is folded, then click "Your account".

## The header

The header says "Your account" and what the page is for. Under it are your user name and your role, such as "dana, Administrator".
If your account has no right, a line says "An administrator can give you rights.". You then see no other
page.

## The tabs

Under the header are four tabs:

- "Password and code": the form that changes your password, and your second factor.
- "Tokens": your tokens, with "New token" and "Revoke".
- "Sessions": where you are logged in, with "End session" and "End all other sessions".
- "Rights": what you can do on this server, and what gives it to you.

The page opens on "Password and code". When you click a tab, the address of the page changes, such as
`/account/?tab=tokens`. So a reload, or a link with that address, opens the same tab. "Back" in
the browser leaves the page, and does not go back to an earlier tab.

When you change the tab, the page keeps what you typed in the other tabs. The page does not read
your tokens or your sessions again.

## Change your password

The tab "Password and code" starts with "Password". The form has three fields, one under the other:

- "Current password": the password that you logged in with.
- "New password": the password that you want. It must have at least 12 characters.
- "New password again": the new password a second time, so that a typing mistake does not lock
  you out.

To change your password:

1. In "Current password", type the password that you use now.
2. In "New password", type the new password.
3. In "New password again", type the new password again.
4. Click "Change password".

The words "Changing it ends every session and every token of this account." are next to the
button. When the server accepts the new password, it ends every session of your account, also the
session in this browser. It also ends every token of your account, so a script that uses one of
them stops. A message says how many tokens ended, such as "Password changed, and your 2 tokens
ended. Log in with your new password." With no token to end, it says "Password changed. Log in with
your new password." Then the console opens the "Log in to Tadoru" page. Log in with your new
password, as [Logging In and Out](logging-in.md) tells. Then make a new token for each script that
needs one.

If your account has a second factor, the form also has the field "Code", under "Current password". Type the
code that the app on your phone shows, or one of your recovery codes. Each code works once.

The passwords and the code stay in the form only. When you leave the page, the console forgets them.

## Errors

Before the console sends the form, it checks the new password:

- "At least 12 characters" under "New password": the new password is too short.
- "The two passwords do not match" under "New password again": the two copies are not the same.
  Type them again.

The server can also refuse the change. After each refusal, the form clears the three passwords,
so you type them again. Only a refused code leaves them there:

- The words of the server under "Current password": the current password is wrong. Type it again.
  Your session goes on.
- When your session ended, the same words also show under "Current password". For example, an
  administrator set a new password for your account. The console cannot tell the two cases apart
  by the words. So it reads your tokens once more. If your session ended, that read ends the
  session in the console too, and the login page opens.
- A line under "Code": the server refuses the code. Type the next one, and click "Change password" again.
  The messages are the same as at the login ([Log in with a code](logging-in.md#log-in-with-a-code)).
- The words of the server under "New password": the server refuses the new password, for example
  because it is too short.
- A message with the words of the server: the server refuses for another reason. After too many
  wrong passwords, the server refuses for some time, and its message says how long to wait. When
  too many passwords wait for their check, the server asks you to try again later.

The password of another account is not on this page. An administrator sets it on the Accounts page
([The Accounts](accounts.md)).

## Turn on a second factor

A second factor is a code of six digits that an app on your phone shows, a new one every 30 seconds. With it
on, somebody who knows your password still cannot log in. The part "Second factor" of the tab "Password and
code" says whether it is on. Nobody can turn it on for you, also no administrator.

You need an app for codes on your phone, such as a password manager that shows codes.

1. Click "Turn on". A panel opens.
2. In "Your password", type the password that you log in with. Click "Next".
3. Scan the QR code with the app. If you cannot scan it, for example because the console is open on the same
   phone, click "Copy" next to "Secret" and paste the secret into the app.
4. In "Code", type the six digits that the app shows now. Click "Turn on".
5. The panel shows ten recovery codes. Click "Copy" or "Download", and keep the codes in a safe place that is
   not your phone. The file has the name `tadoru-recovery-codes.txt`. Then click "I kept the codes".

From now on, the login asks for a code after your password. Each form that asks for your password asks for a
code too. If you lose your phone, type one of the recovery codes in place of the code. Each one works once.

The server ends your other sessions, and the panel says how many. Your tokens stay, because a script cannot
type a code. Each other tab of this browser that has the console open
[starts its page again](logging-in.md#other-open-tabs), and loses changes that you did not save there.

The part then says "On", since when, and how many recovery codes are left. The page reads this from the
server each time you open it.

The console shows the secret only until you turn the second factor on, and at most for 10 minutes. It shows
the recovery codes only once. It makes the QR code in your browser. It keeps the secret and the recovery codes
in no message, in no address and not in the storage of the browser. When you leave the page, it forgets the secret.

If you log out while the server looks at your first code, the console waits for that answer first. It then logs
out the session that the browser has now. If it cannot learn which one that is, it says "The console does not know
if you are logged out. Log out once more." If your session on the page is over by then, the login page shows. The
message then says "The console does not know if you are logged out. Load this page again. If it opens your
account, log out there."

To close the panel before the end:

- At the secret, "Cancel" asks first. The second factor stays off. Delete the new entry in your app, because
  its codes do not work. If the answer to a code did not arrive before, the second factor can be on. The question
  then says so. Keep the entry until your next login. If that login asks for no code, the factor is off.
- At the recovery codes, "Close" asks first. The second factor is on, and nobody can show you these codes again.

### When the second factor does not turn on

- A line under "Your password": the password is wrong. Type it again.
- "That code is wrong.": type the code that the app shows now. If the next one is wrong too, the clock of your
  phone is wrong. Set it to the time of the network.
- "Too many wrong codes.": the server looks at no code for some time. The line says how long. A new password
  ends the wait.
- "The clock of the server is wrong, so it cannot read a code.": an administrator must set the clock of the
  server first.
- "The server cannot keep a second factor now": the server lost its key file, and its log says why.
  Nothing changed, and your code did not count. An administrator must put the file back. Then send the next code, or
  start again if the 10 minutes are over.
- "This secret does not work any more.": the 10 minutes are over, you left the page, or you started again in
  another tab. Delete the entry in your app, and click "Start again". If the panel says that the second factor
  can be on all the same, keep the entry until your next login.
- "The second factor is on, but the recovery codes did not arrive": the server turned it on, but the
  connection broke before the answer. Keep the entry in your app, because your login needs it. Then
  [make new recovery codes](#make-new-recovery-codes).
- "The console does not know if the second factor is on": the server did not answer in 40 seconds, or you left
  the page while the code was on its way. Keep the entry in your app, and click "Ask the server".
- The login page opens, and a message says that the second factor can be on now: your session ended before the
  answer came. Log in with your password. If the page asks for a code, the factor is on. Then make new recovery
  codes, because you did not see the first ones.
- The login page opens, and a message says that your session ended before the answer came: log in with your
  password. If the page asks for a code, the second factor is on.
- "The second factor of your account is on already.": you turned it on in another browser.

### Look at the tokens from before

A token needs no code. Somebody who had your password before you turned on the second factor can have made one. If
your account has tokens that are older than the second factor and still work, the part says how many. Click "Show
the tokens", and revoke each one that you do not know. If the tab "Tokens" shows an error, the part cannot count
these tokens and says nothing of them.

## Make new recovery codes

Each recovery code works once, so they run out. At three or fewer, the part "Second factor" says so in yellow-brown, and
the [Overview](overview.md#few-recovery-codes) shows the box "Your recovery codes run out" with a link to your account.
Make new codes also when somebody else can have seen the old ones.

1. In the part "Second factor", click "New recovery codes". A panel opens.
2. In "Your password", type the password that you log in with.
3. In "Code", type the six digits that the app on your phone shows now. A recovery code does not work here. If you
   try one, the server does not use it up.
4. Click "Make new codes".
5. The panel shows ten new codes. Click "Copy" or "Download", and keep them in the place of the old ones. Then click
   "I kept the codes".

The old codes do not work any more, also the ones that you did not use. Your sessions and your tokens stay. The
server shows the new codes only once, so "Close" asks first.

If you lost your phone, you cannot make new codes. [Turn off the second factor](#turn-off-the-second-factor) with a
recovery code, and turn it on again with your new phone.

If the panel says "The new recovery codes did not arrive", the connection broke before the answer, or the server did
not finish in time. The old codes can be gone. Wait for the next code of your app, click "Try again", and make new
ones. After a broken connection, "That code is wrong, or it was used before" can also mean that the server made new
codes. Send the next code of your app to make new ones again.

## Turn off the second factor

1. In the part "Second factor", click "Turn off". A panel opens.
2. In "Your password", type the password that you log in with.
3. In "Code", type the code that the app on your phone shows, or one of your recovery codes.
4. Click "Turn off" in the panel.
5. Wait until the page says "The second factor is off." Then delete the entry in your app. Its codes do not work any
   more.

From now on, your login needs the password alone, and no form asks for a code. The recovery codes stop working. The
server ends your other sessions, and a message says how many. This session goes on, and your tokens stay.

If the connection breaks before the answer, the console asks the server. The panel then closes with "The second
factor is off.", or it stays open and says "It is not known if the second factor is off". In the second case, the
server can still turn it off, so keep the entry in your app. Load the page again after a minute, and look at the part "Second factor" before you
try again.

"The second factor of your account is off already." says that you turned it off in another browser, or that
somebody else took it away.

## Your tokens

A token is a long secret text. A script sends it to the API of the server, and the server then
treats the script as you. The token has your role. The tab "Tokens" lists your own tokens under
"New token". The tokens that end soon come first, the first end at the top, and then the others, newest first.
Each row shows:

- "Token": the first part of the token, before the dot. It names the token. It is not the secret.
- "Label": the words that you gave the token, such as "a dashboard". A token can have no label.
- "Made": the date and the time of the new token. A window under 1280 pixels leaves this column out.
- "Ends": the date and the time from which the server refuses the token, or "No end". The badge "Ends soon"
  marks a token that ends within 14 days. The badge "Ended" stands in place of the time of a token that
  ended.
- "Last used": the date and the time of the last request with the token, or "Not used yet". The server
  writes this time about once an hour, so it can be an hour too old. A window under 1024 pixels leaves this
  column out.

On a phone, these parts show under the token.

Click a row to see the token in full in a panel. The panel also has "Made by": "The account itself", or the
name of the administrator who made the token for you. If the account of that administrator is gone, it says
"An account that is gone".

A script with a token that ended gets a refusal from the server. The token stays in the list until you revoke
it. To let the script go on, make a new token before the old one ends, and give it to the script. The console
compares the end with the clock of your computer. If that clock is wrong, a badge can be wrong too.

When you have no token, the tab says "No tokens yet. A token lets a script use the API as you."

An administrator sees the tokens of every account on the Accounts page
([The Accounts](accounts.md)). This page shows only your own tokens, also for an administrator.

### Make a token

1. Click "New token". A panel opens at the right side of the page. On a phone, it rises from the
   bottom.
2. Optional: in "Label", type some words that tell what the token is for. The label can have at
   most 200 characters.
3. In "Ends", choose when the token stops working: "In 30 days", "In 90 days", "In a year", "Another number
   of days" or "No end". The panel opens with "In 90 days". For "Another number of days", type a whole number
   from 1 to 3650 in "Number of days".
4. In "Your password", type the password that you log in with. The server makes a token only for
   the person who knows the password of the account. A session alone is not enough. If the panel has the
   field "Code", type a code too. See [The code beside your password](accounts.md#the-code-beside-your-password).
5. Click "Make token". To stop, click "Cancel". While the server makes the token, "Cancel" is
   gray, and the panel stays open, so you always see the token. The back gesture of a phone still
   closes the panel then. The server still makes the token, but the panel does not show it. A message
   gives the ID of the token, such as "The server made the token 7a9282af6cc6, but its secret did not
   show. Revoke it, and make a new one." The token works, and it is in the list.

The panel then shows the token in a box with the label "Token", under the words "Copy this token
now. The server shows it only once." A line under the box says when the token ends. Copy the token now, and keep it in a safe place:

- Click "Copy". The button then says "Copied", and the token is on your clipboard.
- When the button "Copy" is not there, the browser does not let the page use the clipboard. For
  example, the console is open over plain HTTP. The console selects the whole token when the panel shows it,
  and also when you click in the box. Then copy it with the keyboard of your system.

Then close the panel. Until "Copy" works, the panel asks before it closes, so you do not lose the
token by mistake:

1. Click "Close". Escape, a click outside the panel, the close button at the top and a swipe do the
   same. The button turns red and says "Close without copying", and a line beside it says "The
   server shows this token only once. Click again to close. The token still works."
2. Click the button again, or press Escape again. The panel closes. To keep the token on the
   screen, click in the box: the button says "Close" again.

When "Copy" worked and says "Copied", "Close" closes the panel at once, because you have the
token.

When you close the panel, the console forgets the token. The token still works, and it is in the
list. The console does not keep the token in the browser, in the address or in a message.

If you changed a field and click "Cancel" before "Make token", the panel asks first
too. There, "Cancel" turns red and says "Discard changes", as in other forms.

The password stays in the panel only until the server answers. After each answer, the console
clears "Your password", so you type it again for the next try. Only a refused code leaves it there. The
console does not keep the password in the browser, in the address or in a message.

If the server refuses the token, the label and the end stay:

- The words of the server under "Your password", such as "That is not the password of your
  account": the password is wrong, or it is not there. The cursor moves to "Your password". Type
  the password again. Your session goes on. A wrong password counts as a failed login. After too
  many wrong passwords, the server refuses for some time, and its message says how long to wait.
- The words of the server under "Label" or "Number of days": the server does not take that value, such as
  a label that is too long. The cursor moves to the field.
- The words of the server at the top of the panel: the server refuses for another reason, such as
  too many wrong passwords. The cursor moves to the words.
- "The server can have made the token." at the top of the panel: no clear answer came. Look in the list of
  tokens. If a new one is there, revoke it, because nobody can see its secret again. Then make a new one.
- When your session ended, the login page opens, as on every page. This also happens when your
  password changed while the server made the token. Then the server makes no token. Log in, and
  make the token again.

If you lose a token, you cannot see it again. Revoke it, and make a new one.

### Revoke a token

1. Open the menu at the end of the row of the token, and click "Revoke". The panel of the token has the
   same item under "Actions".
2. The console asks "Revoke the token 7a9282af6cc6?", with the first part of that token.
3. Click "Revoke token". To keep the token, click "Cancel".

A message says "Revoked the token 7a9282af6cc6", and the token goes from the list. A script that
uses the token can no longer use the API. If the server refuses, a message shows the words of the
server.

The tokens of other accounts are not on this page. An administrator revokes them on the Accounts
page ([The Accounts](accounts.md)).

## Your sessions

A session is one login. It starts when you log in, and it ends when you log out or when its time is
over. The tab "Sessions" lists each session of your account, newest first. Look at it when you left a
browser logged in somewhere, or when you think that another person uses your account.

Each row shows:

- "Address": the address that the login came from. "The machine of the server" means a login over the
  socket of the server, not over the network. "Not known" means that the server has no address.
- "Browser": a short name of the browser and its system, such as "Firefox on Linux". When the console
  does not know the browser, the row shows the text that the browser sent.
- "Logged in": the date and the time of the login.
- "Last used": the date and the time of the last request. "Not used yet" means that no request came after
  the login. The server writes this time to its disk once an hour. So after a crash of the server, the time
  can be up to an hour too old, and "Not used yet" can be wrong.
- "Ends": the date and the time at which the session ends by itself.

All times are in the time zone of your browser. The badge "This session" marks the session of the
browser that you use now. It has no menu, because "Log out" ends it.

If the server is behind a proxy that the setting `api_trust` does not name, the address is the one of the
proxy.

Click a row to open the session in a panel. The panel also shows "What the browser says": the whole
text that the browser sent at the login. A person can change that text, so it proves nothing.

On a phone, the browser and the three times show under the address. In a narrow window, the table leaves
out the columns that do not fit, first "Ends" and then "Last used", and cuts a long text. The panel shows
everything.

The page reads the sessions on open and after each change. To see a login that came later, click
"Read again".

### End a session

1. In the row of the session, open the menu with the three dots, and click "End session". The panel of
   the session has the same menu.
2. The console asks "End this session?", and shows the address, the browser and the time of the login.
3. Click "End session". To keep the session, click "Cancel".

A message says "Ended the session". The next request of that browser gets the login page. Your API
tokens stay. If you do not know the session, also change your password: that ends every session and
every token of your account.

### End all other sessions

1. Click "End all other sessions". The button is gray when this session is your only one.
2. The console asks "End all other sessions?", and says how many sessions end.
3. Click "End sessions". To keep them, click "Cancel".

A message says "Ended all other sessions". You stay logged in here.

### When an end fails

- "That session ended already": the session was over before your click. The list reads again.
- A message with the words of the server: the server refused, for example because it is busy. The
  session is still there. Try again.
- When the list does not load, the tab shows the words of the server and "Try again". If the list
  loaded before, it stays, with the error above it.

An administrator sees the sessions of every account on the Accounts page
([The Accounts](accounts.md)). This page shows only your own sessions, also for an administrator.

## Your rights

The tab "Rights" says why you see a page or a button, or why one is missing. Each row has a part of the server
or one zone, with your level. "From" says what gives it: your role, a group, or a right of your own. If two of
them give a right, the higher one counts.

If you are an administrator, the tab says "You are an administrator and can do everything.", and what makes you
one. If you have no right, it says "You have no right yet.".

You cannot change your rights here. An administrator changes them on the Accounts page
([The rights of an account](accounts.md#the-rights-of-an-account)). The tab reads your rights when you open the
page. To see a later change, load the page again.
