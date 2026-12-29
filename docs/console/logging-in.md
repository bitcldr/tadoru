# Logging In and Out

You log in to the console with the name and password of your account. The console then shows the
overview and the sidebar. Each person has a role: administrator, operator, viewer or limited. The role
and the rights of your account set the pages that you see. If you cannot open the overview, the console
starts with the first page that you can open.

## Log in

On a wide screen, an introduction to Tadoru sits beside the form. On a phone, the form fills the
page. The theme control changes the appearance, and the help link opens the Tadoru help site.

1. Open the console in your browser. The "Log in to Tadoru" page opens. With a mouse, "User name"
   gets the focus, unless the page shows the note about setup.
2. In "User name", type the name of your account.
3. In "Password", type your password.
4. Click "Log in".

To see what you typed in "Password", click the eye button at the end of the field, "Show
password". Click it again, "Hide password", to hide the password. Each login hides it again.

While Caps Lock is on, "Caps Lock is on." shows under "Password". The note comes with the first
key that you press in the field.

The console opens the overview. If the login page opened because you went to another page first,
the console opens that page instead.

If the name or the password is wrong, the form shows the words of the server, and the page stays
open. Type them again. After too many wrong passwords, the server refuses for some time, and its
message says how long to wait.

While the server works on a login, the button is off, and a second click sends nothing.

If the server has no administrator yet, a note above the form says so. Click "Set up Tadoru", and
make the first administrator as [Setting Up the First Administrator](setup.md) tells.

## Log in with a code

A second factor is a code of six digits that an app on your phone shows. You turn it on in
[Your Account](your-account.md#turn-on-a-second-factor). For an account that has one, the page asks for the
code after the password.

1. Log in with your name and password. The page then says "Enter your code".
2. Open the app on your phone, and type its code in "Code". Or type one of your recovery codes. Spaces
   in the code count for nothing.
3. Click "Log in".

Each code works once. "Back" returns to the name and the password. The console then forgets the
password and the code, and you type the password again. It forgets them also when you leave the page.
While the server reads the code, "Back" is gray.

| Message under "Code"                                    | What to do                                                            |
| ------------------------------------------------------- | --------------------------------------------------------------------- |
| That code is wrong, or it was used before.              | Wait for the next code of the app, or type another recovery code      |
| A code has 6 digits. A recovery code has 16 characters. | Correct the code. The field keeps your text                           |
| Too many wrong codes.                                   | Log in with a recovery code, or wait. The message says how long       |
| The clock of the server is wrong                        | Log in with a recovery code, and then correct the clock of the server |

If the server refuses the password in the meantime, for example after a change of it, the page returns to
the name and the password. If the console cannot reach the server, or no answer comes in 40 seconds, the
page stays at the code. The server can have used the code by then, so type the next one.

### Wrong codes before your login

After a login, a line at the top of each page can say: "Before this login, somebody entered 4 wrong codes
with your password." The server asks for a code only after the right password. So if that was not you,
somebody has your password. Click "change your password" in the line, and set a new one.

The line stays on every page until you close it with the button at its end, also when you reload the page.
The end of the session and a new login remove it too. The browser keeps the number of wrong codes and the
ID of your account for this, in this tab only.

## Log out

1. At the bottom of the sidebar, click your user name, or its first letter when the sidebar is
   folded.
2. Click "Log out".

The server ends your session, and the console opens the "Log in to Tadoru" page. If the server
cannot end the session, the console shows the problem in a message and you stay logged in.

Does a settings form hold changes that you did not save? Then the console first asks "Leave this
page?". Click "Leave" to log out and lose the changes. Click "Cancel" to stay on the page and keep
them.

### Other open tabs

All tabs of one browser share your session. So the other tabs that have the console open follow the tab that
you use:

| What you do in one tab                                           | What each other tab does                           |
| ---------------------------------------------------------------- | -------------------------------------------------- |
| You log out, or change your own password                         | It opens the "Log in to Tadoru" page               |
| You log in, also with another account                            | It reads the new session, and opens its page again |
| You turn the second factor on or off, or make new recovery codes | It opens its page again                            |
| You send a request, and the server says that your session ended  | It asks the server, and opens the login page       |

In the first three cases, the other tab removes at once all that it shows, such as recovery codes, a QR code, a
new token or a password that you typed. In the last case, it does so after the answer of the server. The tab also
loses changes that you did not save, and it does not ask first. A tab with the login page forgets a password or a
code that you typed there after the first three cases, and stays on that page.

The tabs send each other only the kind of the change and the time when the session ends. They send no name, no
password and no token.

A tab that you go back to asks the server if your session is still the same. If another account logged in, the
tab shows the page of that account. If you return to the console with "Back" from another site, the page stays
empty until the server answers. If the server does not answer then, the page shows "Tadoru does not answer".

If your browser has no way to send messages between tabs, or a tab does not get one, the tab keeps what it shows
until you go back to it. It does not see new recovery codes or a second factor that you turned off. So load such a
tab again after this change, and use only the newest codes.

## Change your password

1. At the bottom of the sidebar, click your user name, or its first letter when the sidebar is
   folded.
2. Click "Your account".
3. Type your current password, then the new password two times, and click "Change password".

The server then ends every session and every token of your account, and the console opens the "Log
in to Tadoru" page. Log in with the new password. [Your Account](your-account.md) tells each step and each
error.

## When the session ends

When the server no longer accepts your session, the console opens the "Log in to Tadoru" page. For
example, the server ends your session after an administrator removes your account, or after a
restore of a backup.

After you log in again, the console opens the page that you were on, with the same range, filters
or name. If that page is not a page of the console, it opens the overview.

A reload of the page, a link and a new tab keep your session. When a page loads, the console asks the server for your session. The server ends each session eight hours after its login. To see
when, click your user name at the bottom of the sidebar, or its first letter when the sidebar is
folded. The menu says, for example, "Logged in
until 16:32".

If the server does not answer when a page loads, the console shows "Tadoru does not answer" and
does not ask you to log in. Your session can still be open. When the server is back, click "Try
again".
