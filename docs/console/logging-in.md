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

If the server has no administrator yet, a note above the form says so. Click "Set up Tadoru", and
make the first administrator as [Setting Up the First Administrator](setup.md) tells.

## Log out

1. At the bottom of the sidebar, click your user name, or its first letter when the sidebar is
   folded.
2. Click "Log out".

The server ends your session, and the console opens the "Log in to Tadoru" page. If the server
cannot end the session, the console shows the problem in a message and you stay logged in.

Does a settings form hold changes that you did not save? Then the console first asks "Leave this
page?". Click "Leave" to log out and lose the changes. Click "Cancel" to stay on the page and keep
them.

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
