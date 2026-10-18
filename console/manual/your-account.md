# Your Account

> This page is a first draft. The maintainer has not yet approved the design of Your account, so
> the page and this text can change.

Your account is the page of the account that you logged in with. On this page, you change your own
password. Every role can open it: administrator, operator and viewer. To open the page, click your
user name at the bottom of the sidebar, then click "Your account".

## The header

The header says "Your account". Under it are your user name and your role, such as "dana,
Administrator".

## Change your password

The "Password" part has three fields:

- "Current password": the password that you logged in with.
- "New password": the password that you want. It must have at least 12 characters.
- "New password again": the new password a second time, so that a typing mistake does not lock
  you out.

To change your password:

1. In "Current password", type the password that you use now.
2. In "New password", type the new password.
3. In "New password again", type the new password again.
4. Click "Change password".

The words "Changing it ends every session of this account." are next to the button. When the server
accepts the new password, a message says "Password changed. Log in with your new password." The
server ends every session of your account, also the session in this browser. So the console opens
the "Log in to Tadoru" page. Log in with your new password, as
[Logging In and Out](logging-in.md) tells.

The passwords stay in the form only. When you leave the page, the console forgets them.

## Errors

Before the console sends the form, it checks the new password:

- "At least 12 characters" under "New password": the new password is too short.
- "The two passwords do not match" under "New password again": the two copies are not the same.
  Type them again.

The server can also refuse the change:

- The words of the server under "Current password": the current password is wrong. Type it again.
  Your session goes on.
- When your session ended, the same words also show under "Current password". For example, an
  administrator set a new password for your account. The console cannot tell the two cases apart.
  If your current password is right, open another page. The console then asks you to log in again.
- The words of the server under "New password": the server refuses the new password, for example
  because it is too short.
- A message with the words of the server: the server refuses for another reason. After too many
  wrong passwords, the server refuses for some time, and its message says how long to wait. When
  too many passwords wait for their check, the server asks you to try again later.

The password of another account is not on this page. An administrator sets it on the
[Accounts](accounts.md) page.
