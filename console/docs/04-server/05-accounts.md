# Accounts and Your Account

## What

The Accounts page lets an `admin` make, change and remove accounts. It also shows the tokens of
every account and the history of the account changes. Your account (`/account/`) lets each user
change their own password, and make and revoke their own tokens.

## Why

Without the Accounts page, an `admin` must run the command line of the server for each new user,
role or password. Without Your account, a user cannot change a password or make a token for a
script.

## Routes

| Route                                  | Role                                     | What the console does with the answer           |
| -------------------------------------- | ---------------------------------------- | ----------------------------------------------- |
| `GET /api/accounts`                    | `admin`                                  | Shows the accounts table                        |
| `POST /api/accounts`                   | `admin`                                  | Makes an account with no password               |
| `PATCH /api/accounts/{account}`        | `admin`                                  | Changes the name, the role or the shown name    |
| `DELETE /api/accounts/{account}`       | `admin`                                  | Removes the account, its tokens and sessions    |
| `GET /api/accounts/history`            | `admin`                                  | Shows one page of the history table             |
| `PUT /api/accounts/{account}/password` | Any role for its own, `admin` for others | Sets the password                               |
| `GET /api/tokens`                      | Any role                                 | Shows the tokens                                |
| `POST /api/tokens`                     | Any role                                 | Makes a token for the caller, and shows it once |
| `DELETE /api/tokens/{token}`           | Any role for its own, `admin` for others | Revokes the token                               |

- `lib/api/accounts.ts` and `lib/api/tokens.ts` hold one function for each route:

  | Function                                   | Route                                  |
  | ------------------------------------------ | -------------------------------------- |
  | `readAccounts(signal?, send?)`             | `GET /api/accounts`                    |
  | `createAccount(account, send?)`            | `POST /api/accounts`                   |
  | `changeAccount(id, change, send?)`         | `PATCH /api/accounts/{account}`        |
  | `removeAccount(id, send?)`                 | `DELETE /api/accounts/{account}`       |
  | `readAccountHistory(page, signal?, send?)` | `GET /api/accounts/history`            |
  | `setPassword(id, password, send?)`         | `PUT /api/accounts/{account}/password` |
  | `readTokens(signal?, send?)`               | `GET /api/tokens`                      |
  | `createToken(label, send?)`                | `POST /api/tokens`                     |
  | `revokeToken(id, send?)`                   | `DELETE /api/tokens/{token}`           |

- Each function puts an id in the path with `encodeURIComponent`. The types come from
  `schema.d.ts`.
- An `AccountRow` is `{ id, name, role, display?, can_log_in, created_at, updated_at }`.
  `can_log_in` is false for an account with no password.
- `NewAccount` is `{ name, role, display? }`. It answers 201 with the `AccountRow`. A taken name
  answers 409 `/problems/refused`. A bad name, role or shown name answers 422
  `/problems/invalid-account`.
- A name holds lower case letters, digits, `-`, `_` and `.`, at most 64 characters. A shown name
  holds at most 128 characters.
- `ChangeAccount` is `{ name?, role?, display? }`. An empty `display` clears it. The route answers
  409 `/problems/last-administrator` or `/problems/name-taken`, 404 and 422.
- `DELETE` answers 204. The last administrator who can log in answers 409.
- An `AccountChangeRow` is `{ seq, at, actor, actor_name, action, account, name, detail? }`.
  `actor` is an id, or `setup` or `cli`. `seq` grows with each change, and never moves while the
  server runs.
- `GET /api/accounts/history` gives one page, the newest first. `page` is the query of the route
  in the API types, `AccountHistoryPage`. `before` asks for the changes with a smaller `seq`.
  `limit` is from 1 to 1000, and 200 without it. An empty page is the end of the history. A bad
  page answers 400 `/problems/bad-request`.
- An older server gives the newest 200 rows with no `seq`, and has no pages (E14).
- After a restore, the history of the backup comes back, and a reader starts again at the first
  page.
- `NewPassword` is `{ password, current? }`. A user sends `current` for their own account. An
  `admin` sets the password of another account with no `current`.
- The password route answers 204, and every session of that account ends. If the account is the
  account of the caller, the session of the caller ends too.
- A password under 12 characters answers 422 `/problems/weak-password`. A wrong `current` answers
  401 `/problems/unauthenticated`. 429 limits the attempts. 503 means that too many passwords
  wait for their check.
- `setPassword` sends `ignoreUnauthorized` only with a `current` password, as the login does. A
  wrong current password answers 401, and that 401 must not end the session. An `admin` who sets
  the password of another account sends no `current`, so a 401 there ends the session.
- A `TokenRow` is `{ id, label?, account, created_at }`. `GET /api/tokens` gives the tokens of the
  caller, or of every account for an `admin`, newest first.
- `POST /api/tokens` takes `{ label? }`, at most 200 characters, or no body. `createToken` sends
  no body for a token with no label. It answers `Created`: `{ id, token }`. The server shows the
  token this once only, and the token acts as the account.
- An `admin` makes a token only for their own account (E11).

## Design

> The design of the Accounts page is a draft for the review of the maintainer. The page map does
> not change until the maintainer approves it.

### The Accounts page

```
+----------------------------------------------------------------------------+
| Accounts                                    [New account] [Read again]     |
+----------------------------------------------------------------------------+
| Name          Shown as     Role        Password    Changed                 |
| dana (you)    Dana F.      Admin       Set         10-17 20:00   Your account |
| bob           Bob Smith    Operator    None        10-18 21:00   [...]     |
+----------------------------------------------------------------------------+
| Tokens                                                                     |
| Token        Label          Account   Made                                 |
| 7a9282af6cc6 a dashboard    bob       10-18 21:05            [Revoke]      |
+----------------------------------------------------------------------------+
| History                                                                    |
| When            Who      What                                              |
| 10-18 21:05:00  bob      Made a token for bob: a dashboard                 |
+----------------------------------------------------------------------------+
[Load older changes]
```

- Only an `admin` opens the page. Another role sees "Only an administrator can see this page", as
  today.
- `accountRows(accounts, me)` in `features/accounts/view.ts` gives the rows by name. The row of the
  user says "(you)". A role that the console does not know shows the word of the server.
- The menu of a row ("...") holds "Edit", "Set password" and "Remove". The row of the user has no
  menu, and links to Your account. An `admin` who removes their own account or role locks
  themselves out.
- "New account" opens a form drawer (ADR-049): name, shown name, role, password and the password
  again. The help of the name gives the rules of the server. `passwordProblem` checks that the two
  passwords match and hold at least 12 characters. Then the form sends `createAccount`, then
  `setPassword` with no `current`.
- If `setPassword` fails after `createAccount`, the toast says "bob exists, but has no password
  yet", with the words of the server. The row then shows "None" and its "Set password".
- "Edit" opens a form drawer with the name, the shown name and the role. It sends only the changed
  fields. An emptied shown name sends `""`, which clears it.
- `newAccountBody`, `accountChange` and `roleChoices` in `features/accounts/view.ts`, and `makeAccount`
  in `features/accounts/make.ts`, hold these rules outside React. A role that the console does not know
  stays a choice of "Edit", so a save does not change it by mistake.
- "Set password" opens a form drawer with the password and the password again. Its title names the
  account, such as "Set the password of bob". It says that every session of that account ends.
- "Remove" asks with `Ask`: "Remove the account bob?" The description says "Its tokens and its
  sessions end too." The action is "Remove account".
- A 409 `last-administrator`, `name-taken` or `refused`, and a 422 `invalid-account`, show in the
  form with the words of the server, and the focus moves to them (`useRefusalFocus` of
  `features/accounts/use-refusal-focus.ts`). The form keeps its values.
- A form with a change asks before it closes: the first Cancel says "Discard changes"
  (`inputsEdited` of `lib/form-close.ts`). While a form sends its request, nothing closes it, and
  Cancel is off. So the outcome always has a form to show in, and a new token always shows. The
  back gesture of a phone still closes the drawer: the request runs to its outcome, a saved change
  shows its toast, and a new token goes unseen. The busy state lives in the part around the form,
  so a form that opens again waits for that outcome.
- Tokens: `tokenRows(tokens, accounts)` names the account of each token, or shows its id.
  "Revoke" asks with `Ask`: "Revoke the token 7a9282af6cc6?" The action is "Revoke token". The
  page offers no new token for another account (E11).
- History: `historyRows(changes)` gives one row for each change, in the order of the server:
  newest first, in the order of the writes. It does not sort by time (ADR-037). "What" comes from
  the action, and `detail` is data. Another action shows the word of the server with the name.

  | `action`       | What                                |
  | -------------- | ----------------------------------- |
  | `create`       | "Made the account bob, as Operator" |
  | `rename`       | "Renamed bob to robert"             |
  | `role`         | "Changed the role of bob to Viewer" |
  | `display`      | "Changed the shown name of bob"     |
  | `password`     | "Set the password of bob"           |
  | `delete`       | "Removed the account bob"           |
  | `token`        | "Made a token for bob: a dashboard" |
  | `revoke-token` | "Revoked a token of bob"            |

- Who: `actor_name`, or "Setup" for `setup` and "Command line" for `cli`.
- The history is the infinite query `accountHistoryQuery` of `features/accounts/reads.ts`. It
  reads the first page with `limit=200` (`FIRST_HISTORY_PAGE` in `features/accounts/paging.ts`).
  "Load older changes" under the table reads the page below the smallest `seq` loaded, with
  `before` and `limit=200` (`pageBelow` of `lib/older-pages.ts`). `pagesLoaded` puts its rows
  under the rows loaded, and a row that is there already does not come twice.
- The pages follow the rules of the History page (ADR-034, extended by ADR-037). Only an empty page, or a page with
  no new row, ends the history. Then the button goes, and the line "No older changes." takes the
  focus. A failed page keeps the rows loaded, shows the problem of the server above the button,
  and the button reads the same page again. While a page loads, the button keeps the focus.
- A server whose rows carry no `seq` has no pages, so the page offers no "Load older changes"
  (`pagesHistory`).
- "Read again" and each change read the first page, and the older pages go (`restartPages` of
  `lib/api/keys.ts`). The rows stay on the screen while it reads. An older page that comes after
  that read goes too. So a restore never mixes two histories.
- `lib/older-pages.ts` holds the rules that the History page and this history share, and
  `OlderFooter` in `components/feedback/older-pages.tsx` draws the button and the line of the
  end for both.
- A role in "What" is a phrase of its own, with the word of the server for an unknown role. The
  component gives the role its text first, then passes that text as `role`.
- After each change, the page reads the accounts, the tokens and the history again. It does not
  poll (ADR-009).
- Loading: gray rows. An error: the words of the server and "Try again". An empty tokens table
  says "No tokens yet."
- On a phone, each table stacks its rows in two lines, and the menu stays at the end of the first
  line.

> The design of Your account is a draft for the review of the maintainer. The page map does not
> change until the maintainer approves it.

### Your account

```
+----------------------------------------------------------------------------+
| Your account                                                               |
| dana, Administrator                                                        |
|                                                                            |
| [Password] [Tokens]                                                        |
+----------------------------------------------------------------------------+
| Current password                                                           |
| [                                                       ]                  |
| New password                                                               |
| [                                                       ]                  |
| At least 12 characters.                                                    |
| New password again                                                         |
| [                                                       ]                  |
| [Change password] Changing it ends every session of this account.          |
+----------------------------------------------------------------------------+

?tab=tokens
+----------------------------------------------------------------------------+
|                                                           [New token]      |
| Token         Label         Made                                           |
| 7a9282af6cc6  a dashboard   10-18 21:05                     [Revoke]       |
+----------------------------------------------------------------------------+
```

- The page has two tabs, "Password" and "Tokens". The maintainer asked for them on 2026-10-24.
  "Password" holds the password form, and "Tokens" holds the tokens of the user. The list of
  tabs has the name "Parts of your account" for a screen reader.
- The active tab is `?tab=password` or `?tab=tokens` in the address, so a reload or a link keeps
  it. `ACCOUNT_TABS` and `accountTab(value)` in `features/accounts/tabs.ts` hold the tabs and the rule.
  No parameter, and an id that no tab has, give "Password". A click on a tab replaces the address
  with `replaceState`, so "Back" leaves the page. The settings pages share this code:
  `useAddressTab(parse)` in `hooks/use-address-tab.ts` reads the tab, `useOpenTab()` of the same
  file writes it, and `PageTab` in `components/shell/page-tab.tsx` draws each tab.
- Both panels stay mounted. A switch of tab keeps what the user typed, and does not read the
  tokens again. The page reads the tokens once on open, as before.
- Neither tab has a heading of its own, because the tab names its panel, and the tab gives the
  panel its name for a screen reader. In "Tokens", "New token" sits alone at the right, above the
  table. The maintainer asked for this on 2026-10-24.
- The password form is one column, as the design system asks for a form. The three fields fill
  the width of the tab up to 48rem (`max-w-3xl`), the width of a field of a settings form in one
  column. On a phone they fill the screen.

- Every role opens the page. The name and the role come from the session store.
- "Change password" checks with `passwordProblem` that the new password holds at least 12
  characters and that the two match. Its problem names the field that it shows under. Then
  `changeOwnPassword` in `features/accounts/password-change.ts` sends `setPassword` with `current`. After
  a 204, it ends the session of the console. After a 401, it reads the tokens once, as the next
  points say. The change is the mutation `ownPasswordChange` of `features/accounts/reads.ts`. It
  leaves the cache as it settles, saved or refused (`secretChange` of `lib/api/secret-change.ts`,
  with `gcTime: 0`), and the form resets the mutation, so no password stays in the observer.
- After each answer of the server, the form clears the three fields and resets the mutation, also
  where the send throws, so no password stays in the state of the form. The words of the server
  stay under their field. The check of the console keeps the fields. `ownPasswordStep` in
  `features/accounts/password-change.ts` holds this rule.
- A 401 puts the words of the server under "Current password". A 422 puts them under "New
  password". A 429 and a 503 show the `failed` toast. `ownPasswordPlace(problem)` in
  `features/accounts/view.ts` holds this rule: "current", "new" or "toast" for every other problem.
- A session that truly expired also answers 401 `unauthenticated` here. The console does not tell
  the two apart by the words of `detail`, because those words can change. So the words of the
  server show under "Current password". Then the page reads `GET /api/tokens` once, with the 401
  handler on. If the session ended, that read ends the session of the console. A live session
  changes nothing. The page polls nothing, so without this read the session stays.
- After a 204, the toast says "Password changed. Log in with your new password." The console ends
  the session in the store with the reason `logout`. So the login page opens with no `next`,
  because the server ended this session too.
- `ownTokens(tokens, me)` keeps the tokens of the user, because an `admin` gets every token.
- "New token" opens a form drawer with an optional label. After `createToken`, the same drawer
  shows the token once, in a read-only input in the mono face with the label "Token", under the
  line "Copy this token now. The server shows it only once." The form and the token are two views,
  each with its own key (ADR-052).
- "Copy" shows only where `navigator.clipboard` exists, because it needs a secure context. The
  token stays in the state of the form only, and goes to no storage, no address and no log.
  Closing the drawer drops it.
- The shown token counts as a change until "Copy" worked, and so does a label (`newTokenEdited`
  of `features/accounts/view.ts`, ADR-054). Its footer says "Close" (`FormDrawerCancel
word="close"`). After "Copied", "Close" closes at once, because the user has the token.
  The first "Close", Escape, a click outside, the close button and a swipe arm it, and a second
  one closes. The armed button says "Close without copying", in place of "Discard changes", and
  the line beside it says "The server shows this token only once. Click again to close. The token
  works until you revoke it." (`TOKEN_ARMED`, the prop `armed` of `FormDrawerFooter`). A close does
  not revoke the token, so the words of a discard would mislead. If "Copy" fails, the input
  selects the token, so the user copies it by hand.
- Your account uses the tokens table of the Accounts page, with no "Account" column.
- "Revoke" asks with `Ask`, as on the Accounts page. Then the page reads the tokens again.
- An empty list says "No tokens yet. A token lets a script use the API as you."

### Words on the screen

| Key                            | Text                                                           |
| ------------------------------ | -------------------------------------------------------------- |
| `accounts.title`               | Accounts                                                       |
| `accounts.adminOnly`           | Only an administrator can see this page                        |
| `accounts.readAgain`           | Read again                                                     |
| `accounts.new`                 | New account                                                    |
| `accounts.name`                | Name                                                           |
| `accounts.nameHelp`            | Lower case letters, digits, -, _ and ., at most 64 characters. |
| `accounts.display`             | Shown as                                                       |
| `accounts.role`                | Role                                                           |
| `accounts.roleOther`           | {{role}}                                                       |
| `accounts.password`            | Password                                                       |
| `accounts.passwordSet`         | Set                                                            |
| `accounts.passwordNone`        | None                                                           |
| `accounts.changed`             | Changed                                                        |
| `accounts.you`                 | {{name}} (you)                                                 |
| `accounts.yourAccount`         | Your account                                                   |
| `accounts.actions`             | Actions for {{name}}                                           |
| `accounts.edit`                | Edit                                                           |
| `accounts.setPassword`         | Set password                                                   |
| `accounts.setPasswordOf`       | Set the password of {{name}}                                   |
| `accounts.remove`              | Remove                                                         |
| `accounts.newPassword`         | Password                                                       |
| `accounts.passwordAgain`       | Password again                                                 |
| `accounts.sessionsEnd`         | Every session of this account ends.                            |
| `accounts.create`              | Make account                                                   |
| `accounts.saveEdit`            | Save                                                           |
| `accounts.created`             | Made the account {{name}}                                      |
| `accounts.noPassword`          | {{name}} exists, but has no password yet                       |
| `accounts.edited`              | Changed the account {{name}}                                   |
| `accounts.passwordDone`        | Set the password of {{name}}                                   |
| `accounts.removeTitle`         | Remove the account {{name}}?                                   |
| `accounts.removeDescription`   | Its tokens and its sessions end too.                           |
| `accounts.removeAction`        | Remove account                                                 |
| `accounts.removed`             | Removed the account {{name}}                                   |
| `accounts.tooShort`            | At least 12 characters                                         |
| `accounts.noMatch`             | The two passwords do not match                                 |
| `accounts.history`             | History                                                        |
| `accounts.historyWhen`         | When                                                           |
| `accounts.historyWho`          | Who                                                            |
| `accounts.historyWhat`         | What                                                           |
| `accounts.historyEmpty`        | No changes yet.                                                |
| `accounts.historyOlder`        | Load older changes                                             |
| `accounts.historyOldest`       | No older changes.                                              |
| `accounts.actor.setup`         | Setup                                                          |
| `accounts.actor.cli`           | Command line                                                   |
| `accounts.action.create`       | Made the account {{name}}, as {{role}}                         |
| `accounts.action.createNoRole` | Made the account {{name}}                                      |
| `accounts.action.rename`       | Renamed {{name}} to {{detail}}                                 |
| `accounts.action.role`         | Changed the role of {{name}} to {{role}}                       |
| `accounts.action.display`      | Changed the shown name of {{name}}                             |
| `accounts.action.password`     | Set the password of {{name}}                                   |
| `accounts.action.delete`       | Removed the account {{name}}                                   |
| `accounts.action.token`        | Made a token for {{name}}: {{detail}}                          |
| `accounts.action.tokenNoLabel` | Made a token for {{name}}                                      |
| `accounts.action.revokeToken`  | Revoked a token of {{name}}                                    |
| `accounts.action.other`        | {{action}}: {{name}}                                           |
| `tokens.title`                 | Tokens                                                         |
| `tokens.token`                 | Token                                                          |
| `tokens.label`                 | Label                                                          |
| `tokens.account`               | Account                                                        |
| `tokens.made`                  | Made                                                           |
| `tokens.empty`                 | No tokens yet.                                                 |
| `tokens.revoke`                | Revoke                                                         |
| `tokens.revokeTitle`           | Revoke the token {{id}}?                                       |
| `tokens.revokeAction`          | Revoke token                                                   |
| `tokens.revoked`               | Revoked the token {{id}}                                       |
| `yourAccount.title`            | Your account                                                   |
| `yourAccount.who`              | {{name}}, {{role}}                                             |
| `yourAccount.tabs`             | Parts of your account                                          |
| `yourAccount.password`         | Password                                                       |
| `yourAccount.tokensTab`        | Tokens                                                         |
| `yourAccount.current`          | Current password                                               |
| `yourAccount.new`              | New password                                                   |
| `yourAccount.newHelp`          | At least 12 characters.                                        |
| `yourAccount.again`            | New password again                                             |
| `yourAccount.endsSessions`     | Changing it ends every session of this account.                |
| `yourAccount.change`           | Change password                                                |
| `yourAccount.changed`          | Password changed. Log in with your new password.               |
| `yourAccount.noTokens`         | No tokens yet. A token lets a script use the API as you.       |
| `yourAccount.newToken`         | New token                                                      |
| `yourAccount.tokenLabel`       | Label                                                          |
| `yourAccount.tokenLabelHelp`   | Optional. At most 200 characters.                              |
| `yourAccount.makeToken`        | Make token                                                     |
| `yourAccount.tokenOnce`        | Copy this token now. The server shows it only once.            |
| `yourAccount.copy`             | Copy                                                           |
| `yourAccount.copied`           | Copied                                                         |

Each help of the table below says what its field means for a user who does not know DNS well, and
ends with an example where that helps (decision 241).

| Key                    | Text                                                                                                                                                                                                               |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `accounts.displayHelp` | The name of the person, such as Dana Smith, that the table of this page shows beside the account name. At most 128 characters. Leave it empty for none. The person logs in with the name above, not with this one. |

The armed "Close" under a shown token:

| Key                         | Text                                                                                              |
| --------------------------- | ------------------------------------------------------------------------------------------------- |
| `yourAccount.closeUncopied` | Close without copying                                                                             |
| `yourAccount.closeAgain`    | The server shows this token only once. Click again to close. The token works until you revoke it. |

## Tasks

- [x] Write the nine functions of accounts, passwords and tokens, with their tests (task 4).
- [x] Write `accountRows`, `historyRows`, `tokenRows`, `ownTokens` and `passwordProblem`, with
      their tests (task 19).
- [x] Build the Accounts page with the accounts table, "New account", "Edit", "Set password" and
      "Remove". Write the words test and `manual/accounts.md` (task 20).
- [x] Add the tokens table and the history table to the Accounts page (task 21).
- [x] Build Your account with the password form. Write `manual/your-account.md`, and add the
      password to `manual/logging-in.md` (task 22).
- [x] Add the tokens of the user, "New token" and "Revoke" to Your account (task 23).
- [x] Check both pages in Chrome against a scratch Tadoru, and write what the check found under
      Testing (task 24).
- [x] Put the password form and the tokens of Your account in two tabs, "Password" and "Tokens",
      with the tab in `?tab=` and no heading in either tab. Write `accountTab` with its test
      (maintainer, 2026-10-24).
- [x] Let the password fields of Your account fill the tab up to the width of a settings field.
      Update `manual/your-account.md` (maintainer, 2026-10-24).
- [x] Take the API types of the pages of `GET /api/accounts/history` and of `seq`. Give
      `readAccountHistory` its page, with its tests (server task 7 of 04-revision-history).
- [x] Write `pagesHistory`, `olderChangesPage`, `afterOlderChanges` and `loadedChanges` in
      `features/accounts/paging.ts` on the shared rules of `lib/older-pages.ts`, with their tests. Add
      "Load older changes" under the history, and update `manual/accounts.md`.
- [x] The "Set password" drawer names the account it changes. Its title is "Set password" and its
      description "Every session of this account ends.", so the user cannot see which account it is.
      Give it the title "Set the password of bob", and update `manual/accounts.md`.
- [x] Say in the help of "Shown as" where the name shows, and that a person logs in with the
      account name (the maintainer, 2026-11-06, decision 241).

## Testing

- `tests/lib/api/accounts.test.ts` and `tokens.test.ts`: each route sends its method, its path
  with the id encoded and its body, and gives its answer. A 201 and a 204 are successes.
  `setPassword` sends `ignoreUnauthorized`, so a 401 does not end the session. `createToken` with
  no label sends no body, and with a label sends `{ label }`. A 403, a 404, a 409 of each type and
  a 422 each give the problem of the server.
- `tests/features/accounts/view.test.ts`: `accountRows` sorts by name, marks the user, and gives the
  word of the server for an unknown role. `historyRows` gives the words of each action, "Setup"
  and "Command line", and the word of the server for an unknown action. `tokenRows` names the
  account or keeps the id. `ownTokens` keeps only the tokens of the user. `passwordProblem` of a
  short password, two passwords that differ, and a good pair. Each time inside `withZone`.
  `ownPasswordPlace` puts a 401 under the current password, a 422 under the new password, and
  every other problem in a toast. `newTokenEdited` asks before a close for a label and for a shown
  token, and not after "Copy" worked. The armed "Close" of a shown token gives the words of `TOKEN_ARMED`, not "Discard
  changes".
- `tests/features/accounts/make.test.ts`: `makeAccount` sends the password with no `current` after the
  account exists, sends no password after a refusal, and names an account with no password.
- `tests/features/accounts/words.test.ts`: holds `common.json` to the table above. Task 20 holds the
  `accounts.*` rows. Tasks 21 to 23 add the rows of the tokens and of Your account.
- By hand: each account action and each of its errors, a password change that opens the login
  page with no `next`, a new token with "Copy", and a revoke. Both pages at 360 px and wide, in
  both themes, and with the keyboard only.
- Task 24 checked both pages in headless Chrome against a scratch Tadoru, at 1280 px and 360 px
  in both themes, with no sideways scroll. This was the first live check of the tokens and the
  history of task 21. The history held the setup, the two accounts and their passwords. A token
  that `watcher` made through the API showed with its label and its account, and its history row
  showed after "Read again". "Revoke" asked first, sent one `DELETE`, and gave the toast, the
  empty state and a history row. A new account, an edit of its role, a new password and a remove
  each gave their request, their toast and their history row. `keeper` made and revoked a token
  on Your account, and changed the password. The login page then opened with no `next`, and the
  new password worked. A `viewer` saw the closed Accounts page. No password or token showed in a
  URL or in the console.
- `tests/lib/api/accounts.test.ts`: `readAccountHistory` sends `before` and `limit` in the query
  string, and a 400 of a bad page gives the problem of the server.
- `tests/features/accounts/paging.test.ts`: the first page asks for 200, and `pagesHistory` is
  true only for rows with `seq`. `tests/features/accounts/reads.test.ts` reads the pages below the
  smallest `seq` until the end, and rows with no `seq` get no "Load older changes".
- `tests/lib/older-pages.test.ts` holds the shared rules: an empty page or a page with no new row
  ends the list, each row comes once, and a failed page keeps the rows and its problem.
- `tests/features/accounts/view.test.ts`: `historyRows` keeps the order of the server, also when a
  newer change has an older time.
- `tests/features/accounts/tabs.test.ts`: `ACCOUNT_TABS` holds "Password" then "Tokens", each label
  has English text, and `accountTab` gives the tab of `?tab=`. No parameter, an empty one and an
  unknown id give "Password".
- The check of the tabs on 2026-10-24, in headless Chrome against a scratch Tadoru: a click on
  "Tokens" set `?tab=tokens`, and a reload kept the tab. A password typed before a switch of tab
  was still there after the switch back. The arrow keys moved the focus between the tabs, and
  Enter opened the tab. `?tab=bogus` opened "Password". No sideways scroll at 1280 px or 360 px,
  in either theme.
