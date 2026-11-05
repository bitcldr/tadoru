# The Session

## What

This feature lets a user set up the first administrator, log in and log out. The session is a
cookie that the server keeps (ADR-003). The console keeps the identity and the forgery token in
memory, in a small store with a React context over it.

## Why

Every route except five answers 401 without a session. Without this feature, a user cannot see
any page of the console, and a new server has no administrator.

## Routes

| Route                 | Role                       | What the console does with the answer                                                                                        |
| --------------------- | -------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `GET /api/session`    | Any role, with the cookie  | Once when the page loads. Puts the identity, the forgery token and the end of the session in the store (ADR-030)             |
| `POST /api/setup`     | Open, with the setup token | Sends `token`, `user` and `password`. The answer is the identity, with no cookie and no forgery token. The store stays empty |
| `POST /api/session`   | Open                       | Sends `user` and `password`. Puts the identity and the forgery token `csrf` in the store. The server sets the cookie         |
| `DELETE /api/session` | Any role, own session      | Sends `x-csrf-token`. Clears the store on success. Shows the problem of the server on a refusal                              |

`POST /api/session` and `GET /api/session` answer `{ id, user, role, csrf, expires_at }`.
`expires_at` is the end of the session, in seconds since the Unix epoch. The role is `admin`, `operator` or
`viewer`. `POST /api/setup` answers `{ id, user, role }`. It sets no cookie and sends no `csrf`, so
it does not start a session. After a setup, the setup page opens the login page.

`GET /api/setup` is open. It answers `{ needed, token_usable }` (E5). `needed` is true while no
administrator can log in. `token_usable` is there while `needed` is true. False means that the
next start of the server writes a new setup token.

## Design

### The store

`lib/session/store.ts` is a plain module with `state`, `get`, `set`, `clear` and `subscribe`. It
holds the identity and the forgery token. A subscriber hears each change, and stops hearing after
it leaves. Nothing goes to `localStorage`, `sessionStorage` or `indexedDB` (ADR-003).

The state is a union with a tag:

- `reading`: the page loaded, and the console asks the server for the session of the cookie. The
  store starts here. A `clear` ends it with the reason `start`.
- `unreachable`: that read did not reach the server, or the server failed. It holds the problem.
  The session of the cookie can still be open, so the dashboard shows the problem and "Try
  again", and does not open the login page. `beginRead` goes back to `reading`.
- `active`: a session.
- `leaving`: a session that the user asked to end. `beginLogout` sets it, and `cancelLogout`
  sets it back to `active`.
- `none`: no session, with the reason. The reason is `start` before the first login, and when a
  new login or setup starts. It is `logout` when `clear` ends a `leaving` session, and `expired`
  when `clear` ends an `active` one. A caller can give the reason to `clear`.

The store also keeps a generation: a number that changes on each `set` and each `clear`, but not
on the logout mark. A request keeps the generation of the time it went out. `clear(generation)`
ends the session only if that generation is still the current one. So a late answer to a request
of an older session does not end a newer session.

### The route functions

`readSession`, `logIn`, `setUp` and `logOut` are in `lib/api/session.ts`. Each one calls a function
of the SDK through `call` of `02-api-client.md`. The pages run `logIn`, `setUp` and `logOut` as
mutations: `logInChange`, `setUpChange` and `logOutChange` of the same file. A login and a setup
go through `runSecret` of `lib/api/secret-change.ts`, which resets the mutation after each answer,
so the page keeps no password after a refusal.

- `readSession` sends `GET /api/session`. The session context calls it once on mount, and "Try
  again" calls it after a failed read. It first sets the state `reading`. An answer with an
  identity fills the store as a login does. A network failure, a server error (5xx) and a read
  past its deadline of 10 seconds give the state `unreachable`. Any other refusal leaves the store
  empty with the reason `start`, and the dashboard opens the login page. A server older than the
  route also refuses. The read sends `ignoreUnauthorized`. It keeps the generation of the time it went out,
  so a login or setup that starts while it runs wins. A second call while it runs sends no
  request. With a session in the store, it reads nothing.
- `logIn` and `readSession` keep `expires_at` as `expiresAt` in the store. A value that is not a
  number counts as absent.
- `logIn` puts the identity and the forgery token in the store.
- `setUp` answers the identity and puts nothing in the store, because the server starts no
  session.
- `logOut` calls `beginLogout`, then sends the request. When the server ends the session,
  `logOut` clears the store. A 401 means that the session ended before, so `logOut` clears the
  store and answers a success. A 403 of the type `/problems/forgery-token` means that a login in
  another tab replaced the cookie, so `logOut` also clears the store and answers a success. On
  another refusal, `logOut` calls `cancelLogout`, and the session stays.
- Only one logout runs. A second call while one runs gets the same answer and sends no request.
  The answer clears only the session that sent the logout, by its generation. So a late answer
  does not end a session that a newer login started.
- A role that is not `admin`, `operator` or `viewer` gives a problem of the type
  `console/unknown-role`, and the store stays empty. The server set its cookie before it
  answered, so that session stays open on the server until it expires. The console has no forgery
  token in the store, so it cannot end that session. This is accepted. A new role comes with a new
  contract number, and the contract line names that mismatch.
- An answer to `logIn` or `setUp` that is empty, `null`, or has no string `id`, `user` or `role`
  gives a problem of the type `console/bad-body`, and the store stays empty.
- `logIn` and `setUp` share one series of `latest()` in `lib/latest.ts`. The user can send a
  login, go to setup and back, and send another. Only the answer to the newest request counts. An
  older answer gives a problem of the type `console/superseded`, and does not change the store.
  The form drops that answer, and also any answer that comes after its page closed. So an old
  answer opens no page.
- `logIn` and `setUp` send `ignoreUnauthorized`, so a 401 to them does not call the 401 handler.
  That 401 means a wrong password or token, not an ended session.
- At most one login or setup runs. The browser applies the cookie of each answer that it gets,
  and a check after the answer cannot undo that. So a new login or setup stops the older request
  with an `AbortController`, and the browser drops its answer and its cookie. A new login or
  setup also stops a logout that still runs, because the answer to a logout removes the cookie.
  When the form closes, it calls `stopSessionCalls`, which stops the running request.
- A new login or setup first clears the store, with the reason `start`, before its request goes
  out. The user can go Back from the dashboard to the login page while logged in. When the new
  login succeeds, its answer replaces the cookie. So the store must not keep the old identity and
  forgery token next to the new cookie. A refused login does not change the cookie (see "Known
  limits"). The login page does not
  send a user who is logged in to `next`. It shows the form, and the session ends only when the
  user sends it. A stopped
  logout answers `console/superseded`, and the user menu shows no toast for it. The `latest()`
  check stays as a second line.

#### Known limits

A stop works only before the answer comes. Assume that the answer to an older login came before
the user sent the newer one, but the console did not read its body yet. Then the browser has the
cookie of the older login. If the newer login then fails, that cookie stays, and the store stays
empty, because the newer login cleared it when it started. The console shows the login page, and
the next login replaces the cookie. If the newer login succeeds, its cookie replaces the older
one, because its answer comes later. So the store never pairs an identity and a forgery token
with the cookie of another session. The console cannot do better, because it has no way to read
or remove the cookie (`HttpOnly`).

A refused login does not change the cookie. Assume that a user who is logged in goes Back to the
login page and types a wrong password. The server answers 401 and sends no cookie, so the old
cookie stays in the browser, and its server session stays valid. But the console cleared the
store when the login started, so it no longer has the forgery token of that session. Without the
token, the console cannot log that session out. The old server session stays open until it
expires, or until the next login that succeeds replaces the cookie. The console accepts this.
The store is cleared before the request goes out, because the console cannot know the answer
before it comes. If the store kept the old token until the answer, a login that succeeds could
put a new cookie next to the old token. The console prefers an old session that stays open on
the server to a store that pairs a forgery token with the cookie of another session.

The tabs of one browser share the cookie, but each tab has its own store. When a new tab loads, it reads the session of the cookie back. A login in one tab
replaces the session of the other tabs. The other tab still shows its old identity until its
next change. The server then refuses its old forgery token with a 403 of the type
`/problems/forgery-token`. The console takes that as an ended session: the store is cleared, and
the login page opens. A Log out in that tab is done, and does not end the session of the other
tab. A read in that tab before its next change uses the cookie of the new session. The console
does not share the session between tabs, because the forgery token stays in the memory of one
tab (ADR-003).

### The session context

`contexts/session.tsx` gives the store to the components. React code reads the store only
through it: `useSession()` gives the session or null, and `useSessionState()` gives the whole
state. The static HTML renders with the state `reading`, so the dashboard opens no page before
the read. On mount, it calls `readSession` and registers `store.clear` as
the 401 handler with `setUnauthorizedHandler`. On unmount, it removes the handler. The handler
only clears the store. On the login and setup pages, a 401 is the answer to a wrong password or a
wrong setup token. Those requests do not call the handler, and the page shows the problem.

When the store becomes empty, the dashboard layout of `01-shell.md` opens the login page. No other
place opens it. It uses `router.replace`, so the Back button does not return to a closed page.
`loginAddress(page, reason)` in `lib/session/login-address.ts` gives the address. The page is
the path and the query string of the current address. For the reason `logout`, the address is
`/login/` with no `next`, so the next user does not land on the page of the last one. Otherwise,
it is `/login/?next=<page>`.

### The next path

`features/session/next-path.ts` reads `next` from the address of the login page. It keeps a path of
the console and its query string, so a link to a range, a filter or a cache name opens the same
view after login. It drops the fragment. It refuses another origin, a path that starts with `//`
or holds a `\`, a path with a `.` or `..` part, and a path outside the page map. A refused `next`
becomes `/`.

A reload keeps the session, because the console reads it back (ADR-030). If the session ended,
the login page opens, and after the login the same address opens again.

### The pages

The login page uses two panels on a wide screen. A quiet introduction names Tadoru and describes
query activity, blocking rules and DNS zones beside the form. The introduction shows no live
server data. On a phone, the large introduction hides and the form takes the width.
The login page also offers the existing light, dark and system themes, and a link to the help site.
The contract line stays above the page, and the setup notices keep their existing rules.

- Log in (`/login/`): the user name, the password, and the button. After login, the page opens
  `next`. The page reads `GET /api/setup` once. While setup is needed, a note above the form
  leads to setup. When an administrator exists, the page does not link to setup. If the read
  fails, or the server is older than the route, the link to setup stays under the form. The form reads `next` from the search of its
  route.
- Setup (`/setup/`): the setup token, the user name and the password of the first administrator.
  A refusal shows the `title` and the `detail` of the problem of the server. The page reads
  `GET /api/setup` once, and shows gray bars until the answer comes. The read waits 10 seconds at
  most. When an administrator
  exists, the page says so in place of the form. When the next start writes a new token, an ochre
  note above the form says to restart the server. A token that the user copied before can still
  work, so the form stays. If the read fails, the page shows the form.
- After a setup, the setup page moves to the login page first, and only then drops the answers of
  the old session (`leaveSession`), so the setup page reads nothing more. After a login, the
  login page drops the answers first, and then moves to `next`. The other order would reset each
  query that the pages of the dashboard start as they open, and read them all twice. Neither
  order reads `GET /api/setup` again, because `forgetAnswers` keeps `["setup"]`: the route is
  open, so its answer belongs to no session.
- Log out is the last item of the user menu of `01-shell.md`. It calls `logOut`. When the store
  becomes empty, the dashboard layout opens the login page. A refusal shows a toast, and the user
  stays logged in.
- The login and setup pages share `app/(auth)/layout.tsx`. It shows the contract line of
  `01-shell.md` above the form, because a server with another contract can refuse a login with a
  bare 400.

### The states

- While a form waits for the server, its button is busy and the fields do not change.
- A refusal shows the problem of the server above the form, and the form keeps what the user
  typed, except the password. When the problem names a field of the form in `setting`, the
  problem shows under that field. The setup route sends no `setting` today, so its problems show
  above the form.
- After a setup, a toast says that the administrator exists, and the login page opens.
- These pages show no list, so they have no empty state.

### Words on the screen

| Key                              | Text                                                                                              |
| -------------------------------- | ------------------------------------------------------------------------------------------------- |
| `login.title`                    | Log in to Tadoru                                                                                  |
| `login.description`              | Use your account on this server.                                                                  |
| `login.welcomeTitle`             | Follow every answer.                                                                              |
| `login.welcomeDescription`       | Understand the DNS activity on your network.                                                      |
| `login.queryActivity`            | Query activity                                                                                    |
| `login.queryActivityDescription` | See what devices ask for and how the server answers.                                              |
| `login.blockingRules`            | Blocking rules                                                                                    |
| `login.blockingRulesDescription` | Allow or block names across your network.                                                         |
| `login.dnsZones`                 | DNS zones                                                                                         |
| `login.dnsZonesDescription`      | Manage the DNS records served by this node.                                                       |
| `login.user`                     | User name                                                                                         |
| `login.password`                 | Password                                                                                          |
| `login.submit`                   | Log in                                                                                            |
| `login.setupLink`                | First time here? Set up the first administrator                                                   |
| `login.noAdmin`                  | This server has no administrator yet. Make one with the setup token first.                        |
| `login.setUpNow`                 | Set up Tadoru                                                                                     |
| `setup.title`                    | Set up Tadoru                                                                                     |
| `setup.token`                    | Setup token                                                                                       |
| `setup.tokenHelp`                | The server writes this token to a file in its state folder                                        |
| `setup.user`                     | User name                                                                                         |
| `setup.password`                 | Password                                                                                          |
| `setup.passwordHelp`             | At least 12 characters                                                                            |
| `setup.submit`                   | Make the administrator                                                                            |
| `setup.userHelp`                 | Use lower case letters, digits, and the characters - _ and . (64 characters at most)              |
| `setup.done`                     | Administrator made. Log in with the new name and password.                                        |
| `setup.loginLink`                | Have an account? Log in                                                                           |
| `setup.exists`                   | This server has an administrator. Log in with an account that it has.                             |
| `setup.newToken`                 | The setup token in the state folder no longer works. Restart the server, and it writes a new one. |

## Tasks

- [x] Write the session store in `lib/session/store.ts`.
- [x] Write `logIn`, `setUp` and `logOut` in `lib/api/session.ts`.
- [x] Write the session context, which registers the 401 handler on mount and removes it on
      unmount.
- [x] Write the next path in `features/session/next-path.ts`.
- [x] Write the login form.
- [x] Write the setup form.
- [x] Make Log out call `logOut` and open the login page.
- [x] Make the dashboard layout the one place that opens the login page, with no `next` after a
      logout. Take a 401 on logout as done.
- [x] Show the contract line on the login and setup pages.
- [x] Read the session back with `GET /api/session` when the page loads (ADR-030).
- [x] Show the end of the session in the user menu.
- [x] Read `GET /api/setup` on the login and setup pages, and show setup only while it is needed.
- [x] Add the login introduction, feature summaries, theme choice and help link.
      Keep the form and setup notices usable at 360 px in both themes, and update `manual/logging-in.md`.

## Testing

- `tests/lib/session/store.test.ts`: the store starts in `reading`, and a `clear` ends it with the
  reason `start`. The store keeps the end of a session. `beginRead` and `unreachable` keep a session in the store,
  and `unreachable` acts only on the generation of its read. The store keeps the identity and the token after a login,
  and clears both. A subscriber hears each change, and stops hearing after it leaves. A
  subscriber that leaves during a change does not stop the others. A new session removes the
  logout mark. `set` and `clear` change the generation, and a `clear` with an older generation
  keeps the newer session. A `clear` with a reason uses that reason. No code of the console uses `localStorage`, `sessionStorage` or
  `indexedDB`.
- `tests/lib/api/client.test.ts`: a 401 to a request that went out before a newer login does not
  clear the newer session.
- `tests/lib/api/session.test.ts`: `readSession` sends `GET /api/session` and fills the store
  with the identity, the token and the end. A 401 leaves the store empty and does not call the
  401 handler. A refusal and an answer without an identity leave the store empty. With a session
  in the store, it sends nothing. Two calls while it runs send one request. A login that starts
  while it runs wins, also a login that fails. A network failure, a 5xx and the deadline give the
  state `unreachable`, and a read from there fills the store. `logIn` keeps the end of the session.
- `tests/lib/api/session.test.ts`: `logIn` and `setUp` call the right method and path. `logIn`
  fills the store, and `setUp` leaves it empty. `setUp` sends `token`, `user` and `password`.
  `logOut` sends the token and clears the store. `logOut` takes a 401 as done. A refusal answers
  the problem of the server. A role that the console does not know gives a problem of the type
  `console/unknown-role`. A `csrf` of `null` gives a session without a token. An empty, `null`
  or partial identity gives `console/bad-body`. An older login answer that comes after a newer
  login or setup changes nothing, and a 401 to login or setup does not call the 401 handler. A
  newer login or setup, and `stopSessionCalls`, stop the older request. A second `logOut` while
  one runs sends no request. A logout that answers after a newer login keeps the newer session. A login or setup clears a
  stored session before its request goes out, so a stopped or failed login leaves the store
  empty. `logOut` takes a 403 that refuses the forgery token as done.
- `tests/lib/api/setup.test.ts`: `readSetup` sends `GET /api/setup` and gives the state. It drops
  a `token_usable` that is not a boolean, and refuses a body without a boolean `needed`.
- `tests/features/session/setup-view.test.ts`: an observer of `setupQuery` under `["setup"]`
  shows `reading`, then the view of each answer, and a failed read gives `unknown`.
- `tests/lib/session/login-address.test.ts`: the address holds the current path and query string
  in `next`, and has no `next` after a logout. For each page, with and without a query string,
  `next` comes back through `nextPath` as the same page.
- `tests/features/session/next-path.test.ts`: `next` keeps a path of the console and its query string,
  such as `/queries/?range=24h`. It refuses another origin, `//evil.com/?x`, `/queries/../x` and a
  path outside the map.
- By hand, against a running server: setup, login, a reload, logout, and a 401. Both forms at
  360 px and wide, in both themes, and with the keyboard only.
- In a browser, make sure that theme choices work before login and survive a reload.
  Make sure that Help opens the help site in another tab.
  Make sure that a busy login disables its fields and a refusal clears only the password.
  Read the setup notice and the contract line at 360 px in both themes.
