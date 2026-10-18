# The Session

## What

This feature lets a user set up the first administrator, log in and log out. The session is a
cookie that the server keeps (ADR-003). The console keeps the identity and the forgery token in
memory, in a small store with a React context over it.

## Why

Every route except four answers 401 without a session. Without this feature, a user cannot see
any page of the console, and a new server has no administrator.

## Routes

| Route                 | Role                       | What the console does with the answer                                                                                        |
| --------------------- | -------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/setup`     | Open, with the setup token | Sends `token`, `user` and `password`. The answer is the identity, with no cookie and no forgery token. The store stays empty |
| `POST /api/session`   | Open                       | Sends `user` and `password`. Puts the identity and the forgery token `csrf` in the store. The server sets the cookie         |
| `DELETE /api/session` | Any role, own session      | Sends `x-csrf-token`. Clears the store on success. Shows the problem of the server on a refusal                              |

`POST /api/session` answers `{ id, user, role, csrf }`. The role is `admin`, `operator` or
`viewer`. `POST /api/setup` answers `{ id, user, role }`. It sets no cookie and sends no `csrf`, so
it does not start a session. After a setup, the setup page opens the login page.

Two routes do not exist yet:

- `GET /api/session` (E3 in `docs/99-reference/server-requests.md`). Without it, a reload loses
  the identity, and the console opens the login page.
- An open answer that says whether setup is still needed (E5). Without it, the login page always
  links to setup. If an administrator exists, setup shows the refusal of the server.

## Design

### The store

`lib/session/store.ts` is a plain module with `state`, `get`, `set`, `clear` and `subscribe`. It
holds the identity and the forgery token. A subscriber hears each change, and stops hearing after
it leaves. Nothing goes to `localStorage`, `sessionStorage` or `indexedDB` (ADR-003).

The state is a union with a tag:

- `active`: a session.
- `leaving`: a session that the user asked to end. `beginLogout` sets it, and `cancelLogout`
  sets it back to `active`.
- `none`: no session, with the reason. The reason is `start` before the first login, `logout`
  when `clear` ends a `leaving` session, and `expired` when `clear` ends an `active` one.

### The route functions

`logIn`, `setUp` and `logOut` are in `lib/api/session.ts`. Each one calls `request` of
`02-api-client.md`.

- `logIn` puts the identity and the forgery token in the store.
- `setUp` answers the identity and puts nothing in the store, because the server starts no
  session.
- `logOut` calls `beginLogout`, then sends the request. When the server ends the session,
  `logOut` clears the store. A 401 means that the session ended before, so `logOut` clears the
  store and answers a success. On another refusal, `logOut` calls `cancelLogout`, and the session
  stays.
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

### The session context

`contexts/session.tsx` gives the store to the components. React code reads the store only
through it: `useSession()` gives the session or null, and `useSessionState()` gives the whole
state. On mount, it registers `store.clear` as
the 401 handler with `setUnauthorizedHandler`. On unmount, it removes the handler. The handler
only clears the store. On the login and setup pages, a 401 is the answer to a wrong password or a
wrong setup token. Those requests do not call the handler, and the page shows the problem.

When the store becomes empty, the dashboard layout of `01-shell.md` opens the login page. No other
place opens it. It uses `router.replace`, so the Back button does not return to a closed page.
`loginAddress(pathname, reason)` in `lib/session/login-address.ts` gives the address. For the
reason `logout`, the address is `/login/` with no `next`, so the next user does not land on the page of the
last one. Otherwise, it is `/login/?next=<path>`.

### The next path

`lib/session/next-path.ts` reads `next` from the address of the login page. It keeps a path of
the console. It refuses another origin, a path that starts with `//`, and a path outside the page
map. A refused `next` becomes `/`.

### The pages

- Log in (`/login/`): the user name, the password, and the button. After login, the page opens
  `next`. A link opens setup. The form reads `next` with `useSearchParams` inside a `<Suspense>`
  boundary, because the static export needs it.
- Setup (`/setup/`): the setup token, the user name and the password of the first administrator.
  A refusal shows the `title` and the `detail` of the problem of the server.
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

| Key                  | Text                                                                                 |
| -------------------- | ------------------------------------------------------------------------------------ |
| `login.title`        | Log in to Tadoru                                                                     |
| `login.user`         | User name                                                                            |
| `login.password`     | Password                                                                             |
| `login.submit`       | Log in                                                                               |
| `login.setupLink`    | First time here? Set up the first administrator                                      |
| `setup.title`        | Set up Tadoru                                                                        |
| `setup.token`        | Setup token                                                                          |
| `setup.tokenHelp`    | The server writes this token to a file in its state folder                           |
| `setup.user`         | User name                                                                            |
| `setup.password`     | Password                                                                             |
| `setup.passwordHelp` | At least 12 characters                                                               |
| `setup.submit`       | Make the administrator                                                               |
| `setup.userHelp`     | Use lower case letters, digits, and the characters - _ and . (64 characters at most) |
| `setup.done`         | Administrator made. Log in with the new name and password.                           |
| `setup.loginLink`    | Have an account? Log in                                                              |

## Tasks

- [x] Write the session store in `lib/session/store.ts`.
- [x] Write `logIn`, `setUp` and `logOut` in `lib/api/session.ts`.
- [x] Write the session context, which registers the 401 handler on mount and removes it on
      unmount.
- [x] Write the next path in `lib/session/next-path.ts`.
- [x] Write the login form.
- [x] Write the setup form.
- [x] Make Log out call `logOut` and open the login page.
- [x] Make the dashboard layout the one place that opens the login page, with no `next` after a
      logout. Take a 401 on logout as done.
- [x] Show the contract line on the login and setup pages.

## Testing

- `tests/lib/session/store.test.ts`: the store keeps the identity and the token after a login,
  and clears both. A subscriber hears each change, and stops hearing after it leaves. A
  subscriber that leaves during a change does not stop the others. A new session removes the
  logout mark.
- `tests/lib/api/session.test.ts`: `logIn` and `setUp` call the right method and path. `logIn`
  fills the store, and `setUp` leaves it empty. `setUp` sends `token`, `user` and `password`.
  `logOut` sends the token and clears the store. `logOut` takes a 401 as done. A refusal answers
  the problem of the server. A role that the console does not know gives a problem of the type
  `console/unknown-role`. A `csrf` of `null` gives a session without a token. An empty, `null`
  or partial identity gives `console/bad-body`. An older login answer that comes after a newer
  login or setup changes nothing, and a 401 to login or setup does not call the 401 handler. No code of the
  console uses `localStorage`, `sessionStorage` or `indexedDB`.
- `tests/lib/session/login-address.test.ts`: the address holds the current path in `next`, and
  has no `next` after a logout. For each page, `next` comes back through `nextPath` as the page.
- `tests/lib/session/next-path.test.ts`: `next` keeps a path of the console. It refuses another
  origin, `//host` and a path outside the map.
- By hand, against a running server: setup, login, a reload, logout, and a 401. Both forms at
  360 px and wide, in both themes, and with the keyboard only.
