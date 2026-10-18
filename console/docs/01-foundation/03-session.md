# The Session

## What

This feature lets a user set up the first administrator, log in and log out. The session is a
cookie that the server keeps (ADR-003). The console keeps the identity and the forgery token in
memory, in a small store with a React context over it.

## Why

Every route except four answers 401 without a session. Without this feature, a user cannot see
any page of the console, and a new server has no administrator.

## Routes

| Route                 | Role                       | What the console does with the answer                                                                                             |
| --------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/setup`     | Open, with the setup token | Sends `token`, `user` and `password`. Puts the identity in the store. If the answer has a forgery token, puts it in the store too |
| `POST /api/session`   | Open                       | Sends `user` and `password`. Puts the identity and the forgery token `csrf` in the store. The server sets the cookie              |
| `DELETE /api/session` | Any role, own session      | Sends `x-csrf-token`. Clears the store on success. Shows the problem of the server on a refusal                                   |

`POST /api/session` answers `{ id, user, role, csrf }`. The role is `admin`, `operator` or
`viewer`. In the manual of the server, the answer of `POST /api/setup` has no `csrf`. So after a
setup without a forgery token, the setup page opens the login page.

Two routes do not exist yet:

- `GET /api/session` (E3 in `docs/99-reference/server-requests.md`). Without it, a reload loses
  the identity, and the console opens the login page.
- An open answer that says whether setup is still needed (E5). Without it, the login page always
  links to setup. If an administrator exists, setup shows the refusal of the server.

## Design

### The store

`lib/session/store.ts` is a plain module with `get`, `set`, `clear` and `subscribe`. It holds the
identity and the forgery token. A subscriber hears each change, and stops hearing after it
leaves. Nothing goes to `localStorage`, `sessionStorage` or `indexedDB` (ADR-003).

### The route functions

`logIn`, `setUp` and `logOut` are in `lib/api/session.ts`. Each one calls `request` of
`02-api-client.md`.

### The session context

`contexts/session.tsx` gives the store to the components. On mount, it registers the 401 handler
with `setUnauthorizedHandler`. On unmount, it removes the handler. The handler clears the store
and opens `/login/?next=<path>`.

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
- Log out is the last item of the user menu of `01-shell.md`. It calls `logOut` and opens the
  login page.

### The states

- While a form waits for the server, its button is busy and the fields do not change.
- A refusal shows the problem of the server above the form, and the form keeps what the user
  typed, except the password.
- These pages show no list, so they have no empty state.

### Words on the screen

| Key                  | Text                                                       |
| -------------------- | ---------------------------------------------------------- |
| `login.title`        | Log in to Tadoru                                           |
| `login.user`         | User name                                                  |
| `login.password`     | Password                                                   |
| `login.submit`       | Log in                                                     |
| `login.setupLink`    | First time here? Set up the first administrator            |
| `setup.title`        | Set up Tadoru                                              |
| `setup.token`        | Setup token                                                |
| `setup.tokenHelp`    | The server writes this token to a file in its state folder |
| `setup.user`         | User name                                                  |
| `setup.password`     | Password                                                   |
| `setup.passwordHelp` | At least 12 characters                                     |
| `setup.submit`       | Make the administrator                                     |

## Tasks

- [x] Write the session store in `lib/session/store.ts`.
- [ ] Write `logIn`, `setUp` and `logOut` in `lib/api/session.ts`.
- [ ] Write the session context, which registers the 401 handler on mount and removes it on
      unmount.
- [ ] Write the next path in `lib/session/next-path.ts`.
- [ ] Write the login form.
- [ ] Write the setup form.
- [ ] Make Log out call `logOut` and open the login page.

## Testing

- `tests/lib/session/store.test.ts`: the store keeps the identity and the token after a login,
  and clears both. A subscriber hears each change, and stops hearing after it leaves.
- `tests/lib/api/session.test.ts`: `logIn` and `setUp` call the right method and path, and fill
  the store. `setUp` sends `token`, `user` and `password`. `logOut` sends the token and clears the
  store. A refusal answers the problem of the server. No code in `lib/` uses `localStorage`,
  `sessionStorage` or `indexedDB`.
- `tests/lib/session/next-path.test.ts`: `next` keeps a path of the console. It refuses another
  origin, `//host` and a path outside the map.
- By hand, against a running server: setup, login, a reload, logout, and a 401. Both forms at
  360 px and wide, in both themes, and with the keyboard only.
