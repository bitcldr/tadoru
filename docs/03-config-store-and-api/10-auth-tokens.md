# Authentication and Tokens

## What

Who can call the API, and how they prove it. A one-time setup token printed at
first boot creates the first administrator; after that there are user accounts
with hashed passwords, and non-expiring API tokens for programs. Identities live
in `users.toml`; everything that proves an identity lives in `auth.sqlite`.

## Why

The management interface changes what the server answers, so an unauthenticated
one on a home network is a way for anything on that network to redirect every
name.

The first-boot problem is the awkward part. A server with a default password is
a server with a well-known password. A server that refuses to start until
somebody sets one cannot be installed by a script. The setup token is the way
out of both: a secret that exists only until it is used, printed where only
somebody with access to the host can see it.

## Spec

No RFC. ADR-008 decides the setup token flow; ADR-012 decides the split between
identities and verifiers.

### Identities and verifiers are never in one place

`users.toml` holds who exists, what they are called, and what they can do. It
is configuration: replicated, in the generation history, and readable by anybody
who can read the config directory.

`auth.sqlite` holds password verifiers, token hashes, session records and,
later, second-factor seeds. It is state: node-local, mode 0600, and never in a
backup that leaves the host unencrypted.

The split is what lets `users.toml` be a normal config file. A file holding
password hashes cannot be, and every rule in this phase about editing,
auditing and replicating configuration would need an exception for it.

### The setup token

ADR-008 decides this, and the decision is the opposite of the obvious one. On a
first boot with no administrator, the server writes a one-time token to a file
in the state root at mode 0600, and prints it **only** when standard output is
an interactive terminal. It is valid until used, or for 24 hours, whichever
comes first.

Not printed to the log. That is the whole point of the ADR: a secret printed to
standard output lives in `journalctl` and in `docker logs` for as long as those
are kept, which is usually forever, and it is readable by anybody who can read
logs rather than only by somebody who can read a mode-0600 file.

The Docker flow is therefore explicit rather than incidental:

```bash
docker exec ariadne cat /data/state/setup-token
```

Presenting the token once creates the first administrator with a password the
caller chooses. The token is spent and the file is deleted in the same
transaction. A spent token is not an error to be retried; it is gone.

An earlier draft of this file had the token printed to the log and argued that
`docker logs` was "the same audience". It is not: the file is readable by root
and the service account, and the log is readable by anybody with the log. That
draft reversed ADR-008 without superseding it, which review caught.

### Passwords are hashed with argon2id

Argon2id, with parameters chosen to take about 100 milliseconds on the target
hardware, and stored with the parameters beside the hash so they can be raised
later without invalidating every password.

Not SHA-256, and not a fast hash with a salt: the whole point is to be slow.

### API tokens do not expire, and are shown once

A token for a program is a long random value, stored as a hash. It is shown to
its creator once, at creation, and cannot be read afterwards. Revoking one is
deleting the row.

Non-expiring because a token that expires silently breaks an automation at a
moment nobody chose. Rotation is an operator's decision, and the API makes it
easy rather than mandatory.

### Roles are coarse on purpose

`admin` does anything. `operator` changes the configuration but not the users.
`viewer` reads, including the query log. That is the whole list.

A finer scheme is easy to add and hard to remove, and no third role has been
needed by anything in the plan. `13-stats.md` and `11-query-log.md` are the two
that would want one, and both are covered by `viewer`.

### Failures are slow and quiet

A wrong password costs the same time as a right one, and the answer says
"invalid credentials" without saying which half was wrong. Repeated failures
from one address are rate limited.

## Design

Crate: `api` for the handlers, `state` for `AuthStore`.

```rust
pub struct AuthStore { conn: Mutex<Connection> }

impl AuthStore {
    pub fn verify_password(&self, user: &UserId, password: &str)
        -> Result<bool, StoreError>;
    pub fn create_token(&self, user: &UserId, label: &str)
        -> Result<Secret, StoreError>;
    /// The user a token belongs to, or nothing.
    pub fn resolve_token(&self, presented: &str)
        -> Result<Option<UserId>, StoreError>;
}
```

`create_token` returns the only copy of the secret that will ever exist. The
type is a wrapper that redacts itself in `Debug`, because the way a secret
escapes is a log line somebody added while debugging something else.

### Comparison is constant-time

Token lookup hashes the presented value and compares hashes, and the comparison
uses a constant-time equality. A timing difference on a token comparison is a
way to learn a token one byte at a time.

### Sessions for the browser, tokens for programs

A browser gets a session cookie: `HttpOnly`, `SameSite=Strict`, `Secure` when
the connection is TLS. A program sends `Authorization: Bearer`. Both resolve to
a user before any handler runs.

The distinction matters because the browser case needs cross-site request
forgery protection and the program case does not: a cookie is sent by the
browser automatically, and a bearer token is not.

## Tasks

- [ ] `users.toml`: identities and roles, and nothing that proves an identity.
- [ ] `auth.sqlite` schema: password verifiers, tokens, sessions.
- [ ] Setup token at first boot: a mode-0600 file in the state root, printed
      only when standard output is a terminal.
- [ ] Redeeming it creates the first administrator, spends the token and
      deletes the file, in one transaction.
- [ ] Expire the token after 24 hours.
- [ ] argon2id with stored parameters, tuned to about 100 milliseconds.
- [ ] API tokens: created once, shown once, stored hashed, revoked by deletion.
- [ ] Constant-time comparison for tokens and for password verification.
- [ ] The three roles, checked in one place before any handler runs.
- [ ] Session cookies with `HttpOnly`, `SameSite=Strict`, and `Secure` on TLS.
- [ ] Cross-site request forgery protection for cookie-authenticated requests.
- [ ] Rate limit failed attempts per address.
- [ ] A `Secret` type that redacts itself in `Debug` and `Display`.

## Testing

- **The setup token works once.** Redeem it, and assert the second attempt
  fails, the first administrator exists, and the file is gone.
- **The token is not in the log.** Boot with standard output not a terminal, and
  assert the token appears in the file at mode 0600 and nowhere in the log
  output. This is the test that keeps ADR-008 from being reversed again.
- **It expires.** Advance the clock past 24 hours and assert it is refused.
- **No token is printed when an administrator exists**, which is the second-boot
  case.
- **A password verifier is not in `users.toml`.** Grep the file in the test.
- **A wrong password takes the same time as a right one**, within a tolerance
  wide enough not to be flaky.
- **A revoked token stops working immediately.**
- **A `viewer` cannot change a setting**, and gets 403 rather than 404.
- **`Secret` does not appear in a log line.** Format one with `{:?}` and assert
  the value is not in the output.
- **A cookie request without the forgery token is refused**, and a bearer
  request without one is not.

## References

- ADR-008 (setup token flow) and ADR-012 (identities in config, verifiers in
  state) in `00-project/02-decisions.md`.
- `09-http-api.md` - what these protect.
- `08-state-stores.md` - where the verifiers live.
- [argon2](https://docs.rs/argon2/) - the password hash.
