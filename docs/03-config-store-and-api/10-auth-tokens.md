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

### A change is recorded under the name that made it

The audit row carries the caller's name, and so does the identifier derived from an
idempotency key. A row saying "api" tells an operator nothing they did not
know. Two people who chance on one key are two commands, rather than one answered
for the other. Found by review.

### A rollback needs the role for the strongest thing it can change

A rollback restores every file in a revision, `users.toml` included. An operator can
therefore roll back to a revision that made them an administrator. That is the role
check on `/users` gone around rather than passed. So a rollback needs the role that
changes who exists.

The first version compared the target revision with the running one. It asked for
the stronger role only for a pair that differed. Review was right that the comparison
happens outside the write path's lock. An administrator changing `users.toml` between
the comparison and the command turns an allowed rollback into one that changes
users.
An operator who wants a setting back applies the setting. Both found by review.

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

Three crates, and the split follows what each one is for. `core` holds the
`Secret` type and the hashing, because the binary and the API both need them.
`state` keeps the strings the hashing produces. `api` decides who a request is
from.

```rust
/// A value that must not be printed, compared without a timing signal.
pub struct Secret(String);

/// A password, as the string that is stored for it. argon2id, in PHC format.
pub fn hash_password(password: &Secret) -> Result<String, VerifierError>;
pub fn verify_password(password: &Secret, verifier: &str) -> Result<bool, VerifierError>;

/// A token, as the string that is stored for it. SHA-256, compared in constant time.
pub fn hash_token(secret: &Secret) -> String;
pub fn token_matches(presented: &Secret, stored: &str) -> bool;
```

`Secret` prints as `<redacted>` in both `Debug` and `Display`. The way a secret
escapes is a log line somebody added while debugging something else. It
compares in constant time over the bytes, and not over the length: two secrets of
different lengths are unequal at once, which leaks a length and nothing else.

### Two algorithms, and the entropy is why

A password is short and guessable, so it is hashed with argon2id, which is slow on
purpose. A token is 32 random bytes, so guessing it is not a threat. A slow hash there costs
every request that presents one about 100 milliseconds. So a token is hashed with
SHA-256 and compared in constant time.

### A token carries which row to look in

A token is `<id>.<secret>`. The identifier is public, it is what finds the row, and
it is what the log records. Without it, every request has to hash the presented
value against every row in the table.

### A name that does not exist costs what a name that does costs

A login for a name with no credential is hashed against a verifier of this server's
own. That verifier is made at first use, from a secret nobody kept. Without it a
name that does not exist answers at once, and the test measured that answer
arriving two thousand times faster. A probe then learns which names are real from
nothing but the clock.

### An identity becomes an account when it has a password

An administrator adds a name to `users.toml` and then sets a password for it with
`PUT /api/v1/users/{user}/password`. Without that second step the name has a role
and nothing that proves it, so nobody can use it. Changing your own password takes
the one being replaced, always, so a borrowed session cannot lock its owner out of
their own account. An administrator setting somebody else's does not, because they
are not proving that they are that person. Guessing the current password is counted
like any other failed attempt.

An earlier version treated "no credential yet" as nothing to prove, to let a new
user set their own first password. Review found the hole. A request in flight while
the name was removed wrote a credential for a name that had left. Reusing that name
then handed the account to whoever made the request. A first password is an
administrator's to set.

A password change ends that user's sessions. Somebody changing a password because it
leaked means the sessions opened with it as well.

### Credentials follow identities

A name removed from `users.toml` loses its role at once, because a role comes from
the running generation. What it kept was its password, its tokens and its
sessions. The same name added again months later came back with the old password
working.
The commit that publishes a generation now takes away what proves a name the
generation does not carry. Found by review. The same step writes a setup token for a server
nobody can administer any more. So demoting the last one who
can log in needs no restart to recover from.

This happens only for a file that exists. The empty set from a **missing**
`users.toml` is a first boot. Treating it as a decision destroys every password on
the machine because a file went missing.

### A file that names somebody names an administrator

Nothing can add a user, change a role or set a password without an administrator. So
a `users.toml` naming people and no administrator is a server nobody can manage. The
validation refuses it, which also stops the last administrator from being demoted by
one ordinary request. A hand edit is the way back, which is the same recovery path
every other configuration mistake has.

The decision about the setup token asks the same question from the other side: a
token is written unless some administrator in `users.toml` has a credential. Asking
only whether any credential exists left a server whose last administrator was
demoted with no way back in. Both found by review.

### Roles come from the configuration, verifiers from the store

A request resolves to a name through `auth.sqlite` and to a role through the
running snapshot. So an identity removed from `users.toml` has no role, and a token
that still exists for it is not a way in. The two halves are deliberately in
different places (ADR-012), and this is where they meet.

### Hashing is limited on purpose, and so is how much of it runs at once

argon2id asks for 19 MiB and about 100 milliseconds every time. Four at once is the
limit, so a caller who starts any number of logins waits rather than taking the
machine's memory. Found by review: the slow hash that protects a password is also a
way to spend the server's memory, and the second is worse than the first.

### Reads and writes authenticate differently

One function for a request that reads and one for a request that changes
something. A third is for a request that changes only your own credentials: logging
out, making a token that acts as you, revoking one of yours, setting your own
password. None of those is a configuration change, so none of them needs a role
that writes. A viewer with no way to log out is a viewer who cannot stop being
logged in. The second one requires the forgery token from a session, and a role
that is allowed to write. Both checks are in one place rather than in each handler.
A handler that forgets one of them looks exactly like a handler that does not need
it.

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

- [x] `users.toml`: identities and roles, and nothing that proves an identity.
- [x] `auth.sqlite` schema: password verifiers, tokens, sessions.
- [x] Setup token at first boot: a mode-0600 file in the state root, printed
      only when standard output is a terminal.
- [x] Redeeming it creates the first administrator, spends the token and
      deletes the file, in one transaction. The identity is a command and the
      credential is a store write, so the two cannot share a transaction. The
      identity goes first: a failure between them leaves an unspent token and a
      retry finishes the job.
- [x] Expire the token after 24 hours.
- [x] argon2id with stored parameters, tuned to about 100 milliseconds.
- [x] API tokens: created once, shown once, stored hashed, revoked by deletion.
- [x] A password for an identity an administrator added, and a change of your own
      that takes the password being replaced.
- [x] Whatever proves a name is taken away as the name leaves `users.toml`.
- [x] A limit on how many passwords are hashed at once.
- [x] Constant-time comparison for tokens and for password verification.
- [x] The three roles, checked in one place before any handler runs.
- [x] Session cookies with `HttpOnly` and `SameSite=Strict`. `Secure` waits for
      TLS, which arrives with the transports in phase 08. On a socket, or on
      plain HTTP, that flag stops the cookie from being sent at all.
- [x] Cross-site request forgery protection for cookie-authenticated requests.
- [ ] Rate limit failed attempts per address. Counted per identifier instead: the
      only listener is a socket, and a socket has no address. The per-address form
      arrives with the TCP listener (`09-http-api.md`).
- [x] A `Secret` type that redacts itself in `Debug` and `Display`.

## Testing

- **The setup token works once.** Redeem it, and assert the second attempt
  fails, the first administrator exists, and the file is gone.
- **The token is not in the log.** The test captures the log through a subscriber
  of its own and asserts the token is not in what was written, and that the log
  still says which file holds it. This is the test that keeps ADR-008 from being
  reversed again.
- **It expires.** Advance the clock past 24 hours and assert it is replaced. A
  token whose file went missing is replaced as well, because a row without a file
  is a secret nobody has.
- **No token is written for a server somebody can log into**, and one left over
  from before is taken away with its row.
- **A name the server will not carry does not spend the token.** Nor does a
  password too short to be one.
- **A password verifier is not in `users.toml`.** The test reads the file the
  generation holds and looks for it.
- **A wrong password takes the same time as a name that does not exist**, within
  a factor of four, which is wide enough not to be flaky and narrow enough to
  catch the one that answers at once.
- **A revoked token stops working immediately**, in the request after the one that
  revoked it.
- **A `viewer` cannot change a setting**, and gets 403 rather than 404. An
  `operator` changes a setting and not who exists.
- **`Secret` does not appear in a log line.** Format one with `{:?}`, inside an
  `Option` and inside a `Vec`, and assert the value is not in the output.
- **A cookie request without the forgery token is refused**, and a bearer
  request without one is not.
- **Nothing but liveness and the schema answers without credentials**, across
  every route and method.
- **A token nobody issued writes nothing.** This is the test for the worst defect
  review found: the identity used to be written before the token was checked.
- **A spent token cannot make a second administrator**, under any name.
- **An operator cannot roll back to a revision with a different `users.toml`**, and
  can roll back to one that holds the same.
- **The last administrator cannot be demoted**, and one of two can step down.
- **A session is refused** for a wrong secret, for a session that has ended, and for
  a forgery token that is present and wrong.
- **A name that leaves `users.toml` loses its password and its tokens.**
- **A second user can be given a password and log in**, and a change of your own
  needs the current one.
- **A viewer can log out and manage their own tokens.**

## References

- ADR-008 (setup token flow) and ADR-012 (identities in config, verifiers in
  state) in `00-project/02-decisions.md`.
- `09-http-api.md` - what these protect.
- `08-state-stores.md` - where the verifiers live.
- [argon2](https://docs.rs/argon2/) - the password hash.
