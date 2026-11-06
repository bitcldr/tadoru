# Authentication and Tokens

Tracked in [#27](https://github.com/bitcldr/tadoru/issues/27).

## What

Who can call the API, and how they prove it. A one-time setup token printed at
first boot creates the first administrator. After that there are accounts with hashed
passwords, and non-expiring API tokens for programs. An account is one row in
`auth.sqlite`: the name, the role, and what proves the identity.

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

No RFC. ADR-008 decides the setup token flow. ADR-021 decides that an account is
one object in one store, and ADR-012 rule 5 still decides that no secret is ever
configuration.

Two things prove a caller here, and a third arrived with the command line. A bearer
token acts as the account that made it. A session cookie acts as the account that logged
in, and a change with one echoes the session's forgery token. Neither is what
`tadoru config apply` sends: on the socket, the kernel says which uid connected, and the
server accepts its own uid as an operator for the configuration routes (ADR-025). That
path has no account behind it and no secret in it, and the audit row records the uid.

### An account is one object, in one store

`auth.sqlite` holds the whole of it: the name somebody logs in with, the role, the
display name, the password verifier, the API tokens and the sessions. It is state: a file
this node owns, at mode 0600. An archive carries it encrypted where the operator gives a
passphrase, and in the clear where they do not, because a backup nobody can take is a
backup nobody has: what it holds is verifiers and hashes rather than keys, and
`14-backup-restore.md` says so in one place. The accounts inside it are the same on every
node of a cluster (ADR-023), and the section below says how.

The first version of this phase split it. `users.toml` held the name and the role,
because ADR-012 rule 1 listed identities as configuration, and `auth.sqlite` held
the rest. The rule that keeps verifiers out of a text file is right. It does not
follow that the identity belongs on the other side of it.

What the split cost is worth writing down, because it is why this changed:

- Nothing can change both halves in one transaction. A create was two writes in two
  durability domains. A delete depended on a later pass. A password change had to
  check the name twice and undo its own write on the second check.
- The join key was the name, and a name is mutable. A rename disconnected a
  credential. A name that came back inherited the old one.
- A restore of one half moved authority: the archive's names and roles beside the
  machine's credentials.
- A rollback restored `users.toml`, which restored an old role or an old verifier
  without the role for either.
- A hand edit names an administrator with no credential. The setup token flow then
  has to tell that apart from a demoted administrator.

An account is keyed by an immutable identifier that is never reused. The tokens and
the sessions hang off that identifier rather than off the name. That is what makes a
rename keep them, and a reused name inherit nothing (ADR-021).

### One cluster has one set of accounts

The file is one node's own. What is in it is the cluster's, apart from the sessions
(ADR-023). One person has one name, one role, one password and one set of API tokens on
every node. A finer rule was in an earlier draft of the layout, and it said the opposite
by accident. It tagged `auth.sqlite` as a database that never replicates, and that
leaves one person with different powers on two nodes of one cluster.

What that ownership costs, which is the whole of what this phase has to know:

- Sessions never replicate. A failover asks for the password again. An API token does
  not care which node answers, because a token is cluster-scoped.
- A node serves no management request until it holds the cluster's accounts. DNS and
  DHCP service is unaffected, because neither of them reads an account.
- A node in a cluster mints and redeems no setup token of its own. A joining node holds
  no accounts, so without that rule the token a start writes hands somebody an
  administrator the cluster never made.
- `tadoru accounts` writes one node's database, so in a cluster it is a way back into a
  node rather than a way to change the cluster. The way to change the cluster's accounts
  is the management API.

How any of that happens is phase 14's, in `14-clustering/08-auth-replication.md`: what a
joining node receives, how later changes travel, and what a restore onto a member does.
Writing the protocol here would fix the details of machinery nobody has built.

### A change is recorded under the name that made it

The audit row carries the caller's name, and so does the identifier derived from an
idempotency key. A row saying "api" tells an operator nothing they did not
know. Two people who chance on one key are two commands, rather than one answered
for the other. Found by review.

### A rollback needs no more than the role that writes

A rollback restores the configuration files of an older revision. Every one of those
is a file an operator can change one setting at a time. So a rollback reaches no state
an operator cannot write.

It used to need the role that changes who exists, because `users.toml` was one of the
files it restored: rolling back was a way to restore an old role or an old verifier
without the role for either. Two attempts to guard that were both wrong. The first
compared the target revision with the running one, outside the write path's lock. A
change in between then turned an allowed rollback into one that changed who exists.
The second asked every rollback for the stronger role, which costs an operator the
ordinary use of the feature.

Accounts left the configuration in ADR-021, and that whole class of escalation went
with them.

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
docker exec tadoru cat /data/state/setup-token
```

Presenting the token once creates the first administrator with a password the
caller chooses. The token is spent and the file is deleted in the same
transaction. A spent token is not an error to be retried; it is gone.

Once means once even against two requests at the same moment. The store does that,
in one transaction: the check that nobody can administer yet, the spend, the account,
the password and the audit row. The loser finds the token spent and an administrator
who can log in, and it makes nothing.

Two API-level guards for this came first, and both were wrong. One read the token,
found it unspent, and wrote an identity, so two requests each wrote one and only one
of them redeemed. The other refused a setup whenever any name held the administrator
role, which is also the state of a server whose last administrator was demoted. That
is the state a fresh token exists for, so the guard made the recovery token useless.
The two states differ in one thing: whether an administrator has a **credential**. One
transaction is what makes that question safe to ask, because the winner's credential
is written before the loser reads it. All found by review.

### The setup token is two halves, and it says how they settle

The secret is in a file and what proves it is a row, and nothing can write both in one
transaction. That boundary stays, because the point of the file is that it is readable
by a person with the host and by nothing else. What a split boundary owes is its
recovery rules, and these are they (ADR-022):

- A file with no row cannot be redeemed, so it is replaced.
- A row with no file is a secret nobody has, so both go and a new pair is written.
- A file that does not match its row proves nothing, so both go.
- A file readable by more than its owner is a secret anybody on the machine can read,
  so both go.
- A token is written only while nobody who can administer can log in, and it is taken
  away as soon as somebody can. A start settles all of this before it serves, and a
  change to an account settles it again.

A file whose mode somebody widened is replaced, token and row together. The first
version narrowed the mode back to 0600 and kept the secret, which treats a
disclosure as though it can be taken back. Nothing can un-read a file. A new token
costs one row and one write. Found by review.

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

The identifier has a longest length, and it is refused past it. An identifier this
server issues is twelve characters. A presented one reaches the map of failed
attempts before anything authenticated the caller. That map is bounded by how many
entries it holds rather than by how long each key is. So an identifier of any length
is memory somebody else chooses the size of. The bound is 64 rather than 12, because
a longer one is still not a token this server knows, and the shape can grow. Found by
review.

### A name that does not exist costs what a name that does costs

A login for a name with no credential is hashed against a verifier of this server's
own. That verifier is made at first use, from a secret nobody kept. Without it a
name that does not exist answers at once, and the test measured that answer
arriving two thousand times faster. A probe then learns which names are real from
nothing but the clock.

### An account becomes usable when it has a password

An administrator makes an account with `POST /api/accounts` and then sets a password
for it with `PUT /api/accounts/{id}/password`, by the account's identifier. Without that second step the
account has a role and nothing that proves it, so nobody can use it. Changing your own
password takes the one being replaced, always, so a borrowed session cannot lock its
owner out of their own account. An administrator setting somebody else's does not,
because they are not proving that they are that person. Guessing the current password
is counted like any other failed attempt.

An earlier version treated "no credential yet" as nothing to prove, to let a new
account set its own first password. Review found the hole. A request in flight while
the name was removed wrote a credential for a name that had left. Reusing that name
then handed the account to whoever made the request. A first password is an
administrator's to set.

A password change ends that account's sessions. Somebody changing a password because
it leaked means the sessions opened with it as well.

### Removing an account takes what proved it, in one transaction

The row carries the verifier, and the tokens and the sessions reference it, so one
delete takes all of them. Nothing runs later to finish the job.

That is the part ADR-021 changed. The identity was a line in `users.toml` and the
credential was a row in `auth.sqlite`. A name that left the file lost its role at once
and kept its password. So the commit that published a generation ran a pass that took
away what proved a name the generation no longer carried. The pass logged its failures
and moved on, which left exactly the case it existed to prevent: the same name added
again came back with the old password working.

The identifier closes the other half of it. A name that comes back is a new account
with a new identifier. A credential written for the old identifier cannot match the new
one. That holds even where something failed to delete.

### The history covers every credential, not only the password

A create, a rename, a role, a display name, a password, a delete, a token somebody made
and a token somebody revoked. A token is a credential, so a history that records a
password change and not a token is a history that answers half the question: an operator
asking how somebody still has access needs to see the token as well. Each row is written
in the transaction that makes the change it describes, and it carries who asked. Found by
review, which was right that a partial history is worse than either a whole one or none.

### What the account history does not carry

It records what happened, not what was tried. A refused change leaves no row, so a
run of attempts to demote the last administrator is in the log and not in the history.
The configuration audit records a refused command, because a command has an identifier
and an outcome; an account change has neither until it happens.

It records the field that changed and the value it changed to, not the value before.
`GET /api/accounts` is the state, and the history is the sequence of changes to it.
The full before-and-after of every field is `05-audit-log.md` in phase 16.

### Somebody who can administer has to exist

Nothing can make an account, change a role or set somebody else's password without an
administrator. So the last administrator who can log in is not demoted or removed,
over the API or from the command line. The refusal names them.

The decision about the setup token asks the same question from the other side: a token
is written unless an account with the role has a password. Asking only whether any
credential exists left a server whose last administrator was demoted with no way back
in. Found by review.

The way back has changed. There is no `users.toml` to hand-edit. It is
`tadoru accounts`, which needs no credential and no stopped server, or the setup token
that a start writes for a server nobody can administer.

Both sides of that question are one function now. The start asked whether a verifier can
be used. Redeeming the token asked whether a row existed. A damaged verifier is a row that
exists and answers nothing. So a start wrote a token that the redemption then refused, and
deleting `auth.sqlite` was the only way out. Found by review, one slice after the start's
own half was fixed the same way.

Redeeming under the name of a locked-out administrator mends that account. The identifier
and the history stay with it, and only the verifier changes. It takes over nothing. The
guard above found no administrator who can log in, so the row being mended is one nobody
can use. Every other name that exists is still refused. A viewer who can log in holds
their own account, and a setup token must never be a way into one. A name nothing holds
makes an account, as it always did.

Redeeming answers with which of the two it did, rather than with an account. A caller that
reports "the first administrator was created" after a password was set says something
untrue. The log line is what an operator reads to know what happened.

The mend also ends that account's sessions, which is the rule every other password change
follows. A verifier that stopped working does not close a session that was already open.

"Usable" means a password can really be checked against it. An earlier version asked only
whether the stored string parses, and a verifier some other program wrote parses here and
then fails every login. That is this lockout again, arriving through the function written
to prevent it. So the algorithm has to be one this build has the code for. Found by
review.

### Each operation has its own outcome

A change, a removal and a password each answer with their own list of what happened. One
shared list made every caller handle what cannot happen to it: a removal answering about
a name being taken, a password change answering about the last administrator. An arm for
an unreachable state is an arm somebody has to guess at, and ADR-011 asks for invalid
states to be unrepresentable instead. Found by review.

### One account change is one transaction

A change to an account carries its own check and its own audit row, in the transaction
that makes it. Review found three defects that all come from doing any of that outside
one:

- The last-administrator check reads the accounts. Two requests that each read it
  outside a transaction both see the other administrator, and both act.
- A `PATCH` that sets several fields one at a time leaves the change half applied when
  a later field is refused: the role changed and the answer said 409 about the name.
- An audit row written after its change is a row that can go missing while the change
  stays.

A password change is the same shape. The verifier, the sessions it ends, and the audit
row are one transaction. The write happens only while the row still holds the verifier
the caller checked against. Otherwise a caller who spent a tenth of a second hashing
overwrites a reset that landed in the meantime.

A login is fenced the same way. It writes its session only while the account's verifier
is the one it checked. A password reset deletes the sessions, and without the fence a
login then writes one made with the password that reset replaced.

### The role and the verifier are one read

A request resolves to an account through the token or the cookie, and that row
carries the role. One read, one row, so a request cannot see a role from one place
and a credential from another.

That was two reads before ADR-021: the name from `auth.sqlite` and the role from the
published configuration. Two reads give the same answer in the ordinary case. They
give a different one wherever the two sources disagree, and that is why this is one
row now.

### Hashing is limited on purpose, and so is how much of it runs at once

argon2id asks for 19 MiB and about 100 milliseconds every time. Four at once is the
limit, so a caller who starts any number of logins waits rather than taking the
machine's memory. Found by review: the slow hash that protects a password is also a
way to spend the server's memory, and the second is worse than the first.

### The reads of the store wait on a thread of their own

The store has one connection under one lock, and a write, the cut of its log (ADR-328), a slow
disk or a `tadoru accounts` command beside the server can hold it for seconds. So the reads of the
API go through `auth::read` (ADR-336): the proof of each request, in the guard and in the handler,
the lists, the history, the state of setup, a setup token and the account of a login. The reads
inside the step of a write stay in that step, such as the re-check of a setup token in the step
that spends it.

- A read runs on a blocking thread. It takes one of 16 places before it waits for a thread, and
  keeps it from its start to its end. A request that stops waiting gives back the place of a read
  that has not started, and that read never runs.
- The reads of one request wait 3 seconds in all. The guard of the role scopes the budget around
  the request, so the reads of the handler use what the guard left, and the body does not count.
  3 seconds, 10 for the body and 20 for a change leave 2 seconds in `REQUEST_TIMEOUT`, and a `const`
  assertion holds that.
- Past the budget, the request answers 503 `accounts-busy`, with the stage it waited at, and
  `dns_auth_reads_late_total` counts it.
- A try of a credential books the keys of its address before the read, so a flood from a few
  addresses is cut before it reads. It checks the key of its identifier before the read and books
  it after the read, with the verdict, so many requests of one credential at once are not refused
  as tries in flight. A try whose read did not answer counts nothing.
- The proof keeps its order: the credential and its verdict, the forgery token, then the account.
  The verdict reads the clock after the read, so a session that ends while its read waits is
  refused.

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
the connection is TLS. A program sends `Authorization: Bearer`. Both resolve to an
account in the first lines of every handler, before it reads anything else.

"Before the handler" is not quite the whole truth, and the difference is worth writing
down. The web framework parses the path, the query and the body before it calls the
handler at all, so a request with a body this server cannot read is refused for that
before anybody asks who sent it. Nothing is disclosed by the order: the routes are in a
schema document anybody can read. Found by review, which was right that the sentence
claimed more than the code does.

The distinction matters because the browser case needs cross-site request
forgery protection and the program case does not: a cookie is sent by the
browser automatically, and a bearer token is not.

## Tasks

- [x] `auth.sqlite` schema: the accounts, with the name, the role, the verifier, the
      tokens and the sessions in one place, keyed by an immutable identifier
      (ADR-021). `users.toml` was the first version of this and it is gone.
- [x] `tadoru accounts list|add|role|password|remove`, for the recovery path and for
      a first account without the API. It takes no lock of the state root, so it runs beside
      the server and SQLite orders its statements against the server's own (ADR-026). It holds
      `auth.lock` shared, and refuses while a restore can replace the database (ADR-176).
- [x] The schema starts at version 1, holding the accounts as they are. This project
      has no release, so there is nothing to migrate from. A state root written by a
      prerelease build records a later version, and this build refuses to open it and
      names both. Deleting `auth.sqlite` is the way on, and a start with no account
      writes a setup token. Two rounds of review took this apart: the import that
      raised the roles out of `users.toml` first, then the three migrations that walked
      from a `credentials` table to this one and that no state root anybody keeps has
      to run.
- [x] Setup token at first boot: a mode-0600 file in the state root, printed
      only when standard output is a terminal.
- [x] Redeeming it makes the first administrator, spends the token and deletes the
      file. The account and the spend are one transaction, because an account is one
      row (ADR-021). The first version had no way to do that: the identity was a
      configuration command and the credential was a store write.
- [x] Expire the token after 24 hours.
- [x] Replace a token whose file was readable by more than its owner, rather than
      narrowing the mode and keeping the secret.
- [x] One token makes one administrator, checked inside the redeeming transaction:
      an account with the role and a password is what refuses a second redemption, so
      a token written for a demoted administrator still works. Two API-level guards
      for this are gone, one of which broke the recovery path.
- [x] The start and the redemption ask that question through one function. Two copies
      drifted: a damaged verifier made the start write a token that the redemption
      refused, and deleting `auth.sqlite` was the only way out.
- [x] Redeeming under the name of a locked-out administrator mends that account
      rather than refusing the name. Its identifier and its history stay. Any other
      name that exists is still refused, because a setup token is not a way into
      somebody's account.
- [x] Redeeming answers with which of the two it did, so the log line is true. The
      mend ends that account's sessions, as every other password change does.
- [x] A usable verifier is one this build can check a password against, not one that
      parses. A hash some other program wrote is the lockout arriving again.
- [x] Refuse a token identifier longer than one this server issues. It is a key in
      the map of failed attempts before the caller is known.
- [x] Count a key longer than any credential this server accepts under one shared
      bucket, so that map is bounded by key length as well as by count.
- [x] argon2id with stored parameters, tuned to about 100 milliseconds.
- [x] API tokens: created once, shown once, stored hashed, revoked by deletion.
- [x] A password for an account an administrator added, and a change of your own
      that takes the password being replaced.
- [x] Removing an account takes its verifier, its tokens and its sessions with it, in
      one transaction rather than through a later pass.
- [x] A rename keeps the tokens and the sessions, and a name that comes back inherits
      nothing.
- [x] A token made and a token revoked are in that history too, with who asked, written
      in the transaction that makes them. Found by review.
- [x] No `totp_seed` column until phase 16 builds two-factor login. A column nothing
      reads or writes is a shape that phase has to guess right with no caller to check
      it against. Found by review.
- [x] The accounts' own history: who changed what, at `GET /api/accounts/history`. A
      role change used to be a revision, and this is what replaces that audit. The row
      carries the actor's name as well as the identifier. A reader then has no row to
      join, and the row it points at can be gone.
- [x] One transaction per account change: the check, every field, the sessions a
      password change ends, and the audit rows.
- [x] A password is written only while the verifier is the one the caller checked, and
      a session starts only while it is still that verifier.
- [x] A limit on how many passwords are hashed at once.
- [x] Constant-time comparison for tokens and for password verification.
- [x] The three roles, checked in one place, in the first lines of every handler. The
      framework parses a request before it calls one, so a malformed body is refused
      before the check rather than after it.
- [x] Session cookies with `HttpOnly` and `SameSite=Strict`. `Secure` came with the
      TLS doors of phase 10 (ADR-086): `auth::session_cookie` adds it on a TCP door, and the
      socket keeps the cookie without it for a bridge of plain HTTP
      (`10-web-console/01-console-listener.md`, "The session cookie on a TCP door").
- [x] Cross-site request forgery protection for cookie-authenticated requests.
- [x] Every account write goes to `spawn_blocking`. Writing takes the database's write lock and
      waits for another writer up to `state::open::BUSY_TIMEOUT`, which is a wait a worker
      thread must not hold, and the command line is a second writer now (ADR-026). Making an
      account, changing one, removing one, a password, a token written or revoked, a session
      started or ended, and the pruning of expired sessions: all of them. Found by review.
      The reads went to a blocking thread too, later: a read waits for the one lock of the
      store, which a write or a cut of the log holds (ADR-336, "The reads of the store wait on a
      thread of their own" above).
- [x] Rate limit failed attempts per address. Phase 10 counts them per prefix and per
      IPv6 `/48`, with a budget for logins and one for credentials
      (`10-web-console/01-console-listener.md`, "Failed attempts"). A TCP door feeds the
      address when `Remote` reads it.
- [x] A `Secret` type that redacts itself in `Debug` and `Display`.
- [ ] A node that joins a cluster takes an authentication snapshot before its
      management API answers, and later account changes arrive as ordered secret
      commands (phase 14, `14-clustering/08-auth-replication.md`).
- [ ] A node in a cluster writes no setup token and redeems none until that snapshot
      lands (phase 14, the same file). Phase 03 has one node and no membership to ask,
      so the rule is written down here and built there.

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
- **No account is in the configuration.** The test asserts the generation carries no
  account file, and that no read answers with a verifier.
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
- **Nothing but liveness, the schema, the setup token and the login answers without
  credentials**, across every route and method.
- **A token nobody issued writes nothing.** This is the test for the worst defect
  review found: the identity used to be written before the token was checked.
- **A spent token cannot make a second administrator**, under any name.
- **An operator can roll back and a viewer cannot.** A revision carries no account,
  so a rollback reaches no state an operator cannot write.
- **The last administrator who can log in cannot be demoted or removed**, and one of
  two can step down.
- **A session is refused** for a wrong secret, for a session that has ended, and for
  a forgery token that is present and wrong.
- **Removing an account takes away what proved it**, and a name that comes back
  inherits none of it: not the identifier, not the password, not the tokens.
- **A rename keeps the caller's own token working**, which is the property the
  identifier exists for.
- **An account an administrator added can be given a password and log in**, and a
  change of your own needs the current one.
- **The last administrator who can log in survives two callers at once.** The check
  sits inside the transaction that changes them.
- **A refused change changes nothing**, not the role, not the display name, and not the
  history.
- **A password is not written over a newer one**, and a login cannot start a session
  with a password that was replaced while it hashed.
- **A viewer can log out and manage their own tokens.**

## References

- ADR-008 (setup token flow), ADR-012 rule 5 (no secret is configuration), ADR-021 (an
  account is one object in one store) and ADR-023 (accounts are cluster state, sessions
  are not) in `00-project/02-decisions.md`.
- `14-clustering/00-phase.md` - the phase that builds the replication these rules
  describe.
- `09-http-api.md` - what these protect.
- `08-state-stores.md` - where the verifiers live.
- [argon2](https://docs.rs/argon2/) - the password hash.
