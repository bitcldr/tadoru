# The clock sanity gate

Tracked in [#63](https://github.com/bitcldr/ariadne/issues/63).

## What

A DNSSEC ([DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4033)) signature is
valid between two times that it carries. So a validator tests each signature against its own clock.
A machine with no RTC ([real-time clock](https://en.wikipedia.org/wiki/Real-time_clock)), such as a
Raspberry Pi, starts with a clock that is wrong. It stays wrong until a time client sets it over NTP
([Network Time Protocol](https://en.wikipedia.org/wiki/Network_Time_Protocol)) from the network.

The clock gate is the part of the server that decides how far to trust the clock. It reads the
clock and two facts beside it, and it never sets the clock. It gives one of four verdicts: `Wrong`,
`Unconfirmed`, `Synchronized` or `Assumed`. The first two start the grace policy. Under grace, the
names a time client asks for answer without validation, with the AD (Authenticated Data) bit clear.
Every other name that the gate stops answers SERVFAIL (server failure), and an Extended
DNS Error says the clock is the reason. The health endpoint reports the verdict.

This file owns the gate, the `Wall` value that the validator reads, and the grace policy. It also
owns the three `node.toml` settings, the report on the health endpoint, and the notes on chrony and
systemd-timesyncd. It does not own the validation states, the signature check, or the codes of an
Extended DNS Error. "What this file needs from the other five" names what it takes from each.

## Why

A validator that trusts a wrong clock fails every signed name. A Raspberry Pi with no RTC boots at
the time systemd saved at the last stop, or at the time systemd was built. Both are earlier than the
true time, and often by weeks. Every current signature then reads as "not yet valid", and every
signed name answers SERVFAIL.

That failure does not end by itself. The time client names its servers, such as
`debian.pool.ntp.org`, and it asks the DNS for their addresses. On a homelab, the resolver it asks is
often this server. The resolver refuses the answer because the clock is wrong. The time client then
cannot reach a server, so the clock stays wrong. `ntp.org` is not signed, but the proof that it is
not signed is signed by `org`, so that proof fails too.

Two other answers were considered and rejected. The phase file records both.

- **The server sets the clock itself.** That needs `CAP_SYS_TIME`, which is a right far larger than
  the one right this server holds. An embedded time client also reads unauthenticated time from the
  network. An attacker who moves that clock back makes old signatures valid again.
- **The server turns validation off while the clock is wrong.** Then an attacker on the path forges
  any name, and the operator sees nothing wrong.

The grace policy is narrow on purpose. It turns validation off for the names of the time servers
alone, and only while the evidence says the clock is not right yet. Those names protect nothing
that validation adds. The time client trusts unauthenticated NTP replies, so an attacker on the path
already decides the time it gets. A forged address for its server gives that attacker nothing more.
Every other name fails closed and says why.

## Spec

### What the RFCs say about the clock

- A signature is usable only where the validator's notion of the current time is at or after the
  Inception field and at or before the Expiration field
  ([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 5.3.1). Both are MUST rules.
- The two fields are seconds since 1970 in 32 bits, compared by serial number arithmetic
  ([RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 3.1.5, and
  [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982)). So a clock more than 68 years away
  from a signature reads the order backwards. A clock at zero is 56 years away from 2026, which is
  inside that limit. A clock that far off is still wrong, and this file does not judge by it.
- [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) section 6 asks a resolver to allow for
  its own clock being wrong.
- A resolver passes signed data to a client that sets CD (Checking Disabled). One reason is that
  the resolver's clock can be set wrong (RFC 4035 section 3.2.2). The grace policy does not touch a
  CD query, because this server does not validate one.
- A validation failure caused by clock skew is one kind that lasts (RFC 4035 section 4.7). So a
  failure the gate causes is held for 30 seconds, not for the life of a Bogus entry.
- RFC 4033 section 5 names the Indeterminate state: no trust anchor says whether a part of the tree
  is signed. A clock the server cannot judge by is the same position, one level down. So a name the
  gate stops is Indeterminate, which is the state `01-chain-of-trust.md` gives it.

### The deviation

A grace name answers with data nobody validated, where a chain of trust exists for it. A validating
resolver answers such data only after the checks of RFC 4035 section 5. The server does not claim
the result is secure: AD is clear, and code 5 says validation ended Indeterminate. The deviation is
bounded to the names in `clock_grace_names`, and to the time the verdict is `Wrong` or
`Unconfirmed`. RFC 4035 keeps the status `partial` in the RFC index, and this file owns that part.

### Extended DNS Errors

[RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) gives each error a code and optional
extra text. Two codes carry the gate's outcome:

| Code | Name (RFC 8914)      | Section | Goes on                                                        |
| ---- | -------------------- | ------- | -------------------------------------------------------------- |
| 5    | DNSSEC Indeterminate | 4.6     | A grace name, answered with data and AD clear                  |
| 14   | Not Ready            | 4.15    | A SERVFAIL the gate caused, for a name outside the grace names |

Code 14 fits the second case. Section 4.15 describes a server that was not fully working at the time
of the query, and a server without a trusted clock is one. The IANA (Internet Assigned Numbers
Authority) registry names no code for an untrusted clock, so the extra text carries that.
`06-extended-dns-errors.md` owns the list of codes. This file writes the extra text.

### What the phase file fixes

The gate is read-only. It reports on the health endpoint and in Extended DNS Errors, and it applies
this grace policy rather than a validation against a wrong time. The server never sets the clock and
never runs a time client. DHCP option 42, which hands clients the NTP servers, belongs to phase 13.

## Design

The verdict is a type in `core`, because four crates read it: `resolver` for each validation,
`pipeline` for the cache and the answer, `api` for the health report, and the binary for its
tasks. `resolver` turns the verdict into `Wall`, the value `01-chain-of-trust.md` reads, because
`Wall` names the `SerialTime` of `02-signature-validation.md`. A task in the binary keeps one input
of the gate current. `config` reads the three settings.

### The evidence

The gate reads three things, and each is read-only.

1. **The floor.** A time this binary cannot come before. A clock earlier than the floor is wrong
   for certain. The build script of the `ariadne` crate takes the earlier of two times:
   `SOURCE_DATE_EPOCH`, where it is set, and the clock of the build machine. It subtracts one day
   and passes the result to the code as `ARIADNE_CLOCK_FLOOR`.
   - `SOURCE_DATE_EPOCH` is the time of the commit, which a release workflow sets for a build it can
     repeat. That time comes from a developer's clock, so it is not trusted alone.
   - The earlier of the two catches a commit time in the future, where the build machine's clock is
     right. A floor in the future is the one real risk, because it stops the server's validation.
     An older floor is always safe, because it only catches less.
   - The day of margin covers a build machine whose clock is some hours ahead.
2. **The witness.** A file whose presence says a time client set the clock since this machine
   booted. systemd-timesyncd creates `/run/systemd/timesync/synchronized` at its first
   synchronization after boot (systemd 239 and later). `/run` is cleared at every boot, so the file
   never survives into a boot where the clock is wrong again. chrony writes no such file. The
   manual shows a small unit that waits with `chronyc waitsync` and then creates one.
3. **The time since start.** The monotonic clock, from the moment the process started. A clock
   adjustment does not move it.

### The verdicts

```rust
// crates/core/src/clock.rs

/// How far the server trusts the wall clock. Read once for each answer that is validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Clock {
    /// Earlier than the floor. Wrong for certain, whatever else says otherwise.
    Wrong,
    /// Past the floor, no witness yet, and inside the grace window.
    Unconfirmed,
    /// Past the floor, and the witness file exists.
    Synchronized,
    /// Past the floor, the grace window has ended, and there is no witness.
    Assumed,
}

impl Clock {
    /// Whether the grace policy applies: the grace names skip validation, and a failure on the
    /// times is this server's own rather than the zone's.
    pub const fn grace(self) -> bool {
        matches!(self, Self::Wrong | Self::Unconfirmed)
    }
}
```

`ClockGate::clock(&self, wall: SystemTime, now: Instant) -> Clock` decides in this order, and the
first rule that holds wins:

| Order | Test                               | Verdict        |
| ----- | ---------------------------------- | -------------- |
| 1     | `wall` is earlier than the floor   | `Wrong`        |
| 2     | The witness was seen               | `Synchronized` |
| 3     | `now` is before the grace deadline | `Unconfirmed`  |
| 4     | Otherwise                          | `Assumed`      |

The floor comes first, so a witness does not overrule it. A time client that reads unauthenticated
NTP can be moved back by an attacker on the path. The floor is the one fact such an attacker cannot
move. Where the two disagree, the log names the conflict and the health report shows the witness
beside the verdict. The operator then reads the contradiction. The floor rule above makes a wrong
floor the rarer of the two causes.

### The grace deadline

The deadline is the start of the process plus `clock_grace_minutes`. It only moves earlier. A new
revision of `node.toml` with a smaller value moves the deadline earlier, and 0 ends the window at
once. A larger value does not move it later until the next start. So a verdict of `Assumed` or
`Synchronized` never goes back to `Unconfirmed`. A cached answer never meets a stricter verdict
followed by a looser one.

### The gate type

```rust
/// The clock gate: the floor, the grace deadline and the witness.
///
/// In `core` because `resolver`, `pipeline`, `api` and the binary read one gate, and none of them
/// may depend on the others. An `Arc<ClockGate>` holds it. Every field is set once or is atomic,
/// so a read takes no lock.
pub struct ClockGate {
    floor: SystemTime,
    started: Instant,
    /// Seconds from `started` to the end of the grace window. Only `shorten` changes it.
    deadline: AtomicU32,
    /// Set once, by the witness task, and never cleared.
    witnessed: AtomicBool,
    /// Answers the gate stopped since the start: grace names answered, and SERVFAILs it caused.
    graced: AtomicU64,
    refused: AtomicU64,
}
```

Its methods are `new(floor, started, window)`, `clock(wall, now)`, `witness()`, `shorten(window)`,
`count_graced`, `count_refused` and `report(wall, now) -> ClockReport`. `ClockReport` is a plain
value with the verdict, both times, the witness, the seconds left in the window, and the two counts.
The API and the command line build their output from it.

The gate takes the times as arguments and reads no clock itself. The cache of phase 02 follows the
same rule (`02-forwarder-and-cache/02-l1-cache.md`). It makes every row of the table above a unit
test.

A read costs two clock readings and three atomic loads. It runs once per answer that is validated,
and that is a cache miss. So the query path does not see it.

What was built, in `crates/core/src/clock.rs`, follows this design with four changes that review
asked for. The deadline is a 64-bit atomic, so a long window does not collapse. Once the window is
seen to end, the gate latches it, so `Unconfirmed` never comes back after `Assumed`, whatever
`Instant` a caller passes. `report` reads the witness and the deadline once, so its fields agree.
And a window too long for an `Instant` ends at the start, the strict side.

### `Wall`, the value the validator reads

`01-chain-of-trust.md` puts a `Wall` in its `Trust`, with the three cases below. The third case is
for a clock that is past the floor with no witness:

```rust
// crates/resolver/src/wall.rs

/// The time a signature is judged against, and what a failure on the times means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wall {
    /// Judge against this time. A failure on the times is Bogus, as RFC 4035 section 5.3.1 says.
    Checked(SerialTime),
    /// Judge against this time. A failure on the times alone is `Indeterminate(Undecided::Clock)`,
    /// because the clock is the likely cause. A Secure set lives 30 seconds at most.
    Unconfirmed(SerialTime),
    /// Judge nothing. The chase stops before any question, and every set is
    /// `Indeterminate(Undecided::Clock)`.
    Implausible,
}

impl Wall {
    /// The one place the verdict becomes a `Wall`.
    pub fn of(clock: Clock, wall: SystemTime, grace_name: bool) -> Self;
}
```

`Wall::of` follows this table. `grace_name` is true where the question's name is at or below an
entry of `clock_grace_names`.

| Verdict                     | A grace name  | Any other name |
| --------------------------- | ------------- | -------------- |
| `Wrong`                     | `Implausible` | `Implausible`  |
| `Unconfirmed`               | `Implausible` | `Unconfirmed`  |
| `Synchronized` or `Assumed` | `Checked`     | `Checked`      |

Under `Wrong` nothing is judged. A signature that fits a clock earlier than the build proves
nothing, because a current signature cannot fit it. Under `Unconfirmed` the clock is probably
right. So a signature that fits it still makes a Secure set, and a normal restart keeps its AD bit.
A failure on the times is not held as Bogus, because the clock can still move.

The 30-second cap on a Secure set under `Unconfirmed` answers one case. A clock restored from the
last stop is behind by the time the machine was off. An attacker on the path can replay signatures
that fit that old time. The cap ends such a set 30 seconds after the witness appears. Under
`Assumed` the same replay is possible for as long as the clock is behind, and no evidence says
which clocks are behind. So the cap applies to the window alone, where the evidence is weakest.

`SerialTime` is the seconds since 1970, modulo 2 to the 32, that `02-signature-validation.md`
defines. `Wall::of` takes it from `wall` once, so every signature of one answer is judged against
one moment. What was built sits at `crates/resolver/src/wall.rs`, with the
other files of the check. A wall time before 1970 is `Implausible`, whatever the verdict.

### What a client sees

The response writer of `01-chain-of-trust.md` reads the answer's state. It sends only
`Indeterminate(Undecided::Clock)` through this file's policy. `Indeterminate(Undecided::Anchor)`,
such as a trust point that was deleted, belongs to `04-trust-anchors.md`. For the clock case, this
file decides:

| The question's name | CD clear                                       | CD set             |
| ------------------- | ---------------------------------------------- | ------------------ |
| A grace name        | The data, AD clear, code 5 with the grace text | The data, AD clear |
| Any other name      | SERVFAIL, code 14 with the refusal text        | The data, AD clear |

The texts are fixed, so a client and an operator can search for them:

| Verdict       | Grace text (code 5)                                      | Refusal text (code 14)                                                   |
| ------------- | -------------------------------------------------------- | ------------------------------------------------------------------------ |
| `Wrong`       | `not validated: the clock reads earlier than this build` | `the clock reads earlier than this build, so no signature can be judged` |
| `Unconfirmed` | `not validated: no time client has set the clock yet`    | `a signature time failed, and no time client has set the clock yet`      |

A Bogus answer stays SERVFAIL under every verdict, with the code `06-extended-dns-errors.md` gives
it. A query with CD set is not validated, so grace does not touch it. An answer from a zone this
server holds is not validated either. A name under a negative trust anchor, or under a `[[forward]]`
with `dnssec = "insecure"`, starts no chase, so the gate does not touch it either.

With DO (DNSSEC OK) set, a grace answer carries its signatures. So a client that validates for
itself decides with its own clock.

### The grace names

```toml
# node.toml
# clock_grace_names = ["pool.ntp.org", "ntp.ubuntu.com", "time.cloudflare.com",
#                      "time.google.com", "time1.google.com", "time2.google.com",
#                      "time3.google.com", "time4.google.com", "time.apple.com",
#                      "time.windows.com", "time.nist.gov"]
#   The names a time client on this network asks for, each with every name below it. They
#   answer without validation while the clock is not trusted. Up to 64 entries.
```

The default covers the pools of Debian, Raspberry Pi OS, Fedora and the NTP Pool, and the fallback
servers compiled into systemd-timesyncd. It also covers the public servers most operating systems
use. An entry covers its own name and every name below it. So `pool.ntp.org` covers
`2.debian.pool.ntp.org`. The Google entries are exact servers rather than `google.com`, because a
subtree that large puts a whole company's names outside validation.

An operator whose time client names another server adds it. A server that the time client names by
address needs no entry. The manual says to read the names from the time client's own file. An
empty list is allowed. Grace then covers no name, and every signed name fails while the clock is not
trusted. That is the operator's choice where no time client resolves a name through this server.

An entry is a name, read the way `[[forward]]` reads `suffix`. A name the reader refuses, such as a
wildcard or one past the length limit, refuses the revision. The root is refused, because it covers
every name.

### The other two settings

```toml
# node.toml
# clock_grace_minutes = 10
#   How long after a start the clock counts as unconfirmed where no witness exists. 0 to 60.
#   0 trusts a clock past the floor from the start.
# clock_synchronized_file = "/run/systemd/timesync/synchronized"
#   The file whose presence says a time client set the clock since boot. An empty string
#   means there is none. The default on Linux is the path above, and elsewhere an empty string.
```

- All three settings are in `node.toml`, because they describe the machine: which time client it
  runs, which servers that client asks, and how long it takes to boot. Another node of a cluster
  can run another time client.
- `clock_grace_minutes` is read into `u32` with the range 0 to 60. Past an hour, a time client that
  has not synchronized has another problem, and a longer window only keeps grace open for an
  attacker. The number is a guess until the homelab measures a boot. A task below records that
  measurement.
- `clock_synchronized_file` must be an absolute path. A relative path is refused, because its
  meaning depends on the working directory of the process. An empty string turns the witness off,
  the same way an empty string turns `metrics_listen` off.
- None of the three moves the cache generation, and none is part of `AnswerIdentity` (ADR-040). An
  answer they change is `Indeterminate`, and that state never reaches the snapshot or outlives 30
  seconds.

### The witness task

A task in the binary, `ariadne/src/clock.rs`, keeps `witnessed` current. Once a second it checks
whether the file that `clock_synchronized_file` names exists. It reads the path from the live
`node.toml` each time, so a new revision takes effect at the next second. The first time the file
exists, it calls `ClockGate::witness` and stops checking. `/run` is not cleared while the machine
runs, so the witness never goes away.

The task goes on reading the verdict once a second after that, only to log each change:

| Change                        | Level   | The line says                                                                          |
| ----------------------------- | ------- | -------------------------------------------------------------------------------------- |
| Start, `Unconfirmed`          | info    | No witness says a time client set the clock, and for how long grace applies            |
| Any verdict to `Wrong`        | warning | The clock reads earlier than this build, and signed names outside the grace names fail |
| `Wrong` with the witness seen | warning | The time client and this build disagree. One of the two times is wrong                 |
| To `Synchronized`             | info    | The witness says a time client set the clock, and validation is whole                  |
| `Unconfirmed` to `Assumed`    | warning | The window ended with no witness, and signatures are judged against the clock          |

The health endpoint does not check the file. `/api/health` needs no credential, and a file read on
each request is a lever anybody can pull. The same rule keeps the blocking report on pointers
(`04-blocking-and-first-deploy/02-atomic-list-compilation.md`). The report reads the atomic that the
task sets.

A check of a file once a second is one `stat` call. It is not a time client, and it sends nothing.

### The cache

`01-chain-of-trust.md` caps an Indeterminate entry at 30 seconds, `INDETERMINATE_TTL`, and the
snapshot never holds one. This file adds two rules for the entries the gate made:

1. **An entry the gate made is a miss once grace ends.** Where the verdict is `Synchronized` or
   `Assumed`, a hit on `Indeterminate(Undecided::Clock)` does not answer. So the first query after
   the clock is set validates again, and no client waits out the 30 seconds with a SERVFAIL. The
   pipeline reads the verdict once for such a hit, which is one comparison.
2. **An entry the gate made gets no stale window.** Serve-stale extends an answer past its TTL
   (`06-advanced-cache/01-serve-stale.md`). A stale window of three days makes a short deviation a
   long one.

Under `Wrong`, every validated name is an entry the gate made, signed or not. Even the proof that
a zone is unsigned carries signatures. Each entry lives 30 seconds. So a
busy house sends each name upstream twice a minute for as long as the clock stays wrong. That is
the cost of an honest answer, and the health report says why it is paid.

The aggressive use of cached denials in `03-denial-of-existence.md` (RFC 8198) reads Secure denials
alone. That file already fills no span while the gate does not trust the clock.

### The cache snapshot at a start

`06-advanced-cache/03-persistent-cache.md` loads the snapshot at a start and converts each
wall-clock expiry back into time left. With a clock behind the true time, every entry gains the
time the clock is behind. So the snapshot task in `ariadne/src/snapshots.rs` changes in three ways:

- **The load waits for a trusted clock.** Until the load, the one loop of the task also waits on a
  tick of one second that reads the verdict. At `Synchronized` or `Assumed` the wait ends and the
  load runs. Under `Unconfirmed` the wait ends at the first tick after the grace deadline. Under
  `Wrong` it has no end. The file then stays on disk for the
  start that has a trusted clock.
- **Nothing is written before the load.** A write before the load replaces a warm file with a
  cold cache. So a `Stop` job that arrives during the wait ends the task with no write. A `Delete`
  job still deletes, because a flush must reach the file, and the wait goes on.
- **Nothing is written while the verdict is `Wrong`.** The encoder turns each expiry into wall-clock
  seconds, and a wrong wall clock makes those seconds wrong. A tick under `Wrong` is skipped, and so
  is the write at a stop.

This is a deferred load. It is the task in `03-persistent-cache.md` that refuses a load while the
gate says the clock is wrong. `01-chain-of-trust.md` describes rule 6 of its snapshot rules as the
same deferred load.

### Trust anchors and negative trust anchors

`04-trust-anchors.md` already reads the gate in two places. Its tracker does not refresh while the
gate says the clock is implausible. Its write path refuses a new or changed negative trust anchor
then, because such a clock cannot say where a week ends. "Implausible" in both places means
`Clock::grace()` is true. The credit of that file is counted on the monotonic clock. It bounds a
clock that jumps ahead under `Assumed` or `Synchronized`, so this file adds nothing there.

### What was considered and rejected

- **Forgiving only the two times, with the cryptography still checked.** An earlier draft of this
  file did that for every name. Review found the flaw. A forgiven denial of a DS (Delegation Signer)
  record makes a zone insecure. An attacker who replays an old denial from before the zone was
  signed then forges any name in it, with no signature at all. So a forgiven time is not a
  replay-only risk. Grace for a few names with no validation is the smaller hole.
- **Grace for every name.** The same flaw, over the whole tree, for as long as the clock is wrong.
- **The kernel's own word.** Linux keeps a flag that says whether a time client synchronized the
  clock, and `adjtimex` reads it with no privilege. It is the best witness. But `rustix` 1.1 has no
  call for it, and the workspace denies `unsafe_code`. A new dependency for one call needs an ADR of
  its own (ADR-037). When `rustix` gains the call, it replaces the default file. A task below
  records that.
- **A last-seen time in the state root.** A file that records the newest good time is a second
  floor. systemd-timesyncd already keeps one, `/var/lib/systemd/timesync/clock`, and it moves the
  clock up to that time at boot. The `fake-hwclock` package does the same. A copy here adds a row to
  the storage layout. Also, a run with a clock far ahead writes a floor that refuses every later start.
- **The root's signatures as evidence.** The root key set carries a validity window of some weeks.
  A clock outside it is suspect. But an attacker on the path can replay an old root key set, which
  is genuine data. Where that opens grace, the attacker gets the window it wants. So a root key set
  that fails on its times counts in `refused` and logs a warning, and it opens nothing.
- **Grace with no end while the clock is unconfirmed.** A machine with a good RTC and no time
  client never gets a witness. There, grace with no end skips validation of the grace names for
  ever. The window ends it, and after that the clock is assumed right.
- **A witness that overrules the floor.** Then an attacker who moves an unauthenticated time client
  back past the build also gets the verdict `Synchronized`, and old signatures pass. The floor rule
  of "The evidence" makes a floor in the future rare instead.
- **Waiting for the time at start.** A unit ordered after `time-sync.target` starts after the time
  client synchronizes. That is the deadlock of "Why", written into systemd.

### What an operator sees

The health endpoint gains one object, always present:

```json
"clock": {
  "state": "unconfirmed",
  "grace": true,
  "witnessed": false,
  "now": 1789137416,
  "floor": 1788998400,
  "grace_left": 540,
  "graced": 3,
  "refused": 0
}
```

- `state` is the verdict, in lower case, and `grace` is `Clock::grace()`.
- `witnessed` says whether the witness file was seen. `true` beside `wrong` is the conflict of the
  log line above.
- `now` and `floor` are seconds since the Unix epoch. `now` is the clock the server reads.
- `grace_left` is the seconds left in the window, and it is present only under `unconfirmed`.
- `graced` counts grace names answered without validation since the start. `refused` counts the
  SERVFAILs the gate caused, and the sets refused on their times under `assumed`. A `refused` that
  grows under `assumed` says the clock is the likely cause.

`ariadne health` adds a part to its line where grace applies, such as
`ok, revision 12, 3 of 3 blocklists serving, clock unconfirmed: time servers answer unvalidated`.
The exit code does not change. A restart does not set a clock, so a supervisor that restarts over
this restarts for ever. That is the reason the blocking report gives for the same rule.

Prometheus reads a gauge `dns_clock_state`, with the verdict as a label and 1 on the current one.
It also reads two counters, `dns_dnssec_clock_graced_total` and `dns_dnssec_clock_refused_total`.

### chrony and systemd-timesyncd

The server does not talk to either. The manual says four things:

- **systemd-timesyncd needs nothing.** The default witness is its file, and the default grace names
  hold its fallback servers.
- **chrony needs one unit.** A unit orders itself after `chronyd.service`, runs
  `chronyc waitsync`, and creates a file under `/run`. It is a simple unit that stays active, not
  a oneshot, because a boot waits for a oneshot to end. `clock_synchronized_file` then names that
  file. `packaging/` ships the unit. chrony can also use NTS (Network Time Security,
  [RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915)), which authenticates the time. NTS is
  the answer to the attacker who moves the clock, and it belongs to the time client. Its key
  exchange server needs an entry in `clock_grace_names`.
- **Every name the time client asks for belongs in `clock_grace_names`.** Read them from
  `/etc/systemd/timesyncd.conf` or `/etc/chrony/chrony.conf`.
- **The unit of this server must not wait for the time.** An `After=time-sync.target` with
  `systemd-time-wait-sync.service` enabled is the deadlock. A test holds `packaging/ariadne.service`
  free of it.

A container shares the host's clock and kernel. The host's witness reaches it by a read-only mount
of `/run/systemd/timesync`. The example compose file carries that mount.

### What this file needs from the other five

The joint review of the phase settled these. Each file states its own half.

| From                         | Settled                                                                                                                                                                                                                                  |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `01-chain-of-trust.md`       | `Wall` has the three variants above. `Wall::Unconfirmed` turns a failure on the times alone into `Indeterminate(Undecided::Clock)`, and caps a Secure set at `INDETERMINATE_TTL`                                                         |
| `01-chain-of-trust.md`       | Only `Indeterminate(Undecided::Clock)` goes through this file's table, by the question's name, and gets the data or SERVFAIL. A deleted trust point is `04-trust-anchors.md`'s                                                           |
| `01-chain-of-trust.md`       | The snapshot's clock wait is a deferred load, as this file describes it                                                                                                                                                                  |
| `01-chain-of-trust.md`       | A hit on `Indeterminate(Undecided::Clock)` is a miss once `Clock::grace()` is false, and such an entry gets no stale window                                                                                                              |
| `02-signature-validation.md` | A failure on the times reported apart from every other failure, so `Wall::Unconfirmed` can tell them apart. `SerialTime` from one `u32`                                                                                                  |
| `03-denial-of-existence.md`  | No span filled while `Clock::grace()` is true. That file already says so                                                                                                                                                                 |
| `04-trust-anchors.md`        | "Implausible" read as `Clock::grace()` in the tracker and in the write path of a negative trust anchor                                                                                                                                   |
| `06-extended-dns-errors.md`  | Code 5 with the grace text on a grace answer, and code 14 with the refusal text on the gate's SERVFAIL. Both texts come from this file. That file reads `ariadne_core::clock::Clock`, and rebuilds both codes from the state at each hit |

## Tasks

- [x] `ariadne_core::clock`: `ClockGate`, `Clock` and `ClockReport`, with a unit test per row of
      the verdict table, and a test that `shorten` never moves the deadline later.
- [x] `ariadne/build.rs`: `ARIADNE_CLOCK_FLOOR`, the earlier of `SOURCE_DATE_EPOCH` and the build
      clock, less one day. `cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH`. A test holds the floor
      earlier than the clock of the test run and later than 2026-09-01. The test is in
      `ariadne/src/clock.rs`, beside `clock::floor`, which reads the value.
- [x] `packaging/Dockerfile` takes `SOURCE_DATE_EPOCH` as a build argument, and the two image
      workflows pass the time of the commit they build. The unit job of `packaging.yml` sets it
      for its `cargo build` too. What was built: an `ARG` in the build stage, before `cargo
      build`. The build context holds no `.git`, so the workflow reads the time and passes it. An
      empty value parses as no value, and the floor then comes from the build clock. A test in
      `ariadne/tests/packaging.rs` holds the `ARG` before the build.
- [ ] The release workflow sets `SOURCE_DATE_EPOCH` in the same way (needs the release workflow,
      which does not exist yet).
- [x] `clock_grace_names`, `clock_grace_minutes` and `clock_synchronized_file` in `node.toml`, read
      in `crates/config/src/raw.rs` with the rules above, and carried into the checked node
      settings. A test says none of them moves the cache generation. None of the three is in
      `AnswerIdentity`, whose destructure names every field, so that holds by construction.
      `clock_synchronized_file` has one default on every platform: where the file never appears,
      the window ends and the verdict is `Assumed`, which `clock_grace_minutes = 0` gives at once.
      An empty string alone still waits out the window. The file
      of the default text and the code cannot state two defaults.
- [x] `manual/configuration.md`: the three rows, in the same commit as the settings.
- [x] `ariadne/src/clock.rs`: the witness task and its five log lines. The binary builds the gate
      at the start and hands one `Arc<ClockGate>` to the pipeline, the resolver, the API and the
      snapshot task. `shorten` on each new revision. The gate starts with the longest window a
      revision asks for, `Node::LONGEST_GRACE`, because `shorten` only moves the deadline
      earlier. What was built: the gate goes to the query
      path inside `resolver::Validator`, which `Settings::dnssec` carries, and `settings_for`
      shortens the window with each revision. The API and the snapshot task read it with their own
      tasks of this file.
- [x] `resolver::wall::Wall` and `Wall::of`, with a test per cell of its table (needs `Trust`
      from `01-chain-of-trust.md` and `SerialTime` from `02-signature-validation.md`). ADR-053
      records the design.
- [x] The grace name test: a name at or below an entry, matched on labels, not on text. It is
      `resolver::wall::grace_name`.
- [x] `Wall::Unconfirmed` in the chase: a failure on the times alone becomes
      `Indeterminate(Undecided::Clock)`, and a Secure set is capped at `INDETERMINATE_TTL` (needs
      the chase of `01-chain-of-trust.md`). The constant is `cache::INDETERMINATE_TTL`, where the
      cache write of `01-chain-of-trust.md` reads it too.
- [x] The response for `Indeterminate(Undecided::Clock)`: data for a grace name, SERVFAIL for any
      other, and the two counts. `graced` in `pipeline` holds it, before the writer's table of
      `01-chain-of-trust.md`. A client with CD set asked for the data, so it gets it whatever the
      clock says, and that answer counts as graced. The two counters are
      `dns_dnssec_clock_graced_total` and `dns_dnssec_clock_refused_total`, and the gate's own
      counts feed the health report. Review by Codex added three rules. The name matched is the
      name the client asked about. A verdict that holds a set of another `Indeterminate` reason is
      not this file's. And a CD query counts nothing, because it is not validated. It also found
      that the store of tailored answers dropped the state, so an answer of one network skipped the
      gate. That store keeps the state now.
- [x] The two texts on codes 5 and 14. `Clock::grace_text` and `Clock::refusal_text` hold them,
      and `Validation::extended_error` picks them. They reach the wire with the `pipeline` task of
      `06-extended-dns-errors.md`. What was built: `written` reads the gate again for an answer
      the gate made. A CD client gets no code, because the gate did not act for it.
- [x] A hit on an entry the gate made is a miss once grace ends, and gets no stale window.
      `DnsService::decided` reads the verdict once for such a hit, which is one comparison, and the
      stale read drops such an entry. With validation off nothing made one, so a stored entry of an
      older generation still answers. A later review found that the store of tailored answers
      skipped this rule. `DnsService::tailored` now reads `decided` too.
- [x] The snapshot task: the wait before the load, a `Stop` during the wait writes nothing, a
      `Delete` during the wait deletes, and no write under `Wrong`. Tick the clock gate task of
      `06-advanced-cache/03-persistent-cache.md` in the same commit. What was built: the wait is a
      state of the one loop of `run` in `ariadne/src/snapshots.rs`, not a loop before it. A tick
      skipped in the wait or under `Wrong` still moves the time of the next write. A revision that
      turns the snapshot off in the wait deletes the file, and the end of the wait then loads
      nothing. Review by Codex found that a flush in the wait clears memory before its `Delete`
      job runs. A load between the two brings the flushed names back. The task now reads the
      flush count before the wait, and the restore stops at any flush since. The tick and the stop
      ask one function, `writes`, whether a write runs. Three tests use a real `ClockGate`.
- [x] `clock` in `Health` in `crates/api/src/routes.rs`, with its example, and `manual/api.md`
      regenerated from it. What was built: `ClockHealth`, filled by `clock_health` from one
      `ClockGate::report`. `ApiState::clock` carries the gate, and it is `None` only where a test
      builds the state by hand, so the object is absent there. The report reads atomics, so the
      object adds no file read to the route. The route still reads `last_failure` from SQLite, as
      it did before. No test counts file reads, and Testing says why. `Clock::as_str` gives the
      word, and `Clock::ALL` lists the four verdicts for the gauge. Under `assumed`, the pipeline
      counts an answer whose signatures failed on their times as refused, in `graced` in
      `crates/pipeline/src/lib.rs`.
- [x] `ariadne health`: the clock part of the line, with the exit code unchanged, and
      `manual/cli.md` in the same commit. What was built: `health_line` in `ariadne/src/cli.rs`,
      with a unit test. `unconfirmed` and `wrong` get a part, and `synchronized` and `assumed`
      get none, because they are the normal case.
- [x] The gauge `dns_clock_state` and the two counters. What was built: the counters landed with
      the response task above. The gauge is `telemetry::CLOCK_STATE`, with the label `state`. The
      watch task of `ariadne/src/clock.rs` sets all four labels each second, rather than on a
      change, because the exporter can start after the first verdict.
- [x] `packaging/ariadne-clock-chrony.service`, the unit for chrony. The compose example
      mounts `/run/systemd/timesync` read-only. A test holds `packaging/ariadne.service` free of
      `time-sync.target`. What was built: the unit is `Type=simple` with `RemainAfterExit=yes`,
      rather than a oneshot, because a boot target waits for a oneshot to end. One `sh -c` line
      runs `chronyc waitsync` and then `touch`, because the `ExecStartPost` of a simple unit runs
      at the start of the process. `RuntimeDirectoryPreserve=yes` keeps the directory across a
      restart of the unit, because a container mount holds the directory it found at its start.
      The unit runs as root with no capability rather than as a dynamic user, because systemd
      moves the preserved directory of a dynamic user. chronyc asks over the local UDP port with
      `-h 127.0.0.1,::1`, because the Unix socket of chronyd needs a directory the unit cannot
      write. Review found that the manual promised an empty `clock_synchronized_file` a trusted
      clock at once, and it now names `clock_grace_minutes = 0` as well. Four tests in `ariadne/tests/packaging.rs`
      hold the unit, the compose mount, the server unit and the build argument.
- [x] `manual/install.md`: the time client, with systemd-timesyncd, chrony and the container
      mount, the grace names, and the warning about `time-sync.target`.
- [x] `manual/troubleshooting.md`: a SERVFAIL with code 14 and each refusal text, a time server
      answered with code 5, the conflict between the witness and the build, and the `clock` object
      of the health report.
- [x] `docs/00-project/02-decisions.md`: ADR-053, the clock gate and the grace policy.
- [x] `docs/00-project/03-rfc-index.md`: RFC 4035 stays `partial`, with this file as the owner of
      the deviation for the grace names.
- [x] `docs/99-reference/glossary.md`: "clock gate", "grace name" and "witness file".
- [x] `docs/00-project/05-storage-layout.md`: the `node.toml` row names the time client among what
      it holds. No new file.
- [ ] Measure a cold boot of the homelab Raspberry Pi: the seconds from the start of this server to
      the witness. Record them in `docs/99-reference/benchmarks.md` and set the default of
      `clock_grace_minutes` from them (needs the homelab deployment).
- [ ] Replace the default witness with the kernel's flag once `rustix` exposes `adjtimex` (needs a
      `rustix` release. A feature other than `fs` needs an ADR).

## Testing

**The gate.** Every test passes the wall clock and the monotonic clock as arguments.

- **Each verdict.** A wall clock one second before the floor is `Wrong`, with the witness seen and
  without it. One second after the floor, with no witness, is `Unconfirmed` before the deadline and
  `Assumed` one second past it. The witness makes it `Synchronized`.
- **A window of 0 minutes** is never `Unconfirmed`.
- **The deadline only moves earlier.** `shorten` to 5 minutes at minute 7 gives `Assumed` at once.
  `shorten` to 60 minutes at minute 20 of a 10-minute window still gives `Assumed`.
- **A clock that goes back below the floor** turns `Synchronized` into `Wrong`.

**`Wall` and the chase.** A signed zone fixture with fixed Inception and Expiration fields, and a
wall clock the test picks.

- **Each cell of the `Wall::of` table**, for a grace name and for another name.
- **A grace name asks no chain question.** The test upstream counts the queries and sees the data
  query alone.
- **Under `Unconfirmed`, a current signature makes a Secure set** with AD, capped at 30 seconds.
- **Under `Unconfirmed`, an expired signature** gives `Indeterminate(Undecided::Clock)` and not
  Bogus. A changed byte of the signature still gives Bogus.
- **Under `Checked`, an expired signature is Bogus** with code 7.
- **An entry below a grace name matches, and a sibling does not.** `2.debian.pool.ntp.org` is a
  grace name. `evilpool.ntp.org` and `pool.ntp.org.example` are not.

**What a client sees.**

- **A grace name under `Wrong`** answers with its data, AD clear, code 5 and the grace text. With
  DO set, it carries its signatures.
- **Another signed name under `Wrong`** answers SERVFAIL with code 14 and the refusal text.
- **A query with CD set** gets the data and no code from the gate, under every verdict.
- **A name in a zone this server holds** and a name under `dnssec = "insecure"` answer as they do
  with a trusted clock.

**The cache.**

- **An entry the gate made is a miss once grace ends.** The test sets the witness between two
  queries, and the second one goes upstream.
- **An entry the gate made is not served stale**, with every upstream silent.
- **A Secure entry stored under `Unconfirmed`** is gone at 31 seconds.

**The snapshot task.**

- **The load waits.** A start under `Unconfirmed` loads nothing until the witness file appears in a
  temporary directory, and then loads the file.
- **A stop during the wait writes nothing.** The file on disk keeps its bytes.
- **Under `Wrong`, the task neither loads nor writes**, and a `Delete` during the wait still
  deletes.

**The report.** The `clock` object follows the gate in each state, with `grace_left` only under
`unconfirmed`, and `witnessed` beside `wrong` for the conflict. A second test reads the object
through `/api/health` for one state. A plan counted the file reads of 100 requests. That test was
not built, because the route reads `last_failure` from SQLite on each request, and the object
reads no file. Under `assumed`, a failure on the times counts as refused, and a grace name gets no
grace.

**On a machine.** On a test virtual machine, not the homelab, with time synchronization turned off:

```bash
# Wrong: a clock before this build.
sudo timedatectl set-ntp false
sudo date -s '2024-01-01 00:00:00'
dig @127.0.0.1 -p 5300 +dnssec 2.debian.pool.ntp.org A   # data, AD clear, code 5
dig @127.0.0.1 -p 5300 +dnssec example.com A             # SERVFAIL, code 14
ariadne health --data-dir ./data --json | jq .clock

# Synchronized: the time client resolves its servers through this server and sets the clock.
sudo timedatectl set-ntp true
sleep 30
dig @127.0.0.1 -p 5300 +dnssec example.com A             # AD set
```

The test changes the clock of a test machine by hand, and the time client resolves its servers
through this server. That is the deadlock of "Why", and the test proves it ends. The server itself
never changes the clock, and the test also checks that the process holds no `CAP_SYS_TIME`.

**Against Unbound.** The differential test of this phase runs with the clock synchronized. Under a
wrong clock, Unbound answers SERVFAIL for a time server where this server answers it. The test lists
that difference as expected rather than as a failure. The exit criteria run after the witness
appears, or with `clock_grace_minutes = 0`, so that a known-bad zone fails as the criteria say.

## References

- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 5.3.1 - the two time rules.
  Also section 3.2.2 on CD and a wrong clock, and section 4.7 on clock skew as a lasting failure.
- [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) section 5 on the Indeterminate state,
  and section 6 on a resolver allowing for its own clock being wrong.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 3.1.5 - the two time fields and
  their serial arithmetic.
- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) sections 4.6 and 4.15 - codes 5 and 14.
- [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) - the hold-down timer that a wrong
  clock breaks, owned by `04-trust-anchors.md`.
- [RFC 8915](https://datatracker.ietf.org/doc/html/rfc8915) - Network Time Security, which chrony
  can use to authenticate the time it sets.
- [systemd-timesyncd](https://www.freedesktop.org/software/systemd/man/latest/systemd-timesyncd.service.html) -
  the file `/run/systemd/timesync/synchronized`, and the clock file it keeps across boots.
- [chrony](https://chrony-project.org/documentation.html) - `chronyc waitsync`.
- [dnsmasq](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html) - `--dnssec-no-timecheck`,
  which skips the time checks until the clock is set. It is the precedent this file narrowed.
- `00-phase.md` - the read-only gate, and the rejection of an embedded time client.
- `06-advanced-cache/03-persistent-cache.md` - the snapshot load that waits for the gate.
- `06-advanced-cache/01-serve-stale.md` - the stale window an entry the gate made does not get.
- `16-ops-polish/00-phase.md` - where serving NTP is decided again, with a new ADR.
- ADR-001 (crypto primitives), ADR-009 (a validation state on every entry), ADR-011 (an enum
  rather than a flag), ADR-030 and ADR-037 (what the foundation crates are) in
  `00-project/02-decisions.md`.
- ADR-053 in `00-project/02-decisions.md`: the clock gate and the grace policy.
