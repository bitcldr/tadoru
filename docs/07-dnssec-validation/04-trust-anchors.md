# Trust anchors

Tracked in [#62](https://github.com/bitcldr/tadoru/issues/62).

## What

A trust anchor is a key a validator trusts without proof. Every DNSSEC (Domain Name System
Security Extensions, [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033)) chain starts at
one. For the public tree that is the key of the root zone that signs the root's other keys. This
file owns four things:

1. **Where the root anchor lives.** A list of keys ships inside the build. A file under the state
   root records what this server learned about them since.
2. **How the anchor changes.** The root replaces its key every few years. The server follows it by
   the automated method of [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011), with no
   operator action.
3. **The rollover simulation.** An exit criterion of this phase asks for a test that plays a whole
   key rollover on a clock the test controls.
4. **Negative trust anchors.** An NTA (negative trust anchor,
   [RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646)) is a name an operator turns
   validation off for, because its chain is broken. This file decides that it is a list of its
   own in `server.toml`, with an end time on every entry.

`01-chain-of-trust.md` owns the walk from an anchor down to an answer. This file owns only the
top of that walk and the names it skips.

## Why

A validator with no anchor proves nothing. A validator with the wrong anchor proves nothing either,
and it answers SERVFAIL (server failure) for every signed name. The root's key is the one key every
public answer depends on.

That key changes. The root KSK (key signing key) of 2017, key tag 20326, signs the root's key set
today. Its successor, KSK-2024 with key tag 38696, is in the root zone since 11 January 2025. It
starts to sign the root's key set on 11 October 2026, two weeks after this file was written. A
server that trusts only the 2017 key then fails every signed name on the internet. A key built into
the binary is not enough on its own, because a Raspberry Pi in a cupboard runs one build for years.

Negative trust anchors exist for the other direction. A zone operator publishes a DS (Delegation
Signer) record that matches no key, or lets a signature expire. Every validating resolver then
answers SERVFAIL for that zone, and the zone's owner is the only one who can fix it. An operator of
this server who found the mistake needs a way to answer the zone anyway, for a limited time.
The answer also has to say so, which is the last exit criterion of this phase.

## Spec

This file writes "requires" where a document is binding and "recommends" where it gives advice.

### The root's anchor ([RFC 9718](https://datatracker.ietf.org/doc/html/rfc9718))

IANA (Internet Assigned Numbers Authority) publishes the root anchors at
`https://data.iana.org/root-anchors/root-anchors.xml`. RFC 9718 gives the format, and it obsoletes
RFC 7958. Each entry holds a key tag, an algorithm, a digest type and a digest. The 2025 form of
the file also holds the public key and the DNSKEY flags. Each entry carries `validFrom`, and can
carry `validUntil`. The RFC recommends that nobody use an entry outside that range.

The file of 2026-09-27 holds three entries:

| Key      | Key tag | Algorithm      | Valid from | Valid until | DS digest, SHA-256                                                 |
| -------- | ------- | -------------- | ---------- | ----------- | ------------------------------------------------------------------ |
| KSK-2010 | 19036   | 8, RSA/SHA-256 | 2010-07-15 | 2019-01-11  | `49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5` |
| KSK-2017 | 20326   | 8, RSA/SHA-256 | 2017-02-02 |             | `E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D` |
| KSK-2024 | 38696   | 8, RSA/SHA-256 | 2024-07-18 |             | `683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16` |

Both live keys carry flags 257: the ZONE bit and the SEP (secure entry point) bit.

### Automated updates (RFC 5011)

RFC 5011 lets a zone add and remove its own trust anchors. A resolver accepts a new key only after it
saw the key for 30 days, inside key sets that an anchor it already trusts signed. So a thief of the
current key cannot add a key of their own quietly. The zone's owner has 30 days to see it and revoke
the stolen key.

**The REVOKE bit.** Bit 8 of the DNSKEY flags is REVOKE, value 0x0080 (section 3). A key with that
bit set, which signs the key set itself, is revoked. RFC 5011 section 2.1 requires that a resolver
then use it for nothing but checking that one signature, and treat the revocation as permanent. The
bit changes the flags, so it changes the key tag: a revoked key has a tag of its own.

**The states** (section 4):

| State   | Means                                                                        |
| ------- | ---------------------------------------------------------------------------- |
| Start   | Not a trust anchor, and not seen yet                                         |
| AddPend | Seen with the SEP bit, in a validated set, and waiting out the add hold-down |
| Valid   | A trust anchor                                                               |
| Missing | Still a trust anchor, but absent from the last validated set                 |
| Revoked | Revoked, and never trusted again                                             |
| Removed | Revoked and gone long enough to forget                                       |

**The events:**

| From    | Event   | To      | The event is                                                   |
| ------- | ------- | ------- | -------------------------------------------------------------- |
| Start   | NewKey  | AddPend | A validated set holds a SEP key the resolver does not know     |
| AddPend | KeyRem  | Start   | A validated set does not hold the key                          |
| AddPend | AddTime | Valid   | The key was in every validated set for the whole add hold-down |
| Valid   | KeyRem  | Missing | A validated set does not hold the key                          |
| Valid   | RevBit  | Revoked | The key has REVOKE set and signs the set                       |
| Missing | KeyPres | Valid   | The key is back in a validated set                             |
| Missing | RevBit  | Revoked | The same revocation                                            |
| Revoked | RemTime | Removed | The revoked key was absent for the remove hold-down            |

**The timers** (section 2.4):

- The add hold-down is 30 days, or the original TTL (time to live) of the first key set that held
  the new key, whichever is longer. Its purpose is that the resolver sees at least two validated key
  sets with the new key. The RFC requires that the key not become an anchor before the hold-down
  ends and a validated set with the key arrives after that.
- The remove hold-down is 30 days. It is bookkeeping and not a security bound.

**The refresh** (section 2.3). The RFC requires that the resolver ask the trust point for its key
set on a schedule:

```text
queryInterval = MAX(1 hour, MIN(15 days, 1/2 * OrigTTL, 1/2 * RRSigExpirationInterval))
retryTime     = MAX(1 hour, MIN(1 day,   1/10 * OrigTTL, 1/10 * RRSigExpirationInterval))
```

`OrigTTL` is the original TTL of the key set. `RRSigExpirationInterval` is the time from the fetch
to the expiration of its signature. The retry applies after a failed query, and the RFC requires
that the resolver repeat it until it succeeds.

**Limits.** Section 2.4.3 requires room for at least five SEP keys per trust point.

**Deletion** (section 5). A trust point whose every anchor is revoked is deleted. It is then treated
as though it was never configured. The data below it is insecure where no trust point above it
exists, and the root has none above it.

### Negative trust anchors (RFC 7646)

An NTA is a name at and below which a validator does not validate. RFC 7646 is informational, and
its rules are these:

- An NTA is for a limited time. The RFC requires this in section 2.1, and it recommends that the
  operator set an end date and time on each one.
- Use of an NTA is never automatic (section 2.1). A person decides it, after checking that the
  failure is a mistake and not an attack (section 2).
- An NTA covers its name and the names below it. It never changes the validation of a name above it
  or in another branch of the tree (section 2.1).
- An NTA at a node that also has a positive trust anchor wins over that anchor (section 3).
- An NTA expires by itself at the end of its lifetime, and the RFC requires this (section 4). It
  recommends a lifetime of a week at most.
- While an NTA stands, the RFC recommends that the resolver try to validate the name again, and
  recommends a query for the SOA (start of authority) record of the name as the test. An answer
  that validates, or a NODATA answer with a valid proof, means the NTA can end. It recommends this
  test by default, and it notes that an operator can want to turn it off: a zone whose SOA
  validates can still have a broken `www` (section 4).
- Where an NTA ends, the RFC recommends that the resolver remove every cached entry at and below
  its name (section 4).

[draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta)
(version 01, July 2026) gives Extended DNS Error 33, "Negative Trust Anchor". An answer produced
while an NTA covers it carries the code, with readable text and no private information.
`06-extended-dns-errors.md` owns the code, the text and the option.

### What this file does not take

- **Trust anchor signaling** ([RFC 8145](https://datatracker.ietf.org/doc/html/rfc8145)). A
  resolver can tell the root which key tags it trusts, by a query for `_ta-<tags>`. It is optional.
  It leaks a fact about this house's resolver to the root's servers for the root's statistics, and
  the house gains nothing from it.
- **The root key sentinel** ([RFC 8509](https://datatracker.ietf.org/doc/html/rfc8509)). A resolver
  answers the special names `root-key-sentinel-is-ta-<tag>` in a way that says which keys it
  trusts. It is optional, and the health endpoint gives an operator the same fact directly.
- **Anchors for other names.** A private signed zone with its own anchor is the one case for them.
  A zone this server holds is answered before any validation, and phase 13 signs those zones. No
  other case is in this phase, so no setting takes an anchor.

## Design

Four places change.

| Crate or file   | What it gets                                                                              |
| --------------- | ----------------------------------------------------------------------------------------- |
| `resolver`      | `anchors`: the built-in keys, `TrustAnchors`, and `Tracker`, the RFC 5011 states. Pure    |
| `tadoru` (bin) | `anchors.rs`: the task that asks for the root's keys, and reads and writes the state file |
| `core`          | `NegativeAnchor` and `NegativeAnchors`, beside `Forwards`                                 |
| `config`        | `[[negative_trust_anchor]]` in `server.toml`, and its refusals                            |
| `pipeline`      | The NTA test on each resolved answer, the flush at each start and end, and the probe      |

### The built-in keys

`resolver::anchors::ROOT_ANCHORS` holds KSK-2017 and KSK-2024, the way `priming::ROOT_HINTS` holds
the root's addresses. Each entry holds what `root-anchors.xml` holds for the key:

```rust
/// One root key as IANA publishes it (RFC 9718).
pub struct BuiltIn {
    /// The name IANA gives the key, such as `KSK-2024`, for a log line.
    pub label: &'static str,
    /// The DNSKEY flags, 257 for both keys: `zone_key` and `secure_entry_point` set.
    pub flags: DnskeyFlags,
    /// `Algorithm::RSASHA256`, which is 8, for both keys.
    pub algorithm: Algorithm,
    /// The public key in base64, as the file writes it, so a reviewer compares it by eye.
    pub public_key: &'static str,
    /// `validFrom`, in seconds since 1970.
    pub valid_from: u64,
    /// `validUntil` where the file gives one. Neither live key has one today.
    pub valid_until: Option<u64>,
}

pub const ROOT_ANCHORS: [BuiltIn; 2] = [/* KSK-2017, KSK-2024 */];
```

The key goes in whole, not as a DS digest. A digest needs the DNSKEY to check against. So a validator
that holds only the digest fetches the key set before it can use its anchor. The whole key matches
at once. A test holds each entry to IANA's own numbers. It computes the key tag and the SHA-256 DS
digest of the entry, and compares them with the hand-written literals of the table above. So an
error in copying the base64 fails the build.

KSK-2010 stays out. Its `validUntil` is in 2019, and RFC 9718 recommends against using it. Where IANA
gives `validUntil` to KSK-2017 after its revocation, the next refresh of this list copies it. A start
past that time then moves the key to Removed, whatever state the file holds for it. So a `validUntil`
in the build is a revocation the build knows about.

Refreshing the list is a task like refreshing the hints. Fetch the file, check its signature, copy the
entries, and change the date in the comment.

What was built, in `crates/resolver/src/anchors.rs`: `BuiltIn` and `ROOT_ANCHORS` as above, from
the file of 2026-09-27, and a test that holds each key to IANA's key tag and SHA-256 digest. RFC
9718 is `partial` in the RFC index for this part. The entries and the rule of their validity range
are built. The refresh of the list from the published file is a task by hand.

Review changed three things in what follows. `TrustAnchors` is opaque, with crate-private
constructors, so no caller outside `resolver` can make an empty list or `Deleted` by mistake. The
range of a key is closed at both ends, so a key is valid at its `validUntil` itself. And the NTA
list below differs in two points. `covering` takes the time and passes over an ended entry before
it takes the longest. So an ended entry never hides one above, even between two publications. A
lift names the whole entry, so an entry written again with any change is a new one.

A later review found that the binary built the list once, from the wall clock at the start. A
board with no clock battery starts in 1970, before the `validFrom` of both keys. The list was then
empty, and every signed name failed until a restart. The binary now reads the later of the wall
clock and the build floor of `05-clock-sanity-gate.md`, which `clock::floored` gives. A test in
`tadoru/src/clock.rs` starts the list at 1970 and gets both keys.

### What the validator reads

```rust
/// What the root's trust point is now.
///
/// A key matches a DNSKEY where the algorithm and the public key are equal. The flags and the key
/// tag play no part, because the REVOKE bit changes both, and a revoked key has to match the anchor
/// it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustAnchors {
    /// Every tracked key in Valid or Missing. Can be empty, and empty trusts nothing, so every
    /// answer is bogus.
    Keys(Vec<AnchorKey>),
    /// Every anchor was revoked by its own signature (RFC 5011 section 5).
    Deleted,
}

impl TrustAnchors {
    /// Whether this DNSKEY is one of the anchors, and so can sign the root's key set.
    /// Never for a key with REVOKE set (RFC 5011 section 2.1), and never under `Deleted`.
    pub fn trusts(&self, key: &Dnskey<'_>) -> bool;
    /// The key tags, for the health endpoint and a log line.
    pub fn tags(&self) -> Vec<u16>;
}
```

`Deleted` is a variant rather than an empty list, because the two fail in opposite directions. An
empty list is what a lost file, an old build, or a bug gives, and it fails closed. `Deleted` is what
one event gives: the last Valid or Missing key revoked by its own signature. That event alone fails
open. So no path but that event can reach it.

`Dnskey`, `DnskeyFlags` and `Algorithm` are the types `01-chain-of-trust.md` adds to `dns-proto`.
This file names the flags by their accessors there: `zone_key`, `secure_entry_point` and `revoke`.
The text writes ZONE, SEP and REVOKE, which are the RFC's names for the same three bits. The binary
builds one
`Anchors` handle at start: an `ArcSwap<TrustAnchors>`, the same kind of pointer the snapshot of a
generation uses. The anchor task writes it, and the validator reads it lock-free once per validation
of the root's key set. A key set validated before a change keeps its state in the cache until its TTL
ends, with one exception, which a section below gives.

### The tracker

`Tracker` is the RFC 5011 state of the root, as a value. It does no IO and reads no clock. Each call
takes the time as an argument, the way the cache methods do, so the tests move 30 days in a
microsecond.

```rust
/// One key the root published, and where it is in RFC 5011 section 4.
pub enum KeyState {
    /// Waiting out the add hold-down.
    AddPend {
        first_seen: SystemTime,
        /// The longer of 30 days and the original TTL of the first set that held the key.
        hold_down: Duration,
        /// How much of the hold-down this server saw pass. See "The credit" below.
        credit: Duration,
        /// The anchors whose signatures validated the sets that held this key (RFC 5011
        /// section 2.2). Never empty, and 8 at most.
        introduced_by: Vec<AnchorKey>,
    },
    Valid,
    Missing,
    /// `absent_since` starts where the revoked key leaves the set, which starts RemTime.
    Revoked { absent_since: Option<SystemTime> },
    Removed,
}

pub struct Tracker {
    keys: Vec<(AnchorKey, KeyState)>,
    /// Set by one event only: the last Valid or Missing key revoked.
    deleted: bool,
    /// The wall time of the last validated set, for the credit of the first set after a start.
    last_success: Option<SystemTime>,
    /// From the last validated set, for the two formulas of section 2.3.
    original_ttl: Ttl,
    signature_expiration: Option<SystemTime>,
}

impl Tracker {
    /// The built-in keys, each in Valid, for a first start with no file.
    pub fn seeded(now: SystemTime) -> Self;
    /// One fetched key set, with its signatures. What changed, so the caller knows what to write
    /// and whether to flush.
    pub fn observe(
        &mut self,
        now: SystemTime,
        elapsed: Option<Duration>,
        set: &RecordSet,
        support: Support,
    ) -> Observed;
    /// The anchors this state gives, for the validator.
    pub fn anchors(&self) -> TrustAnchors;
    /// When to ask again after a set that validated, and after a failure.
    pub fn refresh_after(&self, now: SystemTime) -> Duration;
    pub fn retry_after(&self, now: SystemTime) -> Duration;
}

/// What one set did to the anchors. The larger of two effects decides.
pub enum Effect {
    Unchanged,
    /// A key became Valid.
    Added,
    /// A trusted key revoked itself, so the caller flushes everything.
    Revoked,
}

pub enum Observed {
    /// A trusted key signed the set, so the refresh timer applies.
    Validated(Effect),
    /// No trusted key signed the set, so the retry timer applies. A revocation still counts.
    Unvalidated(Effect),
    /// A bound ended a check. The tracker is as it was before the call.
    Spent(CryptoLimit),
}
```

A `RecordSet` in this code carries its own signatures, so `observe` takes one set. The plan gave it
a second set for the signatures. The tracker keeps `last_success` rather than the monotonic time of
the last set, because the task passes that time as `elapsed`. `observe` works on a copy and keeps it
only where no bound ended a check. So a set of planted signatures changes nothing.

The names `AddPend`, `Valid`, `Missing`, `Revoked` and `Removed` are the RFC's own. A reader of
section 4 then greps a state and lands on it. The Start state has no variant, because a key in Start
is a key the tracker does not hold.

`observe` runs five steps, in this order:

1. **Revocations.** A key in the set with REVOKE set, whose own signature over the set verifies, is
   revoked. A tracked key it matches goes to Revoked from AddPend, Valid or Missing. RFC 5011 has no
   edge from AddPend, and a pending key that revokes itself is refused for ever rather than sent back
   to Start. This step needs no other anchor, because only the key's own private key can make
   that signature. Where the last Valid or Missing key goes this way, the trust point is `Deleted`.
   A pending key whose every introducer is now Revoked goes back to Start, and its credit with it.
   RFC 5011 section 2.2 gives that reset: the keys that vouched for it are the ones that were stolen.
2. **Validation.** The set is validated where one signature over it verifies with a key that is Valid
   or Missing, and not revoked. The signature's inception and expiration are held to `now`. Without
   such a signature, the steps below do not run, and `observe` answers `Observed::Unvalidated`. That
   is a failed refresh, so the retry timer applies. The tracker tries each anchor alone, so the
   introducer is the key that signed, also where two anchors share a key tag. After a validated set,
   a revoked key the tracker does not hold is recorded as Revoked, so it never enters AddPend later.
   The plan recorded it in step 1. But anybody can make a key and revoke it, so an unvalidated set
   then fills the second bound below.
3. **The keys in the set.** Only a key with `zone_key` and `secure_entry_point` set and `revoke`
   clear takes part. RFC 5011 section 4 asks only that the key is in the set, so this is narrower. A
   pending key that the root publishes once without the SEP bit is absent, and loses its credit. A
   key the tracker does not hold enters AddPend, with the validating anchor as its introducer. A
   pending key gains credit, adds the validating anchor to its introducers, and becomes Valid where
   the credit reaches its hold-down. A Missing key becomes Valid again. A Revoked or Removed key stays
   as it is.
4. **The tracked keys not in the set.** A pending key is dropped, which is Start. A Valid key becomes
   Missing. A Revoked key sets `absent_since` where it is not set yet, and becomes Removed after 30
   days of that. For a Revoked key, any key of its public key counts as present, whatever its flags,
   because a revoked key comes back with REVOKE set.
5. **The timers.** `original_ttl` and `signature_expiration` take the values of this set.

A key set with many keys cannot grow the tracker. At most 8 keys are in AddPend, Valid or Missing
together, which is more than the five section 2.4.3 requires. A new SEP key past that bound is not
tracked, and a log line names it. A revoked key that the tracker does not hold takes one of 8 more
places, in Revoked or Removed. Where they are full, the oldest Removed key goes first, and without
one, a log line names the key. A tracked key that revokes itself always goes to Revoked, so 16 keys
at most are in Revoked or Removed. A Revoked key is never dropped, because only its absence of 30
days makes it Removed.

A Removed key that goes first is forgotten. If the root publishes that key again, the tracker sees a
new key, and it takes the full hold-down in AddPend. Only a set that a trusted key signs can do
that, so an attacker needs a root private key. A trusted key must also sign the set that asks for
the eviction. That set must hold 8 revoked keys, and each of them signs it.

One `CryptoBudget` covers each call of `observe`, over all its steps. So a call makes 128 signature
checks and 16 failed ones at most, and each check tries 8 signatures of one key tag at most. The
revocations run on a set that nobody validated, so a spoofed set can spend that budget. The refresh
timers keep that to one call per hour at the most.

### The credit

The add hold-down is a wall-clock time, so a clock pushed forward shortens it. NTP (Network Time
Protocol, [RFC 5905](https://datatracker.ietf.org/doc/html/rfc5905)) has no authentication by default.
So an attacker on the path of the time queries can move the clock of this server by 30 days. Add a
stolen root key, and that attacker has a new key accepted at once. The hold-down exists for that case.

So a pending key does not count wall time. It counts the monotonic time this process saw pass.
The task passes `observe` the monotonic time since the last validated set, as `elapsed`. Each
validated set that holds the key adds that time to its credit. The key is accepted where the credit
reaches the hold-down. A wall clock pushed forward, pulled back, or pushed forward again adds nothing,
because no wall time enters the credit. An earlier draft took the wall time with a cap. Review found
a clock moved back and forth earning two days of credit per real day.

A start has no monotonic time since the last set, so `elapsed` is `None` there. The first set after a
start then adds the smaller of two times: the wall time since the file's `last_success`, and one
refresh interval. For the root that is one day at most. A server that restarts every day thus loses
nothing. An attacker who moves the clock gains one day per restart, and restarting this server is a
larger power than moving its clock. A server that is off for a week loses the week, and the key takes
a week longer to trust. That is the safe direction. The root publishes a new key for months before it
signs with it: KSK-2024 was in the zone 21 months before it signed.

Inside one process this is stricter than RFC 5011, and never looser. The credit is never more than
the time that passed, so the hold-down is at least 30 days. Across a restart the credit can run ahead
of real time by one refresh interval, where somebody moved the clock too. The second rule of section
2.4.1, a validated set after the hold-down ends, holds in both cases, because the credit grows only at
an observation.

### When the tracker asks

The root's key set has an original TTL of 172800 seconds, two days. Its signature lasts about three
weeks. So the formulas of section 2.3 give a refresh of one day, and a retry of 4.8 hours after a
failure.

The anchor task asks for the root's DNSKEY set by the route the root takes. The query sets the DO
(DNSSEC OK) and CD (Checking Disabled) bits. In the recursive mode that is a root server. In the
forwarding
mode it is the upstream list. `01-chain-of-trust.md` owns that fetch, because it fetches every key set
the same way. The fetch reads no cache and writes none, and the tracker validates the set itself.

A refresh is background work, so it follows ADR-039. It starts only where the budgets it charges are
under half full. A refresh that does not start tries again at the retry time.

The task runs only while validation is on. A server that does not validate sends no DNSSEC query. At
a start with validation on, the task asks at once where the file's `next_attempt` is in the past, or
where there is no file.

The tracker reads the wall clock through the time the task passes it. While
`05-clock-sanity-gate.md` says the clock is implausible, the task does not refresh. A signature check
against a wrong clock proves nothing, and neither does a hold-down counted on one. It tries again at
the retry time.

**What the task does, as built** (`tadoru/src/anchors.rs`, `DnsService::root_keys`). The points the
plan left open:

- `DnsService::root_keys` owns the fetch rather than `01-chain-of-trust.md`. It routes `. DNSKEY`
  as a query does and asks with `ask_with_dnssec`, as the probe of the routes does. It gives the
  DNSKEY set at the root with the signatures over DNSKEY, and nothing else of the reply. A zone the
  server holds at the root is skipped, because its keys are the operator's.
- A fetch that does not start is not an attempt. That is validation off in the running policy, a
  zone the server holds at the root, no route, or a full budget. The tracker and the file stay as they were, and the task tries again
  at the retry time. A fetch with no reply, or no DNSKEY set in the reply, is a failed refresh, and
  the file records it.
- While the clock gate does not trust the clock, the task reads the gate each second, as the NTA
  task does. It does not wait for the retry time. A board that starts in 1970 then asks as soon as
  its time client sets the clock.
- The waits are on the monotonic clock. The first wait after a start is the time to the file's
  `next_attempt`, and one refresh interval at the most. A file written under a clock far ahead then
  does not hold the task back for longer than one interval.
- The task begins a change only where the anchors differ. It flushes the cache only where the new
  anchors trust less: a key gone, or the trust point deleted. A key that passed its hold-down
  changes the anchors with no flush.
- A write that fails is an error in the log, and the task still puts the new anchors in force. The
  tracker in memory is what the task knows, and a revocation is not held back for a disk.
- The observation, the write and the flush run on the blocking pool, as the flushes of the NTA task
  do. A panic there keeps the tracker from before the refresh, and the task tries again at the retry
  time. A panic while a change of the anchors is open leaves it open, so no cache snapshot is
  written until a restart. The task works out the flush before the change begins, and the log says
  so at the error.

### The state file

`STATE_ROOT/trust-anchors.toml` holds the tracker. ADR-052 records the file, the build it starts
from, and why a backup does not carry it. It is TOML, like `blocklists/attempts.toml`,
because an operator who asks why a key is not trusted yet reads it.

```toml
# Written by Tadoru. It says which root keys this server trusts, and which it waits on (RFC 5011).
# Delete it to start again from the keys built into the server.
last_attempt = 2026-09-27T08:00:00Z
last_success = 2026-09-27T08:00:00Z
next_attempt = 2026-09-28T08:00:00Z
original_ttl = 172800
signature_expiration = 2026-10-15T00:00:00Z

[[key]]
tag = 20326
dnskey = "257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1v..."
state = "valid"

[[key]]
tag = 38696
dnskey = "257 3 8 AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXT..."
state = "valid"
```

A pending key adds `first_seen`, `hold_down`, `credit`, and `introduced_by` as a list of tags. A
revoked one adds `absent_since`. `last_success` is also what the first set after a start reads for its
credit. `dnskey` is the DNSKEY record data in the text form of RFC 4034 section 2.2, which
is what `dig` prints. `tag` is there for a reader and is computed again on a read. A file whose tag
disagrees with its key is a damaged file.

The task writes the file after every refresh, validated or not, by temporary file, `fsync`, rename and
`fsync` of the directory. The anchor module of the binary is the one writer. The start writes first
and the task after it, and the owner lock keeps both in one process. The row the storage layout
gains:

| Path                 | Holds                                                                               | Same on every node | If it goes                                                                                                              | Secret |
| -------------------- | ----------------------------------------------------------------------------------- | ------------------ | ----------------------------------------------------------------------------------------------------------------------- | ------ |
| `trust-anchors.toml` | The root's keys as RFC 5011 tracks them, and the time of the last query to the root | No                 | The server starts from the keys built into it. A key it learned since that build is learned again, with a new hold-down | No     |

The content is not the same on every node. Each node watches the root for itself, and two nodes
started a day apart are a day apart in a hold-down. They reach the same keys, because they watch the
same zone.

**A start merges the file with the build:**

1. No file: `Tracker::seeded`, every built-in key Valid.
2. A file: its keys, in their states. A built-in key the file does not know is added as Valid. The
   binary is what validates, so a key its build trusts is a key this server trusts. That is how an
   upgrade brings a key to a server whose file is older than the key.
3. A built-in key the file holds in any state keeps the file's state. A key the file saw revoked stays
   revoked, whatever an older build says.
4. A built-in key past its `valid_until` moves to Removed, whatever state the file holds for it.

**A damaged file** is one that does not read, or whose tag disagrees with its key. The start renames it
to `trust-anchors.toml.damaged`, starts from the built-in keys as in step 1, and logs a warning. The
`anchors` object of the health endpoint reports it too. DNS keeps working. The cost is what a lost file costs, and one more thing: a
revocation that the damaged file held and the build does not know. Failing closed on a damaged file
was the other choice. It stops DNS for the house until an operator deletes the file, and the start
after that deletion seeds from the build all the same. So it buys a delay and nothing else. The file
is written by rename, so damage is a failing disk or a hand edit rather than a crash.

**What the start does, as built** (`tadoru/src/anchors.rs`). The points the plan left open:

- A time in the file is whole seconds in UTC with `Z`. `hold_down` and `credit` are whole seconds.
  A credit rounded down waits one second more at the most. `deleted = true` appears only on a
  trust point deleted. A field this build does not know is ignored, so a newer build can add one.
- `config::moment` turns a TOML date and time into a moment and back. The configuration uses the
  same module, so the calendar code exists once. `Dnskey::from_text` in `dns-proto` reads the
  `dnskey` field, and `BuiltIn::key` reads the built-in keys through it too.
- Damage is more than a file that does not parse. Each of these is damage too:
  - A key whose text does not read, or whose flags are not 257.
  - A pending key with a field missing.
  - A tag in `introduced_by` that names no Valid or Missing key of the file. A tag that two
    trusted keys share names both. The root publishes keys with distinct tags, so this costs
    nothing in practice.
  - A time with no offset, or an `original_ttl` past the range of a TTL.
  - A file over 64 KiB, or a link or anything else that is not a plain file.
  - A state that `Tracker::restore` refuses, because the five steps cannot reach it.
- `Tracker::restore` refuses a key named twice, and a pending key with no introducer. It refuses a
  hold-down under 30 days, and more keys than the bounds allow. It also refuses a deleted trust
  point that still has an anchor.
- A trust point that is not deleted and trusts no key reads, and the start logs a warning. A file
  where each key is revoked gives it, and so does a build whose keys are all past `valid_until`.
  Validation then fails closed. A refusal was the other choice. The seed of such a build gives the
  same state, so each start then sets a good file aside as damaged.
- Merge step 2 also ends a deleted trust point. A new build is the operator's new anchor, which RFC
  5011 section 5 asks for. After the merge, a pending key keeps only the introducers that are still
  anchors, and a pending key with none left is dropped.
- The start writes the file where there was none, where it was damaged, or where the merge changed
  a key. Otherwise the file stays as it is. A write that fails logs a warning, and the server runs
  with the tracker in memory. A second damaged file replaces the first `.damaged` copy.
- The damage is a warning in the log, and `damaged` in the `anchors` object of the health
  endpoint. The object says so until the next start.
- The start judges `valid_until` against the floored wall clock. A clock far ahead at a start then
  moves a built-in key with a `valid_until` to Removed for good. Neither live key has a `valid_until`,
  so today this costs nothing. A later build that adds one needs the clock gate at this step.

**It is not in a backup, and a restore leaves it alone.** An archive is a copy from the past. A copy of
this file from before a revocation holds the revoked key as Valid. A restore that put it back makes a
revoked key an anchor again, and a key is revoked because somebody else can have it. A restore onto a
new machine starts from the built-in keys of the binary there, which is current where the binary is.

### What a change of anchors does to the cache

- **A key accepted** adds trust and removes none. Nothing in the cache changes.
- **A key revoked** can mean that somebody else holds it. Every secure entry in the cache descends from
  a root key set that some anchor validated, possibly that one. So the task asks the query path for a
  flush of everything, `DnsService::flush(&Flush::All)` of `06-advanced-cache/04-cache-api.md`. That
  also empties the delegation store, with the DS proofs `01-chain-of-trust.md` keeps on each cut. A
  revocation of the root key happens a few times in a decade, so the cost is one cold cache each time.
  The order is fixed. The task writes the file and its `fsync` first, so a crash after that point
  still knows the revocation. It then publishes the new `TrustAnchors`, and then it flushes. A
  resolution that validated with the old anchors took its reading of `Flushes` before the flush, so
  its writes are dropped.
- **The snapshot** of `06-advanced-cache/03-persistent-cache.md` records the keys that were anchors
  at the time of its write. A load refuses a file whose anchors differ from the running ones. A
  crash between a revocation and the next snapshot then cannot bring back an entry the old key proved.
  The snapshot task reads the anchors and `Flushes::seen` before it copies the cache. Where a flush
  ran during the copy, it writes nothing, and the next snapshot runs at its usual time. A copy that
  read the old anchors carries the old anchors, and a load against the file's new ones refuses it.
  This extends ADR-040. The anchors are state rather than configuration, so they are a field of the
  snapshot header rather than of `AnswerIdentity`.
  What was built adds one rule, because the flush alone leaves a gap. A copy can read the new
  anchors after the task publishes them and before the flush starts. That copy holds answers the
  old key proved, under the new anchors. So `Anchors` keeps two counts: `Anchors::change` moves one
  as a change begins, and `Change::finish` moves the other after the flush. `Anchors::unchanged`
  runs the copy only where the two are equal, and keeps it only where the first did not move
  during the copy. A change that never finishes keeps the two apart for good, even after later
  changes. No snapshot is written after it, which fails safe. A restore reads the running anchors
  through `Anchors::unchanged` too, so a change that runs refuses the file. A change that begins
  after that comparison flushes what the restore filed.
  `TrustAnchors::to_bytes` gives the field: the keys sorted, each key once, and one byte of its own
  for `Deleted`. Each key is its algorithm and its whole public key. The key tag stays out, because
  the key decides it, and two keys can share a tag.

### When no key is trusted

Two cases look alike and are not.

**The anchors match nothing.** `TrustAnchors::Keys` holds keys, or holds none, and none of them signs
the root's key set. A binary two rollovers old with a lost file is the case. So is every key of the
build past its `valid_until`. The root's key set is then `Bogus(Fault::DnskeyMissing)`, and so is
every answer below it: SERVFAIL for every name the validator reads, including the unsigned ones,
because their proof of insecurity comes from the root. That fails closed, and it is correct: the server
cannot tell this case from an attacker who serves a root of their own. The health endpoint says that no
root key is trusted, and `manual/troubleshooting.md` says to upgrade. `06-extended-dns-errors.md`
gives each answer code 9, DNSKEY Missing.

**Every anchor is revoked.** The root revoked every key this server trusts, each by its own signature.
That event, and nothing else, gives `TrustAnchors::Deleted`. RFC 5011 section 5 deletes the trust
point, and the server follows it. `Deleted` is kept in the file, so a start does not undo it. The
built-in keys stay out after it, because each of them was revoked or is one the root no longer uses.
The root has no trust point above it, so every answer is `Indeterminate(Undecided::Anchor)`: served,
with AD (Authenticated Data) never set. That fails open, and the reason is the revocation itself.
Each revocation needs the private key of the key it revokes, so nobody but the holders of every root
key can cause this. It is the case section 8.2 of RFC 5011 calls a compromise of every key, which
needs an update by hand. The health endpoint reports it as a failure, and `06-extended-dns-errors.md`
gives each answer code 5, DNSSEC Indeterminate.

This file owns that state. `01-chain-of-trust.md` gives `Undecided::Anchor` to this case alone. It is
not the clock policy of `05-clock-sanity-gate.md`, which is `Undecided::Clock`.

### Negative trust anchors are a list of their own

The phase file leaves open whether an NTA is a `[[forward]]` with no `to`, or a list of its own. This
file makes it a list of its own, `[[negative_trust_anchor]]` in `server.toml`. ADR-051 records it. The
argument has three parts.

1. **An NTA is not a route.** RFC 7646 describes an NTA as what a validator does, and not as where a
   query goes. A name under an NTA goes where it went before: to the upstream list, to the walk, or to
   a `[[forward]]`. `tadoru_core::Forward` holds its first destination as a field of its own, so a
   forward with nowhere to go cannot be built (ADR-011). A forward with no `to` breaks that type.
2. **The two questions are two longest matches.** A forward for `example` and an NTA for
   `broken.example`, with `x.broken.example` asked. Routing wants the longest suffix with a
   destination, which is `example`. Validation wants the longest NTA, which is `broken.example`. In one
   list, `Forwards::for_name` finds `broken.example`, which has no destination. So every reader filters
   the list for the half it is about, and a reader that forgets sends the query nowhere.
3. **An NTA needs keys a forward does not.** It needs an end time, and a switch for the probe. On a
   forward, those keys are required in one case and meaningless in the other. No reader of the file can
   tell the two cases apart, because the difference is whether the public tree signs the suffix. Only a
   query finds that out.

So `[[forward]]` keeps its meaning, and the meaning gets sharper. `dnssec = "insecure"` says that the
answers of this destination for this suffix are not the public tree's answers: a private zone such as
`home.lan`, or the inside half of a split horizon. It is permanent and it is not an NTA. Its answers
carry no code 33, because there is no public chain to disclose a break in. The answers still carry AD
clear, which is what tells a client that nothing proved them.

The word `insecure` then decides what a cached answer is, so it has to move the cache generation.
`AnswerIdentity` holds each forward's suffix, destinations and `rebind_protection` today, and not its
`dnssec`. So a change from `insecure` to `validate` keeps serving the answers that nothing validated.
The forward's tuple in `AnswerIdentity` gains the `dnssec` word, and `cache_generation_after` reads it
through the identity. The note stays out, because it changes no answer. Found by review.

The route above a validating forward decides its answers in the same way, because the DS set that
proves its keys comes from there. A zone of this server over the suffix makes the answers Insecure,
and the public route makes them Secure. So `AnswerIdentity` also holds that route by its kind, and
the routes above it to the ordinary route (`Policy::routes_above`). A change of it moves the cache
generation, and a snapshot of the old route does not load
(`09-authoritative-zones/07-zone-types.md`).

That reverses one paragraph of `04-blocking-and-first-deploy/12-reverse-forwarding.md`. It said that
`insecure` on a name in the public tree is an NTA "whatever it was written for". It also said that the
forward's `note` becomes the text of code 33. No read of the file can test the first half. And it gives
an entry with no end date the name of a thing that must have one. The `note` key stays, with its bounds,
so every file that carries one still reads. It is shown where the forward is shown: in the file, in
`GET /api/server`, and in the log line of a load. No client receives it. The manual says that a broken
public name belongs in `[[negative_trust_anchor]]`, which has a note of its own.

An operator who wants a broken public suffix sent to one resolver and not validated writes both: a
`[[forward]]` with `dnssec = "validate"`, and a `[[negative_trust_anchor]]` for the suffix. The NTA ends
in a week, and the forward then validates again.

### The setting

```toml
# server.toml
[[negative_trust_anchor]]
suffix = "broken.example"
until = 2026-10-01T18:00:00Z
note = "DS at the parent matches no key; the owner says it is fixed on 1 October"
# probe = true
```

| Key                     | Default | Range                                                                              |
| ----------------------- | ------- | ---------------------------------------------------------------------------------- |
| `negative_trust_anchor` | `[]`    | Up to 32 entries                                                                   |
| `suffix`                |         | A name. Not the root                                                               |
| `until`                 |         | A TOML date and time with an offset. At most 7 days ahead at the time of the write |
| `note`                  |         | 255 bytes at most, no control characters                                           |
| `probe`                 | `true`  | On or off                                                                          |

`suffix` is the word `[[forward]]` uses for "this name and every name under it". One name for one
thing. The names that differ are the ones RFC 7646 asks for, and neither is in `[[forward]]`.

`until` is an absolute time, and not a duration. A duration needs a start. A start the file does not
hold is
lost at the next restart, and it moves with each node that reads the revision. An absolute time
reads the same on every node and after every restart. A time without an offset is refused, because it
names a different moment in every time zone.

The note goes through the check the forward's note has: 255 bytes, no control character. It is the same
function, so the two rules cannot drift apart.

**Refusals of the file read.** Every node and every start repeat them:

- The root as `suffix`. An NTA at the root turns validation off for everything, and RFC 7646 section
  2.1 keeps an NTA to one domain. It is also the only name here where section 3 applies: the one
  positive anchor is at the root.
- Two entries with one `suffix`. Two end times for one name is a mistake somebody makes once.
- A `suffix` at or below a zone an operator wrote. That zone answers before any resolution, so the entry
  never acts. The built-in zones are not refused, because `local_zones = false` sends their names out.
- More than 32 entries, the bound `[[forward]]` has.

An NTA below another NTA is allowed. The longer one decides the note, the end time and the probe of the
names below it.

**Refusals of the write path.** `until` has to be in the future. It also has to be at most 7 days
after the moment of the check. That test reads the clock, so it runs only where a command enters
the write path of ADR-005: the API, the command line, and the watcher's import of a hand edit. It
reads only the entries that are new or changed against the running revision. An entry that expired
yesterday then does not refuse an edit of another setting. And a start never repeats it, because a
start that refuses the active generation takes DNS down. While `05-clock-sanity-gate.md` says the clock
is implausible, a new or changed entry is refused. Such a clock cannot say where a week ends.

Two commands skip the test. The adopt takes the files as a start or a restore finds them, and a
start must not refuse. A rollback is the way out of a bad revision. If the gate does not trust the
clock, the NTA task publishes no entry. An entry that the test took ends at most a week after its
write. So a rollback restores it with less than a week to run. An entry that the adopt took, or a
build before this test, has no such bound. At the start of such an entry, the NTA task logs a
warning.
The command line has no process that saw the machine start, so its gate has no grace window. There,
only a clock that reads earlier than the build refuses a new entry.

An expired entry stays in the file until somebody removes it. It does nothing, and the health endpoint
lists it as `expired`. A cluster reads the same file on every node (phase 14). The primary's write path
runs the clock test, and each node reads `until` against its own clock.

### When an NTA acts

`tadoru_core::NegativeAnchors` holds the entries, and `pipeline::Settings` gains
`negative_anchors: NegativeAnchors`. It lives in `core` for the reason `Forwards` does. `config` checks
it and `pipeline` reads it, and neither crate depends on the other.

```rust
pub struct NegativeAnchor {
    suffix: Name<'static>,
    until: SystemTime,
    note: Option<String>,
    probe: bool,
}

impl NegativeAnchors {
    /// The active entries of this list: before `until`, and not in `lifted`.
    pub fn active(&self, now: SystemTime, lifted: &HashSet<NegativeAnchor>) -> Self;
    /// The longest entry at or above this name. The walk of `Forwards::for_name`, over a
    /// list of its own.
    pub fn covering(&self, name: &Name<'_>, now: SystemTime) -> Option<&NegativeAnchor>;
}
```

An NTA is **active** while `now` is before `until` and the probe has not lifted it. The query path
does not decide that for itself. The NTA task decides it, and publishes the active entries as a
`NegativeAnchors` of their own, into `resolver::Validator::negative`. A query reads that list alone,
so `covering` finds the longest active entry. An expired `b.a.example` then never hides an active
`a.example`. An earlier draft took the longest entry first and tested it after, and review found that
case. The task publishes the list again at every start, end and lift, and at each reload.

No entry acts while the clock gate of `05-clock-sanity-gate.md` does not trust the clock, which is
`Clock::grace()`. A board with no clock battery starts in 1970, and then every `until` is in the
future. An entry that acted then takes a name out of validation on a clock nobody set. So the task
publishes an empty list, and reads the gate again each second until it trusts the clock.

For a name an active NTA covers, three things change:

1. **Nothing at or below the suffix is validated.** The validator treats the suffix as the top of an
   insecure part of the tree. It fetches no DNSKEY and no DS there, and the data is
   `Insecure(Unsigned::Operator)`. An alias chain is tested link by link. A link outside every NTA is validated as ever, so a chain that enters
   an NTA halfway is Insecure from that link down. `01-chain-of-trust.md` owns where that test sits in
   the walk and in the forwarding mode.
2. **The query leaves with CD set.** A validating upstream answers SERVFAIL for a broken name. This
   server validates what it forwards, so its validating queries carry CD already, and a query for a
   covered name is one of them. Without CD the upstream's own failure hides the data, and the NTA of
   this server changes nothing.
3. **The answer carries Extended DNS Error 33.** One code for each distinct NTA that covered a link of
   the answer, which the draft allows. The pipeline hands `06-extended-dns-errors.md` the suffix, the
   end time and the note of each. It adds the code at the moment it answers, from the NTA active then,
   and never stores it. So a cached answer read while the NTA stands carries it too.

The DS record set at the suffix itself is data of the parent zone, and RFC 4035 section 5.2 keeps it
there. A client's question for that DS is validated in the parent, as ever. An NTA changes nothing
above its name, which is section 2.1.

What an NTA never touches: an answer from a zone this server holds, a blocked answer, and a refusal.
None of those was resolved, and code 33 belongs to answers this server resolved.

A query with CD set gets code 33 as well. The NTA had no effect on it, because this server validates
nothing for such a query. The draft allows the code on any answer while an NTA stands. One rule for
every answer under an NTA is simpler to state and to test. A rule that reads the bits of the query is
not.

### An NTA starts and ends with a flush

A cache entry under an NTA holds the state the NTA gave it. So each change of whether an NTA acts
flushes the tree below it: `DnsService::flush(&Flush::Below(suffix))`. That is the removal section 4
of RFC 7646 recommends at the end, and it runs at the start as well. The order of the publish and the
flush differs between the two:

- **At the start of an NTA**, the tree holds bogus failures and proofs from before. The task publishes
  the list first and flushes after. A query between the two gets the old failure, which is the answer
  it got a moment before.
- **At the end, or at a lift**, the tree holds Insecure entries that no proof stands behind. Without
  the flush they answer, with no code 33, until their TTL ends. That can be days with serve-stale. So
  the task flushes, then publishes, then flushes again. A query before the publish still runs under the
  NTA and carries code 33. An entry that such a query stored goes with the second flush. So no answer
  goes out without code 33 while an Insecure entry from the NTA remains.

The flush moves `tadoru_core::Flushes`, so a resolution in flight across the change stores nothing.
A reload that adds, removes or changes an entry flushes the tree of that entry. A change of the
suffix, `until` or `probe` counts, because a change of `until` or `probe` moves the end of the NTA. A
change of the note alone publishes the new list with no flush, because the note changes no answer.
The cache generation does not move. A flush of one tree is enough, and moving the generation empties
the whole cache for one name.

`AnswerIdentity::of` names `negative_anchors: _`, with the reason: the flushes do the work. A snapshot
load drops every entry at or below the suffix of every entry in the running file, active or not. A
snapshot written while an NTA acted and loaded after it ended then holds nothing it proved. NTAs are
rare, so the load loses a few names. The snapshot also never writes an answer an NTA let through,
because the file has no byte for `Insecure(Unsigned::Operator)`. A load then cannot bring back such an
answer under a file that no longer lists the entry.

### The probe

The NTA task of the binary holds the timers. It sleeps until the earlier of two times: the next probe,
and the next `until` of an active NTA. At an `until` it ends the NTA in the order above, writes a log
line, and moves a counter. It wakes at least once per probe interval, so a wall clock that jumps past
an `until` ends the NTA within 5 minutes.

Every 5 minutes it probes each active NTA whose `probe` is `true`, one after another. BIND uses the
same interval for the same test, and 32 SOA queries every 5 minutes cost nothing. A round of probes
runs beside the timers, so a slow probe does not hold back an `until` or a revision. A revision that
comes during a round drops the round and starts it again, because its lifts name the entries of the
older file. A probe is
`DnsService::probe(suffix)`: a resolution of the SOA record at the suffix, validated, with every NTA
ignored. It reads no answer cache and writes none, the way a query with DO or CD skips the cache. It is
background work under ADR-039, and a probe that does not start waits for the next tick.

The chain stores are different. Before each probe, `DnsService::probe` drops the links at and below the
suffix from every chain store. A Bogus link lives up to 300 seconds, which is as long as the probe
interval. Without the drop, the failure of the last probe decides the next one, and a fixed zone is
never lifted. No answer reads those links while the NTA acts, so the drop costs no answer. The drop
moves the flush epoch of each chain store, so no chain reply from before it serves the probe or a
chase after it. It also moves the count of flushes of the whole server, before and after, as a
flush of the cache does. A chase keeps the parent states it read, and they carry no epoch of their
own, so only that count stops a chase of before the drop from writing a child from them (decision
387). The cost: each probe ends every hold of a chase, and the resolutions in flight at that moment
store nothing in the answer cache or the stores. That happens about every 5 minutes for each entry
with `probe` on, and only while such an entry is active. Task 4g of
`11-console-parity/05-resolver-and-forwarders.md` would carry the epochs of the parent evidence
into each write, so that a probe fences the chain stores alone. The flush at a lift drops the
links that the probe proved, so the first answer after a lift proves them again.

A probe reads the policy once, at its start, and notes what it rests on, a `ProbeTrust`:

- The route it asks: where it is, its upstreams or its walk, the route of each server of a stub
  named outside it, its trust epoch and its chain store.
- The chain store of the validator that judges its replies. A stub that validates nothing keeps
  its links in a store of the probe alone. There the probe notes the store of the ordinary
  validator, which the chain questions above the stub use.
- The trust anchors, with the count of their changes (`Anchors::changes`), none while one runs.
  The count is read as a sequence lock is read: begun, ended, then begun again, so a change that
  begins during the read reads as one that runs.
- The route of the DS and the DNSKEY question at the suffix and at each name above it: a route to
  ask with the same parts, a zone of this server, or nobody. These are every chain question of a
  reply with no alias. A reply that holds an alias makes the probe `Failed`, so the chain of a
  target is never read. That holds for a stub, a forward and the upstreams of the ordinary route.
  The walk from the root follows an alias inside its own walk, with its own store, as before.
  The mark of a zone of this server (`Local`) cannot move in a setup that the configuration takes
  today. The check refuses an NTA at or inside a zone of the operator, a cut included (ADR-051).
  So the mark has no test of its own (NR2-003).

At its end it reads the same from the policy in force, and where any part differs, the probe is
`Failed`. Where the count of changes is not there at the start or at the end, the probe is `Failed`
too. So a change of the anchors that never ends holds every probe `Failed` until a restart. Three
changes come with no revision of the file. One is a refresh of a learned stub that gives it other
servers. One is a change of the zones. It can move the route above a stub or a
validating forward, or the address of a server of a stub. One is a change of the trust anchors.
The NTA task does not drop its round for any of them. Without the check, the replies of the old
servers or the links of the old store lift an entry that the new trust never proved. Each part is
compared by what it means, never by the address of the policy. So a policy built again with the
same routes leaves the probe as it is, and a busy server still lifts. The plan of the probe that
follows an alias found the gap (`09-authoritative-zones/07-zone-types.md`).

The check at the end of a probe and the lift at the end of its round are not one step. A change can
come after the check and before the NTA task lifts the entry. A round also lifts its entries at its
end, after its last probe. That is safe, because a lift only ends the exception. The answers under
the suffix then follow the validation policy in force. That policy is never less strict than it was
while the entry acted. An insecure route stays insecure, and a deleted trust point still gives
Indeterminate. An entry lifted on trust that changed after its check answers as one lifted before
that change.

The probe ignores `dnssec = "insecure"` on a forward as well. Otherwise an NTA below such a forward
probes as Insecure every time, because nothing validates
there. The probe then lifts it on a policy rather than on a proof.

RFC 7646 section 4 recommends a check of every authoritative server before the NTA ends. A zone with
one fixed server and one broken server otherwise lifts on the first answer. In the recursive mode the
probe asks each server of the zone that the walk knows, up to 8. It asks each one at the first address
in the health order, and each answer has to validate. It asks them all at once, so one silent server does not use
the time of the others. A server that gives no answer is not evidence either way, and it does not
keep the NTA. Otherwise one address with no route, such as an IPv6 address on a host with no IPv6,
keeps the NTA for ever. A lift still needs one answer at least.

Each server is judged on its own answer, but with the links of the chain store, which the walk
proved first. So the check covers the signatures that each server gives, over the keys that the walk
proved. A server that gives other keys and the same signatures passes. The check does not ask each
server for its keys. In the forwarding mode the upstream is the only path this server has, so one answer through
it decides. The RFC itself says that anycast makes the check incomplete, so neither mode is a proof
that every copy of the zone is fixed.

The outcome of the probe, as `01-chain-of-trust.md` reports it:

| Validation state | The NTA                                                                                                      |
| ---------------- | ------------------------------------------------------------------------------------------------------------ |
| Secure           | Lifted, where every answer asked is Secure or Insecure. The SOA validated, or a NODATA or NXDOMAIN proof did |
| Insecure         | Lifted, on the same condition. The chain works and proves the zone unsigned, which is not a break            |
| Bogus            | Stays                                                                                                        |
| Indeterminate    | Stays                                                                                                        |
| No answer at all | Stays. A silent server is left out while another server answers                                              |

A lift adds the whole entry to the lifts, ends the NTA in the order above, and writes a log line that
names the suffix. The entry stays in the file, and the health endpoint shows it as `lifted`. A lift
lasts until the entry changes. A new `until` or `probe` makes a new entry, so an operator arms a
lifted NTA again by changing its end time. A new note alone keeps the lift, because it changes no
answer. The task drops a lift whose entry left the file, so a revision taken back does not bring back
an old lift.

The lifts are not kept across a restart. At a start the NTA task probes every entry with `probe` on,
before its first sleep. So a lifted NTA acts for the length of one probe after a restart, and every
answer in that time carries code 33. That is honest, and a file for one set of names is more code
than those seconds are worth.

`probe = false` keeps an NTA until its `until`. RFC 7646 section 4 gives the case: the SOA validates,
and `www` does not. A suffix below the apex of its zone is the same case. The SOA question there gets
a proof that no SOA record exists, and that proof does not test the other records of the name.

### What an operator sees

The health endpoint gains `dnssec`, an object `05-clock-sanity-gate.md` shares. This file adds two
parts:

- `anchors`: `ok`, the tags of the trusted keys, each pending key with the day it becomes trusted,
  `last_success`, and `problem` where the last refresh failed. `ok` is `false` where no key is trusted,
  where the trust point is deleted, and where the last success is older than three refresh intervals.
  A root key set that stopped validating is then a red dashboard in three days, which is long before
  the signature ends.

  What was built: the anchor task publishes an `tadoru_core::AnchorReport` after each refresh,
  and the start publishes the first one. The API does not depend on `resolver`, so the report is
  a plain value in `core`. It carries `stale_at`, three refresh intervals after the last success.
  A start with no success yet counts from the start, so a new install is not red before its
  first refresh. The answer shows `stale_at`, so a report that goes red says when.

  A deleted trust point trusts no key, so the empty list of tags covers it. `ok` is also false
  under a `wrong` clock. The task does not refresh under that clock, and the same clock cannot
  see that the report is stale. A clock in its grace window keeps `ok`, because the window ends in
  minutes. The plan named neither case.

  The day of a pending key is the last success plus the part of the hold-down that the credit
  does not cover. The key becomes Valid at the first refresh that validates after that day. That
  day is the earliest one. A start counts one refresh interval of the stop at the most. After a
  longer stop, the first refresh that validates moves the day later by the rest of the stop.

  `problem` is one of four sentences. No set came back, or no trusted key signed the set. The
  check ran out of its crypto budget, or the resolver was too busy to ask. `damaged` says that
  the start set the file aside. Neither of the two changes `ok`, because the retry and the keys of
  the build answer for them. `ok` of the `dnssec` object is false where `ok` of `anchors` is. A dashboard
  that reads the one flag then sees a root that no longer validates. The plan left this open.
  `deleted` is absent unless it is true, as the other flags of the answer are.
- `negative_trust_anchors`: each entry with its suffix, its `until`, its note, and a state of
  `waiting`, `active`, `lifted` or `expired`. `waiting` is an entry before its `until` while the clock
  is not trusted, because no entry acts then. The plan had three states, and `active` there was
  false. Absent where the file holds none, the way `blocking_disabled` is absent while blocking is on.
  The NTA task publishes its lifts, and the health answer reads them with the file of the running
  revision.

The counters, beside the resolver's own:

- `dns_trust_anchor_refreshes_total`, labelled by `outcome`: `validated`, `unvalidated`, `failed`,
  `budget` or `skipped`. The plan had four labels. A set that spends the crypto budget is neither
  unvalidated nor absent, so it has a label of its own. Its `problem` on the health endpoint is
  separate too. `AnchorProblem::as_str` gives the word. `Task::publish` counts the outcome, so a
  panic in the tracker counts nothing, and its log line is the record. A panic in the anchors
  change comes after the publish. That refresh counts, and its retry counts again. A `skipped`
  refresh sent no query, so the total is not a count of queries to the root.
- `dns_trust_anchor_keys`, a gauge labelled by `state`, one of the five states, in the words of the
  state file. The report carries the count of each state, and the binary samples it every ten
  seconds, as it does `dns_nta_active`. A state that holds no key reads 0.
- `dns_nta_active`, a gauge of the active NTAs. The binary samples the published list every ten
  seconds, as it does the other gauges, because the exporter can start at a later revision.
- `dns_nta_probes_total`, labelled by `outcome`: `fixed`, `broken`, `failed` or `skipped`, the word
  of each `Probed` variant. The plan named the first label `lifted`. A revision drops a round that
  runs, and then a fixed probe lifts nothing, so the label names what the probe found.
- `dns_nta_answers_total`, the answers that carry code 33, one per answer. The count reads the
  answer, not the codes the client received. A query with no OPT record gets no code, and its
  answer counts all the same. `dns_extended_errors_total` with code 33 counts the codes that went
  out. The count is not a count of the answers that an NTA changed. A client with CD set gets the
  data with no entry too, and a cached answer carries the code of each entry over its chain.

The log gets one line per change of a key's state and one per start, end or lift of an NTA. A line
where a key enters AddPend names its tag and the day it becomes trusted. A line where a key is revoked
is a warning. A line where no key is trusted is an error, once per refresh rather than once per query.

### The rollover simulation

The exit criterion asks for a rollover that passes. The simulation plays one in two layers.

**The tracker, on a clock the test holds.** A test zone with keys the test makes: Ed25519 (algorithm
15), because its signatures are deterministic. The test signs each key set with
`crypto::testing::Signer` and `signature_for_test`, which build the signed data of
`02-signature-validation.md`. The signing is in the tests alone, and phase 13 owns signing for real.
It walks section 6 of RFC 5011, day by day:

1. Day 0: anchor K1 Valid. The zone publishes `{K1, Z}`, signed by K1.
2. Day 1: the zone adds K2. K2 is AddPend with a hold-down of 30 days.
3. Day 10: one refresh sees a set without K2. K2 goes back to Start, and its credit with it.
4. Day 11: K2 is back. AddPend again, from day 11.
5. Day 40: K2 is still AddPend, because day 11 plus 30 is day 41.
6. Day 41: K2 is Valid.
7. Day 42: the zone signs with K2 alone. The set validates, because K2 is an anchor. A second tracker
   that joined on day 30 does not validate it, which is the control.
8. Day 50: the zone publishes K1 with REVOKE set, signed by itself and by K2. K1 is Revoked. A forged
   set signed by K1 without the bit no longer validates.
9. Day 51: K1 leaves the set. Day 81: K1 is Removed.

Each day of it is one call of `observe`, so the whole run takes milliseconds.

**The task, with the file and a fixture.** A `Task` settles against a service that forwards to a
fixture upstream. The fixture serves the test zone's root key set. The state root is a temporary directory. The run
restarts the task in the middle of the hold-down, reads the file back, and checks that the hold-down
continues where it stopped. `Task::settle` takes both clocks as arguments, so this layer is fast as
well. `refresh` reads the clocks itself, so the run calls its two halves: `DnsService::root_keys`
and then `Task::settle`.

**The real root.** A fixture holds the root's DNSKEY set and its signature, captured with `dig`. It
validates with the built-in keys on a day inside the window of the signature. One capture is from
before 11 October 2026, signed by KSK-2017. One is from after it, signed by KSK-2024. The first
capture reuses the file of the signature tests. Its day was not recorded, so the test reads it on
the day the file came into the repository. Both the refresh of the tracker and the anchor match of
the query path read it. The first test lasts only while KSK-2017 is in `ROOT_ANCHORS`. A build
without KSK-2017 cannot validate that set, and no capture signed by KSK-2017 comes after it.

## What this file needs from the other five

**From `01-chain-of-trust.md`:**

- The typed `Dnskey` in `dns-proto`, with its text form of RFC 4034 section 2.2 in both directions,
  base64 included. Also the accessors `zone_key`, `secure_entry_point` and `revoke` of `DnskeyFlags`.
  The state file and `ROOT_ANCHORS` read and write that form.
- A chain that starts at `TrustAnchors`: the root's key set is Secure where a key that `trusts`
  accepts signs it, and a key with REVOKE set signs nothing but its own revocation.
- One fetch of the DNSKEY set of a zone, with its signatures, by the route the zone takes, with DO and
  CD set. It reads no cache, writes none, and is charged as background work under ADR-039. The anchor
  task calls it for the root.
- `DnsService::probe(suffix)`: the SOA at a name, validated with every NTA and every `insecure`
  forward ignored. In the recursive mode it asks each known server of the zone, up to 8, at one
  address each, and answers the state of each.
- The NTA test on each name of the walk and of an alias chain, with the data under an active NTA
  stored as `Insecure(Unsigned::Operator)`. The answer lists the NTAs it passed, for code 33.
- Every validating query to an upstream carries CD. A validating upstream then returns the data of a
  broken name rather than SERVFAIL.
- The switch that turns validation on and off. The anchor task runs only while it is on.

**From `02-signature-validation.md`:**

- A pure check of one RRSIG over one RRset with one key at a given time, which `Tracker::observe`
  calls for each signature it tries.
- The key tag of RFC 4034 Appendix B, over the record data as it is, so a revoked key has its own tag.
- The SHA-256 DS digest, for the test that holds `ROOT_ANCHORS` to IANA's digests.
- The signed data of RFC 4034 section 3.1.8.1 as a public function, so the simulation signs with it.
- Its crypto budget, one for each call of `observe`, and its bound on the signatures of one check.

**From `03-denial-of-existence.md`:**

- No denial synthesized for a name at or below an active NTA, from the aggressive use of RFC 8198.
- A NODATA or NXDOMAIN proof reported as Secure, which the probe reads as a working chain.

**From `05-clock-sanity-gate.md`:**

- A read of whether the clock is plausible. The anchor task does not refresh, and the write path
  refuses a new or changed NTA, while it says no.
- The `dnssec` object on the health endpoint, which this file adds `anchors` and
  `negative_trust_anchors` to.

**From `06-extended-dns-errors.md`:**

- Code 33 with text built from the suffix, the end time and the note, one instance per NTA, attached
  at answer time and never cached.
- Code 9, DNSKEY Missing, for `Bogus(Fault::DnskeyMissing)` where no root anchor matches the root's
  key set. Code 5, DNSSEC Indeterminate, for `Indeterminate(Undecided::Anchor)` where the root's trust
  point is deleted.

## Tasks

- [x] `ROOT_ANCHORS` in `resolver::anchors`, with KSK-2017 and KSK-2024 from `root-anchors.xml` of
      2026-09-27. A test computes the key tag and the SHA-256 DS digest of each. It compares them with
      the hand-written literals of the Spec table (needs the key tag and the digest of
      `02-signature-validation.md`).
- [x] `TrustAnchors` and `AnchorKey`, matching by algorithm and public key and never trusting a key
      with REVOKE set. The `Anchors` handle, an `ArcSwap<TrustAnchors>`, built by the binary and read
      by the chain (needs the chain start of `01-chain-of-trust.md`). The types and the handle
      landed, with `TrustAnchors::built_in` for a start with no state file. The binary builds it and
      the chain reads it with the tasks that own those places.
- [x] `Tracker` and `KeyState` with the five steps of `observe`, and the removal of the `dead_code`
      allowance on `TrustAnchors::deleted` in `crates/resolver/src/anchors.rs`, the two bounds of 8, the introducers
      of a pending key, and the credit from monotonic time. Every edge of the RFC 5011 table has a
      test. So do the AddPend key that revokes itself, and
      the reset where every introducer is revoked. `TrustAnchors::Deleted` only from the revocation of
      the last trusted key. The tracker landed with `Effect` and `Observed`, and `Verified` carries
      the original TTL of its signature. The Design section above gives where the build differs
      from the plan.
- [x] `Tracker::refresh_after` and `retry_after` with the formulas of section 2.3. A test holds the
      root's numbers: one day and 4.8 hours.
- [x] The state file: its TOML form, the read with the damaged-file rule, the merge with the build,
      and the atomic write. The row for `trust-anchors.toml` in `docs/00-project/05-storage-layout.md`,
      in the state root table and in the write-ownership table, in the same commit.
- [x] The anchor task in `tadoru/src/anchors.rs`: the refresh, the retry, the half-budget rule of
      ADR-039, the clock gate, and the monotonic time it passes to `observe`. On a revocation it
      writes the file, publishes `Anchors` and runs `Flush::All`, in that order. The publish and
      the flush go inside one `Anchors::change`. It runs `revocation` on the blocking pool of
      tokio, as the chase runs its checks (`02-signature-validation.md`).
      It needs the key fetch of `01-chain-of-trust.md` and the clock read of
      `05-clock-sanity-gate.md`.
- [x] The snapshot header carries the anchors it was written under, and a load refuses a file whose
      anchors differ. The snapshot task reads the anchors and `Flushes::seen` before its copy, and
      writes nothing where a flush ran during the copy. The form number of the snapshot moves, and the
      seeds of `snapshot_decode` are
      written again in the same commit.
      What was built: version 3 of the file, with the `anchors` field after `identity`, and the
      refusal `RestoreProblem::OtherAnchors`. The two counts of "The snapshot" above are in
      `Anchors`. The anchor task must put `Anchors::change` and `Change::finish` around its publish
      and its flush.
- [x] The rollover simulation of the tracker, days 0 to 81, with the control tracker of step 7.
      What was built: `a_whole_rollover_passes` in the tracker tests of
      `crates/resolver/src/anchors.rs`. It plays the nine steps above with one `observe` a day.
      Each set also holds a zone key, and the tracker never tracks it. The control joins on day 30
      and cannot validate the set of day 42, because K2 has 11 days of credit there. The forged set
      of day 50 is the set of the days before, signed by K1 alone. The task named "the control
      tracker of day 7" before, which meant step 7.
- [x] The rollover simulation of the task, with a restart in the middle of the hold-down.
      What was built: `a_restart_keeps_the_hold_down` in `tadoru/src/anchors.rs`. A service
      forwards to a fixture that serves K1 and K2, signed by K1. The task settles once a day for 15
      days, and then `open` reads the file as a new start does. The first set after the start
      credits the ten minutes the server was down, and the test holds that credit. K2 is still
      pending on day 14 after the start and trusted on day 15, with no flush, and the file says so.
      The test does not run `refresh` or `watch`, because both read the real clocks. The next task
      covers them.
- [x] Tests for the rest of the anchor task: `refresh` after `RootKeys::Failed`, after a set that
      settles, and after a `settle` that panics, and the loop of `watch`. The report of
      `RootKeys::Skipped` has its test in `a_skipped_fetch_is_not_an_attempt`.
      What was built: five tests in `tadoru/src/anchors.rs`, with the service of the restart test
      moved into `root_service`. `a_refresh_with_no_set_waits_one_retry` and
      `a_refresh_with_a_validated_set_waits_one_refresh` run `refresh` against a fixture upstream.
      Each checks the next try, the file and the report. The file keeps whole seconds, and
      `refresh` reads the real clock, so the tests compare the file with the attempts rounded down.
      The validated set carries a TTL of two days, so its refresh and retry intervals differ.
      The test signer wrote an original TTL of 3600 on every signature, which put both intervals
      at the floor of one hour. It now writes the TTL of the set, as a real signer does.
      Nothing inside `settle` can be made to panic from outside. So `refresh` hands its work to
      `blocking`, which runs a closure on the blocking pool and keeps the task where it panics.
      `a_settle_that_panics_keeps_the_task` gives it a closure that changes the task and then
      panics. Two tests run `watch` itself, each with one gate open, so each tests one gate.
      `the_task_asks_once_validation_is_on` holds a trusted clock. The task asks nothing while
      validation is off, and a revision that turns it on makes it ask. A later revision does not make it
      ask again before the refresh interval ends. `the_task_asks_once_the_clock_is_trusted` holds
      validation on. The task asks nothing while no time client set the clock, and asks within
      three seconds of the witness. No test holds that `refresh` reads `dnssec_sha1` after the
      fetch, because the fixture signs with Ed25519 alone, and SHA-1 changes nothing for it.
- [x] The real root fixture from before 11 October 2026, validating with `ROOT_ANCHORS`.
      What was built: `the_real_root_validates_with_the_built_in_keys` in the tracker tests of
      `crates/resolver/src/anchors.rs`. It reads `testdata/dnssec/root-dnskey.bin`, the capture
      that the signature tests already use. KSK-2017 signs that set from 19 September 00:00 UTC to
      10 October 00:00 UTC. A tracker from `Tracker::seeded` validates it on 27 September and keeps
      both built-in keys Valid, and so does the anchor match of the query path. A tracker with
      KSK-2024 alone does not validate it. One second after the expiration, neither layer
      validates it with the built-in keys. The day of the capture is not recorded, and 27
      September is the day the file came into the repository.
- [ ] The real root fixture from after 11 October 2026, signed by KSK-2024 (needs a capture after
      that day).
- [x] `NegativeAnchor` and `NegativeAnchors` in `core`, with `active` and `covering` and their
      tests: the longest active entry wins, and a name above or beside an entry is not covered.
- [x] `[[negative_trust_anchor]]` in `crates/config/src/raw.rs`, with the four keys and the refusals
      of the file read. The note shares the function of the forward's note.
      What was built: `raw::NegativeTrustAnchor`, and `Server::negative_anchors` checked by
      `negative_anchors` in `server.rs`. `until` is `raw::Moment`, which holds text, because the API
      answers the same type as JSON and JSON has no date. The file takes a TOML date and time and
      the same text in quotes. The checked moment writes back in UTC with `Z`, so `+02:00` does not
      survive a round trip, and the moment does. A time with no offset, a date alone, and a time
      before 1970 or past 9999 are refused. `check_note` serves both notes. `cross_file` refuses a
      suffix whose answers are never validated, in the order the query path answers. A zone of the
      operator's own comes first. Then a forward with `dnssec = "insecure"` is refused, and a forward
      that validates is accepted. Then a zone of this build's own is refused, because the set
      already follows `local_zones`. Review found the first plan, which refused only the operator's
      zones, letting an entry under `home.arpa` through, where it never acts. The default
      `server.toml` documents the entry after the forward section. `manual/troubleshooting.md` has
      a section for these refusals. The entries acted nowhere at first, and the publish task below
      made them act.
- [x] The write-path refusal of `until`: in the future, at most 7 days ahead, only for a new or
      changed entry, never at a start, and every new or changed entry while the clock is implausible.
      What was built: `config::server::check_written_anchors`, which `stage_and_flip` runs after
      `validate` for every command but the adopt and a rollback. The design named the API, the
      command line and the watcher, and those three are what remain. The running entries come from
      the `server.toml` of the running generation, and a file it cannot read counts as no entry. So
      the test refuses more, never less. An entry with a new note is a changed entry.
      `ConfigManager::with_clock` hands in the gate of the server. The command line hands in a gate
      with no grace window. `Server::LONGEST_NEGATIVE_ANCHOR` holds the week. Review found that the
      adopt also records a restore, and that an entry it took is never tested again. So at the start
      of an entry that runs past a week, the NTA task logs a warning.
- [x] `manual/configuration.md` gains the NTA table and its paragraphs in the same commit as the
      setting. Its row and paragraph for the forward's `note` say that no client receives it, and that
      a broken public name belongs in `[[negative_trust_anchor]]`.
      What was built: the section "Taking a broken name out of validation". The page test holds its
      five rows to the code, and its `probe` row to the default. The page says that this release
      reads the entries and does not act on them yet. The default `server.toml` and the API
      reference say the same about the forward's note. The API page generator now also removes a
      citation written with its phase directory, which the page test found.
- [x] `Settings::negative_anchors`, `AnswerIdentity::of` naming it with its reason, and the snapshot
      load dropping every entry at or below a configured suffix.
      What was built: the load drops each name whole and counts it as `negative_dropped` in
      `dns_cache_restored_total`. A pipeline test writes three names, loads them under an entry
      that already ended, and finds the one name beside it. Review found that a snapshot wrote
      an answer an entry let through, and a load under another file then served it as
      Insecure. The snapshot now leaves out `Insecure(Unsigned::Operator)`, and a load refuses a
      file that holds its old byte.
- [x] The published list of active NTAs. The publish and the flush of the tree in the two orders
      of the design: at a start, and at an end. A reload that adds, removes or changes an entry
      does the same.
      What was built: the list is `resolver::Validator::negative`, an `ArcSwap` that one process
      shares, and not a field beside the policy. The walk judges with it too, and the walk does
      not read the policy. The chase reads it once per answer, as it reads the anchors. The NTA
      task in `tadoru/src/negative.rs` is its one writer. It wakes at each revision, reads the
      running file, and compares the active entries with the published ones by whole entry. So a
      changed `until` ends the old entry and starts the new one. It flushes the tree of each
      entry that ended, publishes, and then flushes the tree of each entry that started or ended.
      Nothing is published where nothing changed. A new note alone publishes with no flush. The
      flushes run on the blocking pool, as a flush of the API does. No entry acts while the clock
      gate does not trust the clock, and the task then reads the gate each second. The lifts moved
      to the probe task below, because only the probe adds one. The tests cover a start, an end, a
      changed entry, a new note and an untrusted clock. A pipeline test stores a list with no
      reload and sees a broken name answer with AD clear.
- [x] The forward's `dnssec` word in `AnswerIdentity` and so in `cache_generation_after`, with a test
      (found again by review of the `dnssec_validation` switch). The word decides whether an answer
      of that suffix was validated. Before this, a change to it kept the answers of the other
      setting. The test shows that a change from `insecure` to `validate` moves the generation and
      refuses a snapshot. The note stays out of the identity, because it changes no stored answer.
      The form of the identity bytes went to 3.
- [x] The NTA test on each resolved answer, with CD on the query and code 33 on the answer (needs the
      walk hook of `01-chain-of-trust.md` and the option of `06-extended-dns-errors.md`). What was
      built: the chase writes the entry it applied into `resolver::Judged::negative`, and the
      forward and the walk both carry the verdict to the answer. `negative_codes` in `pipeline`
      writes code 33 from it, and from the entries over the alias chain of a cached answer. A
      forwarded test holds code 33 fresh and from the cache.
- [x] The NTA task: the expiry at `until`. The task sleeps until the earliest `until` of the active
      entries, and 5 minutes at most. A test holds the sleep to both bounds. Each start and end
      writes a log line with the suffix. The gauge is the task of the three NTA counters below.
- [x] The probe every 5 minutes under ADR-039, the probe of every entry at a start, and the lifts:
      the set the task hands to `active`, which stays empty until then. A lift is where every
      answer asked validates (needs `DnsService::probe` of `01-chain-of-trust.md`).
      What was built: `pipeline::DnsService::probe` returns a `Probed`, and
      `resolver::Iteration::probe` asks up to 8 servers at once, one address each. Both judge with
      `Validator::ignoring_negative_anchors`. The NTA task in `tadoru/src/negative.rs` starts a
      round after the first publication at which the clock is trusted, and then every 5 minutes. A
      round runs beside the timers, and a revision drops it. The task keeps the lifts in memory and
      hands them to `active`. Review made three changes to the plan, and the probe section above
      explains each. The probe drops the chain links first, a silent server does not keep the NTA,
      and a new note keeps a lift. Tests hold the fixed, broken and ignored-entry cases. They also
      hold one broken server of two, one silent server, the drop and an insecure forward. The rest
      are a new `until`, a new note and `probe = false`.
- [x] `negative_trust_anchors` in the `dnssec` object of the health endpoint, and `manual/api.md`
      generated again.
      What was built: `NegativeAnchor::state_at` in `core` gives a `NegativeAnchorState`, and a test
      holds each state against each clock. The NTA task publishes its lifts into the `lifted` field
      of `api::ApiState`. `negative_health` in `crates/api/src/routes.rs` reads the two clocks once
      for the whole answer, and a test holds its list. `manual/configuration.md` names the four
      states.
- [x] `anchors` in the `dnssec` object of the health endpoint, and `manual/api.md` generated again.
      What was built: `open` in `tadoru/src/anchors.rs` says whether the file was damaged, and
      the task stores a report into the `anchors` field of `api::ApiState` after each settle.
      `anchors_health` in `crates/api/src/routes.rs` judges it with the two clocks of the answer.
      Tests hold the first report, the damage, a validated set, no set, an unsigned set, a
      revocation and the day of a pending key. A test of the route holds `ok` of `dnssec` false
      on a stale report. Tests hold `ok` false on each of its three causes: no trusted key, a
      stale report, and a wrong clock.
- [x] The three NTA counters, with a test for each label.
      What was built: `pipeline::telemetry` names `NTA_ACTIVE`, `NTA_PROBES` and `NTA_ANSWERS`.
      `DnsService::probe` counts each outcome with `Probed::as_str`, and the writer counts each
      answer whose codes hold 33. The NTA task starts a sampler for the gauge. A test holds each
      outcome, a fresh answer with no OPT and a cached one with OPT, and the sampler up and down.
      A probe that a revision drops counts nothing.
- [x] The two trust anchor counters, with a test for each label.
      What was built: `pipeline::telemetry` names `TRUST_ANCHOR_REFRESHES` and
      `TRUST_ANCHOR_KEYS`. `Task::publish` in `tadoru/src/anchors.rs` stores the report and counts
      the refresh, and `sample` writes the gauge. A test counts each of the five outcomes,
      with a skipped fetch through `refresh`. A second test holds the gauge of each state up and
      down. `manual/configuration.md` names both metrics.
- [x] `manual/troubleshooting.md` gains four cases. Every name answers SERVFAIL, and the health
      endpoint says no root key is trusted: upgrade the server. A key waits in `AddPend`: that is the
      hold-down, and its end day is on the health endpoint. A broken name answers again with code 33:
      an NTA covers it. An NTA stopped acting before its `until`: the probe found the name fixed.
      The same page says what `ok` false of `anchors` means where `stale_at` passed, and what
      `damaged` asks the operator to do.
      What was built: the first case leads with a list of trusted keys that is not empty and
      signs nothing. A build with old keys gives that list, because the built-in keys have no
      `valid_until`, and `ok` stays true until `stale_at`. An empty list is the rarer form. The
      case also covers `deleted`, whose answers carry code 5 with no text. The page gave that
      code to a grace that ended. The paragraph on code 5 and the row of code 9 now point at the
      case. `tadoru health` prints nothing on the anchors, so the page reads
      `tadoru health --json`. A table gives each `problem` its action, and the page names the
      wrong clock as the other cause of `ok` false. Review found that a damaged file loses a
      revocation of a built-in key, so the page sends the operator to the IANA page there too.
      The case of a lifted NTA says what the operator sees and does. It leaves the probe to
      `manual/configuration.md`, which now names the `lifted` state.
- [x] `manual/install.md` names `trust-anchors.toml` among the files of the state root, and says that
      deleting it starts again from the built-in keys.
      What was built: the page says to delete it with the server stopped. A running task writes
      its tracker back after the next refresh.
- [x] `manual/backup.md` says that the archive does not carry `trust-anchors.toml`, and that a restore
      leaves the machine's own.
      What was built: `the_archive_and_the_restore_leave_the_trust_anchor_file_alone` in `crates/state/src/backup.rs`
      holds both halves. The restore removes files only in `generations` and in the directories of
      secrets, so no code changed.
- [x] The `description` of the `resolver` crate in its `Cargo.toml` names the trust anchors.
- [x] `docs/00-project/03-rfc-index.md`: RFC 5011 and RFC 7646 move as their tasks land. RFC 9718
      gets a row. The feature file says which part landed where a row is `partial`.
      RFC 7646 is `partial`. An entry takes its suffix out of validation until its `until`. The
      tree is flushed at the start and at the end, and section 4 recommends the flush at the end. The
      probe of section 4 ends an entry once the SOA at its suffix validates at every server that
      answers. The health endpoint lists the entries and their states. Each answer under an entry
      carries code 33 of the draft on Extended DNS Errors. Section 4 recommends a lifetime of one
      week at most. The write path refuses a new `until` later than that, and the read path
      takes any `until`. The part that did not land is section 3, an NTA at a name with a positive
      anchor. The one positive anchor is the root, and the root is refused as a `suffix`. The
      deviations are in the probe. Section 4 recommends a check of every server. The probe leaves
      out a server that gives no answer, and asks 8 servers of a zone at most. In the forwarding
      mode, one answer through the upstream decides. Each server is judged on the keys that the
      walk proved, and the probe does not ask each server for its keys. An Insecure answer lifts
      the entry too, because a chain that proves the zone unsigned is not broken.
      RFC 5011 is `partial`. The tracker takes every state and every event of section 4. It takes
      the timers of sections 2.3 and 2.4, the revocation of section 2.1 and the deletion of section 5.
      `trust-anchors.toml` keeps the states across a restart. The part that did not land is a trust
      point other than the root, because no setting takes an anchor for another name. The
      deviations: a pending key that revokes itself goes to Revoked, and section 4 has no such edge.
      Only a key with protocol 3, the ZONE bit and the SEP bit set, and the REVOKE bit clear takes
      part. Section 4 asks only that the key is in the set. Inside one process, the credit of a
      pending key counts monotonic time. The first set after a start credits the wall time since the
      last success, up to one refresh interval. So a clock pushed forward gains one refresh interval
      per restart at most. A refresh does not start while the budgets are half full, or while the
      clock gate does not trust the clock. The schedule of section 2.3 then waits. A ninth SEP key
      is not tracked, so it cannot become an anchor. A revoked key that the tracker does not hold is
      not recorded where the 8 places of revoked keys hold no Removed key.
      RFC 9718 is `partial`, and "The built-in keys" above says which part landed. The refresh of
      the list from the published file is a task by hand.
      What was built: the three rows were there already, each at `partial` since its first task.
      So this task added the notes above and changed no status.
- [x] `docs/99-reference/glossary.md` gains "trust anchor", "hold-down" and "SEP".
- [x] ADR-051, an NTA is a list of its own with an end time, and ADR-052, the root anchor is built
      in and tracked in a node-local file, appended to `docs/00-project/02-decisions.md`.
- [x] `docs/07-dnssec-validation/00-phase.md`: the key design notes say that an NTA is a list of its
      own, and that an `insecure` forward is never one. The lead makes this edit in the same change
      as this file, to match ADR-051.
- [x] `docs/04-blocking-and-first-deploy/12-reverse-forwarding.md`: the section on the note says
      what this file changed: an `insecure` forward is never an NTA, and no client receives its note.
      The lead makes this edit in the same change as this file, to match ADR-051.

## Testing

The tracker and the NTA list take the time as an argument, so no test below waits for a clock.

**The built-in keys, in `resolver`.**

- **Each key is IANA's key.** The key tags are 20326 and 38696. The SHA-256 DS digest of each is the
  hand-written digest of the Spec table.
- **A key outside its range is not added.** A `BuiltIn` with a `valid_until` in the past is not in
  `Tracker::seeded`.
- **A range beats the file.** A file with KSK-2017 Valid, and a build with a `valid_until` for it in
  the past, gives KSK-2017 Removed.

**The tracker, in `resolver`.**

- **Every edge.** One test per row of the RFC 5011 table, from the state and the set it needs.
- **The hold-down holds.** A new key is AddPend at day 29 and Valid at the first validated set after
  day 30.
- **A longer TTL is a longer hold-down.** A first set with an original TTL of 40 days holds the key 40
  days.
- **A clock jump earns nothing.** A pending key, then one set a monotonic day later with the wall
  clock at day 60. The credit is one day, and the key stays AddPend.
- **A clock moved back and forth earns nothing.** Fifteen sets a monotonic day apart, with the wall
  clock at day 2, day 0, day 2 and so on. The credit is 15 days, not 30.
- **A start earns one interval.** The first set after a start, with `last_success` ten days back,
  adds one day.
- **The introducers.** A key introduced by K1 alone goes back to Start at the revocation of K1, and
  its credit
  with it.
- **An unvalidated set changes nothing.** A set signed only by the new key adds no key, and
  `observe` answers `Unvalidated`.
- **A signature out of its time does not validate.** The set's signature expired at `now`.
- **A revoked key needs its own signature.** A set that shows K1 with REVOKE set, signed by K2 alone,
  does not revoke K1.
- **A revoked key never comes back.** K1 revoked, then published again without the bit, stays Revoked.
- **A stranger revoked and not revoked stays out.** A validated set shows a new key once with REVOKE
  set and signed by it, and once without the bit. The key is Revoked, and never AddPend.
- **A revoked key matches its anchor.** The key tag changed with the bit, and the match still finds it.
- **Missing still validates.** A Valid key absent from one set is Missing, and a set signed by it still
  validates.
- **The bounds.** A set with twenty new SEP keys fills the 8 places with the anchor and 7 keys in
  AddPend, and none past that. Ten revoked strangers in a validated set take the 8 other places, and
  in an unvalidated set they take none.
- **A deleted trust point.** Every anchor revoked gives `TrustAnchors::Deleted`, and a start keeps it.
- **An empty list is not deleted.** Every built-in key out of its range, with no file, gives
  `TrustAnchors::Keys` with no key, and the root's key set is bogus.
- **The refresh formulas.** An original TTL of 172800 and a signature three weeks away give one day
  and 4.8 hours. An original TTL of 600 gives the one-hour floor for both.

**The file and the task, in `tadoru`.**

- **A first start seeds.** No file gives both built-in keys Valid.
- **The file wins.** A file with KSK-2017 Revoked keeps it Revoked, although the build holds it.
- **An upgrade adds a key.** A file with KSK-2017 alone gains KSK-2024 as Valid.
- **A damaged file.** A file that does not read is renamed aside, the start seeds from the build, and
  the health endpoint names the problem.
- **A tag that lies.** A file whose tag disagrees with its key is a damaged file.
- **The write is atomic.** A write stopped before the rename leaves the old file whole.
- **A revocation flushes everything.** A revoked key moves the flush counter with reach `all`.
- **The snapshot refuses other anchors.** A snapshot written under KSK-2017 alone does not load under
  both keys.
- **The clock gate stops a refresh.** With the clock implausible, the fixture sees no query.
- **Half a budget.** At half of `max_concurrent_resolutions`, a refresh does not start, and the retry
  time is set.

**Negative trust anchors, in `core`, `config` and `pipeline`.**

- **The longest entry wins.** `a.example` and `b.a.example`, and `x.b.a.example` gets the second.
- **An expired child does not hide its parent.** The same two, with `b.a.example` expired, and
  `x.b.a.example` gets `a.example`.
- **Above and beside are not covered.** An NTA for `broken.example` covers neither `example` nor
  `other.example`.
- **The file refusals.** The root, two entries for one suffix, an entry inside an operator's zone, 33
  entries, a time with no offset, and a note of 256 bytes are each refused, and the message names the
  entry.
- **The write-path refusals.** An `until` 8 days ahead is refused, and 7 days less one second is not.
  An `until` in the past on a new entry is refused. An unchanged entry that expired does not refuse an
  edit of another setting. A start with an expired entry starts.
- **A broken name answers.** A fixture zone whose DS matches no key answers SERVFAIL. With an NTA for
  it,
  the name answers with its data, AD clear and code 33, and the text holds the note.
- **Code 33 on a cached answer.** The second query, from the cache, carries it too.
- **An alias into an NTA.** `www.good.example CNAME x.broken.example`: the first link is validated, the
  answer is Insecure, and it carries code 33 for `broken.example`.
- **The upstream sees CD.** In the forwarding mode, the query for a covered name leaves with CD set.
- **The DS above is still validated.** A bogus DS set for `broken.example` in the parent answers
  SERVFAIL under the NTA for `broken.example`.
- **A zone this server holds never carries code 33.** An NTA that the file read allows, over a built-in
  zone, and a query the zone answers.
- **The start flushes.** A cached failure for the name, then an NTA in a reload, and the next query
  answers with data.
- **The end flushes.** An NTA ends at `until`, and the next query answers SERVFAIL rather than the
  cached Insecure answer.
- **The probe lifts.** The fixture zone is fixed, and the next probe lifts the NTA, flushes the tree and
  shows `lifted` on the health endpoint. The next answer is Secure with no code 33.
- **The probe keeps.** The fixture stays broken, and the NTA stays active.
- **One broken server keeps it.** A zone with two servers, one fixed and one broken, in the recursive
  mode. The NTA stays.
- **An insecure forward does not lift.** An NTA below a forward with `dnssec = "insecure"`. The probe
  validates past the forward's word, and the NTA stays where the chain is broken.
- **No answer without code 33 at an end.** Queries run while an NTA ends. Every answer before the end
  carries code 33, and no Insecure entry of the NTA answers after it.
- **A new `until` arms it again.** A lifted NTA, then a reload with a new `until`, and it acts.
- **`probe = false` is never lifted.** The fixture is fixed, and the NTA acts until `until`.
- **A restart probes first.** A lifted NTA, a restart, and the lift is back after one probe.

**The exit criteria, end to end.** The simulation of the tracker passes, which is the rollover
criterion. For the NTA criterion, a server that validates asks for a name of a known-broken test zone.
The answer is SERVFAIL. With an NTA for that zone, it answers with code 33, which names the zone. `dig`
shows both: `dig +dnssec broken.example @127.0.0.1` without and with the entry.

## References

- [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) - automated updates of DNSSEC trust
  anchors. Section 2 holds the timers and the refresh, section 4 the states, section 5 the deletion,
  and section 6 the scenarios the simulation plays.
- [RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646) - negative trust anchors. Sections 2.1, 3
  and 4.
- [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta) -
  Extended DNS Error 33.
- [RFC 9718](https://datatracker.ietf.org/doc/html/rfc9718) - the publication of the root's anchors,
  and `https://data.iana.org/root-anchors/root-anchors.xml`.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 2 and Appendix B - the DNSKEY
  record, its text form and its key tag.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 5.2 - the DS set belongs to the
  parent.
- [RFC 8145](https://datatracker.ietf.org/doc/html/rfc8145) and
  [RFC 8509](https://datatracker.ietf.org/doc/html/rfc8509) - the two signals this file does not send.
- `https://www.iana.org/dnssec/files` - the dates of the KSK-2024 rollover.
- ADR-051 (an NTA is a list of its own with an end time) and ADR-052 (the root anchor is built in and
  tracked in a node-local file) in `00-project/02-decisions.md`.
- ADR-005 (the write path), ADR-011 (a type that cannot hold a bad state), ADR-022 (what a state file
  is), ADR-039 (background work) and ADR-040 (the snapshot's identity) in `00-project/02-decisions.md`.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` - the `[[forward]]` and its `dnssec` and
  `note`, which this file reads in a new way.
- `05-recursive-resolver/02-root-priming.md` - the built-in list of hints, the model for the built-in
  keys.
- `06-advanced-cache/04-cache-api.md` - the flush and the counter of flushes this file calls.
- `06-advanced-cache/03-persistent-cache.md` - the snapshot, which gains the anchors in its header.
