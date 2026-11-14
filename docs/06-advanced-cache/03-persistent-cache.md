# Persistent cache

Tracked in [#57](https://github.com/bitcldr/tadoru/issues/57).

## What

The server writes its answer cache to one file in the state root on a timer, and once more as it
stops. The next start reads that file back. Each entry comes back with its TTL (time to live,
[RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.2.1) reduced by the wall-clock
time that passed. A file this build cannot trust is refused whole, and the server then starts with
an empty cache.

The file is `cache/snapshot.bin`. It holds positive answers and denials. It holds no failure, no
answer tailored to one client network, and no client address.

## Why

A restart empties the cache. For some minutes after it, every name costs a query upstream, and a
slow upstream is slow for the whole house. The worst case is a restart during an upstream outage.
Serve-stale (`01-serve-stale.md`) hides an outage from clients only while the cache holds something
stale to serve. An empty cache holds nothing.

The reference server saves its cache as the server stops and loads it at the next start. A save at the stop
alone loses everything to a crash, a power cut, or the kernel's out-of-memory killer. Those are the
restarts where a warm cache helps most. So this server writes on a timer as well, and a crash costs
at most one interval of new answers.

Review recommended that the project defer this feature. A cache on disk outlives three things an
entry in memory relies on: the clock, the configuration, and the DNSSEC
([DNS Security Extensions](https://datatracker.ietf.org/doc/html/rfc4033)) state. The project keeps
the feature for parity with the reference server. So this file names each hazard and the rule that bounds it,
in "The hazards" below.

## Spec

No RFC describes a cache on disk. Six rules from the RFCs still decide what a restored entry can
say.

- A TTL counts down from the moment the answer arrived (RFC 1035 section 3.2.1). A client gets what
  is left, not what arrived ([RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8).
  So the time the server was stopped counts as time spent.
- A denial lives for the smaller of two numbers: the TTL of the SOA (Start of Authority) record,
  and the MINIMUM field inside it ([RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308)
  section 5). A cached denial goes out with that SOA (RFC 2308 section 6). The snapshot keeps both.
- A resolution failure is cached for 1 to 300 seconds
  ([RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2). It records that asking
  did not work at one moment. A restart is another moment, so the snapshot keeps no failure.
- An answer tailored to a client network is stored under that network. That is ECS (EDNS Client
  Subnet, [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) section 7.3.1). EDNS is the
  Extension Mechanisms for DNS ([RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)). The
  snapshot keeps no tailored answer. "Privacy" below gives the reason.
- A record set that DNSSEC proved genuine keeps a TTL no longer than the time left on its signature
  ([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 5.3.3). A signature expires at
  a wall-clock time, so the load tests a secure entry against the wall clock.
- Serve-stale ([RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767)) belongs to
  `01-serve-stale.md`. This file carries the fields that feature adds to an entry, and changes none
  of its rules.

## Design

### Where each part lives

| Part                                                                        | Crate                  | Why there                                                                                            |
| --------------------------------------------------------------------------- | ---------------------- | ---------------------------------------------------------------------------------------------------- |
| The format: `cache::snapshot::encode` and `cache::snapshot::decode`         | `cache`                | Bytes in and bytes out, and no file. Only the cache can read an entry's expiry, last use and count. |
| `Cache::write_snapshot` and `Cache::restore`                                | `cache`                | They walk the shards, and the shards are private to the crate.                                       |
| `AnswerIdentity`, `DnsService::cache_snapshot`, `DnsService::restore_cache` | `pipeline`             | The policy lives here. It is the one place that holds the configuration and the cache generation.   |
| The timer, the file, the write at the stop                                  | `tadoru`, the binary  | It knows the state root, and it already runs the task that samples the cache (`report_cache_size`). |

This is the split of the blocklist artifact (`blocklist::artifact`). The pure crate owns the
format, and the crate with a filesystem owns the file. `cache` gains a dependency on `blake3`.
ADR-037 lists that crate as a foundation dependency for a checksum of this kind: it catches a
truncated or damaged file, and it is no defense against a forger. The `description` in
`crates/cache/Cargo.toml` changes to say that the crate also turns its contents into bytes and back,
and still opens no file.

### The file

The fields of the snapshot are little-endian, the same as in the blocklist artifact. The records
inside keep DNS wire form, which is network byte order.

```text
magic        4 bytes  "ARCS"
version      u16      5
written      i64      wall-clock seconds since the Unix epoch, taken once per write
identity     u32 length, then that many bytes ("The configuration identity" below)
anchors      u32 length, then that many bytes ("DNSSEC state" below)
names        u32      how many name blocks follow
name block, repeated:
  name       the owner name in DNS wire form, uncompressed
  class      u16
  route      u8       0 the shared part, 1 the part of a [[forward]]
  suffix     for route 1 alone: the suffix of the forward in DNS wire form, uncompressed
  wanted     u8       the admission count of the name, as Cache::times_asked reads it
  idle       u32      seconds since any type at the name was last used
  values     u16      how many values follow, one at least
  value, repeated, in ascending order of type:
    kind         u8   1 records, 2 no records of this type, 3 the name does not exist
    rtype        u16  the type the value is stored under, and 0 for kind 3
    ttl          u32  Cached::ttl: what the entry was stored with, after the clamp
    expires      i64  wall-clock seconds at which the TTL runs out
    validation   u8   0 Unchecked, 1 Secure, 2 to 7 Insecure with its reason
    records      u16  count, then each record as Record::write writes it
checksum     32 bytes, BLAKE3 over everything in front of it
```

Kind 1 carries the set. Kinds 2 and 3 carry one record, the SOA of the denial. Kind 3 stands alone
in its block, because a denial of the name clears every type (`NameEntry::deny`). A positive CNAME
set stands alone too. A CNAME excludes every other type at its name
([RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034) section 3.6.2), and `NameEntry::put`
keeps that rule.

The records are in DNS wire form, written by `Record::write` and read by `Record::parse`. That is
the parser seven fuzz targets already test. A record type this build does not know round-trips as
bytes. That is the rule of [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597).

Version 2 is what phase 07 wrote first, and version 3 adds the `anchors` field. Version 4 adds
the route of each name: the shared part, or the part of a validating `[[forward]]` with its suffix
(ADR-153, `09-authoritative-zones/07-zone-types.md`). Version 5 gives every `[[forward]]` its part,
whether it validates or not (ADR-178). The shared part of a file of version 4 holds what each
forward that did not validate answered, a router's alias to a public name and the forged address
there among it, so this build refuses such a file. It is refused at each start until the server
writes a file of version 5, and each of those starts is cold. A load files a name of a forward in
the part of the same forward at the trust epoch that runs, and counts a name of a suffix where no
forward runs as not admitted. A set of kind 1
writes its own records, and then the RRSIG records over it. A signature is part of the set it
covers. The load splits them back. The state byte holds the states a load can keep. A Bogus entry is a failure entry, and no failure
is written. An Indeterminate one is a fact about one moment of this server. An answer that a
negative trust anchor let through is not written either. Nothing proved it, and the next start can
read a file without that entry (`07-dnssec-validation/04-trust-anchors.md`). The load drops a Secure
set past its earliest signature, and caps the rest by what is left of it
(`07-dnssec-validation/01-chain-of-trust.md`).

The decoder keeps these rules, in this order:

1. The caller refuses a file larger than `Cache::snapshot_limit` before it reads a byte. The limit
   is four times the budget the cache runs with. That is the shard count times the budget of one
   shard, and not the `cache_bytes` setting. A shard has a floor of 32 kibibytes
   (`Cache::MIN_SHARD_BYTES`), so a small setting on many cores gives a larger cache. The smallest entries give the worst ratio of file size
   to memory. A test fills a cache with them and holds the file under half that limit.
2. The checksum is tested before any length inside the file is believed, as in
   `blocklist::artifact::decode`.
3. The version must be 4. A file of another version is refused, and that costs a cold start at
   each start until the next snapshot write replaces the file.
4. Every count is tested against the bytes left. Nothing is allocated from a count before that
   test.
5. Each name block, once read, is written again and compared with the bytes it came from. That one
   rule refuses a compressed name, a set with two TTLs, a type out of order or twice, and a block
   that `NameEntry` cannot hold. The fuzz target holds the whole file to the same rule.
6. `expires` is no later than `written` plus `ttl`. An entry cannot hold more time than it was
   stored with.
7. A `kind` other than 1 to 3 is refused, and so is a `validation` past the last state this build
   knows, which is 7.
8. No byte follows the last block.
9. No two blocks hold one name in one class in one part. The decoder keeps a set of the names it
   read. A second block is an encoder bug, and the file is refused. One name in the shared part
   and in the part of a forward is two entries of the cache, and two blocks.
10. A route other than 0 and 1 is refused. The suffix of a forward is not held to the name of its
    block: the part of a forward holds every name of its answers, an alias out of its suffix and
    its target included. Review found such a name refused, which made every start cold while the
    entry lived (FN1-001).

The phase file asks for a format that is versioned and forward-compatible. This design keeps the
first half and refuses the second. Forward compatibility serves a downgrade, where an older build
meets a newer file. A scheme of fields a reader can skip has to decide, per field, that skipping it
changes no answer. One wrong decision serves a wrong answer. A refused file costs one cold start. The
blocklist artifact made the same choice ("A file of another version is not read").

### What is written, and what is not

The encoder writes every name of the current cache generation that holds one value at least, in
the shared part and in the part of each forward at its trust epoch. A value
is written while it is live, or inside the stale window that the running `StaleLimits` gives
(`01-serve-stale.md`). These stay out:

- **Entries of an older generation.** No lookup reaches them now.
- **The failures, `NameEntry::failures`.** `01-serve-stale.md` moves each failure out of `types`
  into this list of its own. A failure says the asking did not work at one moment (RFC 9520
  section 3.2). Replayed after a restart, it holds off a query that now works. The encoder reads
  `types` and the denial, and never this list. So the format has no kind for a failure, and the
  decoder refuses any kind it does not know (rule 7).
- **The ECS store (`scoped::Scoped`).** Each entry names the client network it was tailored for.
  See "Privacy".
- **A denial with no SOA**, a bare denial (`11-console-parity/05-resolver-and-forwarders.md`).
  Kinds 2 and 3 carry the SOA of a denial, and the format has no kind without one. So the format
  does not change, and a restart loses the bare denials, at a cost of one query for each.
- **The admission sketch.** Its hash is seeded per process (`RandomState`), so its counters mean
  nothing to another process. The `wanted` byte of each name carries what matters.
- **The store of zone cuts (`resolver::Delegations`).** See "The recursive mode".
- **Anything in flight.** A single-flight slot, and the claim `02-prefetch.md` keeps on an entry,
  belong to this process. A restored entry starts unclaimed, as any new write does.
- **Answers stored while `store_names` was off.** `DnsService::cache_snapshot` writes nothing while
  the switch is off. After a reload turns it on, the encoder skips each entry that arrived at or before a
  moment. The moment of arrival is `expires_at` less `ttl`. So no name the house asked while
  the switch was off reaches the disk. A start with the switch on has no such moment, because the
  file it loaded was written with the switch on.

  The moment comes from the life of the policies that run with the switch off. `reload` and each
  builder of the service keep a weak token of each such policy: the one they put in force, and the
  one they replace. A builder splits a clone that shares the cache, so the policy of either clone
  counts. `reload_zones` keeps the settings, and its policy shares the token of the one before.
  Review found a builder and a clone with the switch off each passing unseen.

  A fetch task holds the policy it started under until it ends. It can store its answer long after
  the query that started it gave up. So while one of those policies lives, no snapshot is written,
  because an answer can arrive during the walk. The first snapshot that finds them all gone sets the
  moment to now, which is after the last of their answers arrived. That costs the answers of the
  first minutes after the switch came on, until each one is fetched again.

  The pipeline keeps the moment, and not the snapshot task, for two reasons found by review. The
  swap of the policy is the moment the switch takes effect, and the task wakes later. And
  `config::Live::changed` gives the latest revision only, so the task can miss an off and an on
  that come close together. So `reload` also counts each time it turns the switch off, in
  `DnsService::names_turned_off`. The task deletes the file where the count moved, and a write
  whose count moved before its rename stops there. One lock covers the swap in `reload` and the read
  of the policy in `cache_snapshot`.

The encoder walks one shard at a time, under that shard's read lock. Lookups run beside it. An insert
into that shard waits for the walk of that shard alone.

It reads the wall clock and the monotonic clock once, as a pair, before the walk. Each `Instant` in
an entry becomes wall-clock seconds by its distance from that pair. What is left is rounded down at
the write, and rounded down again at the load against the exact `SystemTime`. So an entry never
gains a fraction of a second, even across a restart inside one second. An entry inserted during the walk expires later than the pair
allows, so the encoder caps what is left at `ttl`. Rule 6 of the decoder depends on that cap.

### When it is written

- **Every `cache_snapshot_minutes`**, 15 by default.
- **Once as the server stops.** The final write runs after `run` returns on the stop signal and
  before `runtime.shutdown_timeout(STOPPING)`. The listeners still answer while it runs. It has a
  deadline of its own, `SNAPSHOT_STOPPING`, 3 seconds. Together with the 5 seconds of `STOPPING`,
  a stop stays inside the 10 seconds that `docker stop` waits before it kills the process. A write
  that is not ready to rename by its deadline is abandoned, and the previous file stays. The
  deadline does not cover the rename and the `fsync` of the directory that follows it. A periodic
  write that is running as the stop arrives has no deadline. It ends with a whole file, or the
  process exit leaves the previous one.
- **After each flush**, which `04-cache-api.md` owns. See "A flush" below.
- **Never while the feature is off.** Zero minutes or `store_names = false` turns it off. The file
  is then deleted at the start, before the task runs, and at the revision that turned it off. A
  stop whose revision turned it off during the final write deletes the file after that write.

The task wakes on its timer and on each new revision, which `config::Live::changed` signals. So a
revision that turns the feature off deletes the file at once, rather than at the next tick. The
timer is a moment on the clock, and a revision moves it only where the interval changed. So a
stream of revisions does not put the next write off.

A write is the sequence the storage layout requires. The bytes go to `cache/snapshot.bin.tmp`,
then `fsync`, then a rename over `cache/snapshot.bin`, then an `fsync` of the directory. The first
write also creates `cache/`, and syncs the state root that holds it. A crash at
any step leaves the old file or the new one, and never half of one. The next write replaces a
temporary file that a crash left.

The owner lock of the state root (`owner.sqlite`) means one process writes this file. The snapshot
task is its sole writer, and it runs one job at a time: a write, a deletion, or the load. So a write
that started before a flush cannot rename its file over the deletion that the flush asked for.

### A flush

`04-cache-api.md` states the rule: after a flush answers, no later start loads an entry the flush
removed. The flush meets it by asking the snapshot task for a deletion and waiting for the answer.
The task deletes `cache/snapshot.bin`, then runs an `fsync` of the directory, then answers. Then it
writes a new snapshot of what the cache still holds.

Deletion first, and not a new write first. A deletion is one system call and cannot fill a disk. A
crash between the deletion and the next write costs one cold start. A crash cannot bring a flushed
name back, because no file on disk holds it. The flush of one name and the flush of all take the
same path.

A deletion that fails leaves the flushed names on disk. The task then answers the flush with the
error, and `04-cache-api.md` decides what the route says.

### How it is loaded

The start runs in this order:

1. The first commit publishes the policy, and the listeners serve from that moment
   (`03-config-store-and-api/07-hot-reload.md`).
2. The binary reads `cache/snapshot.bin` on a blocking thread. It refuses a file larger than
   `Cache::snapshot_limit` before it reads a byte.
3. `DnsService::restore_cache` loads the policy once. The identity and the cache generation come
   from that one `Arc<Policy>`, so the two cannot disagree.
4. `cache::snapshot::decode` reads the bytes, and the bytes go. The file's identity is compared
   byte for byte with the running one.
5. `Cache::restore` files each name under the running generation. It takes the snapshot by value,
   so each set moves into the cache. The records of a block go once it is filed.

The load runs beside live queries rather than before them. The listeners start inside the commit.
A load that held them back puts the size of the file on the time to the first answer. A query
that arrives during the load gets what a cold start gives it.

`Cache::restore` keeps these rules:

- **A name that holds data in the cache is left alone.** Data means an entry in `types` or a
  denial. An answer that arrived after the start is newer than anything in the file. The restore
  files the data of a whole name or none of it. So the CNAME rule of `NameEntry::put` cannot erase a
  fresh set with an old alias.
- **A name that holds failures alone takes the file's data beside them.** Such an entry is an upstream
  that failed after the start, and it holds no answer. The restore files the values into `types`
  or the denial and keeps each failure in `NameEntry::failures`. It does not take the path of an
  ordinary write, which removes the failure of its type. The failure is newer than the file, so it
  stays. The restored value then stands behind it as the stale answer `01-serve-stale.md` serves.
  That is the outage this feature exists for.
- **A flush stops the restore.** The restore reads `tadoru_core::Flushes` once at its start, the
  counter of `04-cache-api.md`. Before it files each name, it loads the counter again. Where the
  counter moved, the restore stops and files nothing more, and it counts the rest as
  `flushed`. The flush does not wait for the restore, so a long load does not hold it back. The rest of
  the file holds nothing the flush wanted kept, and the deletion the flush asks for removes the file.
- **The wall clock must not be behind the write.** A `now` earlier than `written` refuses the
  whole file. That catches a machine with no RTC ([real-time
  clock](https://en.wikipedia.org/wiki/Real-time_clock)) that starts at a saved or zero time.
- **A live value keeps what is left.** For a value with `expires` after now, the entry expires after
  that many seconds from the monotonic now. The running `maximum_ttl` caps both that and `ttl`.
- **A stale value keeps its place in the window.** The window is the running `StaleLimits`, read
  once for the load (`01-serve-stale.md`). For a value past `expires`, the restore measures how long
  ago it expired. Its `expires_at` is the monotonic now less that time, from `Instant::checked_sub`.
  So the window ends where it ended before the stop.
- **A value past the window is skipped**, and counted as `expired`. So is a value whose moment
  `Instant::checked_sub` cannot give. A platform clock can refuse to go back past its own start,
  and a later moment gives the entry time it did not have.
- **The running `minimum_ttl` does not apply.** A restore never gives an entry more time than it
  had.
- **The admission count comes back.** `Cache::record` runs `wanted` times for the name before its
  insert. Without that, every restored name counts zero, and a full cache keeps whichever names the
  file holds first.
- **The last use comes back.** The entry's `last_used` is the restore tick minus `idle`, so the
  eviction sample still finds the cold names first.
- **The marks of `02-prefetch.md` start clear.** A restored `Cached` has its `asked` flag false and
  no claim, the same as any new write. Both describe one life of an entry in one process. So a
  restored name enters no auto list until a client asks for it.
- **Admission and the size limit apply as to any insert.** A file from a larger cache fills this one,
  and the rest is counted as `not_admitted`.
  The limit reads the entry and its key as they stand after the write, the measure a store reads,
  so a name that stores let grow to the limit comes back.

A configuration change can commit during the load. Then the restored entries sit under the old
generation, where no lookup finds them. That is what happens to any old generation (ADR-004).

### The configuration identity

`Generation` is a counter in memory, and every start begins at `Policy::FIRST_CACHE_GENERATION`. So
the number an entry carries says nothing about which configuration stored it. A snapshot needs the
configuration itself.

`AnswerIdentity` holds each setting that `Policy::cache_generation_after` reads to decide whether an
answer changes:

- The upstreams, `forwarding.upstreams`.
- The bits of a client address that go out, `subnets.send()`.
- For the recursive mode: the hints, the minimisation mode, and the ECS exclusions.
- The map of `[[forward]]` entries: suffix, destinations, `rebind_protection` and the `dnssec` word.
  The note of an `insecure` entry is left out, because it changes no stored answer.
- Each stub zone that is on: its apex, its static servers with their addresses or the primaries of a
  learned stub, `rebind_protection` and the `dnssec` word, sorted by apex.
- The rebinding switch, `rebind_inside` and `rebind_nat64`.
- The DNSSEC validation switch, `dnssec_validation`.
- The route of the DS question above each validating `[[forward]]`, and above each route it goes
  to, up to the ordinary route (`Policy::routes_above`): a zone of this server, nobody, the ordinary
  route, a forward by its suffix, or a stub with its servers. It comes from the routes built rather
  than from the settings, so `Policy::identity` adds it. The running server moves the trust epoch
  of the forward for it rather than the generation (ADR-153), and a snapshot with another list does
  not load.

Phase 07 added the validation switch and the `dnssec` word, and the form number went to 3. Phase 09
added the stub zones, and the form number went to 5. The route above each validating forward took it
to 6, so the first start of that build refuses a snapshot of form 5 once. An answer stored under
validation carries signatures and a state. An answer stored without it carries neither, and a suffix
forwarded `insecure` is stored without it.

Two edits move the generation and change no answer. The identity holds the `dnssec` word while
`dnssec_validation` is false. It also holds the word of a forward inside an `insecure` one, and that
forward judges no answer with either word. Each edit costs one flush, which is less than one more
rule that has to be right.

`AnswerIdentity::of(&Settings)` destructures `Settings` with no `..`. A field added to `Settings`
then fails to compile until somebody decides whether it belongs in the identity. That is the one
guard against the snapshot and the live rule drifting apart. `cache_generation_after` compares two
identities, and keeps its two rules that the identity cannot hold. The pointer of the delegation
store is one, and the rule that turning the rebinding check off moves nothing is the other.

A move of the generation takes the next one that the cache gives (`Cache::next_generation`), above
every generation it gave, so two services built from one over its cache never share a generation.

`AnswerIdentity::to_bytes` writes a canonical form, and its first byte numbers the form. Each list
keeps the order the live rule compares it in. The map of `[[forward]]` entries and the ECS
exclusions are sorted, and the suffixes are lowercase, because `cache_generation_after` sorts them.
The upstreams, the destinations of one entry and the hints keep their written order. The live
rule compares them in that order. Two upstream lists in another order move the
generation, so they refuse the file as well. A later build that adds a field writes another form, and the comparison
refuses the file.

The load compares the bytes whole, and not a hash of them. `cache_generation_after` refused a hash
for the reason it gives: two lists that collide share their answers. The identity is a few kibibytes
at most, and the file carries it once.

The comparison is stricter than the live rule in one place. A file written with the rebinding check
off is refused by a server with it on, and so is the reverse. The reverse costs one cold start after
a rare edit, which is cheaper than a rule about which direction is safe.

Three things stay outside the identity, and each has a reason:

- **Blocking and client groups.** The cache is policy-neutral (ADR-015). Blocking reads each answer
  as a query arrives, so a restored entry is blocked the same as a fresh one.
- **Local zones.** A zone answers before the cache is read (ADR-004).
- **`rebind_allow`.** An answer the allow list lets through is never stored, so no entry depends on
  it.

The rebinding check runs before an answer is stored, in `DnsService::fetch`. The identity holds each
setting that decides what that check refuses. So each restored entry passed the rule that runs now.

### The recursive mode

The walk reads a cached NXDOMAIN (the name does not exist) as a denial of each name below it.
That is the rule of [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020). The reach stops at the zone cuts that
`resolver::Delegations` knows, in `denial_above`. The snapshot does not carry that store, so it
starts empty. `cache_generation_after` moves the generation for a new store for this same reason.

So in the recursive mode, the restore drops every name-wide denial and counts it as
`denial_dropped`. A NODATA (the name holds nothing of one type) and a positive answer come back. The
forwarding mode reads a denial for its own name alone, so it keeps them all.

### DNSSEC state

Version 1 wrote `Validation::Unchecked` alone, and a query with the DO or the CD bit skipped the
cache. Phase 07 took over this format at version 2, and it did five things:

- **Move the version to 2.** A new state changes what an entry means. An older build refuses the
  file rather than guess. The byte holds 0 for `Unchecked` and 1 for `Secure`.
  `Insecure` takes 2 to 7, one per reason, in the order the type writes them.
- **Never write Bogus.** A failed proof is a failure at one moment, like an entry in
  `NameEntry::failures`. An Indeterminate entry stays out for the same reason. It is what one moment
  of this server cannot decide.
- **Add each input of a proof to `AnswerIdentity`.** That means `dnssec` on each `[[forward]]`, the
  trust anchors in force, and the negative trust anchors. A trust anchor rollover between the write
  and the load then refuses the file.
  What was built: the trust anchors are state rather than configuration, so they are a header field
  of their own, `anchors`, at version 3. `TrustAnchors::to_bytes` writes them, with the keys sorted,
  and a load compares them byte for byte (`07-dnssec-validation/04-trust-anchors.md`). With
  validation off, the field is empty.
- **Keep the signature records of a secure set in the set.** A set of kind 1 writes its own records
  and then the RRSIG records over it. The load splits them back. The restore reads their
  Signature Expiration. It drops a secure entry whose signature expired, and caps the TTL of the
  rest (RFC 4035 section 5.3.3). A Secure set with no signature of its own stays out of the file. It
  is the CNAME a DNAME made, and the signature that covers it lives on the DNAME.
- **Refuse the load while the clock gate says the clock is wrong** (`07-dnssec-validation/05-clock-sanity-gate.md`).
  What was built: the snapshot task defers the load until the gate says `Synchronized` or
  `Assumed`, and it writes nothing before the load or under `Wrong`. The file then stays on disk
  for a start with a trusted clock.

### What this file needs from the other features

`01-serve-stale.md`, `02-prefetch.md` and `04-cache-api.md` design their own behavior. This file
needs these fields and one hook from them, and nothing more:

| From                | Needs                                                                                   | Why                                                                           |
| ------------------- | --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `01-serve-stale.md` | The window read from `StaleLimits` at the lookup, and no per-entry end                  | The restore then needs `expires_at` alone, and a changed window applies to restored entries too |
| `01-serve-stale.md` | Stale entries kept in the shard until the window ends, past the lazy sweep              | The encoder writes what the window still covers                               |
| `01-serve-stale.md` | Each time it adds to an entry, as an `Instant`                                           | The encoder turns each one into wall-clock seconds by one rule                |
| `02-prefetch.md`    | `Cached::ttl` kept as the TTL an entry was stored with                                  | Its eligibility and its moment of the write both read it                      |
| `02-prefetch.md`    | The claim kept out of the file, and the auto list empty after a restore                 | Both belong to one process. `02-prefetch.md` says so already                  |
| `04-cache-api.md`   | A flush that asks the snapshot task for a deletion and waits for it                      | A flushed name must not come back from the file                               |
| `04-cache-api.md`   | `tadoru cache flush --all` with no server deletes `cache/snapshot.bin` and its temporary file | This file owns the path, and the command runs under the state root's lock      |

Today none of the three adds a field that the file carries. A later field that changes what an entry
answers is a new field of the value block, and a new version.

### Privacy

The file lists the names the house asked about that the cache still holds. It names no client and no time
of asking. The query log calls the name the sensitive half, and `store_names = false` means it is
never written (`03-config-store-and-api/12-privacy-levels.md`). The snapshot follows that same
switch:

- **With `store_names` off, no file is written, and the existing one is deleted.** The deletion
  runs at the revision that turned the switch off. A redacted snapshot is not a snapshot.
- **Turning it on again writes only what arrived after.** The cache still holds the answers it took
  while the switch was off. The encoder skips each of them, as "What is written" says.
- **No client network is written.** The ECS store stays in memory. A tailored answer names the
  network it was tailored for, and a network of one house is that house.
- **No backup carries it.** The storage layout already excludes it.
- **Its mode is 0600**, owned by the service account, in a state root at 0750. The query log
  (`telemetry.sqlite`) holds the same names with more beside them, so it gets 0600 as well. Two
  files with one kind of content get one mode. Neither is marked secret in the storage layout,
  because neither holds a credential. But a member of the service's group has no reason to read
  which names the house asked. The maintainer decided this on 2026-09-26, and it tightens the
  query log that phase 04 built.

### The setting

```toml
# node.toml
# cache_snapshot_minutes = 15
```

Zero to 1440, and 15 by default. Zero turns the feature off: no file is written, none is loaded,
and the existing one is deleted. It is in `node.toml`, because what it trades is a property of one
machine. A node on an SD card wants a longer interval than a node on a disk. A cluster keeps one
`server.toml` for all of its nodes. The storage layout already calls the snapshot node state. The
maintainer decided this on 2026-09-26. The first draft put it beside `cache_bytes` in `server.toml`.

Fifteen minutes is a trade. A crash loses at most that much. The file is about the size of the
cache, and a homelab cache holds a few mebibytes. So the default writes some hundreds of mebibytes a
day. An operator on an SD card ([Secure Digital](https://en.wikipedia.org/wiki/SD_card)) can raise
the interval to cut the wear.

### Metrics

| Metric                                            | Kind    | Labels                                                         |
| ------------------------------------------------- | ------- | -------------------------------------------------------------- |
| `dns_cache_snapshot_writes_total`                 | counter | `outcome`: `written` or `failed`                               |
| `dns_cache_snapshot_bytes`                        | gauge   | none. The size of the last file written                        |
| `dns_cache_snapshot_last_write_timestamp_seconds` | gauge   | none. Unix time of the last write that succeeded               |
| `dns_cache_snapshot_refused_total`                | counter | `reason`: one per variant of `SnapshotProblem`, `identity` and `anchors` |
| `dns_cache_restored_total`                        | counter | `result`: `restored`, `expired`, `denial_dropped`, `negative_dropped`, `not_admitted`, `flushed` |

The names live in `cache::telemetry`, beside `dns_cache_refused_total`. A graph of the last write
time is how an operator sees a disk that stopped taking writes.

### What a load refuses

A refusal drops the whole file, and the server starts with an empty cache. It never stops the start.
One line goes to the log with the reason, and the counter above moves. The file stays in place, and
the next write replaces it.

| Refusal                    | Means                                                         |
| -------------------------- | ------------------------------------------------------------- |
| `TooLarge`                 | The file is past `Cache::snapshot_limit`                      |
| `NotASnapshot`             | The first four bytes are not `ARCS`                           |
| `Version`                  | Another build wrote it, in a format this build does not read  |
| `Checksum`                 | The bytes are not the ones this server wrote                  |
| `Short`, `Trailing`        | The file ends inside a field, or holds bytes past its end     |
| `Block`                    | A name block is not one that the encoder writes               |
| `ClockBehind`              | The wall clock reads earlier than the time of the write       |
| `identity`, the pipeline's | Another configuration wrote it                                |
| `anchors`, the pipeline's  | The server wrote it under other trust anchors                 |

The last two are not problems of the file, so they are pipeline refusals rather than variants of
`SnapshotProblem`. The first is the ordinary result of an edit made while the server was stopped.
The second follows a change of the root's keys. So their log lines are at the info level, and the
rest are warnings.

### The hazards

| Hazard                                                         | What happens                                                                                  | What bounds it                                                                                        |
| -------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| The clock reads behind the true time, but after the write      | Entries live past the TTL their owner gave, by the error of the clock                         | `maximum_ttl` plus the stale window. The load waits for the clock gate                               |
| The clock reads behind the write                               | Nothing is loaded                                                                             | `ClockBehind` refuses the file                                                                        |
| The clock jumped ahead                                         | Entries expire early                                                                          | Nothing to bound. The cost is a colder cache                                                          |
| The configuration changed while the server was stopped        | A file from the old one meets the new one                                                     | `AnswerIdentity` refuses the file                                                                     |
| A flush, then a crash before the next write                    | The flushed names come back                                                                   | A flush deletes the file before it answers                                                           |
| The file names which sites the house visits                    | Somebody who reads the state root reads the list                                              | `store_names = false` deletes it. It holds no client. No backup carries it                            |
| Somebody writes a file of their own                            | The cache serves what they wrote                                                              | The state root's permissions. BLAKE3 finds damage and not a forger. That writer can edit the configuration too |
| DNSSEC state outlives its anchors or its signatures            | A secure answer that is no longer secure                                                      | Phase 07's rules above. The `anchors` field refuses a file of other anchors                           |
| The recursive mode loses its zone cuts                         | A restored NXDOMAIN reaches below a cut                                                       | The restore drops every name-wide denial in that mode                                                 |
| An SD card wears                                               | One file write per interval                                                                   | `cache_snapshot_minutes`                                                                              |
| A write peaks in memory                                        | The write holds the cache, a copy of its entries and the file                                 | `cache_bytes`, because the copy and the file hold no more than the cache. The file is one buffer      |
| A load peaks in memory                                         | The load holds the file and its entries together, then the entries and the cache             | `Cache::snapshot_limit` bounds the file. The bytes go before the restore fills the cache, and the sets move into it |
| A new build refuses the old file                               | A cold start for each upgrade that moves it, until a write                                    | Nothing. That is the cost of refusing rather than guessing                                            |

### The storage layout

The row for `cache/cache-v1.bin` changes to this, and the path loses its version number. The version
is in the file's header, as the blocklist artifact does it. A version in the path leaves the old file
behind after an upgrade, where nothing deletes it.

| Path                 | Holds                                                                                               | Same on every node | If it goes                                           | Secret |
| -------------------- | --------------------------------------------------------------------------------------------------- | ------------------ | ---------------------------------------------------- | ------ |
| `cache/snapshot.bin` | The answer cache at the last write: names, records, denials, and the wall-clock time each expires. No failure, no tailored answer, no client | No                 | Nothing. The next start is a cold one                | No     |

The content row, "The cache snapshot, Node, derived, not in a backup", stays as it is. The write
ownership table gains a row: `cache/snapshot.bin`, written by the snapshot task alone.

## Tasks

- [x] `cache::snapshot`: `encode`, `decode` and `SnapshotProblem`, with the eight rules of the
      decoder, and `blake3` in `crates/cache/Cargo.toml`.
- [x] The new `description` of the `cache` crate, in the same commit.
- [x] `Cache::write_snapshot`, one shard at a time under its read lock, writing only the current
      generation and capping what is left at `ttl`.
- [x] `Cache::restore`, with each rule of "How it is loaded", and `Cache::snapshot_limit`.
- [x] `AnswerIdentity::of` with an exhaustive destructure of `Settings`, and
      `AnswerIdentity::to_bytes`.
- [x] `Policy::cache_generation_after` rewritten on top of `AnswerIdentity`, with its existing
      tests passing unchanged.
- [x] `DnsService::cache_snapshot` and `DnsService::restore_cache`, each from one load of the
      policy.
- [x] The recursive mode drops name-wide denials on restore.
- [x] The snapshot task in the binary: the timer, the wake on a new revision, the write sequence, and
      the deletion while off.
- [x] The write at the stop, before `runtime.shutdown_timeout(STOPPING)`, with its own deadline
      `SNAPSHOT_STOPPING`.
- [x] One job at a time in the snapshot task. The deletion a flush waits for comes with the
      flush of `04-cache-api.md`, in the task below.
- [x] The moment `store_names` last came on, and the encoder skipping what arrived before it.
- [x] The load after the first commit, on a blocking thread, with the size refused before the read.
- [x] `cache_snapshot_minutes` in `crates/config/src/raw.rs` and in the commented default
      `node.toml`, 0 to 1440, 15 by default.
- [x] The snapshot file written at mode 0600.
- [x] `telemetry.sqlite` and its journal files created at mode 0600, and an existing file moved to
      it at start. A change to the query log of phase 04, decided with this file. It held already:
      `state::open` narrows every state database to 0600 at each start, and SQLite gives its
      journal files the mode of the database.
- [x] The five metrics in `cache::telemetry`.
- [x] The stale rules of the restore (waits on `StaleLimits` from `01-serve-stale.md`).
- [x] The restore stopping on `tadoru_core::Flushes`: `DnsService::restore_cache` reads the count
      at its start, and stops before the next name where a flush ran since.
- [x] The deletion after a flush: a `Delete` job of the snapshot task, which the flush route of
      `04-cache-api.md` waits for before it answers.
- [x] The fuzz target `snapshot_decode` in `crates/cache/fuzz/`, with the seeds written by the
      encoder: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p cache seeds`.
- [x] The fuzz target restoring each accepted name into a small cache and finding every value
      there, with `Cache::restore`.
- [x] `crates/cache/tests/regressions.rs`, which replays `fuzz/regressions/snapshot_decode/`.
      Its first two inputs were written by the encoder, because each needs a correct checksum: a
      name count of `u32::MAX`, and a name that points at itself. A minute of fuzzing, 4.2 million
      runs, found no crash.
- [x] The target in the matrix of `.github/workflows/ci.yml` and `nightly-fuzz.yml`, in the target
      list of `AGENTS.md`, and in the table of `01-wire-format-and-transports/08-fuzzing.md`.
- [x] `manual/configuration.md`: the row for `cache_snapshot_minutes`.
- [x] `manual/query-log.md`: `store_names = false` also deletes the cache snapshot.
- [x] `manual/backup.md`: the archive does not hold the snapshot. A restore leaves the file on the
      machine, and the next start loads it only under the same answer rules.
- [x] `manual/install.md`: where the file lands, and that deleting it while the server is stopped
      costs one cold start.
- [x] `manual/troubleshooting.md`: each refusal in "What a load refuses", with its log line, and the
      clock case.
- [x] `docs/00-project/05-storage-layout.md`: the new row and the write ownership row.
- [x] `docs/00-project/02-decisions.md`: the ADR for the configuration identity, which is
      ADR-040.
- [x] `docs/99-reference/glossary.md`: "cache snapshot", apart from the configuration snapshot that
      `arc_swap` publishes. The two share a word and nothing else.
- [x] The time to write a full cache of `Cache::DEFAULT_BYTES`, and the longest hold of one shard
      lock, in `docs/99-reference/benchmarks.md`.
- [x] The peak memory of a write and of a load. `snapshot::encode` writes into one buffer, and
      `DnsService::restore_cache` drops the bytes after the decode. `Cache::restore` takes the
      snapshot by value and moves each set. Found by review: a write held the file twice, and the
      hazard row said the bytes went before the restore, which the code did not do. The seed test
      holds the checked-in seeds to the bytes of the encoder, so a change to the layout fails it.

## Testing

**The format.**

- **A snapshot reads back as what was written.** Each kind, a set of several records, an unknown
  record type, and a name at the length limit.
- **Each refusal has a test**, built by the encoder and then changed one byte at a time, with the
  checksum sealed again. The artifact tests do the same (`reseal`).
- **A compressed name is refused**, and so is a set with two TTLs, two values of one type, and a
  CNAME beside another type.
- **A count past the bytes left allocates nothing.** A file that claims four billion names is
  refused, and the test's peak memory stays under a mebibyte.
- **The file stays inside half of `Cache::snapshot_limit`** for a full cache of the smallest
  entries.
- **The limit follows the budget the cache runs with.** A `cache_bytes` of 32768 on sixteen shards
  writes a file that the next start reads.

**The clock.**

- **Time spent stopped is time spent.** A set stored with 300 seconds, written, and loaded with the
  wall clock 100 seconds later answers with 200 or less.
- **A clock behind the write refuses the file.**
- **A restart inside one second gains nothing.** The test writes and loads with wall clocks a
  fraction of a second apart, and the TTL does not go up.
- **A value past the window is skipped**, and one inside it comes back stale, with the window
  ending where it ended before the stop.
- **A moment `Instant::checked_sub` cannot give skips the value.** The test passes a `now` and an
  expiry further back than any platform clock holds.
- **A window changed while stopped applies.** A value inside the old window and outside the new one
  is skipped.
- **A lower `maximum_ttl` caps a restored entry**, and a higher `minimum_ttl` does not lengthen one.
- **An entry inserted during the write keeps rule 6.** The test inserts from a second thread during
  the walk and decodes the result.

**The configuration.**

- **Each setting in the identity refuses the file**, one test per field of `AnswerIdentity`.
- **A setting outside it keeps the file.** `upstream_timeout_ms` and `cache_bytes` are the examples.
- **The live rule does not change.** Every existing test of `cache_generation_after` passes.
- **Only the current generation is written.** A cache with entries under two generations writes the
  newer ones alone.

**What stays out.**

- **No failure is written.** A name with an entry in `NameEntry::failures` and a denial writes the
  denial alone. A name with failures alone writes no block.
- **No tailored answer is written, and no client address.** The test searches the file's bytes for
  the client's address and its network, and finds neither.
- **`store_names = false` deletes the file** at the revision that turns it off, and no later write
  makes one.
- **An answer stored while `store_names` was off never reaches the file.** The switch goes off, a
  name is resolved, the switch comes on, and the next write holds no such name.
- **Two blocks for one name are refused**, although each block alone is canonical.
- **The recursive mode drops name-wide denials**, and keeps NODATA and positive answers.
- **A denial with no SOA is not written.** A bare denial of a name writes no block, and a set beside
  a bare NODATA is written alone. The denials with an SOA come back with their SOA, their state and
  their lifetime.

**The restore.**

- **A name that holds data is left alone.** An answer inserted before the restore survives it.
- **A name that holds failures alone takes the file's data.** A failure inserted before the restore
  stays in `NameEntry::failures`, and the restored set is served as stale behind it.
- **A flush during the load stops it.** The test holds the restore after the first name, flushes,
  and releases it. No later name is filed, and the count says `flushed`.
- **A restored entry starts with `asked` false and no claim**, and no auto list holds it.
- **The hottest names survive a smaller cache.** A file from a cache of four times the budget loads
  into a small one, and the names with the highest `wanted` are the ones kept.
- **A generation that moves during the load leaves nothing reachable** from the old configuration.

**The process.**

- **A crash keeps a warm cache.** The integration test resolves names through a fixture upstream,
  waits for a write, and kills the server with SIGKILL. The next start answers those names, and the
  fixture counts no query for them.
- **A stop writes the file**, and the next start answers from it.
- **A flush deletes the file before it answers.** A flushed name, then a SIGKILL at once, and the
  next start asks upstream for that name.
- **A write in progress cannot undo a flush.** The test holds a periodic write open, flushes, and
  then lets the write finish. The deletion still holds, and the next write lacks the flushed name.
- **The stop stays inside its deadline.** A write held open past `SNAPSHOT_STOPPING` is abandoned,
  the previous file stays, and the process ends inside 8 seconds.
- **A write interrupted between the temporary file and the rename** leaves the previous file, and
  the next start loads it.

**Fuzzing.**

`snapshot_decode` feeds any bytes to `cache::snapshot::decode`. The first byte chooses whether to seal
the rest with a correct checksum, as `artifact_decode` does. Without that, almost no input passes
the first check. The target holds the decoder to four things:

- It answers every input, with a snapshot or a refusal, and never panics.
- A snapshot it accepted encodes back to the same bytes.
- Each name it accepted restores into a small cache, and a lookup there returns each value it held.
- No value it accepted breaks a rule of `NameEntry`: a denial alone, a positive CNAME alone, one
  value per type. And no accepted file puts anything in `NameEntry::failures`.

## References

- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.2.1 - the TTL counts down from
  arrival.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 8 - a client is told what is
  left.
- [RFC 2308](https://datatracker.ietf.org/doc/html/rfc2308) sections 5 and 6 - the lifetime of a
  denial, and the SOA it carries.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 5.3.3 - a secure TTL ends with
  its signature.
- [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871) section 7.3.1 - how a tailored answer is
  cached.
- [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) - the reach of an NXDOMAIN.
- [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) - serve-stale, which `01-serve-stale.md`
  owns.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.2 - the failure cache.
- `00-project/05-storage-layout.md` - the state root, the write sequence, and what a backup holds.
- `00-project/02-decisions.md` - ADR-004 (the cache generation), ADR-015 (a policy-neutral cache),
  ADR-022 (a disposable artifact), ADR-037 (`blake3`).
- `03-config-store-and-api/12-privacy-levels.md` - `store_names`, which this file follows.
- `04-blocking-and-first-deploy/02-atomic-list-compilation.md` - the blocklist artifact, the model
  for this format.
- `01-wire-format-and-transports/08-fuzzing.md` - the fuzz targets, and how seeds of a binary
  format are made.
- `05-recursive-resolver/08-ecs.md` - the ECS store this file leaves out.
- ADR-040 in `00-project/02-decisions.md`: a snapshot keyed by the configuration that decides an
  answer.
