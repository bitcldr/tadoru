# Chain of trust

Tracked in [#59](https://github.com/bitcldr/tadoru/issues/59).

## What

A validating resolver proves each answer before it trusts it. The proof is a chain of signed keys.
It starts at a key this server already trusts, the trust anchor of the root. Each zone on the way
down publishes its keys in a DNSKEY record set. The parent of each zone vouches for those keys with
a DS (Delegation Signer) record. A signature record, RRSIG (Resource Record Signature), covers each
record set. One proof is three things: a signature over an answer, the key that made it, and a DS
record for that key at each cut up to the anchor. That proof is the chain of trust.

This is DNSSEC (DNS Security Extensions,
[RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033)). The result for each record set is one of
four states. **Secure** means the chain is whole. **Insecure** means a signed parent proved that a
zone on the way has no DS record, so nothing below it is signed. **Bogus** means the chain has to be
there and is broken. **Indeterminate** means this server cannot decide now, because its clock or
its trust anchors are not usable.

This file owns six things:

- The four states, and the machine that walks DNSKEY and DS records from an anchor down.
- Where validation runs: in the walk from the root, and in the forwarding mode, for the ordinary
  upstream list and for each `[[forward]]`, over every transport.
- The DO (DNSSEC OK), CD (Checking Disabled) and AD (Authenticated Data) bits.
  [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) and
  [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) say what goes out and what comes back.
- What the cache stores for each state, and how a query with the DO or the CD bit reads it.
- The typed DNSKEY, DS and RRSIG records in `dns-proto`.
- The three DNSSEC tasks that `06-advanced-cache/01-serve-stale.md` left for this phase.

The five other files of this phase own the parts the chain is made of. `02-signature-validation.md`
validates one signature over one record set. `03-denial-of-existence.md` proves that a name or a
type is absent. `04-trust-anchors.md` owns the anchors. `05-clock-sanity-gate.md` owns the time a
signature is judged against. `06-extended-dns-errors.md` tells the client why an answer failed.

## Why

Without validation, this server believes whoever answers first. Phase 05 made a forged answer hard
to deliver: random ports, random identifiers, random letter case. It did not make one impossible.
A path that an attacker controls still delivers any answer it wants, and the cache then serves it
to every client. A signature is the only defense that does not depend on the path.

The AD bit is the second reason. Phase 01 clears it on every answer, because this server proved
nothing. Some clients trust AD: an SSH client that reads SSHFP records, or a mail server that reads
DANE records. Such a client gets nothing from this server today. Setting AD honestly is the goal of the
phase.

The forwarding mode needs this as much as the walk does. A router or a public resolver can strip
signatures, answer with old data, or lie. The first exit criterion names both modes and every
transport, so a server that validates only its own walk does not meet it.

## Spec

The sources are five RFCs:

- [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) section 5.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) sections 2, 3 and 5.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) sections 3.2, 4 and 5.
- [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) sections 4 and 5.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.4.

### The four states

RFC 4035 section 4.3 defines them, and RFC 4033 section 5 repeats them. A resolver MUST be able to
tell whether it expects a record set to be signed.

| State         | RFC 4035 section 4.3                                                                      |
| ------------- | ----------------------------------------------------------------------------------------- |
| Secure        | The resolver built a chain of signed DNSKEY and DS records from a trust anchor to the set |
| Insecure      | The resolver knows it has no chain from any trust anchor to the set                       |
| Bogus         | The resolver believes it can build a chain, and it cannot                                 |
| Indeterminate | The resolver cannot tell whether the set is to be signed                                  |

### Walking the chain

RFC 4035 section 5 gives the order. The resolver starts from an anchor. It finds the anchor's key
in the apex DNSKEY set, with the Zone Key flag set, which is bit 7 of the DNSKEY flags. It then
finds an RRSIG over that DNSKEY set, made by that key. That set of keys is then trusted, and the
resolver goes down the tree through DS records.

Section 5.2 is the step at each cut. A child zone's keys are trusted where all of these hold:

- A key in the parent's trusted DNSKEY set signed the DS set.
- A DS record names the algorithm and the key tag of a DNSKEY record in the child's apex set.
- The digest of that DNSKEY record matches the digest in the DS record.
- That DNSKEY record has the Zone Key flag set, and it signed the child's apex DNSKEY set.

Section 5.2 also covers the cuts with no DS record:

- A referral that carries neither a DS set nor a proof of its absence is incomplete. The resolver
  MUST ask the parent's servers for the DS set.
- A signed proof that the DS set is absent means the child is unsigned. The resolver MUST use the
  parent's proof for this, and not a proof from the child.
- Where the resolver supports no algorithm of any DS record, it is to treat the child as unsigned.
  RFC 6840 section 5.2 applies the same rule to an unknown digest type.
- Missing DNSSEC records MUST NOT by themselves count as proof that a zone is unsigned (section 5).

RFC 6840 section 4.4 adds a rule for that proof. It is an NSEC or NSEC3 record for the child name
with the NS bit set and the DS and SOA bits clear. The NS bit is what shows a real cut.

RFC 6840 section 5.11 says a validator is to accept any one valid path. It is not to demand that
every algorithm in the DS set works. It MUST NOT demand that every algorithm in the DNSKEY set
works. Section 5.4 says any one valid RRSIG is enough, and a set is Bogus only where all of them
fail. Section 5.10 recommends the same "accept any success" rule across nested trust anchors.

RFC 4035 section 5.3.1 requires the Signer's Name of an RRSIG to be the zone that holds the set.
Section 5.3.3 bounds the TTL (time to live) of a validated set and of its RRSIG. It is the smallest
of four values: the set's TTL as received, the RRSIG's TTL as received, the Original TTL field of
the RRSIG, and the time left until the signature expires.

### What goes out

- A validating resolver MUST send every query with an OPT record and the DO bit set (RFC 4035
  section 4.1). A recursive server MUST set DO whatever the client's query said (section 3.2.1).
- It MUST accept replies of 1220 octets at least, and 4000 octets is the recommended size (section
  4.1).
- It MUST clear the AD bit on a query (RFC 4035 section 4.6). RFC 6840 section 5.7 later allows AD
  in a query as a signal. This server takes no answer from it, so it sends none.
- RFC 6840 section 5.9 recommends the CD bit on every query a validating resolver sends. The
  upstream then returns data that fails its own validation, and this server decides.
- A resolver MUST ignore the AD and CD bits of a reply that did not come over a secure channel
  (RFC 4035 section 4.6). RFC 6840 section 5.6 says to ignore the DO bit of a reply.

### What the client gets

- **DO.** The response MUST copy the DO bit of the query (RFC 6840 section 5.6). A client with DO
  clear gets no DNSSEC records, unless it asked for their type (RFC 4035 section 3.2.1).
- **CD.** The response MUST copy the CD bit (section 3.2.2). A query with CD set is to get the data,
  even data that failed validation (RFC 6840 section 5.9).
- **AD.** A server MUST NOT set AD unless it holds every set in the answer and authority sections as
  Secure (RFC 4035 section 3.2.3). RFC 6840 section 5.8 adds one more condition. The query carried
  DO or AD, so an old stub resolver does not meet a bit it cannot read.
- **Bogus.** Where no signature validates, the answer is Bogus. The server MUST answer RCODE 2,
  SERVFAIL, to a client with CD clear. It MUST return the full answer to a client with CD set
  (RFC 4035 section 5.5).

### What it caches

- A resolver is to store each answer as one entry, with its DNSSEC records, and to drop the whole
  entry where one record expires (RFC 4035 section 4.5).
- Data that failed validation goes in a BAD cache, with a short TTL. It MUST NOT answer a client
  that needs validated data (section 4.7). A client with CD set is to get it (section 3.2.2).
- RFC 9520 section 3.4 makes the permission of section 4.7 a requirement. A resolver MUST cache a
  validation failure, and a validation failure is a resolution failure. The rules of section 3.2 then apply: 1
  second at least, 5 minutes at most, and no query for it goes out while it lives.

### The three records

RFC 4034 defines each of them, and each is a fixed layout.

| Record | Section | Fields, in wire order                                                                                                                                                   |
| ------ | ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DNSKEY | 2.1     | Flags (16 bits), Protocol (8, always 3), Algorithm (8), Public Key (the rest)                                                                                           |
| RRSIG  | 3.1     | Type Covered (16), Algorithm (8), Labels (8), Original TTL (32), Signature Expiration (32), Signature Inception (32), Key Tag (16), Signer's Name, Signature (the rest) |
| DS     | 5.1     | Key Tag (16), Algorithm (8), Digest Type (8), Digest (the rest)                                                                                                         |

- Bit 7 of the DNSKEY flags is the Zone Key flag, and bit 15 is the Secure Entry Point flag. [RFC
  5011](https://datatracker.ietf.org/doc/html/rfc5011) section 7 adds bit 8, the REVOKE flag.
- A sender MUST NOT compress the Signer's Name (RFC 4034 section 3.1.7).
- The two times are seconds since 1970 in serial number arithmetic
  ([RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982)), so they wrap every 136 years
  (RFC 4034 section 3.1.5).

### What this file does not take

Each of these is in the file of this phase that owns it:

- The canonical form, the algorithms, the key tag, the digest and the inception and expiration
  test. That is `02-signature-validation.md`.
- NSEC, NSEC3 and the proofs made of them. That is `03-denial-of-existence.md`.
- Where the anchors come from, RFC 5011, and negative trust anchors. That is `04-trust-anchors.md`.
- A clock that reads a time nobody believes. That is `05-clock-sanity-gate.md`.
- The Extended DNS Error codes. That is `06-extended-dns-errors.md`.

## Design

Six crates change. `dns-proto` reads and writes the three records. `core` holds the states.
`resolver` holds the machine that builds the chain, the store of what it proved, and the walk's
half. `pipeline` holds the forwarding half and what a client gets. `cache` stores a state and the
signatures. `config` reads one new setting.

### The three records in `dns-proto`

Today a DNSKEY, a DS and an RRSIG record each parse as `RData::Unknown`, which keeps the bytes as they
arrived. That was right for phases 01 to 06, because nothing read them. They become typed
variants:

```rust
pub enum RData<'a> {
    // ...
    /// A zone's public key (RFC 4034 section 2).
    Dnskey(Dnskey<'a>),
    /// A signature over one record set (RFC 4034 section 3).
    Rrsig(Rrsig<'a>),
    /// A digest of a child's key, held by the parent (RFC 4034 section 5).
    Ds(Ds<'a>),
    Unknown(UnknownRdata<'a>),
}

pub struct Dnskey<'a> {
    flags: DnskeyFlags,
    protocol: u8,
    algorithm: Algorithm,
    public_key: Cow<'a, [u8]>,
}

pub struct Rrsig<'a> {
    type_covered: RecordType,
    algorithm: Algorithm,
    labels: u8,
    original_ttl: u32,
        signature_expiration: u32,
    signature_inception: u32,
    key_tag: u16,
    signer_name: Name<'a>,
    signature: Cow<'a, [u8]>,
}

pub struct Ds<'a> {
    key_tag: u16,
    algorithm: Algorithm,
    digest_type: DigestType,
    digest: Cow<'a, [u8]>,
}

/// The DNSSEC algorithm number (RFC 4034 appendix A.1). A newtype, not an
/// enum: an unassigned number round-trips, and a validator treats it as
/// unsupported rather than refusing the record.
pub struct Algorithm(u8);

/// The DS digest type (RFC 4034 appendix A.2).
pub struct DigestType(u8);

/// The sixteen DNSKEY flag bits (RFC 4034 section 2.1.1, RFC 5011 section 7).
pub struct DnskeyFlags(u16);

impl DnskeyFlags {
    pub const fn zone_key(self) -> bool;           // bit 7
    pub const fn revoke(self) -> bool;             // bit 8
    pub const fn secure_entry_point(self) -> bool; // bit 15
}
```

The field names follow the rule in `06-rust-style.md` for the wire crates. Each is the RFC's field
name, in lower case, so `signature_expiration` and `signature_inception` keep the word the RFC gives
them. The plan dropped it, and review held the fields to the rule. That rule lets a reader of RFC 4034
section 3.1 find each field by its name.

Two names here are the names the whole phase uses. The algorithm number is `dns_proto::Algorithm`,
and `02-signature-validation.md` and `04-trust-anchors.md` use that type. The Signer's Name of an
RRSIG is read with `Rrsig::signer_name()`, and every file of the phase calls that accessor.

The fields are private, and each record has one accessor per field. A constructor takes every field.
The parser reads the layout and nothing more, so a record a validator cannot use still reads: an
RRSIG over a question-only type or OPT, and a key or a digest of no bytes. The plan refused those,
and review found that one such record in a referral then cost the whole reply. A DNSKEY with a
Protocol other than 3 still parses and round-trips as well. RFC
4034 section 2.1.2 makes such a key invalid for validation rather than the record malformed, so
Chase uses no such key.

`Algorithm` and `DigestType` carry the known values as associated constants, which is how
`RecordType` and `Rcode` do it. `Algorithm::RSASHA256` is one of them. Their `Display` names them.

Three rules come from the wire:

- **Every byte is accounted for.** The parser refuses a payload shorter than the fixed fields. A
  payload that does not read is a `ProtoError`, as it is for every typed variant.
- **The Signer's Name is read with compression and written without it.** RFC 4034 section 3.1.7
  forbids compression on the sending side and is silent about a receiver. The parser reads a name the
  way it reads the target of an NS record. `RData::write_compressed` writes it in full and records
  no offset for it. A validator lowercases the name before it validates anything, so the form on
  the wire does not change what is signed.
- **The case of the Signer's Name is kept as it arrived.** The record then writes back byte for
  byte. `02-signature-validation.md` owns the canonical form, which lowercases it.

`RData::heap_size`, `RData::into_owned` and `RData::record_type` gain the three arms.
`UnknownRdata::new` refuses the three types from then on, as it refuses every typed one. The fuzz
targets `rdata_parse`, `record_parse` and `message_parse` gain seeds of each type. The round-trip
property of RFC 3597 still holds for an unknown algorithm or digest type, because the payload keeps
every byte.

What was built, in `dns-proto/src/dnssec.rs`. The text form follows RFC 4034 sections 2.2, 3.2 and 5.3: the numbers, then the key or the signature in
base64 and the digest in hexadecimal. The two times of an RRSIG print as `YYYYMMDDHHmmSS` in UTC,
the form the RFC's own examples use. `RecordType` gains `DNSKEY`, and DS, RRSIG and DNSKEY join the
table of names. So each prints and reads by its mnemonic rather than as `TYPE43`. The answer scrub
of the pipeline read the covered type of an RRSIG out of `RData::Unknown`. That read `None` for
every typed signature, which dropped the signatures of a forwarded answer, so `type_covered` in `pipeline`
reads `Rrsig::type_covered` now. The case restore of `05-recursive-resolver/04-case-randomization.md`
puts the Signer's Name back as well, through `Rrsig::with_signer_name`. A server that compresses
that name points it at the question, which carries the random case.

NSEC, NSEC3 and NSEC3PARAM are typed by `03-denial-of-existence.md`. CDS and CDNSKEY
([RFC 7344](https://datatracker.ietf.org/doc/html/rfc7344)) have the layouts of DS and DNSKEY. They
stay `Unknown` until phase 13 signs zones, because no reader here needs them.

### The states in `core`

`tadoru_core::Validation` has one variant today, `Unchecked`, reserved since phase 02 (ADR-009). It
gains the four states of RFC 4035 section 4.3, and each state that has a reason carries it:

```rust
/// Whether the records were proved genuine (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Validation {
    /// Nobody looked, because `dnssec_validation` is off.
    #[default]
    Unchecked,
    /// A chain of signed keys runs from a trust anchor to these records.
    Secure,
    /// No chain can run to these records, and this is how that is known.
    Insecure(Unsigned),
    /// A chain has to run to these records, and it is broken here.
    Bogus(Fault),
    /// This server cannot decide now, for a reason of its own.
    Indeterminate(Undecided),
}

/// How a set is known to be outside every chain.
pub enum Unsigned {
    /// A signed parent proved that a cut above has no DS record (RFC 4035 section 5.2).
    Proved,
    /// Every DS record at a cut names an algorithm this build does not validate.
    Algorithm,
    /// Every DS record at a cut names a digest type this build does not compute.
    Digest,
    /// An NSEC3 opt-out span covers the name, so no proof says it is signed
    /// (`03-denial-of-existence.md`).
    OptOut,
    /// An NSEC3 record uses more iterations than this build computes
    /// (`03-denial-of-existence.md`, RFC 9276).
    Iterations,
    /// An operator turned validation off for a suffix: a `[[forward]]` with `dnssec = "insecure"`,
    /// or a negative trust anchor.
    Operator,
}

/// Where a chain broke. One variant per failure a client is told about.
pub enum Fault { /* the list below */ }

/// Why this server cannot decide.
pub enum Undecided {
    /// The clock gate does not let a signature time decide (`05-clock-sanity-gate.md`).
    Clock,
    /// The trust point above the name was deleted, because the zone revoked every
    /// anchor this server held (RFC 5011 section 5, `04-trust-anchors.md`).
    Anchor,
}
```

`Unchecked` stays, and it gets a meaning of its own. It is every entry the server stores while
`dnssec_validation` is off. Insecure is a different fact. An Insecure set was looked at, and a
proof says nothing covers it. An Unchecked set was never looked at. A client gets AD clear for both,
and the query log tells them apart.

`Fault` is a closed list. Each variant is one kind of broken chain. Each file of this phase adds the
ones it finds:

| Variant         | Found by                     | What it means                                                                                                    |
| --------------- | ---------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `Signature`     | `02-signature-validation.md` | Every signature over the set failed with a trusted key                                                           |
| `Expired`       | `02-signature-validation.md` | The only signatures ended before now                                                                             |
| `NotYetValid`   | `02-signature-validation.md` | The only signatures start after now                                                                              |
| `Budget`        | `02-signature-validation.md` | The crypto budget ended before a signature over the set validated. EDE 6, with the limit named in the extra text |
| `RrsigsMissing` | this file                    | A set in a Secure zone carries no signature                                                                      |
| `DnskeyMissing` | this file                    | No DNSKEY record matches a DS record the parent holds                                                            |
| `NoZoneKey`     | this file                    | The only matching DNSKEY record has the Zone Key flag clear                                                      |
| `DsMismatch`    | this file                    | A DNSKEY record has the key tag and algorithm of a DS, and not its digest                                        |
| `KeySize`       | `02-signature-validation.md` | The only DNSKEY record that matches a DS is an RSA key outside 1024 to 4096 bits. It holds the size, and the extra text of EDE 9 names it |
| `SignerOutside` | this file                    | The Signer's Name is not a zone that holds the set                                                               |
| `NsecMissing`   | `03-denial-of-existence.md`  | A denial in a Secure zone carries no proof, or a proof that fails                                                |

`06-extended-dns-errors.md` maps each variant to a code of RFC 8914. The type is in `core` because
the cache stores it and the pipeline reads it, and neither depends on `resolver`.

`Validation::weakest(self, other)` folds two states into the state of an answer that holds both.
Bogus is weakest, then Indeterminate, then Insecure, then Secure. An answer is Secure only where
every set in it is Secure. `Unchecked` never meets another state, because the switch is one value
for the whole server.

What was built. `Unchecked` ranks between Indeterminate and Insecure. It meets another state only
across a change of `dnssec_validation`, which moves the cache generation. A set nobody looked at is
not proved unsigned, so it ranks below Insecure. Where both states are of one kind, the first reason stands. `Fault` holds the
five variants of this file, and the signature and denial checks add theirs with their own files.
The snapshot's version 1 writes `Unchecked` values alone.
`Cache::write_snapshot` leaves the rest out until version 2 of "The snapshot" below writes the
states a load can keep.

### The store of what the chain proved

`resolver::Chain` holds one conclusion per zone apex. It is kept apart from the answer cache, the
way `Delegations` is. It is never served to a client, and a conclusion in it is about a zone rather
than about one question.

```rust
/// What the chain proved about one zone.
pub enum Link {
    /// The apex DNSKEY set, validated by the parent's DS set or by an anchor.
    Secure { keys: RecordSet },
    /// No chain reaches this zone. Every zone below it is Insecure too, unless
    /// an anchor below it starts a new chain (RFC 4035 section 5.2).
    Insecure(Unsigned),
    /// The chain has to reach this zone and does not.
    Bogus(Fault),
    /// This name is not a cut. Its records are in the zone at `apex`.
    Inside { apex: Name<'static> },
}
```

Each link carries its own lifetime:

| Link       | Lives                                                                                                                         |
| ---------- | ----------------------------------------------------------------------------------------------------------------------------- |
| `Secure`   | The smallest of the DNSKEY TTL, the DS TTL, the Original TTL and expiration of each signature used, and the parent's lifetime |
| `Insecure` | The TTL of the proof, bounded by the parent's lifetime                                                                        |
| `Bogus`    | `failure_ttl`, 1 to 300 seconds. RFC 9520 section 3.4 asks for a short lifetime                                               |
| `Inside`   | The TTL of the proof that no cut is there                                                                                     |

A link never outlives the link above it. A parent whose keys roll therefore takes the proofs of its
children with it. Nor does a link outlive the parent state that its chase used. Another chase can
store the parent again, with other keys that end later, between the proof of the child and its
write. The child still ends with the proof that checked it (11.05 task 4e).

The store has the shard-and-evict shape of `Delegations`, with a byte bound of its own. The bound
is 4 mebibytes for the ordinary route and 512 kibibytes for each `[[forward]]`. A root DNSKEY set is
about 1 kilobyte, so the ordinary bound holds some four thousand zones. A flood test like the one
`Delegations` has holds the bound.

**Each route keeps the links it learned.** A link lives in the store of the route that answered its
DNSKEY question. The reason is split horizon. A router behind `corp.example` can answer for a zone
that the public tree holds signed with other keys. A link that one route learned then says nothing
true about the other. So each `Forwarder` in `pipeline` holds an `Arc<Chain>`, and the walk holds
the ordinary route's.

The store also keeps a single flight per chain question, the shape of `resolver::inflight`. Fifty
clients that ask fifty new names under one cold zone send one DNSKEY question for it, not fifty.
The priming of `02-root-priming.md` does the same for the root.

What was built, in `crates/resolver/src/chain.rs`:

- `Chain::insert(apex, link, lives, above, grounds, now)` takes what proved the link as `above`:
  `Above::Anchor`, or `Above::Zone` with the parent whose DS set or denial the chase read. The link
  ends no later than the link of that parent. A link whose parent is not held live, or is not above
  `apex`, is refused, because nothing bounds it. The store holds the rule "a link never outlives
  the link above it", so a chase cannot forget it. The chase adds its own bound: it keeps, for each
  zone it knows, when the proof of that zone ends (`Kept` and `Basis` in `chase.rs`). A child ends
  by that end too, in the store and in the state that judges the answers (11.05 task 4e).
- The store also holds the order of the chain, which review asked for. A Secure link, and an
  `Inside` link, need a Secure parent, because the parent's keys signed the proof. An Insecure link
  needs a parent that is not Bogus. Nothing hangs under an `Inside` link, because its name is not
  a zone. A Secure link holds the DNSKEY set of its own apex, and an `Inside` link names the parent
  in `above`.
- `Chain::get` answers a `Proved`: the link behind an `Arc`, and its `expires_at`. A Secure link
  holds a DNSKEY set, and each answer that the zone judges reads it, so the store does not copy it.
- A Bogus link lives `Chain::MOST_FAILURE`, 300 seconds, at most, whatever the caller asks. An
  `Inside` link must name a zone above its own name.
- One link takes an eighth of a shard at most. The smallest shard is 128 kibibytes, so the largest
  link is a DNSKEY set of some twenty RSA keys of 4096 bits.
- `Chain::ask` is the single flight. It keys the question with DO and CD set, and hands every waiter
  the same `Heard`, which is the reply or `None`. `Chain::FLIGHTS`, 256, bounds the distinct chain
  questions in flight on one route. The leader stores what its chase proved before it finishes the
  flight, and a waiter reads the store before it judges the reply. So the waiters share the link
  through the store, and the machine still hears replies, not links. Review asked for the flight to
  hand the link instead. That was rejected, because `Chase::hear` reads a reply, and a DS reply
  proves no link until the DNSKEY question after it is answered too.
- `Heard` holds a `ChainReply`: the reply, its `ReplyBound`, and the count of flushes that the
  resolution of its leader started under. The bound is the end of the least TTL of the records a
  chase reads in it, from its receipt (the answers at the name asked and the SOA, NSEC and NSEC3
  records, with their signatures), and the `Epoch` of its store, read before the leader asked.
  Each store has a flush epoch of its own, which `Chain::flush` moves before and after it removes
  links. A chase that did not ask uses a reply only under the same count of the server, before
  that end, and while the store was not flushed since (`ChainReply::for_chase`), and otherwise asks
  alone, once. So no reply from before a flush serves a chase after it. The probe of a negative
  trust anchor flushes the links below its name that way, in every chain store of the policy, and
  moves no count of the server (11.05 task 4g). Each state that a chase keeps carries the epochs
  of the stores it rests on, the `Inside` states it followed included, and each link a chase reads
  from a store carries the epoch of that store, read before the link (`Proved::epoch`). A child
  proved from a parent state of before a flush is then not stored, even where the flush put the
  parent back. So is a Bogus link from a cut that a store knew before the flush, or from a parent
  that the chase kept as no zone. A probe refuses each write that rests on evidence from before
  its flush, in every chain store of the policy, names outside its suffix included. A write that
  rests on evidence read after the flush is stored. The holds of chases, and the writes of the
  answer cache and of the walk, stay. A flush of several stores marks them all before it removes from any, and ends every mark
  after the last removal (`Chain::flush_all`), so a child of a store that the flush already passed
  cannot rest on a parent of a store that it has not reached yet.
  A chase gives `Chase::hear` the bound of each reply. A link it proves from a reply lives no
  longer than that end, however late it proves it, and is not stored where the store of the reply
  was flushed since. A Bogus link keeps `failure_ttl`. A reply of TTL 0 serves the chase that asked
  it alone (11.05 task 4c).
- `Chain::insert` checks the epochs of the evidence (`Fence`), the count of the server and its own
  epoch under the write lock of the shard it writes, which a flush takes to remove from that shard
  (`Grounds`, 11.05 task 4f). A write whose check comes before a flush is put before the flush
  removes it, and one whose check comes after is refused. Its own epoch is read before the parent,
  so a flush that removes the parent before the write stops the child too. A flush marks its store
  as running from its first move to its second, and an epoch read in between holds nothing: such a
  read can see a shard that the flush has not reached yet, and its write can land in one that the
  flush already passed. The refusal is store-wide: a flush of any name refuses the writes that read
  the store before it. The next chase proves the zone again.
- A chase that would lead a DS or DNSKEY question reads the store again first, and asks nothing
  where the link is there by then (11.05 task 4b).
- In the chase of the pipeline, a leader that heard a reply keeps its flight open with the reply
  until its chase ends (`Leader::answer`, which returns an `Answered`), where another chase could
  use the reply now (`ChainReply::for_chase`). A chase that joins late then reads the reply as a
  waiter. The walk of the recursive mode keeps `finish`, but it reads the open flights of the store
  that it shares with the pipeline. The flight keeps its place among the 256 of the store until
  then, and a chase holds 24 at most, one for each question it may ask. A leader that heard
  nothing, whose reply does not fit the budget of kept replies, or whose reply no other chase may
  use, such as one of TTL 0, finishes its flight at once. That budget, `Chain::KEPT_BYTES`, 4 MiB,
  is one for the whole process, apart from the budget of the links: a reply is charged an upper
  bound of what it holds, each block rounded as the allocator rounds it, without its OPT record and
  its additional section, which no chase reads, and the charge goes back when its last holder drops
  it, a store of an old configuration included. Under a flood of new zones, the flights fill
  sooner, and a chase then asks alone, as when the flights are full (11.05 task 4d).

### One machine, two drivers

ADR-044 records this section and the routing of chain questions below it.

Validation is protocol logic, so it is hand-rolled, and it is in `resolver` (ADR-001). It needs
questions answered: a DS set here, a DNSKEY set there. Who answers them depends on the mode. The
walk asks the zone's own servers. A forwarder asks its upstreams. A `[[forward]]` asks its
destination for the names under it, and the ordinary route for the names above it.

So the machine does no IO. `Step::read` has that shape already: it reads one reply and says what
it is. `resolver::Chase` judges one answer and says what it needs next:

```rust
/// One answer under judgement.
pub struct Chase { /* the sets, what each one waits for, the questions spent */ }

/// Who answered the reply under judgement.
pub enum Speaker {
    /// A server of this zone, with AA set. That is the walk.
    Zone(Name<'static>),
    /// A resolver that answered for somebody else's zone. That is the forwarding mode.
    Resolver,
}

/// What the machine needs next.
pub enum Chased {
    /// Ask this question with DO and CD set, and hand the reply to `Chase::hear`.
    Ask(Question<'static>),
    /// The judgement is done.
    Done(Verdict),
    /// The chain cannot be built: a chain question got no answer, or the question
    /// budget ended. That is a resolution failure, not a state.
    Unresolvable,
}

impl Chase {
    pub fn new(reply: &Message<'_>, question: &Question<'_>, speaker: Speaker) -> Self;
    pub fn next(&mut self, trust: &Trust<'_>, now: Instant) -> Chased;
    /// `None` where the question got no reply.
    /// `bound` is the end of its TTL and the epoch of its store (`ChainReply::bound`), where the
    /// driver knows them.
    pub fn hear(
        &mut self,
        asked: &Question<'_>,
        reply: Option<&Message<'_>>,
        bound: Option<ReplyBound>,
    );
}

/// What the machine reads beside the reply.
pub struct Trust<'a> {
    pub anchors: &'a TrustAnchors,            // `04-trust-anchors.md`
    pub chains: &'a dyn Fn(&Name<'_>) -> &'a Chain, // the store of the route that holds a zone
    pub cuts: Option<&'a Delegations>,        // the walk's cuts, with the DS evidence of each
    pub wall: Wall,                           // `05-clock-sanity-gate.md`, below
    pub negative: &'a NegativeAnchors,        // the NTAs that stand, `04-trust-anchors.md`
    pub system_time: SystemTime,              // the moment `wall` was read, which NTAs end by
    pub support: Support,                     // `02-signature-validation.md`
    pub failure_ttl: Duration,                // the lifetime of a Bogus link
}

pub struct Verdict {
    /// The weakest state of every set the reply carries.
    pub validation: Validation,
    /// The state of each set, and of the denial where the reply is one.
    pub sets: Vec<Judged>,
}

pub struct Judged {
    pub owner: Name<'static>,
    /// `None` for the denial of a whole name.
    pub rtype: Option<RecordType>,
    pub validation: Validation,
    /// The TTL that the records and the signatures of the set allow (RFC 4035 section 5.3.3 for
    /// a Secure set). An opt-out denial or answer has one too, so that its entry does not outlive
    /// the proof stored with it. `None` otherwise.
    pub ttl: Option<Ttl>,
}
```

`Wall` is the type of `05-clock-sanity-gate.md`, with three variants. `Wall::Checked(SerialTime)`
judges against that time, and a failure on the times is Bogus. `Wall::Unconfirmed(SerialTime)`
judges against it too. A failure on the times alone there is `Indeterminate(Undecided::Clock)`, and a
Secure set lives `INDETERMINATE_TTL` at most. `Wall::Implausible` judges nothing.

What was built differs from the first sketch in three places. `new` and `hear` take no `Trust`,
because they only record: every rule runs in `next`. `Trust` holds `TrustAnchors`, which the driver
loads from `Anchors` once per chase, so one chase reads one trust point. And `Trust` gained the four
fields that the judgement reads and that the first sketch left out: the NTAs with the time they end
by, the supported algorithms, and the lifetime of a Bogus link.

`Trust::chains` is a closure rather than a trait, because the pipeline is the one caller that has
more than one store. It answers the store of the route that holds a zone. ADR-006 asks for no trait
with one implementation, and this has one.

There are two drivers, and each is a short loop. It calls `next`, asks each `Ask` through its own
route, and hands the reply to `hear`. The walk's loop is in `Iteration`, and the forwarding loop is
in `pipeline`. The rules are in `Chase` alone, so every rule is a test with hand-written messages, as
in `step.rs`.

A chain question is never judged by the ordinary path. `Chase` judges the DS and DNSKEY sets it
asks for itself, because the chain is what it builds. A chain question also never writes the answer
cache. A client that asks for a DNSKEY set gets its own resolution, judged like any other answer.

### Establishing one zone

`Chase` asks for the link of zone Z where a set it judges needs it. The steps, in order:

1. **The store.** A live link for Z answers at once.
2. **An anchor.** Where `04-trust-anchors.md` holds an anchor at Z, Chase asks for `Z DNSKEY`. The
   apex set is Secure where one of its keys matches the anchor and signed it. Otherwise Z is Bogus
   with `DnskeyMissing`.
3. **The parent.** Otherwise Chase needs the DS evidence for Z. In the walk, the delegation of Z
   can hold it, which is `Signer` on the cut (the next section). Otherwise Chase asks for `Z DS`.
   Evidence from the cut that fails its check is dropped from the store, and Chase asks `Z DS`
   once more before it judges Z. So a forged referral does not hold a zone Bogus after the attacker
   is gone.
4. **The reply to `Z DS`**, which the parent side answers:
   - **A DS set.** Its signature names the parent P, so Chase establishes P first. P Insecure makes Z
     Insecure, whatever the DS set says. P Bogus makes Z Bogus. P Secure means the DS set is
     validated with the keys of P. A DS set that fails there is Bogus.
   - **A validated DS set with no usable record.** Every record names an algorithm or a digest type
     this build does not support. Z is `Insecure(Unsigned::Algorithm)` or
     `Insecure(Unsigned::Digest)`. That is RFC 4035 section 5.2 and RFC 6840 section 5.2.
   - **A validated DS set with a usable record.** Chase asks for `Z DNSKEY`. Z is Secure where a
     DNSKEY record matches a usable DS record by key tag, algorithm and digest, has the Zone Key
     flag, and signed the DNSKEY set. Otherwise Z is Bogus. No DNSKEY set is `DnskeyMissing`. A
     DS that matched only a key without the Zone Key flag is `NoZoneKey`. Every other miss of the DS
     match is `DsMismatch`. A matched key whose signature fails gives the fault of the signature.
     The DS match of `02-signature-validation.md` reports the nearest miss, which decides.
   - **A denial.** `03-denial-of-existence.md` reads the proof with the keys of the parent that
     signed it. Its NS bit decides. With a cut and no DS, Z is `Insecure(Unsigned::Proved)`. With no
     cut, Z is `Inside { apex: P }`. A proof signed by Z itself is the wrong side of the cut, so Z is
     Bogus with `NsecMissing`. RFC 4035 section 5.2 requires the parent's proof.
   - **An unsigned reply from a Secure parent** is Bogus with `RrsigsMissing`.
   - **No reply, or a failure code**, makes the chase `Unresolvable`.
5. **The store again.** The link goes into the store with the lifetime of its row above.

What was built adds a step and fixes four details:

- **An Insecure zone above.** Before step 3, the nearest zone above Z that the chase or the store
  knows decides where it is Insecure. Every zone below an Insecure one is Insecure too (RFC 4035
  section 5.2), so no DS question is spent on it. Without this, an unsigned DS reply sent the chase
  up one label at a time, a question for each.
- **The cut's evidence is dropped** by `Delegations::forget_signer`, which leaves the servers in
  place. It drops the evidence only where it is still the copy that failed, so newer evidence
  stays. A chase also keeps the zones whose cut evidence failed, so it asks `Z DS` rather than read
  the evidence again.
- **No known cut between.** A DS set, or a proof of no DS, signed by a zone above a cut that a
  store knows is the data of that cut's zone. A signature from further up is a replay, so Z is
  `Bogus(Fault::SignerOutside)`. This is the rule of `holds` for an answer, applied to Z.
- **The zone of a proof is known before its plan.** `denial::proof_zone` names the zone whose keys
  check a proof, with no hash spent. The chase establishes it and then plans once, so a chase that
  goes on after a question does not hash the NSEC3 names twice.
- **The machine keeps each judged set.** A chase that goes on after a question judges only the sets
  that waited, so no signature is checked twice.

The recursion ends at an anchor, because the root has one. Each step asks at most two questions. A
cold chain from the root to a zone three cuts deep asks six.

### Judging one answer

`Chase::new` groups the reply into record sets. Each set is the records of one owner, class and type
in the answer section, with the RRSIG records that cover it. The authority section of a denial is
`03-denial-of-existence.md`'s input, and Chase hands it over whole.

Each set is judged on its own:

- **A signed set.** The Signer's Name S of its signatures names the zone, and three rules hold it
  to RFC 4035 section 5.3.1. S is the owner or above it. In the walk, S is the zone asked or a zone
  below it. And no cut that a chain store knows lies between S and the owner. A known cut there
  means the set belongs to that deeper zone. Any other S is `Bogus(Fault::SignerOutside)`. Chase
  establishes S and acts on its link. Secure means `02-signature-validation.md` validates the set with the keys of S. Insecure
  and Bogus pass through to the set. Several signers on one set are each tried, and one success is
  enough (RFC 6840 section 5.4).
- **An unsigned set.** Its zone needs a link, and the mode says which zone that is. In the walk it is
  the zone the server answered for. A forwarded reply does not name one. So the forwarding driver asks
  `owner SOA`, and the SOA record in the answer or the authority section names the apex. Where the
  owner is a CNAME, the forwarder follows it. The SOA in that reply then belongs to the zone at the
  end of the chain. No CNAME owner is a zone apex (RFC 1034 section 3.6.2). So where the reply holds
  a CNAME at the name asked, Chase asks one label up. Without that step every unsigned alias whose
  chain leaves its zone was `Unresolvable`, which is a SERVFAIL with no error code. `www.msn.com`
  found it. A false apex proves nothing, because the next step establishes it. A name that is not a cut comes back
  `Inside`, and Chase goes up to the real apex. A Secure zone makes the set
  `Bogus(Fault::RrsigsMissing)`. An Insecure zone makes it Insecure. A server of a Secure zone can
  also serve an unsigned child and answer for it with AA set. So in the walk, where the zone asked is
  Secure and the owner is below its apex, Chase asks `owner SOA` too. A deeper apex it names is
  established in turn, and a false one fails closed as above.
- **An alias.** Each CNAME of a chain is a set of its own, judged in its own zone. The chain is only
  as strong as its weakest link, which `Validation::weakest` says.
- **A CNAME that a DNAME made.** It carries no signature of its own, and RFC 4035 section 3.2.3
  allows that. It takes the state of the DNAME, where the DNAME explains it. What was built reads
  that in `Chase` with `Name::rewritten`, the rule of `Reached::explains_a_step` in `pipeline`. A
  CNAME that no signed DNAME of the answer explains is judged as an unsigned set.
- **A wildcard answer.** The Labels field of the RRSIG is smaller than the owner's label count.
  `02-signature-validation.md` validates the signature over the wildcard name, and
  `03-denial-of-existence.md` proves that no closer name exists. Both are needed for Secure.
- **A question of type ANY.** Every set at the name is judged, and the answer is Secure only where
  all of them are (RFC 6840 section 4.2). Nothing of it is cached, as today. A CNAME at the name
  answers it, as in `Step::read`, so no denial is added at the CNAME's target. A CNAME that a DNAME
  above the name explains does not answer it. The server made that CNAME on its way to the target,
  so the chain goes on there (RFC 6672 section 3.2). Review found the first version taking it as
  the answer. Take an upstream that answers ANY below a DNAME with the DNAME and its CNAME alone.
  With no proof for the target, that answer now reads Bogus in a signed zone, where it was Secure. The RFC is on
  the side of the new reading (section 3.2 step 3.C). How each resolver answers such a question
  was not tested.
- **A question of type RRSIG.** Nobody signs a signature record, so Chase judges nothing. The answer
  goes to the client with AD clear, as `Unchecked`. It is not cached. `resolver::cacheable` refuses
  it as it refuses ANY. Review found that the first version kept it as a set of the RRSIG type.
- **A denial.** A reply with no set of the question's type at the name its aliases end at is a
  denial of that name: `Claim::NoName` for NXDOMAIN and `Claim::NoData` otherwise. One reader,
  `ChainEnd`, says where the aliases end, for this check, for the forwarder and for the route of a
  stub. It reads the records of the question's class alone, and the check judges the sets of
  that class alone. A link is a CNAME at the name, or a DNAME above it with or without its CNAME,
  by the rules of `Step::read`. The walk keeps its own
  reader of the same rules, and the chase of aliases across routes keeps `alias_step`. A chain that
  loops, runs past 16 aliases, or cannot be read at a name answers nothing. Two aliases of one
  name, two DNAMEs above it, or a CNAME that disagrees with its DNAME cannot be read. The denial of
  such a chain is about the name it stopped at. That name owns an alias, so no NSEC or NSEC3
  proves the denial. The order of the records decides none of it. The first reader took the first
  alias of a name, and it did not follow a DNAME without its CNAME. The deepest SOA
  above the name is the one read. The SOA of the proof's zone
  is checked with the same keys, and its RFC 2308 lifetime caps the denial's. A denial that nothing
  signed takes the state of the zone of its name, found as for an unsigned set.

Where several signers sign one set and none succeeds, the first signer's state stands. The walk's
speaker rule binds a proof too: its zone is the zone asked or below it.

A question in a zone under a negative trust anchor starts no chase. Every set is
`Insecure(Unsigned::Operator)`. A question under a `[[forward]]` with `dnssec = "insecure"` starts
no chase either, because that route has no validator, and its sets stay `Unchecked`. A validating
`[[forward]]` inside an insecure one has no validator too, because its chain runs through a name
the operator took out of validation.

Two causes stop the chase before any question, and every set is then `Indeterminate`, with the
reason. `Wall::Implausible` gives `Undecided::Clock`, and `05-clock-sanity-gate.md` owns what the
client gets. A deleted trust point above the name gives `Undecided::Anchor`, and
`04-trust-anchors.md` owns what the client gets. That file serves the data with AD clear.

### Bounds

A hostile zone can make a chain long and a signature slow. This file bounds the questions, and
`02-signature-validation.md` bounds the crypto work (ADR-048). A spent crypto budget is
`Bogus(Fault::Budget(limit))`: Extended DNS Error 6, with the limit named in the extra text. It is
held as a failure entry like any other Bogus answer.

- One chase asks 24 chain questions at most, `MOST_QUESTIONS`. A chain from the root to a zone
  twelve cuts deep then fits cold. The reverse tree of IPv6 is the deepest real case, at about
  seven cuts. A question asked again before its reply counts once.
- The crypto budget of one resolution goes into each chase with `Chase::with_budget` and comes
  back with `Chase::into_budget`, so the chases of one walk share it. A zone that ends
  `Bogus(Fault::Budget(_))` leaves no link in the store, because the spent budget is the
  resolution's, not the zone's.
- A link proved under `Wall::Unconfirmed` lives `INDETERMINATE_TTL` at most, as the answer does.
- In the walk, each chain question also spends from the walk's own query budget, the 64 queries of
  `05-recursive-resolver/01-iterative-resolution.md`. The chain is part of the resolution.
- In the forwarding mode, the chain questions run inside the resolution's deadline,
  `resolution_deadline_ms`. The chase takes no new permit, because it runs inside the leader's
  task.
- A client question that `ask_elsewhere` sends to a route that validates, with no walk, has one
  deadline and one budget for every route of its chase (ADR-179): the deadline of one resolution,
  24 chain questions, and one crypto budget. `Spend` carries them in `ChaseState`. Each chase
  takes the count with `Chase::with_asked` and the crypto budget with `Chase::with_budget`, and
  gives both back. The first half resolves as any question does. Each later half ends at the
  deadline of the question at the latest, through `Resolution::resolve_before`. A half that
  joins the flight of another question spends nothing, and waits until the deadline at most. A
  chase out of a zone or a stub has no such budget, and each of its routes resolves as before.
  The walk from the root spends the same share where it answers a later half. Root priming does
  not: one priming serves every question, so it keeps its own budget.
- A chase past its budget is `Unresolvable`. The driver marks the answer `Cost::Question`, which is
  the rule of `06-advanced-cache/01-serve-stale.md` for a walk that spent its budget. It is not a
  Bogus state, because nothing was proved broken. In the walk it is
  `IterationError::Spent(Bound::Chain)`, which the pipeline marks `Cost::Question`.
- A validating walk looks at its deadline before each step of a chase, so crypto work on warm
  links cannot finish past it.

### In the walk

The walk reads one reply at a time with `Step::read`, and it knows the zone of each. So the walk
judges each reply it takes, where it takes it, with `Speaker::Zone`. That covers `Step::Answered`,
`Step::Denied` and the aliases of `Step::Restart`. The walk collects the records of several zones
into one reply for the pipeline. It collects the state of each one beside them, and the reply
carries the weakest. `Iteration::resolve` answers with that `Verdict` beside the message.

The chain questions go through the walk itself. The walk asks `Z DNSKEY` and `Z DS` with a nested
walk, the way `Iteration::look_up` resolves the address of a server named outside its zone. They
share the walk's budget and deadline. `Delegations::closest` already sends a DS question to the
parent's servers (RFC 4035 section 3.1.4.1).

What was built: `Iteration::with_validator` takes a `resolver::Validator`. It holds the anchors, the
chain store, the clock gate, the grace names, the NTAs, the support and `failure_ttl`.
`Iteration::resolve` answers `Walked { reply, verdict }`, and `verdict` is `None` where the walk does
not validate. The walk reads the wall clock once per answer, and one crypto budget serves every
chase of the resolution. Only the walk of the client's question judges. A nested lookup and a chain
question pass no judgement, so a chain question is never judged by the ordinary path. A chain
question goes out as a request with DO and CD set, and `Request::to_query` puts them on the wire
in its own task below. The cache holds no state yet, so a walk that validates reads no cached
denial of a shortened name. What it writes is below, under the denial the walk writes.

**A referral carries the DS evidence.** Every walk query now carries DO. So the authority section of
a referral from a signed parent holds the child's DS set and its RRSIG. For a child with no DS set,
it holds the NSEC or NSEC3 records that prove the absence. `Step::read` keeps them, and
`Delegation` stores them as `Signer`, which phase 05 reserved for this:

- `Signer::Signed { ds }` where the authority section holds a DS set for the child. Its RRSIG
  records are inside the set, where `RecordSet::with_signatures` puts them, so there is no second
  set for the signature.
- `Signer::Unsigned { evidence }` where it holds a denial for the child's DS. The records are
  unvalidated `Evidence`, which `03-denial-of-existence.md` defines. That file says which records it
  keeps, and it renames the field the same way.
- `Signer::Unknown` where it holds neither. Chase then asks for the DS set.

`Signer` is evidence, not a conclusion. Nothing trusts it until Chase validates it with the parent's
keys. Its sets are held as `Known<RecordSet>`, each with its own `expires_at`, as the NS set and the
addresses are. A DS set often lives an hour while its NS set lives two days. So `Delegation::live`
reads an expired `Signer` as `Unknown`, and Chase asks again. `Delegation::absorb` takes an incoming
`Signer` that is not `Unknown`. A DS set comes only
from the parent, so every copy has the same rank. `Delegation::new` gains a `signer`
argument, and the reader is the only caller that fills it.

**A denial the walk writes is judged first.** The walk writes a denial from a shortened query into
the answer cache (`Iteration::remember`). With validation on, every write to the answer cache
carries a state, so this denial is judged before the write. The same judgement lets the `relaxed`
mode of `05-recursive-resolver/03-qname-minimization.md` believe a Secure denial, which that file
asks for. `03-denial-of-existence.md` owns the proof.

What was built: the cache holds no state yet, so a walk that validates writes a Secure or Insecure
denial alone, and never a Bogus or Indeterminate one. `Iteration::writable` holds that rule, and the
cache write of `Kept` replaces it with the state. A NODATA of a shortened name is not the client's
answer, so a chain that fails there costs the write and not the resolution. The resolution's own
bounds and its deadline still end it. An NXDOMAIN of a shortened name that is believed is the
client's answer, so its sets join the verdict. A nested lookup judges nothing, so it writes
nothing. The lifetime a Secure proof allows caps the RFC 2308 one, so the cache does not hold a
denial past its signatures. Review by Codex found the crypto budget of a failed chase lost, which
gave the resolution a fresh one. Every chase now gives its budget back on every exit.

**A reply that lacks records asks one more server.** RFC 4035 section 5.4 says to ask again where
a reply lacks records for a proof. A secondary that lags behind its primary can miss a
signature or an NSEC record. A middle box can also strip them. Another server of the zone can hold
them.

What was built: `Iteration::ask_again` asks one more server where the verdict of a reply is
`Bogus(Fault::NsecMissing)` or `Bogus(Fault::RrsigsMissing)`. The design named only a proof that
comes back `Missing`. But `denial::validation` folds every `Unproven` into `NsecMissing`, so the
walk cannot tell `Missing` apart. An unsigned set in a Secure zone lacks records in the same way,
so `RrsigsMissing` asks again too. Another fault means that records came and failed, and a second
server does not change that.

- The walk passes over every address of the server that replied. That server replied, so the zone
  is not marked silent.
- The walk takes one more reply, never a third. A server that does not reply is passed over, as
  in any ask. A second reply that lacks records too stands.
- The question and the chain questions of the second reply spend from the walk's query budget and
  its deadline. Its aliases count against the bound on aliases.
- Where the second ask fails, or its chase fails, the first reply stands with its verdict. That
  includes a spent bound, because the first reply is Bogus on its own evidence.
- The sets the answer held go back to what they were before the first reply. So a second copy of
  a set with other records is not an `AliasLoop`.
- A shortened query asks again where its NXDOMAIN lacks the proof, because the `strict` mode
  believes that denial as the client's answer. A second reply of another kind keeps the first
  denial. A NODATA of a shortened name does not ask again, because it is not the client's answer.

Three tests on loopback servers hold it. A stripped reply from the first server and a signed reply
from the second give Secure, for an answer and for an NXDOMAIN. Three servers that all strip give
`Bogus(Fault::RrsigsMissing)` after two questions of the name, and the third server hears none. In
the `strict` mode, a shortened NXDOMAIN without its proof and a signed one from the second server
give a Secure NXDOMAIN. Review by Codex found that the first version gave the shortened query no
second server. It also found a zone marked silent after a reply, where the order left out the
server that replied.

**Priming carries DO.** `02-root-priming.md` left that change to this phase. The priming query
sets DO, and the root NS set is judged with the root anchor. A Bogus NS set is read as a useless
reply, and priming tries the next root address. The addresses stay unjudged, because the zone that
holds the root server names is not signed.

What was built: the priming query sets DO where the walk has a validator. The root's DNSKEY set
is asked of the server that answered, as the missing addresses are. The walk cannot ask it, because
the walk needs the root that priming builds. Only a Bogus NS set refuses the reply. Where no reply
brought the key set, or the gate does not trust the clock, the chase of each answer judges the NS
set. Review by Codex added four rules. The priming chase keeps its links in a store of its
own. So one hint's forged keys make no Bogus root for the next hint, or for the answers after it.
The walk proves the root's keys again, with one question. Every hint of one priming spends one
crypto budget. A Secure NS set lives no longer than its signatures allow. And the chase looks at
the deadline before each step. The cap lowers the TTL of the NS set as well as its end. The
refresh in the last tenth of the life reads that TTL. The first version moved the end alone. Under
an unconfirmed clock it refreshed the root on each lookup, and a live run found it.

### In the forwarding mode

`Forwarder::forward` in `pipeline` gets a reply from `Resolution::resolve`. With validation on, it
runs a chase before `cacheable` reads the reply. `Speaker::Resolver` says that no zone is known.

The chain questions go through the route of the zone that holds their answer:

- **`Z DS` goes by the parent of Z.** The DS set is data of the parent zone (RFC 4035 section
  3.1.4.1).
- **Every other chain question goes by its owner.** That is `Z DNSKEY` and `owner SOA`.

`Policy::chain_route` decides the route. It is `Policy::route` read for the right name: the owner of
the question, or for a DS question the name one label above the owner. The two differ only where
the owner is itself the suffix of a `[[forward]]`. Every other forward that covers the owner also
covers the name one label up. So a DS question for the apex of a `[[forward]]` goes to the ordinary
route: the walk in the recursive mode, and the upstream list
in the forwarding mode. A DNSKEY question for that apex goes to the forward's destination. A router
that holds `corp.example` answers for the zone it holds. The public tree answers for the cut above
it. That is the one split that proves a private zone under a signed public name.

A chain question goes to `Forwarder::forward` directly, not through `DnsService::fetch`. It has no
client, reads no cache, writes no answer cache, and joins the single flight of `Chain` rather than
the one of client questions.

What was built: `Settings::dnssec` holds the `resolver::Validator`, and nothing sets it until the
`dnssec_validation` setting lands. Its chain store is the ordinary route's, and each `[[forward]]`
gets a clone with a store of its own, of `Chain::FORWARD_BYTES`. `Forwarder::forward` takes the
`Policy`, which routes the chain questions. A chain question goes out through
`Forwarder::ask_chain`, which asks the upstreams or the walk and judges nothing, so no chase starts
another. `Answer::validation` carries the state. A chain that cannot be built answers SERVFAIL,
costly for the question and not cached. A reply with a failure code is not judged. A
`[[forward]]` with `dnssec = "insecure"` gets no validator, and it sends no DO of its own. Its
answers stay `Unchecked`.

Review by Codex added four rules. A chain question the forwarder sends to the walk goes through
`Iteration::resolve_unjudged`, so no second chase starts with budgets of its own. The resolution
and the chase of its reply share one deadline. A waiter whose flight ended with nothing joins it
again, twice at most, before it asks on its own. And a zone whose parent another route's store
holds hangs under that link, with `Above::Held`. A private zone under a signed public name is the
case: the forward's store holds the zone, and the ordinary store holds its parent.

**An alias that leaves the route.** An upstream resolver can answer an alias and stop, where the
target is a name that another route answers: a `[[forward]]`, a stub, or the ordinary route seen
from a forward. Such a reply proves nothing at the target, and the target is not its to answer.
So where the route validates, `Policy::exit_of` finds the first name of the chain that another
route answers, and `Forwarder::forward` judges the aliases before it alone, with `Chase::aliases`.
A denial of the ordinary route at such a name counts too, NXDOMAIN or NODATA: a public resolver
cannot see the zone behind a forward, so its proof is about the public tree. A forward's denial of
a public name stays its own answer, as ADR-178 keeps it.
Nothing of the reply goes in the cache. The answer keeps the aliases before that name alone, with
NOERROR and no authority section, for every client, and `Answer::exit` marks the name.
`DnsService::ask_elsewhere` follows the mark and gives the answer to `continue_chain`, which asks
the target on its own route and joins the two halves (ADR-179). A mark that no route takes, under
the policy in force, gives SERVFAIL. Where the joined answer failed, `ChaseHolds` holds the
client's own question for `failure_ttl`, until an epoch of any route moves or a flush runs. A zone of this server does not count as another route here,
as in `continue_chain`. A question of type CNAME, ANY or RRSIG never starts it. With validation off
the answer is the alias alone, as before.

The transport is not part of any of this. `Chase` reads a parsed reply, and the upstream client
parses every reply the same way, over UDP, TCP, DNS over TLS, HTTPS and QUIC. A reply that arrives
over any of them reaches the same `Chase`. `dnssec_transports` in `resolution.rs` holds the
resolver client and `Chase` to one verdict over each protocol, for the ordinary upstream list.
`encrypted_forward` in the pipeline holds a validating `[[forward]]` to the same verdict through
`DnsService`, over DoT, DoH and DoQ: AD set on a Secure answer, and SERVFAIL on a Bogus one.

**An upstream that strips signatures** breaks every signed name. Some home routers do it, and so do
some resolvers that do not support EDNS. Each such name is then Bogus with `RrsigsMissing`. So the
server asks each forwarding route once, at start and at each reload: `. DNSKEY`, with DO and CD set.
A reply that holds the keys and no RRSIG over them marks that route on the health endpoint, and one
log line names it. The server does not turn validation off by itself. A switch that an answer can
flip is a downgrade an attacker can make.

Four rules keep the report honest.

- Each route gets one of three outcomes, not two. A route that brought no key back is named apart
  from one that stripped the signatures, in `no_answer`. It answered nothing, or a failure code, or a
  reply with no DNSKEY record of the root. Nothing is known about such a route, and a router that
  drops the probe must not read as a route that passed it, so `ok` is false while that list holds
  anything.
- The recursive route is not asked. It talks to the authoritative servers themselves, so there is no
  middle box between it and the keys. It still counts as a route that validates.
- The report carries the revision it came from, and an older probe cannot overwrite a newer report.
  Two quick reloads have two probes in flight, and the slower one can be the older one.
- The `dnssec` object of the health answer is absent where no route validates, and absent until the
  first probe of a start finishes. An operator must not read `ok` from a server that validates
  nothing.

A signature over another type does not count. The probe looks for an RRSIG whose covered type is
DNSKEY, on a record of the root in class IN. An upstream that strips the keys' own signature and
leaves another one in the answer is still an upstream that strips it.

The probe runs in a task of its own, after the commit installs the new upstreams. The commit holds
the write lock, and a slow upstream must not hold it with the commit. `tadoru_core::Signatures`
carries the report, because the pipeline writes it and the API reads it. The question does not count
as a chain question, because a reload is not validation work.

### What goes out

ADR-043 records this section.

With validation on, `Request::to_query` sets DO and CD on every query this server sends. That holds
in both modes, and for a client's question and a chain question alike. The client's own DO and CD
bits no longer reach the upstream. They travel on the client's side, to the response
writer. That is what RFC 4035 section 3.2.1 asks for DO, and what RFC 6840 section 5.9 recommends
for CD.

So the two bits of `Request` change meaning. `dnssec_ok` and `checking_disabled` on an outgoing
`Request` are this server's, and both are set. The client's bits live in the pipeline, beside the
request, as `Asked { dnssec_ok, checking_disabled, authentic_data }`. The single flight keys on
`Request`, so four clients with four combinations of DO and CD now share one query and one answer.
Phase 02 kept them apart because the upstream gave each a different answer. Now it gives one.

AD stays clear on every query. RFC 6840 section 5.7 allows it, and this server reads no AD from a
reply (RFC 4035 section 4.6), so asking for one gains nothing. The comment in `Request::to_query`
that says "Phase 07 sets it" changes to say why it does not.

The EDNS fallback in `UpstreamClient` never runs where validation is on. Today it never drops the
OPT record from a query with DO, and every query now carries DO. A reply without the OPT record has
no signatures. So a signed name ends Bogus, and one forged FORMERR from an off-path attacker is
enough to cause that. A server that refuses EDNS is read as a failed attempt instead, and
the next server or upstream is asked. A zone whose every server refuses EDNS stops resolving. That
is the position of DNS Flag Day 2019, and such servers are rare since then. Where validation is
off, the rule of phase 02 holds unchanged.

What was built: the switch is on the client, not on each `Request`. `UpstreamClient::with_dnssec`
sets DO and CD on every query the client sends, and `Sending::dnssec` carries it to
`Request::to_query`. The walk's client takes it in `Iteration::with_validator`, and a validating
forward route takes it through `Resolution::with_dnssec`. So a shortened query, an address lookup,
a chain question and priming carry both bits too, with no caller left to forget one. A refusal of
EDNS is `UpstreamError::EdnsRefused`. Review by Codex found the paths that missed it, and each now
reads it: the case sequence over TCP, the resolution's retry without the OPT record, and the
upstream health, which records it as an attempt with no answer. The walk and priming count it
against the bound on refused replies, and the walk asks the next server. The outgoing `Request`
still carries the client's bits,
because the single flight and the cache bypass read them. `Asked` and the one shared query land with
the removal of that bypass, below.

The payload size stays at 1232 bytes, the DNS Flag Day 2020 value. That is above the 1220 octets RFC
4035 section 4.1 requires, and below the 4000 it recommends. A larger datagram fragments, and a
fragment is what an off-path attacker forges. A reply that does not fit sets TC, and the upstream
client asks again over TCP, as it does today.

### What the client gets

The response writer in `DnsService::handle` reads the answer's state and the client's `Asked`:

| Answer state          | CD clear                                                      | CD set             |
| --------------------- | ------------------------------------------------------------- | ------------------ |
| Secure                | The data. AD set where the query had DO or AD                 | The same           |
| Insecure              | The data, AD clear                                            | The same           |
| Bogus                 | SERVFAIL, with the error `06-extended-dns-errors.md` attaches | The data, AD clear |
| Indeterminate, clock  | What `05-clock-sanity-gate.md` decides, AD clear              | The data, AD clear |
| Indeterminate, anchor | The data, AD clear, as `04-trust-anchors.md` decides          | The data, AD clear |
| Unchecked             | The data, AD clear, as in phase 06                            | The same           |

Six more rules:

- **DO clear strips the DNSSEC records.** A client without DO gets no RRSIG, NSEC or NSEC3 record,
  unless its question asked for that type. `Reached::keeps` holds the rule for RRSIG today, with its
  `signed` field. It reads the client's DO bit rather than the outgoing one, and gains the two
  denial types, with `03-denial-of-existence.md`.
- **AD covers what is sent.** A positive answer goes out with no authority records but the proof of
  the next rule. The state of the rest is not judged, and AD says every set in both sections is
  Secure. A denial goes out with its SOA and its proof, and both are judged.
- **A wildcard answer keeps its proof.** A set that a wildcard made is Secure only with the NSEC or
  NSEC3 records that prove no closer name exists. A validator behind this server needs the same
  records (RFC 4035 section 3.1.3.3), and without them it treats the answer as Bogus. The first
  version of the rule above dropped them. So `Judged` carries the proof of each set whose plan
  verified. That is a Secure wildcard set, and an opt-out set, which a stub cannot judge without it.
  The chase reads the proof out of the plan before `verify` consumes it. `written` puts the proof
  of each set in the authority section, once, for a client with DO. The chase judged those records,
  so AD still covers what is sent. A client with DO clear gets none of them, as before.
- **The cache keeps the proof in memory.** A cached set carries its signatures and, where the
  rule above gave it one, its proof. Each cache read that builds an answer puts that proof in the
  authority section, and the network-aware store does the same. A cache hit costs no resolution,
  so a client with DO keeps its budget. The first plan treated such a hit as a miss for a client
  with DO. Review rejected it, because each hit then spent the resolution budget of the client. A
  client over its limit got SERVFAIL for a name in the cache.
- **The snapshot leaves out what it cannot prove.** The snapshot format holds no proof. It leaves
  out a set that carries a proof, as it already left out a denial with its NSEC records. A restored
  set lost the records that the rule above sends. A cold name costs one question after a restart.
  A new version of the format can carry the proof later.
- **CD and DO are copied**, as phase 01 already does in `Message::response_to` and
  `Flags::response_to`.
- **An answer this server wrote itself has AD clear.** That is an answer from a zone it holds, a
  blocked answer and a refusal. None of them was validated. A client with DO set gets a blocked
  answer with no signature, and a validating client treats it as Bogus. That is the cost of
  blocking a signed name, and `04-blocking-and-first-deploy/04-blocking-responses.md` names it.

The state reaches the writer on `Answer`, which gains `validation: Validation`. A coalesced answer
carries the data and its state once. Each waiter's own `Asked` then decides what that client gets.
So a CD client and a CD-clear client that share one resolution of a Bogus name get two answers from
one flight.

`Answer::failed` is set for a Bogus answer, so the failure cache and serve-stale read it as a failed
resolution. `refreshes` in `pipeline` then counts it as a failed refresh, with no new code.

### What the cache stores for each state

ADR-045 records the rules of this section.

Every write to the answer cache carries the state of what it writes. `Cache::insert` and
`Cache::deny` take a `Kept`, and `Cached::validation` holds it, as it holds `Unchecked` today.
`Kept` is a newtype over `Validation`. `Validation::kept(self) -> Option<Kept>` answers `None` for
Bogus, so no ordinary write can store a Bogus answer. `Cache::insert` also refuses a Secure set with
no signatures, with one exception. A CNAME that a DNAME made carries none, and `Kept::synthesized`
marks it.

| State         | Stored as                                                 | Lives                                                         |
| ------------- | --------------------------------------------------------- | ------------------------------------------------------------- |
| Secure        | The set with its signatures, or the denial with its proof | The TTL RFC 4035 section 5.3.3 allows                         |
| Insecure      | The set, or the denial                                    | Its TTL                                                       |
| Bogus         | A failure entry that holds the whole answer that failed   | `failure_ttl`, or `stale_reset_ttl` with stale data behind it |
| Indeterminate | The set, or the denial                                    | Its TTL, and 30 seconds at most                               |
| Unchecked     | The set, or the denial                                    | Its TTL, as in phase 06                                       |

**A signature lives in the set it covers.** `RecordSet` gains a private field for the RRSIG records
over it:

```rust
pub struct RecordSet {
    // ... name, class, rtype, ttl, rdata as today
    /// The RRSIG records over this set, each with Type Covered equal to `rtype`,
    /// at the same owner and class. Empty for an unsigned set, and an empty box
    /// allocates nothing.
    signatures: Box<[Rrsig<'static>]>,
}

impl RecordSet {
    /// The same set with these signatures, or `None` where one of them does not
    /// cover it. The TTL of the set falls to the smallest TTL of its signatures.
    pub fn with_signatures(self, signatures: Vec<Record<'static>>) -> Option<Self>;
    /// The signatures as records, with the TTL a client is told.
    pub fn signature_records(&self, ttl: Ttl) -> Vec<Record<'static>>;
}
```

That is the one entry per answer of RFC 4035 section 4.5, and it has three results. A set and its
signatures expire together. `NameEntry` never holds an RRSIG type beside a CNAME, so the CNAME rule
of `02-forwarder-and-cache/02-l1-cache.md` needs no exception. And the snapshot carries the
signatures as part of the set, as `03-persistent-cache.md` asked. A box rather than a `Vec` saves
8 bytes on every set. The flood test measures the whole cost, as it did for `NameEntry::failures`.

What was built differs from the first plan in three points, and review asked for each. The box holds
`Rrsig` rather than `RData`, so nothing but a signature can be in it. The method is
`with_signatures`, the name `06-rust-style.md` gives a setter that consumes the value. And the set
keeps no TTL per signature. Its own TTL falls to the smallest signature TTL instead, because RFC 4035
section 5.3.3 counts that TTL in the lifetime of the set.

`resolver::cacheable` attaches the signatures. It already follows the alias chain through the reply,
so it takes the RRSIG records at each owner it keeps, of the type it keeps. `Denial` gains the proof
records beside its SOA. `03-denial-of-existence.md` owns what the proof holds.

**The TTL of a Secure set is capped at the write.** `Judged` carries the TTL that RFC 4035 section
5.3.3 allows. `Cache::insert` takes it beside the state. The cap applies after the clamp of
`TtlLimits`. So an operator's `minimum_ttl` never lifts a Secure set past its signature, and
`expires_at` ends no later than the signature.

A set keeps its signatures wherever it is rebuilt. `fetch` rebuilds each tailored set today as
`RecordSet::new(set.to_records(ttl))`, which drops them. `RecordSet::with_ttl` replaces that
pattern, and it keeps the signatures.

**A Bogus answer is a failure entry, with the whole answer.** RFC 9520 section 3.4 requires the
failure to be cached. RFC 4035 section 3.2.2 gives the data to a client with CD set. One set is not
enough for that. A Bogus answer can be an alias chain across zones, or a denial with its SOA and
proof. So `Value` gains a variant for it:

```rust
pub enum Value {
    // ... Positive, NameDoesNotExist, NoRecordsOfThisType, Failed as today
    /// An answer that failed validation, kept whole for a client with CD set
    /// (RFC 4035 section 3.2.2). Only `NameEntry::failures` holds one.
    Bogus(Box<BadAnswer>),
}

pub struct BadAnswer {
    /// The response code, the answer section and the authority section, after
    /// the scrub of `resolver::cacheable` and `without_volunteered`.
    pub rcode: Rcode,
    pub answers: Vec<Record<'static>>,
    pub authorities: Vec<Record<'static>>,
}
```

`Cache::fail_bogus` writes it into `NameEntry::failures`, at the question's name and under the
question's type, which is the key of the question. The entry's `validation` is `Bogus(fault)`. A
CD-clear hit on it is a held failure, as today, and the client gets SERVFAIL. A CD hit gets the held
answer, AD clear. The entry counts toward the byte bound like any other. While it
lives, no query for that question goes out, which RFC 9520 section 3.2 requires. The list keeps its
rule that nothing in it has a stale window.

A Bogus answer never enters `types` or `denial`, and `Value::Bogus` never enters them either.
`Kept` keeps the first out, and `NameEntry`'s private writes keep the second. So no reader but a CD
query can meet Bogus data, and a reader that forgets the state still cannot serve it.

**Indeterminate lives 30 seconds at most.** The cause is this server's own. It ends where the clock
or the anchors come back. A longer life keeps unvalidated data after that. A shorter one sends
every query upstream while the cause lasts. The number is `INDETERMINATE_TTL` in `cache`, not a
setting. It is the default of `stale_reset_ttl`, the other lifetime this server gives a condition
it expects to end soon.

What was built for the write: `Kept` holds the state, the lifetime the chase allows, and the
mark of a CNAME that a DNAME made. It is a struct rather than a newtype, because the lifetime and
the mark travel with the state. `Kept::UNCHECKED` is what a server with validation off writes.
`Answer::verdict` carries the state of each set to `fetch`, and `Answer::kept` picks the state of
each set and of the denial. A set the chase did not judge takes the weakest state of the answer. A
Secure CNAME with no signature is one a DNAME made, because the chase makes no other unsigned set
Secure. Until `Cache::fail_bogus` lands, a Bogus answer writes nothing. The walk writes the denial
of a shortened name with its state, and with the lifetime its proof allows.

Review by Codex added four rules. No part of a Bogus answer is written, not even a set of it that
is Secure. A set matches its judgement by class too. A part the chase did not judge takes the least
lifetime of the verdict, which holds the denial of a shortened name to its proof. And the mark of a
CNAME that a DNAME made lets a CNAME alone into the cache. The store of tailored answers takes the
same bounds, through `cache::kept_ttl`, and refuses a Bogus answer too. It keeps no state yet.
Where the stale window of a Secure or Indeterminate entry ends is the task of `get_or_stale` below.

An answer assembled from the cache carries the weakest state of its links. `CachedAnswer` gains a
`validation`, which `assemble`, `assemble_reaching` and `assemble_stale` fold the way they fold
`freshness`.

### A query with DO or CD reads the cache

The bypass of phase 02 ends where validation is on. `DnsService::resolve` computes `bypass` from
`request.checking_disabled || request.dnssec_ok` today. The comment above it says phase 07 gives the
cache a DNSSEC story, and this is that story:

- Every entry was fetched with DO, so every signed set holds its signatures. A DO query reads the
  same entries as any other, and the writer adds the signatures.
- A CD query reads the same entries. A Secure or Insecure entry is the data the upstream returned,
  so it is what a CD client asked for. A Bogus entry is a failure entry that holds the data, which
  the CD client gets.
- The RD-clear branch of `DnsService::ask_elsewhere` reads the cache under the same rules.

What was built: `bypassed` holds the rule, and the outgoing `Request` carries both bits set where
validation is on. So the single flight of `Policy::asking` shares one query between every
combination of the client bits. The reader of the cache gives each set its signatures. A denial gets
its SOA and its proof. Each record carries the lifetime left of the entry. A CD query reads the failure entry
of a Bogus answer, which travels as `CachedAnswer::held` and reaches the writer on `Answer::held`.
Where stale data stands behind that entry, every client gets the stale answer, as phase 06 answers a
held failure. That is the safer of the two, and a CD client asks again once the window ends.

Review by Codex added four rules. Every record of the held answer lives as long as its entry and no
longer. The store of tailored answers gives each set its signatures too. The alias of a zone here
that leads outside sets the two bits as well, so it shares the flight. And the held answer reaches a
CD client before the test of the names inside it. So it is tested as any other answer is.
`denial_above` still answers with the SOA alone. Its evidence and its state are a task of
`03-denial-of-existence.md`.

`fetch` keeps its `bypass` argument, and it is false for every query on a route that validates. It
stays true for a query with DO or CD on a route that does not. Nothing else changes on such a route,
so the switch returns the behavior of phase 06 exactly.

A later review found that the rule read the switch of the whole server, not the route. A
`[[forward]]` with `dnssec = "insecure"` then set DO and CD and validated nothing. So CD turned off
the checks of the router behind it, and the cache kept for a CD client an answer that nobody checked.
`bypassed` and the two bits now read `Forwarder::validator`. The test
`an_insecure_forward_sends_the_clients_bits` holds it.

`02-forwarder-and-cache/01-upstream-client.md` planned a `fetched_with_do` flag on each entry. It was
never built, and it is not needed now. Every entry is fetched with DO where validation is on. Where
it is off, a DO query stores nothing.

### Serve-stale

`06-advanced-cache/01-serve-stale.md` left three tasks for this phase. This file closes two of them
and the third belongs to `06-extended-dns-errors.md`.

- **A Bogus entry has no stale window.** That holds by construction. A Bogus answer is a failure
  entry, and a failure has no window. A Secure entry behind it keeps its window. So a refresh that
  comes back Bogus is a failed refresh, and the client gets the stale Secure answer. That is the
  right result for an attack on a refresh: the forged answer fails, and the good one answers.
- **A Secure entry past its signatures is not served.** The stale window of a Secure set ends at the
  earliest Signature Expiration it holds, where that comes before the end of the window.
  `Cache::get_or_stale` takes the wall-clock time as an argument, `wall: u32`, and reads the
  expiration from the signatures. A stale answer served as Insecure was the other choice. It is a
  quiet downgrade of a name that was signed, and a DO client that validates for itself refuses it
  anyway.
- **A DO query reads stale data under the same rules as any other.** A stale Secure set goes out with
  its signatures, and AD set where the client asked. The TTL of each record is the stale answer TTL
  or the time left until the earliest signature expires, whichever is less. A downstream cache then
  never keeps the set past its signature.

Extended DNS Errors 3 and 19 on a stale answer are `06-extended-dns-errors.md`'s.

### Prefetch and the refresh

A prefetch and a stale refresh go through `DnsService::fetch`. So the chase runs in `fetch` for both,
with no code in `06-advanced-cache/02-prefetch.md`, which that file already says.

### The snapshot

`06-advanced-cache/03-persistent-cache.md` lists five things this phase does to the snapshot. This
file adopts them, and adds one:

1. The format moves to version 2, and an older build refuses it.
2. No Bogus entry is written. A Bogus answer is a failure entry, and the snapshot writes no failure.
3. No Indeterminate entry is written either. It is a fact about one moment of this server.
4. `AnswerIdentity` gains each setting a proof reads: `dnssec_validation`, and `dnssec_sha1` of
   `02-signature-validation.md`. `dnssec` on each `[[forward]]` joins them where the forwards are not
   in it already. The positive trust anchors are state rather than configuration. So they go in the
   snapshot header, and a load refuses a file whose anchors differ, as `04-trust-anchors.md` says.
   The negative trust anchors stay out. A load drops every entry at or below each of their suffixes
   instead, which that file owns.
5. A Secure set keeps its signatures, because they are part of the set. The load drops a Secure
   entry whose signature expired, and caps the TTL of the rest by RFC 4035 section 5.3.3.
6. The load is deferred until the clock gate trusts the clock, as `05-clock-sanity-gate.md` says.
   The snapshot task waits for the gate, and nothing is written before the load.

### Generations and reloads

`dnssec_validation` and `dnssec_sha1` decide an answer. So each moves the cache generation and is
in `AnswerIdentity` (ADR-004, ADR-040). The trust anchors move no generation. A change of them flushes
the cache and builds new chain stores, which `04-trust-anchors.md` owns. A change of a negative trust
anchor flushes the tree under it, the links of that tree included.

The chain stores are not keyed by a generation. So a reload that moves the cache generation builds
new chain stores, every one. The generation moves for each input that changes what a route answers:
the upstream list, the resolution mode and a `[[forward]]`. A link that one view of the tree proved
then never judges an answer from another. The way a reload that turns recursion back on builds a new
store of cuts is the model. A reload that moves no generation keeps the stores, with what they
proved. The store of a stub or of a validating `[[forward]]` whose route above changed is the
exception: it gets a new one (`09-authoritative-zones/07-zone-types.md`). The route above each
validating forward is in `AnswerIdentity`, so a change of it moves the generation as well.
`moves_cache_generation` reads the settings alone, so the binary keeps the store of the ordinary
route then. Its links are of the public tree, and a zone of this server changes none of them.

A flush of `06-advanced-cache/04-cache-api.md` removes the links at and below the name, in every
chain store. `tadoru_core::cached::Flushed` gains a `links` count. An operator whose zone owner
fixed a broken DS set then has a way out that does not wait for `failure_ttl`.

A flush of one name reaches the names below it here, unlike the answer cache, where a name is one
answer. A link below this one rests on it. Leaving it lets a later answer trust a child
whose parent nobody proved again. And a chase whose resolution started before a flush stores no
link, which is the `Seen` rule of every other store. Review by Codex found both. It also found that
a chase which joins a flight started before a flush hears that reply and stores what it proves.
That stood until 11.05 task 4c. A chain reply now carries the count of flushes of its leader's
resolution and the epoch of its store, and a chase of another count, or after a flush of the
store, asks alone rather than use it. A waiter of the answer cache still serves the leader's
answer. Since 11.05 task 4f the store makes these checks under the lock of the write, so a flush
that ends between a check and its write cannot let the link through. Until 11.05 task 4h one limit
stayed: the count of the server could not tell a read during a flush, because nothing marked a flush
of the cache as running. A resolution that started while a flush of the cache ran could read DS
evidence from the cuts of the walk before that store was flushed, and write a link into a chain
store that the flush already passed, a checked proof that brought back what the flush removed. Now
a flush of the cache marks itself running, as each chain store does, and a count that sees the mark
holds nothing, so that resolution stores no link. The evidence of the chain stores themselves is
fenced by their epochs.

### The switch

```toml
# server.toml
# dnssec_validation = true   # false turns validation off, and the server works as phase 06 did
```

Validation is on by default, in both modes, which is ADR-042. The walk stays off
by default, as ADR-009 put it, and `resolution = "forward"` stays the default. The phase file makes a
differential run against Unbound the bar for that change, and the change needs an ADR of its own.

### What an operator sees

- `dns_dnssec_validations_total`, labelled by `state`, one per answer judged.
- `dns_dnssec_chain_questions_total`, labelled by `type` (`ds`, `dnskey` or `soa`) and `route`
  (`ordinary` or `forward`).
- `dns_dnssec_bogus_total`, labelled by `fault`, with the words of the `Fault` variants.
- The query log's `dnssec` column, which phase 03 made and left empty. It holds `secure`,
  `insecure`, `bogus`, `indeterminate` or `unchecked`. It is empty for an answer this server wrote
  itself, which is a zone it holds, a blocked name and a refusal. An answer from elsewhere with the
  switch off reads `unchecked`, because nobody looked. Review by Codex asked for that difference.
- `GET /api/cache` shows each entry's `validation` with the same five words. The schema enum
  `ValidationState` grows from one value to five.
- The health endpoint names a route whose upstream strips signatures.

A Bogus answer writes one log line at `debug`. The line holds the name and the fault where
`store_names` is on, and the fault alone where it is off. One line per client query is an outage of
the disk during an attack, which is the reason `07-rate-limiting.md` gives. The counters carry the rate.

### What landed

Each RFC below has a row in `docs/00-project/03-rfc-index.md`. The status there is for the part
named here.

- RFC 3225 is `done`. A reply copies the DO bit of the query, in `dns-proto`. A client with DO
  clear gets no DNSSEC record that it did not ask for. With validation on, each upstream query sets
  DO.
- RFC 4033 sections 5 and 6 landed. Section 5 gives the four states. Section 6 is the allowance
  for a wrong clock, and `05-clock-sanity-gate.md` owns it. The row is `partial`. Sections 8 and 9
  are about a signed zone and the server that serves it, and phase 13 owns them.
- RFC 4034 sections 2, 3 and 5 landed: DNSKEY, RRSIG and DS on the wire and in the text form.
  Section 4 is `03-denial-of-existence.md`'s, and section 6 and appendix B are
  `02-signature-validation.md`'s. The row is `partial`, because the zone reader of `zone` does not
  accept these records yet. Phase 13 signs a zone, and it needs them there.
- RFC 4035 sections 3.2, 4 and 5 landed. Section 3.2 is the DO, CD and AD bits of a recursive
  server. Section 4 is what the resolver sends and caches. Section 5 is the chain and a failed
  validation. The row is `partial`. Sections 2 and 3.1 sign a zone and serve it, and phase 13 owns
  them. The grace names of `05-clock-sanity-gate.md` deviate from section 5, and that file owns
  the deviation.
- RFC 6840 is `partial`. This file follows sections 4.2, 4.4, 5.2, 5.4 and 5.6 to 5.11. The other
  files of the phase name the sections that they follow. `per_set` can stop before it tries each
  signature. "The bounds" of `02-signature-validation.md` names that deviation from section 5.4.
- RFC 9520 section 3.4 landed: the server keeps a Bogus answer and a failed zone for `failure_ttl`.
  The row stays `partial` for the backoff that `05-recursive-resolver/05-ns-selection.md` names.
- RFC 9609 is `done`. Its section 3.3 sets no DNSSEC requirement, but
  `05-recursive-resolver/02-root-priming.md` left one part to this phase. Where the walk validates,
  the priming query sets DO, and the priming judges the NS set of the root with the validator.
  `dnssec_validation` is on by default, so that is the ordinary case.

### What this file needs from the other five

Each row is an interface. The shape is this file's proposal, and the owner decides the details.

| From                         | Needs                                                                                                                                                                                                                                                                                                          |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `02-signature-validation.md` | `ZoneKeys::verify(set, signatures, now, budget) -> Result<Verified, Unverified>`. `Verified` carries `ttl`, `expiration` and `expansion`. A signature by an unknown key is passed over (RFC 6840 section 5.12)                                                                                                 |
| `02-signature-validation.md` | `CandidateKeys::match_ds` and `match_anchor`, answering `DsMatch`: `Matched(EntryKeys)`, `Unsupported(UnsupportedWhy)` or `Unmatched(Unmatched)`. `EntryKeys::authenticate` for the apex DNSKEY set. `Dnskey::key_tag()` in `dns-proto`                                                                    |
| `02-signature-validation.md` | The `CryptoBudget`. `Unverified::Spent` becomes `Bogus(Fault::Budget(limit))`, with EDE 6 and the limit named in the extra text                                                                                                                                                                                |
| `03-denial-of-existence.md`  | A proof of no DS at a name, read with the parent's keys. It says whether the name is a cut (RFC 6840 section 4.4), and whether it is an opt-out span                                                                                                                                                           |
| `03-denial-of-existence.md`  | The judgement of an NXDOMAIN or NODATA, and of the closer name for a wildcard, with `Fault::NsecMissing`. What `Denial` keeps as its proof                                                                                                                                                                     |
| `03-denial-of-existence.md`  | Typed NSEC, NSEC3 and NSEC3PARAM in `dns-proto`, and those two types in the DO rule of `Reached::keeps`                                                                                                                                                                                                        |
| `04-trust-anchors.md`        | `Anchors::closest(name)`, the anchor at or above a name in DS or DNSKEY form. `Anchors::negative(name)`, whether a negative trust anchor covers it. The anchors in the snapshot header. A flush and new chain stores on every change of the anchors. What a client gets for `Indeterminate(Undecided::Anchor)` |
| `05-clock-sanity-gate.md`    | `Wall` with `Checked`, `Unconfirmed` and `Implausible`. What a client gets for `Indeterminate(Undecided::Clock)`. The deferred snapshot load                                                                                                                                                                   |
| `06-extended-dns-errors.md`  | A code for each `Fault` variant and each `Undecided` reason. EDE 1 and 2 for `Unsigned::Algorithm` and `Unsigned::Digest`. The point where the writer attaches a code. Whether a held Bogus failure carries one                                                                                                |

## Tasks

The order is the build order. Each line is one commit.

- [x] `Algorithm`, `DigestType` and `DnskeyFlags` in `dns-proto`, with the known values as associated
      constants, a `Display` that names them, and the three flag accessors.
- [x] `RData::Dnskey`, `RData::Ds` and `RData::Rrsig`, parsed and written, with private fields, one
      accessor per field and a constructor that refuses what cannot exist. `UnknownRdata::new`
      refuses the three types. The Signer's Name is read with compression and written without it.
- [x] Tests of the three records against hand-written bytes from RFC 4034 sections 2.3, 3.3 and 5.4,
      a record of each with an unknown algorithm that round-trips, and seeds of each type in the
      `rdata_parse`, `record_parse` and `message_parse` fuzz targets.
- [x] `Validation` with the five variants, `Unsigned`, `Fault` with this file's variants, `Undecided`,
      and `Validation::weakest`, with a test over every pair.
- [x] `RecordSet::with_signatures`, `RecordSet::signature_records` and the `signatures` box. `heap_size`
      counts it. The flood test and the size of the shard's `Held` measured before and after, and the
      numbers written in this file. Measured on 2026-09-27: `RecordSet` and `Value` went from 56 to
      72 bytes, `Cached` from 88 to 104, `NameEntry` from 160 to 176 and `Held` from 176 to 192. That
      is the 16 bytes of an empty box on every set. The flood tests pass unchanged.
- [x] `resolver::cacheable` attaching the RRSIG records at each set it keeps. A signature over a set
      that is not kept stays behind, as a record of a type nobody asked for does. A question for the
      RRSIG type keeps nothing.
- [x] `resolver::Chain` and `Link`, with the lifetimes above, a byte bound, shards and eviction, and
      a single flight per chain question. The flood test that holds the bound.
- [x] `Chase` with `Speaker`, `Chased`, `Trust` and `Verdict`: establishing a zone by the five steps,
      with this file's faults, and judging each kind of set above. Every rule a test with
      hand-written messages and fixed keys. It needs four parts that other files own:
      `ZoneKeys` and `CandidateKeys` from `02-signature-validation.md`, the proof readers of
      `03-denial-of-existence.md`, `Anchors` from `04-trust-anchors.md`, and `Wall` from
      `05-clock-sanity-gate.md`. The first plan built
      this against a validator that the test controls. That validator exists only for tests, and the
      real check replaces it. So the leaf tasks of those four files come first. This task follows
      them, with the real parts. Its commit removes the `dead_code` allowance on
      `ZoneKeys::from_secure` in `crates/resolver/src/keys.rs`. What was built is
      `crates/resolver/src/chase.rs`, with 22 tests on a tree the test signs: a root with its
      anchor, and `example` below it. The design sections above name where it differs from the
      plan. `Fault` gained `Signature`, `Expired` and `NotYetValid`, the faults of a signature that
      fails. `Delegations::forget_signer` drops cut evidence that failed.
- [x] The budget of 24 chain questions, and `Chased::Unresolvable` past it.
- [x] `Step::read` keeping the DS set, its RRSIG and the no-DS proof of a referral. `Signer` holds
      `Known<RecordSet>` with its own lifetimes, `Signer::Unsigned` names its field `evidence`, and `Delegation::live` reads an expired one as
      `Unknown`. `Delegation::new` takes a `Signer`, and `Delegation::absorb` takes an incoming one
      that is not `Unknown`. What was built: `Delegation::with_signer` rather than a fourth
      argument of `new`, the consuming setter of `06-rust-style.md`. It refuses a DS set that is
      not the apex's. `Signer::Signed { ds }` holds the DS set with its signatures inside, and
      `Signer::Unsigned { evidence }` holds `Known<Evidence>`. Review added four
      bounds. A referral keeps the NSEC at the child's apex alone, with the NSEC3 sets. A reply
      gives 16 sets at most. The signed original TTL caps the lifetime. And evidence too large for
      its share of the store is left out, rather than the delegation refused.
- [x] The walk's driver: `Iteration` judging each reply it takes, chain questions as nested walks on
      the walk's budget, and `Iteration::resolve` answering with the `Verdict`. A reply is judged
      where it is read, with the evidence of that reply. So `Step::Restart` gains the evidence of
      the alias's zone here, for a wildcard alias to another zone. Evidence is never carried from
      one reply to the next. What was built: `Validator`, `Walked` and `Chase::sets` for the
      aliases of a restart. A step that carries an answer, a denial, an alias or a YXDOMAIN is
      judged where it is read. Its speaker is the zone asked. That covers the denial and the DNAME
      a shortened query meets. Four tests run on loopback servers: a Secure answer and its two
      chain questions, an unsigned set in a signed zone, a Secure NXDOMAIN, and no validator.
      Review by Codex added five rules. A chain question joins the single flight of `Chain`,
      and the leader hands its reply over after its chase stored the links. A waiter whose
      flight ended with nothing joins again, twice at most, and no wait passes the deadline. A
      walk looks at its deadline before each step of a chase. A second copy of a set, with
      other records, ends the walk as `AliasLoop`. The answer merges the two copies, and nobody
      signed them as one set. And the DNAME of a shortened query keeps its RRSIG.
- [x] A Bogus reply whose proof comes back `Missing` asks one more server of the zone, within the
      walk's budget (`03-denial-of-existence.md`). What was built is in "In the walk" above. A
      reply without signatures asks again too, and so does a shortened NXDOMAIN.
- [x] `Iteration::remember` judging a denial before it writes it. What was built is in "In the
      walk" above, with a test on loopback servers: a proven NXDOMAIN of a shortened name is
      believed and stored, and an unproven one runs the fallback and is not stored.
- [x] The priming query with DO, and a Bogus root NS set read as a useless reply. What was built
      is in "In the walk" above. A test on a loopback root holds it. A signed NS set primes, with
      DO on the query, and one signed by another key is refused.
- [x] The forwarding driver in `pipeline`: a chase in `Forwarder::forward`, chain questions routed by
      `Policy::chain_route`, a DS question by the name one label above its owner, and each
      `Forwarder` with its own `Arc<Chain>`. What was built is in "In the forwarding mode" above.
      Two tests hold it: a forwarded answer judged Secure, and Bogus where a record changed, and
      the route of each chain question with a store for each route. The feature `test-signing`
      of `resolver` lends the signed test tree to the tests of `pipeline`.
- [x] `Request::to_query` setting DO and CD where validation is on. The comment on AD rewritten.
      What was built is in "What goes out" above. The client's bits carried as `Asked` to the
      writer moved to the task that removes the DO and CD bypass, because the two change together. The pipeline already strips RRSIG, NSEC and
      NSEC3 records from the authority section for a client without DO (RFC 4035 section 3.2.1).
      That landed with the evidence of `03-denial-of-existence.md`. The RRSIG over a DNAME that a
      shortened query rewrites landed with the walk's driver, because the chase judges that DNAME.
- [x] The EDNS fallback in `UpstreamClient` off where validation is on, with a refusal of EDNS read
      as a failed attempt. The rule of phase 02 where validation is off. The refusal is
      `UpstreamError::EdnsRefused`, with the label `edns_refused`.
- [x] `Kept` and `Validation::kept`. `Cache::insert` and `Cache::deny` taking a `Kept` and the TTL
      `Judged` allows, applied after the clamp. A Secure set with no signatures refused, unless
      `Kept::synthesized` marks it. `RecordSet::with_ttl` in place of the rebuild in `fetch`. What
      was built is in "What the cache stores for each state" above: the mark is
      `Kept::with_synthesized`, and the lifetime is `Kept::with_ttl`, the setters of
      `06-rust-style.md`. Tests in `cache` and `pipeline` hold it.
- [x] `Value::Bogus` and `BadAnswer`. `Cache::fail_bogus`: a failure entry at the question that holds the
      whole scrubbed answer, with `failure_ttl`, or `stale_reset_ttl` where stale data stands behind
      it. A CD-clear hit answers SERVFAIL and a CD hit answers the held answer. What was built:
      `fetch` writes the entry for a Bogus answer, and `assemble` reads it as a failure, so a
      CD-clear hit answers SERVFAIL. A CD query reads no cache until the bypass task below. So
      the read of the held answer by a CD hit lands there. The held answer is the one
      the scrub of the leading client left. Review by Codex added three rules. A Bogus answer
      refreshes nothing, so stale data behind it is served. It replaces no failure entry of its
      own with the plain one. And a Bogus answer tailored to one network writes no shared entry.
- [x] `INDETERMINATE_TTL` of 30 seconds in `cache`, applied at the write. It is applied with the
      lifetime of `Kept`, after the clamp.
- [x] `CachedAnswer::validation`, folded by `assemble`, `assemble_reaching` and `assemble_stale`.
      The three share one lookup, which folds the state of each link it reads. A denial above
      the chain counts as `Unchecked` until `denial_above` returns its state, a task of
      `03-denial-of-existence.md`. `from_cache` gives the pipeline's answer the folded state.
- [x] `Answer::validation`, `Answer::failed` set for a Bogus answer, and the writer's table above:
      AD by the state and the client's DO or AD bit, SERVFAIL for Bogus with CD clear, and the data
      with CD set. What was built: `Answer` carries the whole `Verdict`, and
      `Answer::validation` reads its weakest state. `written` in `pipeline` holds the table, with
      `Asked`, the client's three bits. AD waits on a positive answer whose authority section
      holds anything, until the next task writes a positive answer without it. A denial's holds
      its SOA and its proof alone. `Indeterminate(Undecided::Clock)` is the data with AD clear,
      until the response task of `05-clock-sanity-gate.md` makes it SERVFAIL for a name that is
      not a grace name. Review by Codex added three rules. The aliases of a zone this server
      holds fold `Unchecked` into the answer they lead to. A stale answer sets no AD, until
      `get_or_stale` ends its window at its signatures. And a Bogus answer that a CD client read
      holds nothing off for the next one. The stale rule went with the `pipeline` task of
      `06-extended-dns-errors.md`, so a stale Secure answer sets AD as a fresh one does.
- [x] `Reached::keeps` reading the client's DO bit. A positive answer written with no authority
      records. What was built: the scrub in `fetch` keeps the DNSSEC records whoever asked.
      `written` takes the RRSIG, NSEC and NSEC3 records out for a client with DO clear. A question
      for that type keeps its answer. So each client of one coalesced answer gets what its own
      bit asks for, and a held Bogus answer keeps its signatures. A judged positive answer goes
      out with no authority records. An answer with validation off keeps them, as in phase 06.
- [x] The DO and CD bypass removed from `DnsService::resolve` and from the RD-clear branch of
      `ask_elsewhere` where validation is on, and kept where it is off. The client's bits carried
      as `Asked` to the writer, and the outgoing `Request` with both bits set, so one query serves
      every combination. Every test of phases 02 to 06
      still passes with validation off. What was built is in "A query with DO or CD reads the cache"
      above. Two tests hold it. Every combination of DO and CD reads one cached answer. And a CD
      client reads the held answer of a Bogus name, where the next client gets SERVFAIL.
- [x] `Cache::get_or_stale` taking `wall`, and ending the window of a Secure set at its earliest
      Signature Expiration, and a test that a Bogus answer is served stale never. This closes the
      second phase 07 task of `06-advanced-cache/01-serve-stale.md`, and that file's task is ticked
      in the same commit. A Bogus answer is a failure entry, and a failure has no stale window, so
      that half holds by construction. The comparison is serial time arithmetic in `cache`, because
      `cache` cannot depend on `resolver`, where `SerialTime` lives. Review by Codex added two
      rules. A Secure denial reads the signatures of its SOA and of its proof. And a Secure entry
      with no signature of its own is not served stale, which is the CNAME a DNAME made: the
      signature that covers it lives on the DNAME, in another entry.
- [x] A DO query served stale with its signatures, each TTL the stale answer TTL or the time left to
      the earliest expiration, whichever is less. This closes the third phase 07 task of
      `06-advanced-cache/01-serve-stale.md`. The reader of the cache gives every set its
      signatures, and the cap of the stale TTL above holds them to the same lifetime.
- [x] The snapshot at version 2, by the six rules above. `AnswerIdentity` gains `dnssec_validation`
      and `dnssec_sha1`. The anchors in the header wait on `04-trust-anchors.md`, and the deferred
      load on `05-clock-sanity-gate.md`. What was built: the state byte holds `Unchecked`, `Secure`
      and each reason of `Insecure`. The writer leaves out a Bogus and an Indeterminate entry.
      A set writes its signatures after its own records, because a signature is part of the set,
      and the load splits them back. The load drops a Secure set past its earliest signature, and
      caps the rest by what is left of it. `dnssec_sha1` joins the identity with that setting of
      `02-signature-validation.md`, which has not landed. The `dnssec` word of a `[[forward]]` joins
      it with the task of `04-trust-anchors.md`. Until then a change of that word keeps the
      answers of the other setting.
      The seeds of `snapshot_decode` were written again. The regression fixture of the huge name
      count was resealed at version 2, so it still tests the count rather than the version.
- [x] `dnssec_validation` in `server.toml`, read in `crates/config/src/raw.rs`, true by default, and
      moving the cache generation. It is in `AnswerIdentity`, so the snapshot refuses a file written
      under the other setting. The binary builds the `Validator` from the clock gate of
      `05-clock-sanity-gate.md`, the built-in root anchors, and the grace names of `node.toml`.
- [x] `manual/configuration.md` gains the row for `dnssec_validation`, in the same commit. It says
      what false does, and that the walk stays off by default.
- [x] New chain stores for a reload that moves the cache generation, and none for a reload that does
      not. `DnsService::moves_cache_generation` answers the question, and `Reload::settings_for`
      builds a new `Chain` where it says yes. A link is an answer, so it lives as long as the
      answers of its generation. Review by Codex added three rules. A `[[forward]]` inside one the
      operator took out of validation gets no validator, because its chain runs through that name.
      A later review found that `inside_insecure` read only the nearest covering entry. A validating
      entry between the two let a deeper one validate. Now every covering entry counts.
      The store of a `[[forward]]` is kept where its forwarder is kept, so a reload that keeps the
      answers keeps the links that judged them. And the build script names its sources, so a build
      of changed code takes a new floor.
- [x] A flush removing links at and below the name, and `Flushed::links`. The API schema and the
      generated `manual/api.md` follow. `Chain::flush` takes the same `Flush` the other stores take.
      `Policy::chain_stores` names every store a flush reaches: the ordinary route's, and one per
      `[[forward]]` that validates. The count has the metric label `links` as well.
- [x] `ValidationState` with five values in the API schema, and `manual/api.md` generated again.
- [x] The `dnssec` column of the query log filled, and `manual/query-log.md` naming its five words.
      `Validation::word` is the one place a state becomes a word, and the API and the metric label
      read it too. `Fault::word` is the same for a fault.
- [x] The probe of each forwarding route for signatures, the health endpoint and the log line.
- [x] The three counters, with the labels above. `DNSSEC_VALIDATIONS` and `DNSSEC_BOGUS` are
      counted where the answer is written, and `DNSSEC_CHAIN_QUESTIONS` in `Forwarder::ask_chain`.
      A Bogus answer writes its one `debug` line there as well.
- [x] `manual/troubleshooting.md` gains four cases. Every signed name answers SERVFAIL, which is an
      upstream that strips signatures, and the health endpoint names it. One name answers SERVFAIL
      and `dig +cd` answers it, which is a Bogus zone, and a negative trust anchor is the way past.
      AD is never set, which is a client without DO or AD, or validation off. A name answers
      SERVFAIL after its owner fixed it, which a flush of the name ends. The case of AD carries a
      table of the query log word, because `insecure` has six causes and the reader must tell
      them apart. Row 10 of the code table points at the first case.
- [x] A wildcard answer and an opt-out answer keep their proof for a client with DO, on the forward
      path, the walk and each cache read. `Judged` carries the proof, and `written` sends it.
      Tests cover the chase, the forward path end to end with a cache hit, and the network-aware
      store. Tests of `written` cover a fresh, a stale and an opt-out answer, with NSEC records.
      The walk, the stale read and an NSEC3 proof take the same code, with no test of their own.
- [x] The snapshot leaves out a set that carries a proof, with a test. The memory keeps the proof.
- [x] `manual/dnssec.md`, a new page on what AD, CD and a Bogus SERVFAIL mean to a client, in the
      tables of `manual/README.md` and of the repository `README.md`. The other files of the phase
      add their sections to it. The trust anchors, the clock gate and the negative trust anchors
      already have sections in the configuration and troubleshooting pages. The page links to
      them. Three passages there said that DO or CD skips the cache. That is true only on a route
      that does not validate, and the same commit corrects them.
- [x] `02-forwarder-and-cache/01-upstream-client.md`: the flag table says what goes out with
      validation on, in the same commit as `Request::to_query`.
- [x] The descriptions of `resolver`, `cache` and `dns-proto` in their `Cargo.toml` name what each
      now holds of DNSSEC.
- [x] `docs/00-project/03-rfc-index.md`: RFC 4033, 4034, 4035, 6840 and 3225 move to `partial` or
      `done` as their parts land, with the missing part named here. RFC 9520 gains phase 07 for
      section 3.4. RFC 9609 moves to `done` with the `dnssec_validation` setting. The priming check
      landed, and the server runs it once that setting gives the walk a validator.
- [x] `docs/99-reference/glossary.md` gains the terms in the report of this file. It gained the four
      validation states, Unchecked, Evidence, Failure entry, Proof, Chase and Cut.
- [x] A cold `www.msn.com` answers with validation on, on a network where IPv6 answers nothing. It
      answered SERVFAIL, with the bound of 64 queries spent. The hedge charged a dropped loser four
      queries, whatever it sent. So each server with an unmeasured IPv6 address that stayed silent
      cost five queries rather than two. The keys that validation asks for then took the walk past
      64. `client::Sends` now counts each query before it leaves, and `Iteration::lose` charges
      that count. A live cold run spent 37 queries. The test
      `a_silent_family_is_charged_what_it_sent` fails on the old charge. No zone of the chain was
      Bogus. Each cut is unsigned, and `com` and `net` prove it with NSEC3 opt-out.
- [x] A primed root under an unconfirmed clock lives 30 seconds, and `ageing` read that life
      against the TTL of 518400 seconds. So each root lookup in those 30 seconds started a refresh
      behind the query. Now `capped` in `priming.rs` lowers the TTL of the set with its end. So the
      TTL is the life the set got, and `ageing` reads the last tenth of it. Tested by
      `a_capped_root_ages_in_the_last_tenth_of_its_capped_life`, and out of the store by
      `a_capped_root_ages_the_same_out_of_the_store`.
- [x] `Known::new` in `delegation.rs` takes the end of a set apart from its TTL, and `ageing`
      reads the TTL. So a new call site that moves one and not the other brings the refresh loop
      back, with no compile error. Now `Known::arrived` takes the set, the arrival and the source,
      and computes the end from the TTL. The body of `step::expiry` moved into it. The nine calls
      outside the tests that took the end from the TTL use it, `capped` in `priming.rs` included.
      `Known::new` stays for an end that comes from somewhere else, and it is now `pub(crate)`,
      because no crate outside `resolver` calls it. A DS set ends at the original TTL of its
      signatures where that is shorter. Evidence ends with the first of its sets. So each end in
      the walk is no later than the arrival plus the TTL, and `ageing` can only come early. The 41
      calls in tests keep `Known::new`. Those in `priming.rs`, `iterate.rs` and `delegations.rs`
      build an end apart from the TTL on purpose. The nine in `chase.rs` give the same end as
      `arrived`. Those in `selection.rs` give an hour to sets of 300 seconds that no assertion
      ages. Changing them moves no result. Storing the arrival in `Known`, so that `ageing` reads
      the end and not the TTL, was not built. It adds an argument to every call, and only `capped`
      and `ageing` read the TTL of a stored set. Tested by
      `a_set_that_arrived_dies_when_its_ttl_runs_out`.
- [x] The transport matrix of the client: the DNSSEC cases of the forwarding mode run over every
      protocol of an upstream, UDP, TCP, DoT, DoH and DoQ. A fixture serves a signed root and a
      signed `example` on 127.0.0.1 over each protocol, with a test certificate for the three
      encrypted ones. A driver sends the question with DO and CD set, judges the reply by the
      chain, and asks each chain question over the same upstream. The driver is a copy of
      `Forwarder::chase` without its chain routes, its single flight or its stores. It keeps the
      filter of failure codes, and its client sets DO and CD and randomises the case. Five tests
      in `resolution.rs` (`dnssec_transports`) hold it. A signed answer is Secure over all five
      and costs four questions. A record changed after it was signed is Bogus with the fault of
      the signature. A set with its signature removed is Bogus with `RrsigsMissing`, after one
      more question for the SOA. A server that fails every question gives a reply that is not
      judged. A datagram answer cut short with TC and the full answer over TCP on the same port
      give Secure, with each question asked once by UDP and once by TCP. Each test also checks
      that every query the fixture heard carried DO and CD. No protocol skips a case.
      `UpstreamProtocol::Tcp` is a production protocol, the stream after a truncated datagram;
      only `Upstream::tcp`, which asks over TCP alone, exists in test builds. The cases of the
      pipeline (AD, CD, SERVFAIL for the client) stay on UDP: they read the verdict, which these
      tests show is the same over every protocol. Broken on purpose, the tests fail: a DoQ
      fixture that flips the last octet of each reply fails them at "over quic", and the same
      flip in the DoT reader of the client fails them at "over tls".
- [x] Encrypted test servers for other crates. `resolver::testing` holds `Peer`: a resolver on
      127.0.0.1 over DoT, DoH or DoQ, with a certificate that rcgen makes. It answers each query
      with what a function of the test gives. The `test-signing` feature lends it, as it lends
      the signed tree, and turns rcgen on. Without the feature, rcgen is only a development
      dependency. The test servers of `dot.rs`, `doh.rs` and `doq.rs` stay `pub(crate)`, because
      each test there serves its connections by hand. Tested by
      `each_peer_answers_the_client_over_its_protocol`. It fails over QUIC where the peer offers
      another ALPN token.
- [x] One case of the pipeline over an encrypted upstream: a validating `[[forward]]` with a DoT,
      DoH or DoQ destination, answered through `DnsService`. The plan named DoT or DoQ. DoH came
      too, because its test server cost a few lines. The ordinary upstream list, over UDP, holds
      the keys of a signed root and the DS set of `example`. The forward for `example` goes to a
      `Peer` that holds the keys of `example` and `www.example`. That is a private zone under a
      signed public name. Two tests in `encrypted_forward` in `crates/pipeline/src/lib.rs` run
      over each of the three. A signed name gets NOERROR with AD set. The peer hears only the
      name and the keys of `example`, and the DS set goes to the ordinary route. A record changed
      after it was signed gets SERVFAIL with code 6 and no address. Broken on purpose, the tests
      fail. A forward with `dnssec = "insecure"` fails both at "over tls". The record left as it
      was signed fails the second. A peer that flips the last octet of each reply fails both at
      "over quic" or "over https". This closes the exit criterion "over every transport" of
      `00-phase.md`. The client gives one verdict over all five protocols. The pipeline holds a
      `[[forward]]` to it over plain UDP in the older tests and over the three encrypted ones
      here. TCP is the stream after a truncated datagram, which `dnssec_transports` covers. The
      live check of a `[[forward]]` with a `tls://` destination in
      `08-encrypted-transports/04-encrypted-forwarders.md` checks routing and the query log, not
      the DNSSEC outcome.
- [ ] The differential run against Unbound (see Testing), and the numbers in
      `docs/99-reference/benchmarks.md` with the commit hash.
- [x] An alias that comes alone into another route is chased there under validation (ADR-179). An
      upstream resolver can stop at an alias whose target sits under a validating `[[forward]]`. The
      chase then judged a denial of the target and asked the forward for its SOA, got none, and
      answered SERVFAIL. Nobody asked the forward for the target. What was built: where the route
      that gave the answer validates, and the answer is NOERROR with no SOA and nothing at the end
      of its chain, `Policy::exit_of` finds the first name of the chain that another route answers.
      A forward, a stub or the ordinary route counts, and a zone of this server does not.
      `Forwarder::forward` then judges the aliases before that name alone, and caches nothing of
      them. `DnsService::ask_elsewhere` hands the answer to `continue_chain`, which asks the
      target on its own route. The answer is the target, with AD where both halves are Secure. The
      test of the line holds it, with the exact questions each server heard. The half that leaves
      is not cached, so a second question asks the ordinary route again, and reads the target from
      the forward's part. With validation off, and from a forward with `dnssec = "insecure"`, the
      answer is the alias alone, as before (ADR-042).
- [x] An answer whose chain leaves its route keeps only the half of that route (ADR-179 point 2).
      The aliases before the name of the other route go out, with NOERROR and no authority
      section, to every client, a client with CD and a failure entry included. The answer carries
      that name, and `ask_elsewhere` follows the mark rather than reading the rule again. Where the
      policy in force cannot chase it, the answer is SERVFAIL, costly. The rule reads the chain in
      the class of the question. A chase whose target is the walk from the root sends the client
      subnet option, as a question for the target does. What was built: `Answer::exit` holds the
      mark, which `Forwarder::forward` sets with the trimmed half and `continue_chain` clears on the
      half it follows; a mark still there after the chase gives `unvalidated`. `alias_step` takes
      the class, for `exit_of`, `continue_chain` and `held_within` alike. `chase_outside` sets the
      client subnet option where the target's route is the walk from the root, which also holds
      for the chase out of a zone or a stub. Four tests hold it: a client with CD gets the alias
      alone, fresh and from the failure entry; a waiter under a policy where the target is a zone
      of this server gets SERVFAIL, not the alias with AD; the rule reads the class, the order, a
      DNAME and class ANY; and a stub's alias to a name of the walk reads the tailored answer of
      the client's network.
- [x] Each half of the chase of an alias alone keeps its own state. Six tests hold it. A Bogus alias
      is not chased: SERVFAIL with code 10, and a client with CD gets the alias alone. A Bogus target
      answers SERVFAIL with the code that the forward gives for the target itself, and a client with
      CD gets the alias and the target. The check of rebinding stops the chase before the forward is
      asked for the target, and `rebind_allow` lets it through. An alias out of a validating forward
      to a public name is chased on the ordinary route, with AD. An alias back out of the forward to
      the name asked is a loop, SERVFAIL, with each route asked once. And the rule runs over every
      chain of up to three links from a name of the ordinary route, through names of the ordinary
      route, a forward, a stub and a zone of this server, with each end, with and without
      signatures, for A, CNAME, ANY and RRSIG.
- [x] A denial of the ordinary route whose chain reaches a name of a forward or a stub starts the
      same chase (ADR-179 point 1). A public resolver that cannot see the private zone answers
      NXDOMAIN or NODATA there, with a signed proof, and the client got that denial with AD. What
      was built: `Policy::exit_of` takes NXDOMAIN, and NOERROR with a SOA, where the route that
      answered is the ordinary one. `Forwarder::forward` keeps neither the aliases nor the denial.
      A forward's denial of a public name stays the forward's answer. One test holds both forms: the
      answer is the forward's target with AD. The test
      `the_ordinary_routes_alias_answers_no_question_of_a_forward` runs with validation off, so
      its counts stay as they were. Its twin on a validating server asks the ordinary route again
      on the second question, because the half that leaves is not cached, and the target itself
      reads the forward's part.
- [x] The final failure of a chase across routes is held for the client's own question for
      `failure_ttl` (ADR-179 point 4): a target that failed, a loop, a chain past the bound, with
      the joined data for a client with CD. The hold records the trust epoch of every route and the
      count of flushes, so a move of an epoch or a flush drops it. A chase out of a stub that
      validates holds its failure too. A second question sends nothing upstream. RFC 9520 section
      3.2 asks for it. What was built: `ChaseHolds`, a table of 4,096 holds at most beside the
      cache, keyed by the part of the route that gave the alias and the question. Each hold keeps
      its end, the count of flushes, `Policy::trust_epochs` and, for a Bogus failure, the fault
      and the joined chain. `ask_elsewhere` and `ask_stub` read it before they ask, on a route that
      validates, and `hold_failed_chase` writes it after the chase. A failure that this server
      caused, a refusal and a limit hold nothing. A loop and a chain past the bound now come back
      `failed`, and so does an answer read from a failure entry. Six tests hold it: a Bogus target
      and a loop each send nothing upstream on the second question, the client with CD reads the
      alias and the target from the hold, a target that the check of rebinding refuses asks both
      routes again, a new epoch of the target and a flush each drop the hold, and a loop out of a
      stub that validates asks neither stub again.
- [x] A full table of holds first drops every hold that no longer stands, and a hold is keyed by the
      client subnet option that a walk from the root sends for the client (ADR-179 point 4). What
      was built: `ChaseHolds::hold` sweeps the holds past their end, and those whose flush count,
      trust epochs or cache generation moved, before it refuses a new one, and each hold keeps the
      generation it was written under. `HoldKey` carries the option that `outbound_subnet` gives for
      the client, so a failure held for one network is not read by another. Two tests hold it: a
      full table drops the holds whose epoch or generation moved, and a hold of one network is not
      read by another.
- [x] The resolver gives a resolution an upper bound of the caller's, and lets the chases of one
      question share a count of chain questions (ADR-179 point 5). `Resolution::resolve_before`
      ends a resolution at that bound where it comes before its own deadline: an attempt it cuts
      short ends as any attempt that its deadline cuts short does, with its error and its sample.
      `resolver::Share` holds the count and the crypto budget, `Share::is_reduced` says whether an
      earlier chase spent any of it, and `Chase::with_asked` and `Chase::asked` move the count from
      one chase to the next. Two unit tests hold them: the bound ends a silent resolution there,
      with its error and its sample, a bound past the deadline leaves the deadline in charge, and
      a chase counts on from the count it got.
- [x] One client question on a validating route spends one deadline and one work budget across all
      its crossings (ADR-179 point 5): 24 chain questions and one crypto budget, carried into the
      half that leads a flight. The deadline bounds the resolution of each later half as an upper
      bound of its own clock, so a timeout keeps its failure entry and its health sample. A test
      with eight crossings stays inside the one budget. A chase on a route that validates nothing
      has no such budget. What was built: `ask_elsewhere` makes a `Spend` where its route has no
      walk and validates, and `ChaseState::with_spend` carries it through the chase. `resolve`,
      `race`, `refresh`, `fetch`, `Forwarder::forward` and `Forwarder::recurse` take it, and
      `Forwarder::chase` lends its `resolver::Share` to each chase and takes it back. The first half
      resolves as before, its refresh behind a stale answer included. `Spend::follow`, which
      `ask_elsewhere` calls as the chase follows the alias, makes each half after it a later half,
      which `Resolution::resolve_before` ends at the deadline of the question at the latest. A later
      half that this deadline cut short is costly, with no failure entry. `chase_outside` waits for
      a target until the deadline at most. In `resolver`, `Chase::with_asked` and `Chase::asked`
      move the count. Tests: eight crossings, each in two zones of their own, stop with SERVFAIL
      after at most 24 chain questions, where a budget for each crossing gave the answer; two
      crossings answer with AD; a silent later half that its own deadline ends is a failure of the
      name, with its entry and its sample; a resolution with an upper bound ends there; and only the
      chase makes a later half.
- [x] The first half, and the chases that ADR-179 does not start, keep their own clocks: a slow
      chase out of a stub with validation off answers as before, and a refresh behind a stale answer
      keeps its failure entry (ADR-179 points 5 and 7). Two tests hold it.
- [x] A later half that fails because of what is left of the budget fails for its question alone
      (ADR-179 point 6): SERVFAIL, costly, no failure entry, no hold and no hold-off of the prefix,
      a crypto budget that ends Bogus included. A client that waited on such a half asks again on
      its own budget, once, after that leader left. A later half whose share no earlier half reduced
      spends a whole budget, so it fails as any question does. What was built: `Answer::spent` marks
      such a failure, which `Forwarder::forward` and `Forwarder::recurse` give where a later half
      ran out of its deadline, or of a share that `Spend::reduced` says an earlier half reduced: its
      chain questions, or its crypto budget with `Fault::Budget`. No prefix is held off for it in
      `resolve`, in the leader's task or in `race`, and `resolve_new` asks again once where it
      waited on it, after `Waiting::ended`. Four tests hold it: a target that the shared crypto
      budget ends Bogus is not held, and its own question then answers with AD; a client that asks
      the target while a spent later half leads its flight gets the answer, with neither prefix held
      off; a waiter on a spent leader that the hook of the flights holds after its send waits for it
      to leave and then gets the answer; and a later half on a whole budget, whose question waited
      on the first half of another client, leaves the failure entry of its target.
- [x] The walk from the root spends the count of chain questions and the crypto budget of the
      question where it answers a later half, and gives back the rest. It keeps its own bound of 64
      queries. What was built: `Iteration::resolve_sharing` starts its judging from a
      `resolver::Share`, and each chase of the walk counts on from it. `Forwarder::recurse` lends it
      the share of the question and takes back the rest, and a later half whose walk ran out of what
      an earlier half left of it, `Spent(Bound::Chain)`, its deadline or `Fault::Budget`, fails for
      its question alone. Root priming is the exception: one priming serves every question at once,
      from one flight, so it keeps its own crypto budget and its own chain questions, and a cold
      root can spend past the share once per priming. A unit test holds it: a walk counts on from
      the share it got, and one with no question left stops at the bound of the chain. The pipeline
      has no signed walk from the root to test it end to end.
- [ ] A cached chain of the ordinary route that stops at a name of another route starts the chase
      from the cache, so an alias alone is not asked again on each client question. The other
      choice is to cut every chain of the ordinary route at the first name of a forward or a stub,
      answered or not, as the chase out of a zone of this server does. That needs the same read,
      and it changes the answer that ADR-178 kept for a whole chain. It needs a decision of the
      maintainer.
- [ ] The walk from the root follows an alias into the suffix of a `[[forward]]` through the public
      tree, because a walk serves no `[[forward]]`. It could stop there, as the walk of a stub
      stops at its edge, and the pipeline would chase the rest.
- [ ] The two lines above are built, and parked. A stack of 13 commits on the local branch
      `laneb-123` (2026-10-31) reads a kept alias from the cache and stops the walk at a name of
      another route. Its review ran three rounds, and the third still found a Blocker and six
      Majors: the proofs of a wildcard alias lost or joined wrong under AD, a denial of a forward
      read as an exit, and the client subnet scope lost on some paths. The plan, the reports and
      the ledger were in `/tmp/tadoru-review/chainread/` and `/tmp/tadoru-review/r-cr/`. A new start
      plans a smaller step: the walk stop alone, with no cached partial chain.
- [x] A chase that misses the chain store can join the single flight of its chain question after
      another chase stored the link and left. It then leads a new flight and asks the upstream
      again: one more DS or DNSKEY question, and the verdict is still right. The pipeline closes
      it: a chase reads the store again before it leads (11.05 task 4b), and a leader keeps each
      flight that it answered open until its chase ends (task 4d), so the DS question, which proves
      no link alone, is shared too. The pipeline test
      `a_chain_question_is_a_step_of_the_chase_that_asked_it` passes 100 times of 100 under load.
      Found by the work on flaky tests, 2026-11-03.
- [ ] The walk of the recursive mode has the same window between the step of a chase and its join
      of the flight: it neither reads the store again before it leads, nor keeps a flight that it
      answered open, so two walks at once can ask one chain question twice. It reads the open
      flights of the pipeline, which share its store. A task of its own, if the count of queries
      is worth it.

## Testing

`Chase` does no IO, and it takes the time and the keys as arguments. So most tests are hand-written
messages, signed once with keys kept in the test tree, and judged at a fixed time inside their
signatures. The fixtures come from a real signer, `dnssec-signzone` or `ldns-signzone`, and the
command that made each one sits beside it. A test never signs anything at run time, because
signing is phase 13.

**The records, in `dns-proto`.**

- **Each record reads the example of its RFC.** The DNSKEY, RRSIG and DS examples of RFC 4034
  sections 2.3, 3.3 and 5.4, as bytes, give fields equal to hand-written literals.
- **A compressed Signer's Name reads, and writes in full.** A message whose RRSIG points into the
  question writes back with the name spelled out.
- **An unknown algorithm round-trips.** Algorithm 200 parses, writes and parses to the same bytes.
- **A short payload is refused**, and so are a DNSKEY with protocol 2 and a DS with no digest.

**The chain, in `resolver`.**

- **A chain three cuts deep is Secure.** A root, `test` and `example.test`, each signed, and an A set
  at `www.example.test`.
- **An unsigned child under a signed parent is Insecure.** The parent's NSEC proves no DS with the
  NS bit set.
- **No cut is not a proof.** The same NSEC with the NS bit clear makes the name `Inside`, and an
  unsigned answer there is Bogus with `RrsigsMissing`.
- **The child's proof is refused.** A no-DS denial signed by the child's own key is Bogus.
- **A DS for an unknown algorithm is Insecure.** Algorithm 200 alone in the DS set.
- **One good path is enough.** A DS set with one record of an unknown digest and one that matches is
  Secure (RFC 6840 section 5.11).
- **A key with the Zone Key flag clear is refused**, with `NoZoneKey`.
- **A digest that differs is refused**, with `DsMismatch`.
- **A signer outside the zone is refused.** An A set at `www.example.test` signed by `other.test`.
- **A signer above a known cut is refused.** The chain store knows `example.test` as a cut, and an
  A set at `www.example.test` arrives signed by `test`.
- **Old DS evidence is asked again.** A referral's DS set expires before its NS set, and the next
  chase asks for `Z DS` rather than reading the old one.
- **An Insecure parent wins over a DS below it.** Every set under an Insecure cut is Insecure.
- **A stripped answer is Bogus.** The Secure fixture with every RRSIG removed.
- **A DNAME makes its CNAME Secure.** The signed DNAME and the unsigned CNAME it explains.
- **A chain of aliases takes its weakest link.** A Secure CNAME to an Insecure target is Insecure.
- **The budget ends a deep chain.** Twenty-five cold cuts make the chase `Unresolvable`.
- **A link lives no longer than its parent.** The root link expires, and the child link with it.
- **A silent chain question is not Bogus.** No reply to `Z DNSKEY` makes the chase `Unresolvable`.
- **Fifty chases share one question.** Fifty cold chases of one zone send one DNSKEY question.

**The two drivers.**

- **The walk judges each reply.** The Secure fixture served on loopback through
  `Iteration::with_route`, and `Iteration::resolve` answers Secure.
- **A referral's DS saves a question.** The walk asks no `DS` question where the referral carried the
  set.
- **The forwarding mode reaches the same state.** The same zones behind a fixture resolver that
  answers with CD honored, and every state above matches the walk's.
- **The forwarding mode reaches it over every protocol.** The signed fixture served over UDP, TCP,
  DNS over TLS, DNS over HTTPS and DNS over QUIC gives Secure for the signed answer, and Bogus
  for a changed record and for a removed signature, the same over each. A truncated datagram
  followed by the answer over TCP gives the same Secure. This is the client and `Chase`, not the
  pipeline.
- **A forward over an encrypted transport reaches it through the pipeline.** A validating
  `[[forward]]` to a DoT, DoH or DoQ server answers a signed name with AD set, and a changed
  record with SERVFAIL and code 6.
- **A DS question for a forward's apex goes to the ordinary route**, and its DNSKEY question to the
  forward's destination.
- **An insecure forward starts no chase.** Its answers are `Insecure(Operator)`, and no chain
  question goes out.
- **A refusal of EDNS is a failed attempt.** A fixture that answers FORMERR to every query with an
  OPT record sees no query without one, and the next upstream answers.
- **A new upstream list builds new chain stores.** A link learned from one fixture is gone after a
  reload to another.
- **The probe marks a stripping upstream.** A fixture that removes every RRSIG makes the health
  endpoint name the route, by `upstreams` for the ordinary route and by the suffix for a
  `[[forward]]`. A fixture that brings no key back is named in `no_answer` instead. A fixture whose
  only signature covers another type is a stripping upstream. The recursive route is asked nothing at
  all, and an older probe cannot overwrite a newer report.

**What the client gets, in `pipeline`.** Each test reads the response the writer built.

- **AD needs DO or AD.** A Secure answer carries AD for a query with DO, and for one with AD. It
  carries no AD for a query with neither.
- **Bogus answers SERVFAIL, and CD gets the data.** Two clients share one resolution of a Bogus name.
  One gets SERVFAIL and the other the records, AD clear.
- **DO clear strips the signatures**, and a question for the RRSIG type still gets them.
- **The upstream sees DO and CD whatever the client sent.** Four clients, four combinations, one
  query to the fixture, and the query carries both bits.
- **A DO query reads the cache.** A second DO query for a Secure name asks the fixture nothing and
  gets the signatures.
- **A held Bogus failure sends no query.** A hundred queries inside `failure_ttl` reach the fixture
  zero times, and a CD query among them gets the data.
- **A local zone and a blocked name have AD clear.**
- **Validation off is phase 06.** Every test of phases 02 to 06 passes with `dnssec_validation =
false`, the DO and CD bypass included.
- **A truncated DO answer sets TC.** A Secure answer that does not fit 512 bytes with its signatures
  sets TC for a client over UDP.

**The cache and serve-stale.**

- **A Secure TTL is capped.** A set with TTL 3600 and a signature that ends in 600 seconds is stored
  for 600.
- **A Secure entry past its signature is not stale.** Its TTL ends, the upstream is down, and the
  signature ended. The client gets SERVFAIL rather than the stale answer.
- **A Bogus refresh serves the stale Secure answer.**
- **A stale DO answer carries its signatures**, each with the stale answer TTL. Where the signature
  ends in 10 seconds, each TTL is 10.
- **The RRSIG's own TTL caps the set.** A set received with TTL 3600 and an RRSIG received with TTL
  300 is stored for 300.
- **A CD client gets the whole Bogus chain.** `www CNAME cdn`, with `cdn A` Bogus. A CD query gets
  both records from the held failure, and the fixture sees one query.
- **Indeterminate lives 30 seconds.** An answer stored while the gate holds the clock is gone at 31.
- **The snapshot writes no Bogus and no Indeterminate entry**, and a load after the signature ended
  drops the Secure entry.

**The exit criteria, end to end.**

- `dig +dnssec +ad` for a signed public name answers with AD set.
- `dig dnssec-failed.org` answers SERVFAIL with an Extended DNS Error, and `dig +cd` answers it.
- Both run in the forwarding mode and in the walk, and against a `[[forward]]` to a public resolver.

**The differential run.** One list of names goes to this server and to Unbound, with the same root
anchor. It holds the top of a public popularity list and the broken test zones. The run compares the response
code and the AD bit per name. Each difference is a bug in this server or a line in this file that
says why Unbound differs. This is the bar the phase file sets before the walk becomes the default.

## References

- [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) section 5 - the four states.
- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) sections 2, 3 and 5 - DNSKEY, RRSIG and
  DS on the wire.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 3.2 - the DO, CD and AD bits of
  a recursive server. Section 4 - what a validating resolver sends, caches and decides. Section 5 -
  the chain, the referral step and a failed validation.
- [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) sections 4.2, 4.4, 5.2, 5.4, 5.6 to 5.11
  - the clarifications this file follows.
- [RFC 9520](https://datatracker.ietf.org/doc/html/rfc9520) section 3.4 - a validation failure is
  cached.
- [RFC 3225](https://datatracker.ietf.org/doc/html/rfc3225) - the DO bit.
- [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) section 4 - the 30 seconds this file
  reuses.
- [RFC 9609](https://datatracker.ietf.org/doc/html/rfc9609) - priming, which gains DO here.
- ADR-001, ADR-004, ADR-006, ADR-009, ADR-011 and ADR-040 in `00-project/02-decisions.md`, and
  ADR-042 to ADR-045, which this file made. ADR-048 is the crypto budget, ADR-051 and ADR-052 the
  anchors, and ADR-053 the clock gate.
- `02-forwarder-and-cache/01-upstream-client.md` - the flags of phase 02, and the bypass this file
  ends.
- `02-forwarder-and-cache/02-l1-cache.md` - the entry, and the CNAME rule.
- `05-recursive-resolver/01-iterative-resolution.md` - the walk, `Signer`, and the DS rule of
  `Delegations::closest`.
- `05-recursive-resolver/02-root-priming.md` - the DO bit it left here.
- `06-advanced-cache/01-serve-stale.md` - the three tasks this file closes.
- `06-advanced-cache/03-persistent-cache.md` - the five rules for the snapshot.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` - `dnssec = "insecure"` and its note.
