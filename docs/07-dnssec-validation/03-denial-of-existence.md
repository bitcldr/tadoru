# Denial of existence

Tracked in [#61](https://github.com/bitcldr/ariadne/issues/61).

## What

A signed zone proves that a name does not exist, or that it holds no records of one type. It
does that with two record types. NSEC (Next Secure,
[RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 4) names the next name in the
zone, so the gap between the two holds nothing. NSEC3
([RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155)) does the same with hashes of the names,
so the gap does not show the names. Each record also lists the types at its own name.

This file owns five things:

1. The wire form of NSEC, NSEC3 and NSEC3PARAM in `dns-proto`.
2. The proof checks. Given the signed NSEC or NSEC3 records of one reply, is the claim of the
   reply proven? There are four claims. NXDOMAIN says the name does not exist. NODATA says it
   holds no records of this type. A wildcard answer says a wildcard made the answer. And a
   referral can say a cut has no DS (Delegation Signer) records.
3. Opt-out, which makes some NSEC3 proofs weaker, and the NSEC3 iteration limit of
   [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276).
4. Aggressive use of the cache after validation
   ([RFC 8198](https://datatracker.ietf.org/doc/html/rfc8198)). A proof that covers a gap answers
   every other name in the same gap, with no query.
5. How that reach sits beside the reach of
   [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020), which the cache already has.

`01-chain-of-trust.md` owns the validation states, where validation runs, and what the cache
stores for each state. `02-signature-validation.md` owns the check of one signature. This file takes
a set whose signature passed, and says what the set proves.

## Why

DNSSEC (DNS Security Extensions, [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033))
signs records that exist. A denial has no record to sign. Without a proof, an attacker who can
forge one reply can take any name off the internet with a forged NXDOMAIN. A validator that checks
every signature and believes every denial protects nothing that an attacker wants to delete.

The second exit criterion of this phase names NSEC and NSEC3 proofs. Most of the signed internet
uses NSEC3: `com`, `net` and most country zones. The root uses NSEC. A validator without both
fails for one half of the tree or for the other.

A hostile zone also uses the proofs to spend a resolver's time. That time is CPU (central processing
unit, [Wikipedia](https://en.wikipedia.org/wiki/Central_processing_unit)) time. An NSEC3 hash repeats as often
as the zone asks. CVE-2023-50868 ([Common Vulnerabilities and
Exposures](https://www.cve.org/CVERecord?id=CVE-2023-50868)) used the closest encloser proof to
make validators hash for seconds per reply. The limits below exist because of it.

Aggressive use is the third reason. About two thirds of the queries that reach the root get
NXDOMAIN (RFC 8198 section 6). A random name flood against one zone costs this server one resolution per name. With aggressive
use, one proof of a gap answers every name in that gap until the proof expires.

## Spec

### The records

Source: RFC 4034 section 4, RFC 5155 sections 3 to 5.

- **NSEC** is type 47. Its data is the Next Domain Name, then the Type Bit Maps. A sender MUST
  NOT compress the Next Domain Name (section 4.1.1). The last NSEC of a zone names the apex as the
  next name. So the chain wraps.
- **The Type Bit Maps** field is a list of windows (section 4.1.2). Each window is a window
  number, a length from 1 to 32, and that many octets of bits. Windows are in increasing order.
  Bit _n_ of window _w_ is type `256 * w + n`. A sender omits trailing zero octets, and a reader
  reads a missing octet as zero. [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) section
  6.4 allows an empty list, for an NSEC3 of an empty non-terminal.
- **NSEC3** is type 50 (RFC 5155 section 3.2). Its data is Hash Algorithm (one octet), Flags (one
  octet), Iterations (two octets), Salt Length and Salt, Hash Length and Next Hashed Owner Name,
  then the Type Bit Maps. The one flag is Opt-Out, the lowest bit (section 3.1.2.1).
- **NSEC3PARAM** is type 51 (section 4.2). It holds the first four fields of NSEC3 and nothing else.
  A zone publishes it at its apex for its own servers. A validator does not read it.
- **The hash** (section 5) is `IH(salt, x, 0) = H(x || salt)` and
  `IH(salt, x, k) = H(IH(salt, x, k - 1) || salt)`. The input `x` is the name in canonical wire
  form: no compression, and lowercase. A wildcard name keeps its `*` label. Hash algorithm 1 is
  SHA-1 ([Wikipedia](https://en.wikipedia.org/wiki/SHA-1)), and it is the only one assigned.
- **The NSEC3 owner** is the hash in base32hex
  ([RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) section 7), as one label in front of
  the zone apex.

### Words for the proofs

Source: [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) section 3.3.1, RFC 5155 section
1.3, [RFC 7129](https://datatracker.ietf.org/doc/html/rfc7129) section 5.

- A record **matches** a name where its owner is that name. For NSEC3, the hash of the name is
  the owner.
- A record **covers** a name where the name sorts after its owner and before its next name. NSEC
  uses the canonical order of names (RFC 4034 section 6.1). NSEC3 uses the order of the hash
  bytes.
- The **closest encloser** of a name is its longest ancestor that exists in the zone.
- The **next closer name** is the closest encloser with one more label of the name.
- The **source of synthesis** is `*` in front of the closest encloser. Where that wildcard exists,
  it answers the name.
- An **empty non-terminal** is a name with no records and with names below it. It exists.

### What NSEC proves

Source: [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) sections 5.3.4 and 5.4.

- An NSEC that matches the name proves every type the bitmap does not name is absent.
- An NSEC that covers the name proves the name does not exist. A wildcard can still answer it. So
  an NXDOMAIN also needs a proof that the source of synthesis does not exist.
- A validator MUST check the signature over every NSEC it uses (section 5.4).
- A validator MUST ignore the NSEC and RRSIG (Resource Record Signature) bits (section 5.4). A
  signed NSEC proves both exist.
- Where the reply lacks some of the NSEC records the proof needs, the resolver MUST ask again. It
  MUST bound that work (section 5.4).
- An answer whose owner has more labels than the Labels field of its RRSIG came from a wildcard
  (section 5.3.4). The validator MUST then prove that the name itself does not exist, and that no
  closer wildcard exists.
- A DS proof MUST use the NSEC of the parent side of the cut (section 5.2). The parent NSEC has
  the SOA (Start of Authority) bit clear, and the child's apex NSEC has it set.

### What NSEC3 proves

Source: RFC 5155 section 8.

- **Unknown hash** (section 8.1). A validator MUST ignore an NSEC3 with an unknown hash algorithm.
  A reply that holds only those is bogus.
- **Flags** (section 8.2). A validator MUST ignore an NSEC3 with flags other than 0 or 1. It is
  allowed to treat a reply whose NSEC3 records disagree on algorithm, iterations or salt as bogus.
- **Closest encloser proof** (section 8.3). The validator MUST find the longest ancestor X of the
  name such that an NSEC3 matches X, and an NSEC3 covers the name one label longer than X. The
  NSEC3 that matches X MUST be from the right zone. Its DNAME ([RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672)) bit is clear. Its NS bit is set
  only beside the SOA bit.
- **NXDOMAIN** (section 8.4). A closest encloser proof, and an NSEC3 that covers the source of
  synthesis.
- **NODATA, type not DS** (section 8.5). An NSEC3 that matches the name, with neither the type nor
  CNAME (canonical name, an alias) in its bitmap. An empty non-terminal passes this test, with an empty bitmap.
- **NODATA, type DS** (section 8.6). An NSEC3 that matches the name, with neither DS nor CNAME.
  Where none matches: a closest encloser proof, and the NSEC3 that covers the next closer name has
  Opt-Out set.
- **Wildcard NODATA** (section 8.7). A closest encloser proof, and an NSEC3 that matches the source
  of synthesis, with neither the type nor CNAME.
- **Wildcard answer** (section 8.8). The RRSIG Labels field gives the closest encloser. An NSEC3
  MUST cover the next closer name.
- **Unsigned delegation** (section 8.9). An NSEC3 that matches the cut, with NS set and DS and SOA
  clear. Where none matches: a closest encloser proof for the cut, with Opt-Out set on the NSEC3 that
  covers the next closer name.

### Opt-out

Source: RFC 5155 sections 6 and 9.2.

An opt-out NSEC3 skips unsigned delegations. A zone such as `com` then signs no record for most of
its names. The cost is a weaker proof. An opt-out NSEC3 that covers a name says no signed name is
there. It says nothing about an unsigned delegation there. Where it matches a name, it still
states the types at that name.

Section 9.2 is the rule that follows. Take an answer whose closest encloser proof rests on an
opt-out cover of the next closer name. The AD (Authentic Data) bit MUST NOT be set on it. That
answer is not proven, and the name can be a delegation nobody signed.

### Clarifications that close attacks

Source: RFC 6840 section 4.

- **Ancestor delegation** (section 4.1). An NSEC or NSEC3 with the NS bit set, the SOA bit clear,
  and a signer above its owner is from the parent side of a cut. It MUST NOT deny anything at or
  below the cut, except DS at the cut itself.
- **DNAME** (section 4.1). An NSEC or NSEC3 with the DNAME bit set MUST NOT deny any name below
  its owner.
- **ANY** (section 4.2). A reply to an ANY question with no records MUST be proven like any denial.
- **CNAME** (section 4.3). A NODATA proof MUST check the CNAME bit as well as the type bit.
  Without that, an attacker removes a CNAME from a reply and it reads as NODATA.
- **Insecure delegation** (section 4.4). A proof that a cut has no DS MUST check that the NS bit is
  set, unless an opt-out NSEC3 covers the cut. Without that, an NSEC of a name that is not a cut
  makes a signed zone look unsigned.

### Iterations

Source: RFC 9276 section 3.2, section 4 and appendix A, and RFC 5155 section 10.3.

- A validator is allowed to answer Insecure for NSEC3 with more than zero iterations. It is also
  allowed to answer SERVFAIL for them.
- A validator that answers Insecure for that reason MUST still check the signature over the
  NSEC3. Otherwise an attacker writes a high count into a forged record.
- It is to send Extended DNS Error ([RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)) 27,
  "Unsupported NSEC3 Iterations Value", with that answer.
  It MUST NOT send it where it did not check the signature.
- Section 4 recommends one limit. At the limit, the validator starts to answer Insecure, and it
  starts to answer SERVFAIL there as well. A band that is Insecure below a higher SERVFAIL point
  leaves the zones in the band open to forgery.
- Appendix A says that at publication, Insecure past 100 iterations and SERVFAIL past 500 both
  broke few zones.

### Aggressive use

Source: RFC 8198 sections 5, 7 and 9, and [RFC 9077](https://datatracker.ietf.org/doc/html/rfc9077)
section 3.4.

- A validating resolver is to use NSEC, NSEC3 and wildcard records in its cache to answer
  names they prove, until their TTL (time to live) or their signatures end (section 7). This
  updates RFC 4035 section 4.5, which advised against it.
- Where the cache does not hold enough to prove the answer, the resolver MUST send the query
  (section 5).
- NSEC follows RFC 4035 section 5.4, and NSEC3 follows RFC 5155 sections 8.4 to 8.7 (sections 5.1
  and 5.2).
- An opt-out NSEC3 that covers a name does not prove it absent. So aggressive NXDOMAIN is not
  possible from it (section 5.2).
- A wildcard in the cache answers a name that the cache proves does not exist (section 5.3). Where
  the wildcard is not in the cache, the resolver MUST send the query.
- The effective TTL of NSEC and NSEC3 records is RECOMMENDED to be at most 10800 seconds, three
  hours (RFC 9077 section 3.4). The resolver is allowed to lower it to the smaller of the SOA TTL
  and the SOA MINIMUM field.
- Only records whose signatures passed are used (section 9). One forged record that got in suppresses queries
  for every name in its gap. The TTL cap bounds that.

### What this file does not take

- The check of one RRSIG, the canonical form of a record, and the canonical order of names are
  `02-signature-validation.md`'s. This file calls them.
- Where a proof runs in the walk and in the forwarder, and which state an answer then gets, is
  `01-chain-of-trust.md`'s. This file says which outcome of a proof maps to which state.
- The codes of Extended DNS Errors ([RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)) are
  `06-extended-dns-errors.md`'s. This file says which outcome needs one.
- NSEC and NSEC3 for zones this server signs are phase 11's. The wire types here are the ones
  phase 11 writes.

## Design

Six crates change.

| Crate       | What it gains                                                                                  |
| ----------- | ---------------------------------------------------------------------------------------------- |
| `dns-proto` | `RData::Nsec`, `RData::Nsec3`, `RData::Nsec3Param`, and `TypeBitmap`                           |
| `core`      | `Evidence`, the records of a reply that prove a denial, and `Via`, which route a proof came by |
| `resolver`  | `denial`, the proof checks, `nsec3`, the hash and the closest encloser search, and synthesis   |
| `cache`     | `Spans`, the store of proven NSEC and NSEC3 records, which finds them in order                 |
| `pipeline`  | A synthesized answer in the read order, a counter, and `Source::Synthesized`                   |
| `config`    | `aggressive_nsec` in `server.toml`                                                             |

The proof checks are pure. They take records and a budget, and they answer with a result. They do
no IO and read no clock. So every rule of the Spec is a test with hand-written records.

### The records on the wire

`dns-proto` reads the three types as typed payloads, and `UnknownRdata::new` refuses them, as it
refuses every typed type. Before this phase they were `RData::Unknown`.

```rust
/// The types present at one owner name, as RFC 4034 section 4.1.2 encodes them.
///
/// The bytes are kept as they arrived, so a record written back is the record
/// that was read. The constructor checks the shape, so no accessor has to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeBitmap<'a>(Cow<'a, [u8]>);

impl TypeBitmap<'_> {
    /// Whether the bit of `rtype` is set.
    pub fn contains(&self, rtype: RecordType) -> bool;
    /// Every type whose bit is set, in increasing order.
    pub fn types(&self) -> impl Iterator<Item = RecordType> + '_;
    /// The bitmap of these types, with no trailing zero octets. Phase 11 writes with it.
    pub fn from_types(types: &[RecordType]) -> TypeBitmap<'static>;
}

/// NSEC (RFC 4034 section 4.1).
pub struct Nsec<'a> {
    pub next_domain_name: Name<'a>,
    pub type_bit_maps: TypeBitmap<'a>,
}

/// NSEC3 (RFC 5155 section 3.2). The fields are private, because the salt and
/// the hash each have a length the wire bounds.
pub struct Nsec3<'a> {
    hash_algorithm: Nsec3Hash,
    flags: u8,
    iterations: u16,
    salt: Cow<'a, [u8]>,
    next_hashed_owner_name: Cow<'a, [u8]>,
    type_bit_maps: TypeBitmap<'a>,
}

/// NSEC3PARAM (RFC 5155 section 4.2).
pub struct Nsec3Param<'a> {
    hash_algorithm: Nsec3Hash,
    flags: u8,
    iterations: u16,
    salt: Cow<'a, [u8]>,
}

/// An NSEC3 hash algorithm. A newtype and not an enum, because an unassigned
/// value has to round-trip (RFC 3597).
pub struct Nsec3Hash(u8);

impl Nsec3Hash {
    pub const SHA1: Self = Self(1);
}
```

The field names are the RFC's field names, in the style of `06-rust-style.md`. `Nsec3` has
`opt_out()`, which reads the lowest bit of `flags`, and `flags()`, which returns the whole octet.
The validator needs both. RFC 5155 section 8.2 ignores a record whose flags are not 0 or 1, and
`opt_out()` alone cannot say that.

The parser refuses four shapes:

- A window length of 0 or more than 32, or windows out of increasing order.
- A Next Domain Name that holds a compression pointer. RFC 4034 section 4.1.1 forbids one. RFC 3597
  section 4 does not ask a reader to follow a pointer in a type newer than it.
- An NSEC3 Hash Length of 0. A zero-length hash covers nothing.
- An NSEC3PARAM with bytes after the salt.

It accepts trailing zero octets in a window, and an empty bitmap. A sender MUST omit trailing
zeros. A reader loses nothing by reading them as zero, and RFC 4034 section 4.1.2 asks for that. Refusing them turns one careless signer into SERVFAIL for every name it signed.

A refusal fails the record, and so the message, as a short A record does today. That is a
change. Today a malformed NSEC passes through as opaque bytes. A forwarder that checks no signature
then answers SERVFAIL where it answered before. The typed parse is still right. A record the
validator cannot read is a record it cannot check, and the wire crate has one rule for every typed
record.

`RecordType` gains `NSEC`, `NSEC3` and `NSEC3PARAM`. `rdata_parse` and `record_parse` gain seeds
for each type, and a regression input for each refused shape.

The canonical form of an NSEC keeps the case of its Next Domain Name. RFC 6840 section 5.1
removed NSEC from the list of types whose names are lowercased. `02-signature-validation.md` owns
that list. It is named here because a signature over an NSEC fails where the rule is wrong.

What was built, in `crates/dns-proto/src/nsec.rs`: the three types and `TypeBitmap` as
designed. `TypeBitmap::new` checks the shape, and it refuses a window cut short as well as the two
shapes above. The errors are `ProtoError::MalformedTypeBitmap`, `ProtoError::EmptyNsec3Hash`, and
`ProtoError::PointerInPayload` for a compressed Next Domain Name. Bytes after an NSEC3PARAM salt
fail as `ProtoError::RdataLengthMismatch`, because the reader must use the whole payload. The
master file form writes an NSEC3 salt in hex and its hash in base32hex, as RFC 5155 section 3.3
gives them. One regression input per refused shape is in `fuzz/regressions/rdata_parse`, and a
named test in `crates/dns-proto/tests/regressions.rs` holds each to its error. At this step,
the wire format landed. The hash, the proofs, aggressive use, the answers a validator writes
with them, and the Extended DNS Errors came in later tasks. "What landed" gives the status that
each RFC has now.

### Evidence: what a reply carries

The reader of `step.rs` and the forwarder's `cacheable` drop the authority section of a denial
today, apart from the SOA. They start to keep the records a proof needs.

```rust
/// The records of one reply that prove a denial or an unsigned delegation.
///
/// Kept so the cache can give a client that set DO (DNSSEC OK) the proof of the
/// answer it gets (RFC 4035 section 3.1.3). Nothing in it is trusted until
/// `resolver::denial` says what it proves.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Evidence {
    /// NSEC and NSEC3 sets, each with its RRSIG records inside it, in the
    /// signatures field `01-chain-of-trust.md` adds to `RecordSet`.
    sets: Vec<RecordSet>,
    /// The RRSIG records over the SOA of a denial, as records that keep their
    /// owner and class. Empty for a delegation.
    soa_signatures: Box<[Record<'static>]>,
}

impl Evidence {
    /// `None` where a set is not NSEC or NSEC3, or where a signature over the
    /// SOA does not cover type SOA.
    pub fn new(sets: Vec<RecordSet>, soa_signatures: Vec<Record<'static>>) -> Option<Self>;
    pub fn sets(&self) -> &[RecordSet];
    pub fn heap_size(&self) -> usize;
}
```

A set carries its own signatures, as `01-chain-of-trust.md` puts them in `RecordSet`. So `Evidence`
holds no RRSIG sets of its own, and a set and its signatures cannot come apart. The SOA of a denial
is a `Record` in `Denial` rather than a set, so its signatures sit here.

What was built keeps the SOA signatures as records rather than bare payloads, so each keeps its
owner and class. `Denial::with_evidence` refuses a signature at another owner or in another class
than the SOA it claims to cover. Without the owner, nothing holds a signature to its SOA. Review
also found two leaks. `Delegation::heap_size` now counts the signer, so evidence spends the budget
of the cut store. And version 1 of the cache snapshot leaves out a denial that carries evidence,
rather than restoring it without its proof. Version 2 of `01-chain-of-trust.md` carries it.
`Evidence::new` takes an unsigned set as the reply held it. The proof reader drops such a set, so it
is not refused here.

It lives in `core`, beside `Denial`, because `cache` stores it and `resolver` builds it. Neither
depends on the other that way (`01-architecture.md`). Two places take it:

- `Denial` gains `evidence: Evidence`. It is empty for a denial nobody proved. `Denial` is boxed
  in `Value` already. So a denial without a proof grows by 40 bytes, an empty `Vec` and an empty
  box, inside the box. An entry with a positive answer does not grow at all.
- `Signer::Unsigned { proof }` in `resolver::delegation` becomes
  `Signer::Unsigned { evidence: Evidence }`. Phase 05 left the vector for this file to shape, and
  one type for both keeps one rule for what a proof holds. The field is `evidence` and not `proof`.
  It holds records whose check is not done, and `Proof` in this file means a result that passed. `01-chain-of-trust.md` uses the same name.

The reader collects evidence in three places. A denial collects every NSEC and NSEC3 set of the
authority section, each with its signatures, and the signatures over the SOA. A referral with no DS
set collects the same sets. An answer collects them
where the answer came from a wildcard, which the caller learns only after the signature check
(`01-chain-of-trust.md`). So the reader keeps them for every answer, and drops them where no
signature says wildcard.

### Claims and proofs

`resolver::denial` holds one entry point:

```rust
/// What a reply says, which its evidence has to prove.
pub enum Claim<'a> {
    /// NXDOMAIN for the name.
    NoName { name: &'a Name<'a> },
    /// The name exists and holds nothing of this type, and no alias.
    NoData { name: &'a Name<'a>, qtype: RecordType },
    /// An answer made from a wildcard, with the closest encloser its RRSIG
    /// Labels field gives (`Expansion::Wildcard` of `02-signature-validation.md`).
    Wildcard { name: &'a Name<'a>, closest_encloser: &'a Name<'a> },
    /// A referral to this cut with no DS set, or a NODATA for DS at it.
    Unsigned { cut: &'a Name<'a> },
}

/// What the evidence established.
pub enum Proof {
    /// Every name the claim is about is proven. `ttl` is the least lifetime
    /// of the records the proof used.
    Proven { ttl: Ttl },
    /// Proven only as far as an opt-out cover reaches (RFC 5155 section 9.2).
    OptOut { ttl: Ttl },
}

/// Why the evidence does not prove the claim.
pub enum Unproven {
    /// No record matches or covers a name the claim needs.
    Missing,
    /// A record shows what the claim denies: the type, a CNAME, the name
    /// itself, or its wildcard.
    Contradicted,
    /// The only records that would prove it are ones RFC 6840 section 4.1
    /// excludes: the parent side of a cut, or a DNAME owner.
    AncestorDelegation,
    /// NSEC3 with only unknown hash algorithms or flags (RFC 5155 sections 8.1 and 8.2).
    UnknownHash,
    /// NSEC3 records of one zone with two sets of parameters (RFC 5155 section 8.2).
    MixedParameters,
    /// NSEC3 with more iterations than `MAX_ITERATIONS`, whose signature passed.
    Iterations(u16),
    /// The resolution's crypto budget stopped the proof, at this bound.
    Budget(CryptoLimit),
}

/// The sets of the evidence that prove a claim, if their signatures pass, and
/// what they then prove.
pub struct Plan<'e> {
    /// Three sets at most: a match, a cover and a wildcard cover.
    uses: Vec<&'e RecordSet>,
    reach: Reach,
}

/// What a plan proves once its sets are checked.
enum Reach { Whole, OptOut, Iterations(u16) }

/// Which sets would prove `claim`. No signature is checked here.
pub fn plan<'e>(claim: Claim<'_>, evidence: &'e Evidence, budget: &mut CryptoBudget) -> Result<Plan<'e>, Unproven>;

impl<'e> Plan<'e> {
    /// The sets whose signatures the caller checks, and no others.
    pub fn uses(&self) -> &[&'e RecordSet];
    /// The result, given what `ZoneKeys::verify` answered for each set of
    /// `uses`, in the same order.
    pub fn verify(self, keys: &ZoneKeys, now: SerialTime, budget: &mut CryptoBudget)
        -> Result<Proof, Failure>;
}
```

The work runs in two steps, because `02-signature-validation.md` checks the signature of each set a
proof uses, and of no other set. `plan` reads the evidence and picks the sets. It reads the
Signer's Name from each set's RRSIG records to group them by zone. The caller then calls
`ZoneKeys::verify` for each set of `uses`, with the keys of that signer. A set whose signature fails
ends the proof with that fault, which is `01-chain-of-trust.md`'s to report. Where every one passes,
`finish` gives the result, and the lifetime from each `Verified`.

So a proof never rests on a set whose signature failed. The selection reads records whose signatures
are not checked yet, and that is safe for one reason. It only picks. A forged record can make the
plan pick it, and then its signature fails. It can make the plan fail, and a forger who can do that
can also drop the reply. It cannot make a proof pass.

`finish` answers `Unproven::Iterations` for a plan whose reach is `Iterations`, after every
signature passed. That is the order RFC 9276 section 3.2 requires.

The outcomes map to the `Validation` states of `01-chain-of-trust.md` in one match, in `denial`:

| Outcome                   | State                            | Extended DNS Error      |
| ------------------------- | -------------------------------- | ----------------------- |
| `Proof::Proven`           | `Secure`                         | none                    |
| `Proof::OptOut`           | `Insecure(Unsigned::OptOut)`     | none                    |
| `Unproven::Iterations`    | `Insecure(Unsigned::Iterations)` | 27                      |
| `Unproven::Budget(limit)` | `Bogus(Fault::Budget(limit))`    | 6, with the limit named |
| every other `Unproven`    | `Bogus(Fault::NsecMissing)`      | 12, NSEC Missing        |

`Unsigned::OptOut` and `Unsigned::Iterations` are two variants that `01-chain-of-trust.md` adds to
its enum, under those names, for this file. Each is a way of knowing that no chain covers a name. The query log and code
27 need to tell them apart from `Unsigned::Proved`. `Fault::NsecMissing` covers each way a proof
fails, as that file defines it. `Unproven` stays finer, for the counter below.

`Claim::Unsigned` is a special case. `Proven` there proves the cut unsigned, so the child zone is
Insecure. The NODATA for DS that carried the proof is Secure. `01-chain-of-trust.md` reads both from
the one result.

One zone per proof. `plan` groups the sets by signer. It uses the group whose signer is the
longest ancestor of the name, or the name itself. For DS and for `Unsigned`, it uses the longest
proper ancestor, because DS lives in the parent (RFC 4035 section 5.2). The rest are ignored. So
a reply that mixes the parent's records with the child's cannot build a proof out of both halves.

### Proving with NSEC

Every rule takes the NSEC records of the one zone. "Covers" below means one more thing than the
Spec's word. The name sorts after the owner and before the next name. And the next name is not
below the name. A next name below the name makes the name an empty
non-terminal, and an empty non-terminal exists. With that meaning, "covers" proves absence, and
no rule has to remember the exception.

Two tests run before any NSEC is used, from RFC 6840 section 4.1:

- An NSEC whose owner is an ancestor of the name, with NS set and SOA clear, and whose signer is
  above its owner, is from the parent side of a cut. It is not used for the name. At the owner
  itself it is used for DS alone.
- An NSEC whose owner is an ancestor of the name, with DNAME set, is not used for the name.

A proof that fails only because these tests removed its record answers `AncestorDelegation`.

An NSEC gives a closest encloser. It is the longest ancestor of the name that is also an ancestor
of the owner, or of the next name. That follows from the canonical order. Every name below one name
sorts in one block right after it. So an NSEC that covers the name also covers each name between
the name and that encloser.

| Claim           | Proven where                                                                                          |
| --------------- | ----------------------------------------------------------------------------------------------------- |
| NXDOMAIN        | An NSEC covers the name, and an NSEC covers the source of synthesis of the encloser it gives          |
| NODATA          | An NSEC matches the name, with neither the type nor CNAME set                                         |
| NODATA, ENT     | An NSEC has the name after its owner and before its next name, with the next name below the name      |
| Wildcard NODATA | An NSEC covers the name, and an NSEC matches its source of synthesis, with neither the type nor CNAME |
| Wildcard answer | An NSEC covers the next closer name of the closest encloser the claim gives                           |
| Unsigned cut    | An NSEC matches the cut, with NS set and DS, SOA and CNAME clear                                      |

Four details:

- For DS, a matching NSEC with SOA set is the child's apex NSEC. It proves nothing about DS, and
  the claim answers `Missing` unless another record proves it. The root has no parent, so the
  rule stops there.
- An NSEC that matches the name, for a NODATA of type NSEC or RRSIG, is `Contradicted`. A signed
  NSEC proves both exist, and the bits of those types are not read (RFC 4035 section 5.4).
- ANY is NODATA only at an empty non-terminal (RFC 6840 section 4.2). A matching NSEC always lists
  NSEC and RRSIG.
- An NSEC that matches the name in an NXDOMAIN claim, or that matches the source of synthesis, is
  `Contradicted`. The name, or the wildcard that answers it, exists.

`Name::canonical_cmp` from `02-signature-validation.md` gives the order. A zone of one name has an
NSEC whose next name is its owner. That NSEC covers every other name in the zone, and the rule of
wrapping reads it that way.

### Proving with NSEC3

`resolver::nsec3` holds the hash and the search. The hash is hand-rolled over the SHA-1 function of
the crate `02-signature-validation.md` picks for DS digest type 1. That is ring or RustCrypto
(ADR-001), and one SHA-1 for both keeps one crate in the build.

Before any hash, the records of the zone are filtered:

1. An NSEC3 with an unknown algorithm, or with flags other than 0 and 1, is dropped (RFC 5155
   sections 8.1 and 8.2). Where nothing is left, the answer is `UnknownHash`.
2. An NSEC3 whose owner label is not base32hex of the algorithm's length is dropped. For SHA-1 that
   is 32 characters for 20 octets. So is one whose next hash is not 20 octets.
3. Two sets of parameters left among them answer `MixedParameters`. RFC 5155 section 8.2 allows
   that answer. A zone that changes its salt builds a second chain beside the first, and its
   servers answer from one chain. So two sets in one reply are a server fault or a forgery.
4. Iterations past `MAX_ITERATIONS` end the plan before any hash, with the reach `Iterations` and
   one NSEC3 set in `uses`. `finish` answers `Unproven::Iterations` only after that set's signature
   passed, which RFC 9276 section 3.2 requires.

Base32hex decoding is twenty lines in `nsec3`. It compares case-free, because an owner name can
arrive in any case.

**The closest encloser search** runs from the top down. RFC 5155 section 8.3 describes a search
from the name up, and allows any method that proves the same thing. The search:

1. Take the ancestors of the name from the zone apex down to the name itself.
2. Hash each one in turn. Where an NSEC3 matches it, it is a candidate, and the search goes on.
   Where an NSEC3 covers it, the search stops. Where neither, the search goes on.
3. At a stop, the name before the covered one is the closest encloser. It has to be the last
   candidate. Otherwise the answer is `Missing`.
4. The NSEC3 that matches the closest encloser has DNAME clear, and NS set only beside SOA. Otherwise
   the answer is `AncestorDelegation`.
5. Where the name itself is a candidate, no closest encloser proof exists. The name exists.

The argument that top-down meets the MUST of section 8.3, which asks for the longest such X. A
name that an NSEC3 without opt-out covers does not exist, so nothing below it exists. So in records
of one consistent chain, no ancestor below the first covered one is matched. The last candidate
above the first cover is then the longest X, and top-down finds it. Only a zone that signs two
contradicting records can hold a deeper pair. Where the cover is opt-out, the answer is Insecure
whichever pair the search found. So top-down never gives Secure where bottom-up gives Insecure.
A test below runs both searches and holds them to that.

It costs less, which is why it is the choice. Bottom-up hashes every label of the name first. A
random name of forty labels under `com` then costs forty-one hashes. Top-down hashes the apex and
the next label, and stops at the cover. A zone that wants more hashing has to publish that depth
of names, and the budget below still bounds it.

A hash is computed once per name, per zone and per resolution. The resolution keeps the last few
results, so the NXDOMAIN of one name and the wildcard of its encloser share the encloser's hash.

With the closest encloser found, the claims read:

| Claim           | Proven where                                                                                                         |
| --------------- | -------------------------------------------------------------------------------------------------------------------- |
| NXDOMAIN        | A closest encloser proof, and an NSEC3 covers its source of synthesis                                                |
| NODATA          | An NSEC3 matches the name, with neither the type nor CNAME set                                                       |
| NODATA, DS      | An NSEC3 matches the name, with neither DS nor CNAME. Otherwise a closest encloser proof with an opt-out cover       |
| Wildcard NODATA | A closest encloser proof, and an NSEC3 matches its source of synthesis, with neither the type nor CNAME              |
| Wildcard answer | An NSEC3 covers the next closer name of the closest encloser the claim gives                                         |
| Unsigned cut    | An NSEC3 matches the cut, with NS set and DS and SOA clear. Otherwise a closest encloser proof with an opt-out cover |

A NODATA claim tries the match first, then the wildcard, then the DS rule, and stops at the
first that holds. The matching NSEC3 of a NODATA has NS set and SOA clear only for DS. For any
other type, the parent does not speak for the name (RFC 6840 section 4.1).

What was built, in `crates/resolver/src/denial.rs` and `crates/resolver/src/nsec3.rs`: the types,
`plan`, `Plan::verify` and the match to `Validation` as above, with `Fault::NsecMissing` and
`Fault::Budget` added to `core`. The tests hold every NSEC rule on a zone written for them. They
hold every NSEC3 rule on the zone of RFC 5155 appendix A and the answers of its appendix B. The hashes
of appendix A are the hash's own test. A reference search from the name up, which applies the
same check of the encloser's record, agrees with the top-down search on each name tried. The memo
of hashes belongs to the resolution, in its `CryptoBudget`.

Review of what was built changed the plan in seven points. `Plan::verify` checks the sets of `uses`
itself, with the keys of the plan's zone, and `finish` is private. Before this, a caller that passed the
result of one set for another passed a proof. `Failure` says whether the sets did not prove the claim
or a signature failed. A set expanded from a wildcard is refused, because a denial record is never
synthesized. The parent's NSEC at a cut proves DS there and no other type. A denial set of two
records is skipped as ambiguous. An NSEC3 owner for SHA-1 is exactly 32 characters. DS at the root
is proved by the root zone itself. And a wildcard claim's encloser comes from the answer's own
check, and it must be a proper ancestor of the name. The text above still reads `finish` where it
describes the result of the verified sets.

### Opt-out and what it gives

Wherever the cover of the next closer name is an opt-out NSEC3, the result is `Proof::OptOut`
rather than `Proof::Proven`. That covers NXDOMAIN, wildcard NODATA, a wildcard answer, and the two
opt-out rows. RFC 5155 section 9.2 names the closest encloser proof. A wildcard answer carries only
the cover, but the cover says the same weak thing there, so the rule is the same.

A random name under `com` shows it. The NXDOMAIN comes with a closest encloser of `com` and an
opt-out cover. It answers NXDOMAIN without AD. Unbound answers the same, which the differential
test below checks.

A matching opt-out NSEC3 still proves the types at its owner (RFC 5155 section 6). So a NODATA
proven by a match is `Proven`, whatever the flag says.

### Iterations and the hash budget

`MAX_ITERATIONS` is 150. Past it, a proof is `Iterations`, which is Insecure with Extended DNS
Error 27. The hash is never computed. This follows Unbound's default, and it breaks no zone that
works elsewhere. RFC 9276 section 4 recommends SERVFAIL at the same point instead. This is a
deviation, and ADR-050 carries the argument. In short, RFC
9276 allows either answer, and Unbound is the acceptance bar of this phase. A zone past 150 also
chose a count that gives up its own protection. ADR-050 also records the cost. A zone past the limit is
open to a forged denial, as an unsigned zone is.

The budget counts SHA-1 calls, because that is the work. A hash of `k` iterations is `k + 1`
calls. One resolution gets 2400 calls. That is sixteen hashes at 150 iterations, or 2400 at zero.
The count is a fourth bound in `CryptoBudget` of `02-signature-validation.md`. That file adds
`CryptoLimits::hashes` and `CryptoLimit::Hashes` for it (ADR-048). The walk and the forwarder already carry that budget,
one per resolution. A spent budget ends the proof with `Unproven::Budget`, which names the first
bound the resolution reached. That is `hashes`, or a bound that a signature check reached before
the proof. Later proofs of the same
resolution then end the same way at no cost, as with that file's other bounds.

The NSEC3 hash is SHA-1 whatever `dnssec_sha1` says. That setting of `02-signature-validation.md`
is about the signature algorithms 5 and 7 of
[RFC 9905](https://datatracker.ietf.org/doc/html/rfc9905), and nothing else. NSEC3 hash algorithm 1
is in a different registry, and that registry has no other value.

A salt makes each call longer. A salt of 255 octets makes one call five blocks of SHA-1 rather than
one. The budget does not count blocks, and the cost stays bounded by five. A benchmark task below
measures the worst case on the Raspberry Pi of the deployment.

The memo of hashes sits in the same `CryptoBudget`, so every proof of one resolution reads it. A
name that two proofs hash is charged once. Two proofs of one reply is the common case. `by_denial`
of the chase asks for the unsigned cut. Where that fails, it asks whether the name holds no DS, over
the same records. The top-down search of each proof hashes the apex first, so the second proof finds
the hashes of the first in the memo.

The key is the name, the salt and the iteration count, which RFC 5155 section 5 makes the hash of.
The algorithm is out of the key, because the chain filter drops every record that is not SHA-1, the
one algorithm assigned. The memo holds one salt and one count, and other parameters empty it. A zone
has one pair, and a resolution reads few zones, so the memo lives across the proofs of a zone. A
resolution that goes from zone to zone and back pays what no memo costs. One memo per pair of
parameters holds more names for the same bound. That was not built, because the names of one
resolution are few.

The memo stops at 64 names, and it keeps the ones it took first. Without a bound, one resolution
holds up to 2400 names, one per charge it can make, and a name is 255 octets. RFC 9276 section 3.1
asks a zone for an empty salt and no iterations, so zones that follow it share one key. A resolution
that reads eleven such zones fills the memo, and the zones after that read nothing from it. Eviction
of the oldest name serves them. That was not built, because a full memo costs a proof one more hash
at the most. `closest_encloser` hashes each ancestor once into a local. It reads the match and the
cover from that one hash, so the search costs one hash per ancestor whatever the memo holds.

`Budget` is `Bogus(Fault::Budget)`, answered SERVFAIL, as `01-chain-of-trust.md` and
`02-signature-validation.md` define that fault. `06-extended-dns-errors.md` gives it Extended DNS
Error 6, with the limit that ended the proof in the extra text.

### How long a proof lasts

`Proof::Proven { ttl }` and `Proof::OptOut { ttl }` each hold the least `Verified::ttl` of the
sets the proof used. That number is already the least of the set's TTL and the time left on its
signature (RFC 4035 section 5.3.3).

A denial lives the least of three numbers, with opt-out and without it:

- The `ttl` of its proof.
- The rule of RFC 2308 section 5: the SOA TTL, and its MINIMUM field.
- The `Verified::ttl` of the SOA itself. `Chase::judge_denial` checks the signature of the SOA with
  the keys of the proof, so the SOA has a lifetime. A failure there is the state of the denial,
  opt-out or not.

The first two together are what RFC 9077 section 3 asks a zone to publish. A zone that publishes
a longer NSEC TTL gets the shorter one here.

An opt-out result is Insecure, and RFC 4035 section 5.3.3 bounds only Secure data. The cap holds
all the same. The cache stores the proof with the entry, and it reads no signature times from an
entry that is not Secure. So the proof's lifetime is the one bound that keeps the entry inside its
signatures. An opt-out wildcard answer lives the least of its own lifetime and its proof's, the
same as a Secure one.

### Where the proof is called

`01-chain-of-trust.md` owns the order of validation. It calls `plan`, checks the sets of `uses`,
and calls `finish`, in four places. Each has the evidence the reader collected:

- A denial in the walk or from a forwarder: `Claim::NoName` or `Claim::NoData`.
- A referral with no DS set, and a NODATA for DS at a cut: `Claim::Unsigned`. A `Proven` or
  `OptOut` result fills `Signer::Unsigned { evidence }`.
- An answer whose `Verified` says `Expansion::Wildcard`: `Claim::Wildcard`.
- A synthesized answer never calls it. The span store holds records that were proven at their
  arrival, and the synthesis rules below are the same rules in another shape.

RFC 4035 section 5.4 says to ask again where the reply lacks the records a proof needs. A truncated
reply goes to TCP (Transmission Control Protocol) in the walk and the forwarder already. A reply
can be whole and still answer `Missing`. Then the walk of `01-chain-of-trust.md` asks one more
server of the zone, within the walk's query budget. It does the same for a reply without
signatures, and for a shortened NXDOMAIN. It does not do it for another Bogus reply, and the
forwarder does not do it.

### A proven denial is believed

`05-recursive-resolver/03-qname-minimization.md` wrote a rule for this phase. The `relaxed` mode
disbelieves a denial of a shortened name once, and asks the whole name. A denial that DNSSEC
proved is never disbelieved.

So `Iterator::shortened` asks `plan` and `finish` about the denial of a shortened name before it
falls back.
A `Proven` NXDOMAIN is believed in both modes and stored, and the fallback is not spent. An
`OptOut` NXDOMAIN is not proof that the name is absent, so the fallback runs as today. An
unproven denial also runs the fallback. `Disbelieved` never holds a proven name.

### The span store

`cache::Spans` holds the NSEC and NSEC3 records of proofs that held. A span is one such record:
the gap between its owner and its next name, and the types at its owner. The store answers one
question. Do the spans of this zone prove this name absent, or this type absent?

It is apart from the answer cache, because the answer cache is a hash map by name. A span answers
names it is not stored under, which a hash map cannot find. So each zone keeps an ordered map:

```rust
/// The spans of one signed zone, proven on one route. Two routes that reach
/// one zone keep two zones, and neither reads the other's.
struct Zone {
    via: Via,
    /// The generation the spans were proven under (ADR-004). A lookup under
    /// another one misses, and a fill under a newer one replaces the zone.
    generation: Generation,
    /// The zone's SOA set with its signatures and its lifetime. A negative
    /// answer needs it (RFC 2308 section 6), so a zone without one answers nothing.
    soa: Option<Entry>,
    /// NSEC spans, in the canonical order of RFC 4034 section 6.1.
    nsec: BTreeMap<Canonical, Entry>,
    /// The one NSEC3 chain, with the parameters every span in it shares.
    nsec3: Option<Chain>,
    bytes: usize,
    last_used: AtomicU64,
}

struct Chain {
    iterations: u16,
    salt: Box<[u8]>,
    /// By the hash of the owner, which is the order of the chain.
    spans: BTreeMap<HashedName, Entry>,
}

/// One record, as a set of one with its signatures inside it, and the moment
/// it stops being usable.
struct Entry {
    set: RecordSet,
    /// The least of the lifetimes below, on the monotonic clock.
    expires_at: Instant,
    /// The earliest Signature Expiration, read against the wall clock at each
    /// read as well. A clock that moved forward since the fill ends the span
    /// there, and `expires_at` alone cannot see that.
    expiration: u32,
}
```

The plan named the record `Kept`. `ariadne_core::Kept` is the DNSSEC state of an answer, so the
record is `Entry`, the name the shards of answers use.

`Canonical` is a newtype over `Name<'static>` whose `Ord` is `Name::canonical_cmp`. A key of bytes
was tried on paper. A label can hold any octet, the zero octet included. So no separator makes the
byte order of a joined name equal to the canonical order.

A `BTreeMap` ([Rust documentation](https://doc.rust-lang.org/std/collections/struct.BTreeMap.html))
finds the span that covers a name in one step. The candidate is the greatest key at or before the
name. Where there is none, the candidate is the last key, which is the span that wraps.

The store is sharded by the zone's apex, sixteen shards, each a `RwLock<HashMap<Name, Vec<Zone>>>`.
The list holds one zone per route. So a flush by apex finds every route, and a lookup compares the
route in a list of one or two. A read takes a read lock, as a hit of the answer cache does. It
lives inside `Cache`, beside the shards of answers. So `Cache::flush`, `Cache::reload` and the
memory bound reach it with no new plumbing.

The store holds spans and finds them. It does not decide what they prove. `cache` has no SHA-1
and no rules of denial, and it must not depend on `resolver`. So `resolver` reads the spans of a
zone through `Cache::read_spans`. It runs `denial::plan` on them, the same code it runs on a
reply. The plan put `Spans::synthesize` in `cache`, and that needed a second copy of the rules and
of the hash. The store needs one piece of that code, the decoder of an owner label. It moved to
`dns_proto::Nsec3::hashed_owner`, so both crates read one copy. It decodes the base32hex of
[RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) section 7, the one part of that RFC the
server uses. `dns_proto::HashedName` names the twenty octets in every crate.

**What fills it.** A `Proven` or `OptOut` result writes each NSEC or NSEC3 set it used, with the
signatures, and the SOA of a denial. It writes nothing for any `Unproven`. Iterations past
`MAX_ITERATIONS` never get in. A fill of no lifetime, such as one whose SOA MINIMUM is zero, keeps
nothing and changes nothing. The first usable NSEC3 record gives a fill its parameters. The first
span of other parameters replaces the old chain whole, because a zone that changed its salt changed
every hash. A record of other parameters in the same fill is not kept. So neither a caller that
mixes two chains nor a fill that keeps no span can empty the chain a zone has. An opt-out span is kept with its flag.
It answers a NODATA by match, and never a cover.

**How the fill runs.** The chase gives each `Judged` of a proven denial a `DenialSets`. It holds
the apex of the zone, the NSEC or NSEC3 sets the proof used, and the SOA of the zone. It also holds
the wall clock in seconds. `Judged::spans` carries it, apart from `Judged::proof`. A denial leaves
`Judged::proof` empty, and that field has no zone, no SOA and no clock. A span also takes only the
sets the plan used, and not all the evidence of the reply.

`resolver::learn` writes the sets of each such `Judged` through `Cache::fill_spans`. Its lifetime
is the `ttl` of the `Judged`, counted from the moment the reply came. A Bogus verdict fills
nothing, even where one of its denials held, because `Cache::deny` writes no part of it.

Two places call `resolver::learn`. The writer of the pipeline calls it after `Cache::deny`, and not
where a flush came while the reply was on its way. `Forwarder::via` gives the route.
`Policy::route` picks the forwarder, so its suffix is the route. A `[[forward]]` gives
`Via::Forward` with its suffix, and the ordinary route and the walk give `Via::Upstream`. The walk
also calls it where it stores the denial of a name it shortened, with `Via::Upstream`, because the
walk serves no `[[forward]]`. The verdict of a shortened NXDOMAIN joins the answer's verdict, so the
writer fills those spans again. A span filled again replaces the old one, so the second fill is
safe.

A `DenialSets` exists only where the clock gate says `Wall::Checked`. The end of each span comes
from the wall clock, so a clock that the gate holds as unconfirmed writes no span. The seconds come
from `Trust::system_time`, and they count only where they equal the time that `Wall::Checked`
holds. Such a proof stays Secure, and its answer is served and cached as before. The proof of a
Secure wildcard answer writes no span yet. The wildcard task below adds it.

**What a span lives.** The least of these, fixed at the write:

- The TTL of the record, and the operator's `maximum` of `TtlLimits`.
- The time left on its signature.
- The lifetime of the proof, which the chase computes from every record and key it used.
- The SOA TTL and the SOA MINIMUM of the reply, which RFC 9077 section 3.4 allows.
- `MAX_SPAN_TTL`, 10800 seconds, the cap RFC 8198 section 5.4 recommends.

The operator's `minimum` does not apply. The proof's lifetime already holds the record TTL, so a
floor above it cannot lift a span. A floor that lifts a span also lifts it past its signature.

A span past its time is never read, and the next write at its zone removes it.

**Which route it answers for.** A span answers names it was never asked about. So a span proven on
one route must not answer a name that routes somewhere else. Take a `[[forward]]` for
`corp.example.com` to a server inside the network. The public `example.com` can deny that name,
and its span must not answer it. So a zone is keyed by its apex and its `Via`, and a lookup passes the route of the
name. A zone of another route is another key, and the lookup never reads it.

```rust
/// Which route a proof came by, so a span answers only names that go the same way.
pub enum Via {
    /// The ordinary upstreams, or the recursive walk.
    Upstream,
    /// A `[[forward]]` entry, named by its suffix.
    Forward(Name<'static>),
}
```

`Via` is in `core`, because `cache` stores it and `pipeline` computes it from `Policy::route`. A
name at or below a negative trust anchor (NTA,
[RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646)) is never synthesized. `04-trust-anchors.md` makes an NTA a
list of its own rather than a route, so `Via` does not keep such a name apart. The pipeline asks
that list before it asks the store. The pipeline puts the list in `resolver::Aggressive`. The read
asks it about the end of the chain, because that is the name the spans answer. An NTA also stops
the fill. A proof of a name under an active NTA is not checked at all, so it writes no span.

**Bounds.** The store gets a sixteenth of `cache_bytes`, and the answer cache the rest. The store
holds 64 KiB at the least. So below 1 MiB the two parts together pass the operator's number, as
the floor of the answer shards does. One zone holds a quarter of the store at most. A span that
takes its zone past its quarter is not kept, and the spans the zone proved stay. A random-name
flood fills one zone to its quarter, and never takes the room of the other zones. The zone keeps
what it proved until those spans end, within three hours. Each fill removes the ended spans first,
so a flood that goes on holds the room they free.

The plan dropped a zone whole at its quarter. Review found the cost. The zones that reach the
quarter are the large ones, such as the root and a large top-level domain. One ordinary proof at
the edge then emptied the zone that held the most. So the bound refuses the new span instead.

The store past its bound drops the zone used least recently, whole. Dropping one span needs its
expiry order, and a second ordered map per zone is more memory than the spans it saves.

One count of bytes covers every shard, beside the bound. A bound per shard, as the answer cache
has, gives a zone a quarter of a sixteenth. One real proof with RSA signatures can pass that.
A fill lets go of its shard before it drops a zone of another shard. So no thread holds one lock
while it waits for a second.

**What it is not part of.**

- The snapshot of `06-advanced-cache/03-persistent-cache.md` does not carry spans. They cost one
  proof each to learn again, and each one ends within three hours.
- Serve-stale gives spans no window. `assemble_stale` does not climb to a denial above a name, for
  the reason `01-serve-stale.md` gives, and a span reaches further than that denial.
- Prefetch does not refresh a span. A span that ends stops answering, and the next query resolves.
- The tailored store of EDNS (Extension Mechanisms for DNS) Client Subnet has no spans. A denial holds for every network.

**Flush.** `Cache::flush` removes spans as it removes denials above a name
(`06-advanced-cache/04-cache-api.md`). A flush of one name drops each zone whose apex is at or
above the name, because any span of that zone can deny it. A flush of a name and the names below
drops those zones and every zone below the name. A flush of everything empties the store. An
operator who flushes a name they just added then gets the new name at once.

This reaches further than a flush of answers. For answers, a flush of a name removes the entry at
the name. At each ancestor it removes only the denial of the whole name and the DNAME. For spans, it
removes each zone above the name whole. The store cannot find the one NSEC3 span that denies a
name without the hash, and `cache` has no SHA-1. So one flush of a leaf name empties the spans of
the root, of the top-level domain and of the zone. The spans come back one proof at a time.

The synthesis also reads the wall clock once, and a span past its `expiration` is not used. Only a
clock that the gate of `05-clock-sanity-gate.md` holds as checked synthesizes. An unconfirmed clock
writes no span. A span lives up to three hours, and the gate never goes back to unconfirmed. But a
clock set back past the floor in that time is wrong, and `Wall::checked_seconds` gives a wrong
clock no seconds. So it reads none of the spans that a checked clock wrote.

A reload that moves the generation leaves every span unreachable, as it leaves every answer. The
store is small, so the reload drops the zones of every other generation, through
`Cache::retire_spans` in `Service::reload`. `Service::built_with` moves the generation too, and it
does not retire. The service it came from still runs on the same cache under the old generation. `Cache::reload` does not know the generation. It
sets the new bound, and it drops each zone past its new quarter, then the zones used least
recently.

### Synthesis at a miss

`resolver::assemble` reads the chain of a question from the cache, and misses where the end of
the chain is not there (`02-forwarder-and-cache/02-l1-cache.md`). The recursive mode then reads a
denial above the name, which is the reach of RFC 8020 in `denial_above`. Synthesis is a step in
the same read:

1. The answer cache, with the alias chain, as today.
2. Where `aggressive_nsec` is on and validation is on: synthesis from the spans for the end of the
   chain.
3. In the recursive mode, `denial_above`, as today.
4. Otherwise a miss, and the query resolves.

The plan put synthesis second. Review found that `denial_above` then answered first for every name
below a denied one, which is the usual case. At that time it answered with its SOA alone, so a
client that set DO got no proof. Now both steps answer with a proof. Synthesis still goes first,
because the read checks the spans against the name itself, and the denial above against an
ancestor.

A wildcard that the answer cache cannot complete gives nothing, as a miss of the spans does, and
the denial above still answers. The cost is a second climb of the ancestors where the spans give
nothing. It is one read per label, and only where validation is on.

`resolver::Aggressive` carries what the read needs: the route, the wall clock in seconds, and the
list of negative trust anchors. The pipeline builds it only where validation is on for the route,
and where the clock gate gives `Wall::Checked`. `assemble` and `assemble_reaching` take it, and
`from_spans` in `resolver::assemble` reads the spans. A class other than IN reads no span.

The read finds the zone first. It tries the ancestors of the end of the chain, longest first, and
it stops at the first zone the store holds on the route. The name itself is the first ancestor.
A DS question starts at the parent, because the parent's zone holds the DS set. The read stops at a
DNAME the cache holds above the name. In the recursive mode, it also stops at a cut the delegation
store knows, where the store does not hold the zone below the cut. These are the stops of
`denial_above`. The read does not know a cut that the delegation store evicted, or any cut in the
forwarding mode. There the ancestor delegation rule stops a parent's span below the cut.

Then, in the zone:

- **NSEC.** The rules of the NSEC table above, run on the spans instead of on a reply: a cover, a
  match, the encloser a cover gives, and the source of synthesis.
  `resolver::synthesis::synthesize` reads two spans. They are the span at or before the name, and
  the span at or before the source of synthesis that the first span gives. It gives them to
  `denial::plan` as the evidence of a reply. The plan judges them as NXDOMAIN and as NODATA.
  Evidence that proves both claims contradicts itself, so it proves nothing. A plan of another
  zone's signer proves nothing. The SOA must be one record.
- **NSEC3.** The same top-down search, over the chain rather than over a reply. It gets a budget of
  64 SHA-1 calls per lookup, not the resolution's. A zone of zero iterations gets 64 hashes, which
  is more than any real name needs. A zone of 150 iterations cannot hash once inside 64, so its
  spans never synthesize. A lookup past its budget answers "not proven", and the query resolves
  with the budget of a resolution. No query fails because of the budget.
  The 64 calls are for the whole lookup, so a zone of `i` iterations hashes `64 / (i + 1)` names,
  rounded down. That is 64 names at zero iterations, 5 at 10, 4 at 12 and 3 at 20. An NXDOMAIN
  hashes the ancestors down to the cover and the source of synthesis. At 12 iterations it answers
  for a name two labels under the apex at most, and the query of a deeper name resolves. The store
  holds only the spans that proofs used, so a gap can move the cover one label deeper.
  A zone with no NSEC span is read for NSEC3. The read hashes each ancestor from the apex down,
  and it reads the span at or before each hash. A match goes on, and the first cover stops the
  search. The read then hashes the source of synthesis of the last match. It keeps each span that
  matches or covers a hash, and `denial::plan` judges them as it judges a reply. The read and the
  plans share one memo, so a name costs one charge.
  The read hashes the name only where no cover stopped it above the name. A cover above the name
  proves the name absent, so no span can match it. The NODATA plan still asks for that hash, and
  where the bound stops that hash, NXDOMAIN answers.
  The lookup budget is `CryptoBudget::uncounted`, so a bound it reaches is not counted in
  `dns_dnssec_crypto_limits_total`. That counter is for resolutions, and a rise in it means a
  hostile zone or a limit set too low. A zone of 150 iterations reaches the lookup bound at each
  miss, and it is neither.
- **An opt-out cover** proves nothing absent (RFC 8198 section 5.2). The lookup answers "not
  proven".

What it can answer:

| Answer          | From                                                                                                     |
| --------------- | -------------------------------------------------------------------------------------------------------- |
| NXDOMAIN        | A span that covers the name, and a span that covers its source of synthesis, and the zone's SOA          |
| NODATA          | A span that matches the name, with neither the type nor CNAME, and the zone's SOA                        |
| Wildcard NODATA | A span that covers the name, a span that matches its source of synthesis, and the zone's SOA             |
| Wildcard answer | A span that covers the next closer name, and a Secure set at the source of synthesis in the answer cache |

The table gives the NSEC spans. NSEC3 needs one more span for NXDOMAIN, and one more for wildcard
NODATA. That span matches the closest encloser. A cover of the next closer name then takes the
place of the cover of the name, as RFC 5155 sections 7.2.2 and 7.2.6 give.

The fill takes only spans whose signatures passed, so the synthesis does not check them again.
`Plan::recalled` gives the result of a plan without a check. Each set carries the time it has
left as its TTL. The proof lives as long as the shortest of them and of the SOA. The fill caps
the SOA span at the SOA MINIMUM, so the time left of the SOA keeps the rule of RFC 9077 section 3.
`Plan::recalled` refuses a set with a signature whose label count is below its owner's, as
`Plan::verify` refuses an expanded set. An error of the synthesis is a diagnosis only. The
caller asks upstream, and the error never becomes a Bogus validation.

The wildcard answer needs one more write. The pipeline stores a Secure answer under the name
asked. Where the answer came from a wildcard, it also stores the set under the source of synthesis,
such as `*.example.com`, with the same signatures. The signature covers the wildcard owner, not the
expanded one (RFC 4035 section 5.3.2), so the set verifies under that owner. A tailored answer
(one kept for one client subnet) is not stored there, because the spans are the same for every
client.

Both moves of the owner keep the signatures, so they are methods on `RecordSet` beside the
`signed` of `01-chain-of-trust.md`:

```rust
impl RecordSet {
    /// The same set at its source of synthesis, with its signatures. The
    /// Labels field of the signatures gives the source. `None` where the set
    /// has no signature, where two signatures give two sources, or where the
    /// set is not an expansion.
    pub fn into_source(self) -> Option<Self>;
    /// A set at a source of synthesis, expanded to `name` with its
    /// signatures. `None` where `name` is not below the closest encloser.
    pub fn expanded(&self, name: Name<'static>) -> Option<Self>;
}
```

The count of labels that the Labels field compares is `Name::rrsig_label_count`, which does not
count a leading `*`. `Name::rightmost` gives the closest encloser from that count, and
`Name::wildcard_child` puts `*` in front of a name. The three are in `dns-proto`, so the proof of a
reply and the cache share one copy.

Rebuilding a set from records drops the signatures, so both methods refuse any other path. A query
for the literal name `*.example.com` then gets that set, which is its correct answer.

`synthesize` gives a `Synthesis`. That is a `Denied` with the denial, or a `Wildcard`. The
`Wildcard` holds the name, the type, the source of synthesis, the zone and the spans that prove that
no closer name exists. The spans cannot give the wildcard's records. So the caller leaves the read
of the spans first. It then reads the set of the type asked at `Wildcard::source` from the answer
cache, and calls `Wildcard::answer`. The two reads do not nest, so the span lock is never held
while the answer cache is locked.

`Wildcard::answer` takes the set with the state and the time left of its entry. It refuses a set
that the proof is not about:

- a set that is not Secure, because a set of another state must not borrow a Secure proof
- a set at another owner, or of another type
- a set with no signature, or with a signature of another signer than the zone
- a set whose signatures do not give the source of synthesis as their Labels field

The answer then carries the spans as its proof. It lives as long as the shortest of the spans and
of the time the set has left. A wildcard that holds a CNAME does not synthesize. The chain it starts
is a second question, and a query costs less than the code for it. RFC 4592 section 4 gives no
defined meaning to a DNAME, an SOA, an NS or a DS set at a wildcard. They do not synthesize either.

The synthesis tries the wildcard only where both denials fail. The NXDOMAIN plan must fail on the
wildcard itself, or on a span the store does not hold. Where it fails on a cut or a DNAME above the
name, no wildcard below that cut is the zone's, so nothing answers. An opt-out cover of the next
closer name proves nothing, as for NXDOMAIN. The NSEC3 read gives a closest encloser only where the
match is the parent of the covered name. That match must have no DNAME, and no NS without SOA.

For NSEC3 the wildcard answer needs the cover of the next closer name, and the read hashes the
source of synthesis as well. A name one label under the wildcard at 12 iterations hashes four names.
A deeper name needs a fifth hash, which passes the bound, and its query resolves.

**What the client gets.** An NXDOMAIN or NODATA with the SOA in the authority section. A client that
set DO also gets the spans and every signature the answer used, which is what the zone's own server
sends. Every record goes out with the least lifetime left among the records the answer used. So a
downstream cache never keeps a synthesized denial longer than the proof lives here. The state is
Secure, so `01-chain-of-trust.md` sets AD where its rules allow.

A query with CD (Checking Disabled) set gets synthesis like any other. `01-chain-of-trust.md` lets a
CD query read Secure entries, because they are the data the zone published. A span is that data,
and with DO set the client gets the records to check it for itself.

A synthesized answer claims no prefetch, and it is not written to the answer cache. The spans answer
the next query for the same name as well. A second copy only adds bytes, and a second lifetime to
keep equal.

### The reach of RFC 8020, with a proof

`denial_above` answers a name from an NXDOMAIN of an ancestor. It reads only denials the walk
stored with AA (Authoritative Answer), which is why the forwarding mode does not use it. That
does not change.

What changes is what it returns. The ancestor's `Denial` now carries its evidence and its state. A
proof that the ancestor does not exist also proves every name below it absent. With NSEC, every
name below the ancestor sorts inside the same gap, as the NSEC section showed. With NSEC3, the
closest encloser and the next closer name are the same for both names. So `denial_above` returns
the ancestor's evidence and state beside its SOA. A client that set DO gets that proof, and it
passes a downstream validator. A denial kept with no proof, which is every denial with validation
off, answers with its SOA alone, in the state it was kept with.

The forwarding mode gets the reach from spans instead. A Secure denial from a forwarder fills
spans, and spans answer the names below it, on the same route.

### The setting

```toml
# server.toml
# aggressive_nsec = true   # answer names a cached, validated NSEC or NSEC3 proves absent
```

On by default (ADR-049), as in Unbound, because RFC 8198 section 7 is written as a recommendation for every
validator. It is off where validation is off, whatever it says. Off, the store is empty and
nothing synthesizes. It moves no cache generation: nothing in the answer cache
depends on it, and a reload that turns it off empties the store.

There is one reason to turn it off. A name a zone just added stays absent here for up to three
hours. The zone's SOA MINIMUM can make that time shorter. RFC 8198 section 4 says the TTL of the proof is the
zone's own statement of how fast a new name starts to work. A flush of the name fixes one case
without turning the feature off.

### What an operator sees

- `dns_cache_synthesized_total`, labelled by `kind`: `nxdomain`, `nodata` and `wildcard`. It keeps
  the `dns_cache_` prefix the test in `cache::telemetry` holds names to.
- `dns_cache_span_bytes`, a gauge of the store's accounted bytes.
- `dns_dnssec_proofs_total`, labelled by `record` (`nsec`, `nsec3`, or `none` where the zone
  signed neither) and by `outcome` (`proven`, `opt_out`, `unverified` where a signature failed, and
  one value per `Unproven` variant). It counts one proof per denial that a Secure zone owes: the
  proof that decides an answer, and each proof of a zone cut. `01-chain-of-trust.md` sets the
  `dns_dnssec_` prefix for this phase.
- `dns_dnssec_nsec3_calls_total`, the SHA-1 calls spent. A rise in it with no rise in queries is a
  zone asking for work.
- The query log gains `Source::Synthesized`, with the label `synthesized`. A synthesized answer is
  not a hit of the answer cache, and the hit ratio stays the ratio of answers the cache held.
- `GET /api/cache` counts spans in its `totals`, and a flush answers how many zones lost theirs.

### What this file needs from the other five

| From                         | Needs                                                                                                                       |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `01-chain-of-trust.md`       | `Validation`, with the two variants `Unsigned::OptOut` and `Unsigned::Iterations` this file adds                            |
| `01-chain-of-trust.md`       | `plan`, the checks of `uses` and `finish` at the four places above, and one more server asked where `Missing` comes back    |
| `01-chain-of-trust.md`       | The stored signatures of a Secure set, so a DO client gets them. `Evidence` holds the same pairing for a denial             |
| `01-chain-of-trust.md`       | The signatures field of `RecordSet`, which `Evidence` reuses, and the DO rule of `Reached::keeps` for NSEC and NSEC3        |
| `01-chain-of-trust.md`       | The SOA of a denial judged as a set, with its `Verified::ttl` given to the lifetime rule                                    |
| `02-signature-validation.md` | `Verified` with `ttl`, `expiration` and `expansion`, and a call of `ZoneKeys::verify` for each set a proof uses             |
| `02-signature-validation.md` | `Name::canonical_cmp`, the order of RFC 4034 section 6.1, and the canonical form that keeps the case of an NSEC's next name |
| `02-signature-validation.md` | Its SHA-1 digest, for NSEC3 hashes, and `CryptoLimits::hashes` with `Limit::Hashes`                                         |
| `04-trust-anchors.md`        | `negative_anchors` on the policy, which says whether an active NTA covers a name                                            |
| `05-clock-sanity-gate.md`    | Whether the clock is trusted. Nothing fills spans while it is not, because each span's end comes from that clock            |
| `06-extended-dns-errors.md`  | Codes 6, 12 and 27 for the outcomes in the table above. It sends no code 29 for a synthesized answer                        |

### Differential testing against Unbound

The acceptance bar of this phase is Unbound. Its `aggressive-nsec` option is on in the test
configuration, so the two do the same work. A synthesized answer carries no Extended DNS Error
here. `06-extended-dns-errors.md` settles that it sends no code 29, "Synthesized". So on this point
the two servers give the same answer.

One known difference can stay, and it is written into the test. Where Unbound's iteration limit and
this one ever differ, the test names the zone. The first run checks the limit.

### What landed

Each RFC below has a row in `docs/00-project/03-rfc-index.md`. The status there is for the part
named here.

- RFC 8198 is `done`. The synthesis of sections 5.1 to 5.3 landed, for NSEC, NSEC3 and wildcards,
  with no answer from an opt-out range. So did the caps of section 5.4 and the input rule of
  section 9. The open benchmark measures the cost of an NSEC3 proof, and no section waits on it.
- RFC 7129 is `done`. It explains NSEC and NSEC3 denial, and each RFC 2119 keyword in it quotes
  another RFC. Its sections on signing, such as online signing, explain the work of phase 11.
- RFC 9077 is `partial`, with phases 07 and 11. Section 3.4 is the part of a resolver, and it
  landed. Sections 3.1 to 3.3 set the TTL that a signer gives NSEC and NSEC3, and phase 11 signs.
- RFC 5155 is `partial`. The wire format, the hash and the proofs of sections 8.4 to 8.7 landed.
  Phase 11 signs the NSEC3 chain.
- RFC 9276 is `partial`. Section 3.2, the rule for a validator, landed with code 27. Section 3.1 is
  for a signer, and phase 11 owns it. ADR-050 records the deviation from section 4.
- RFC 4035: this file follows sections 4.5, 5.2, 5.3.4 and 5.4, with section 4.5 as RFC 8198
  updates it. `01-chain-of-trust.md` and `02-signature-validation.md` name the other sections.
- RFC 6840: this file follows sections 4.1 to 4.4, for denials. `01-chain-of-trust.md` also
  follows sections 4.2 and 4.4, for the chain. It and `02-signature-validation.md` name the other
  sections.

## Tasks

- [x] `RecordType::NSEC`, `NSEC3` and `NSEC3PARAM`, and tests against hand-written values 47, 50
      and 51.
- [x] `TypeBitmap` in `dns-proto`: the parse with its two refusals, `contains`, `types` and
      `from_types`. Tests over hand-written bytes, and every type from 0 to 65535 through
      `from_types` and `contains`.
- [x] `RData::Nsec`, with the Next Domain Name read without following a pointer. `UnknownRdata::new`
      refuses NSEC.
- [x] `RData::Nsec3` and `RData::Nsec3Param`, with `Nsec3Hash`, `opt_out()` and `flags()`, and the
      two refusals. `UnknownRdata::new` refuses both types.
- [x] Seeds for `rdata_parse` and `record_parse`, one per type, and a regression input per refused
      shape. A test that each regression input fails to parse and does not panic.
- [x] `ariadne_core::Evidence`, with its constructor refusing other types and SOA signatures that do
      not cover type SOA (needs the signatures field of `RecordSet` from `01-chain-of-trust.md`).
      `Denial` gains `evidence`. The flood test and the size of `NameEntry` measured before and
      after, and recorded in this task. Measured on 2026-09-27: `Denial` went from 112 to 152
      bytes, inside the box of `Value`. `Value` stayed at 72, `NameEntry` at 176 and the shard's
      `Held` at 192. The flood tests pass unchanged.
- [x] `Signer::Unsigned { evidence: Evidence }` in `resolver::delegation`.
- [x] The reader of `step.rs` keeping the NSEC, NSEC3 and RRSIG sets of a denial, of a referral
      without DS, and of an answer. `cacheable` in the forwarder keeping them for a denial. The
      referral part landed with the DS set of `01-chain-of-trust.md`: `Signer::Unsigned` holds the
      NSEC and NSEC3 sets owned inside the zone asked. A walk denial holds its SOA with the SOA's
      signatures inside, and its NSEC and NSEC3 sets as `evidence`. An answer holds the RRSIG
      records over each record it keeps, and its evidence. The walk's reply writes all of it, so
      the cache and a client that set DO get it. A denial takes its sets from the zone of its SOA,
      in the walk and in the forwarder. So a server of a parent cannot attach the proof of another
      zone. The grouping is one pass through a map in `resolver::evidence`, of the types a proof
      reads, and no denial group opens past 16. The pipeline strips RRSIG, NSEC and NSEC3 from the
      authority section for a client without DO. A denial replayed from the cache leaves its
      evidence out, rather than give it its old TTL again. Review found the last four.
- [x] `resolver::denial`: `Claim`, `Plan`, `Proof`, `Unproven`, the grouping by signer, and the
      match to `Validation` with `Unsigned::OptOut` and `Unsigned::Iterations` (needs `Validation`
      from `01-chain-of-trust.md`).
- [x] The NSEC rules, with the ancestor delegation and DNAME tests, the ENT case, and the DS rule for
      the parent's NSEC (needs `Name::canonical_cmp` and `Verified` from
      `02-signature-validation.md`).
- [x] `resolver::nsec3`: base32hex decoding, the hash, the filter of four steps, and the top-down
      closest encloser search. Test vectors from RFC 5155 appendix A (needs SHA-1 from
      `02-signature-validation.md`).
- [x] The NSEC3 rules of the table, the opt-out result, and `MAX_ITERATIONS` at 150.
- [x] 2400 calls in `CryptoLimits::hashes`, with `Limit::Hashes`, and the memo of recent hashes
      (needs both from `02-signature-validation.md`). The bound and the charge landed with the
      budget of that file and the NSEC3 proof: each hash charges its iterations and one more. The
      memo moved from `nsec3::Chain` to `CryptoBudget`, which the walk and the chase already carry
      one of per resolution. It holds one salt and one iteration count, and it stops at 64 names.
- [x] A fuzz target `plan_denial` in `crates/resolver/fuzz/`. It builds claims and evidence from
      bytes, and asserts that `plan` never panics, never spends past its budget, and never names more
      than three sets in `uses`. Seeds from the RFC examples. The target list in `AGENTS.md` names it.
- [x] The lifetime of a proof, and a denial stored with the least of it, the RFC 2308 rule and the
      `Verified::ttl` of its SOA. `denial::denial_ttl` gives the number, with a test, and an
      opt-out proof takes it too. Storing a denial with it waits on the cache write of
      `01-chain-of-trust.md`, which takes the TTL `Judged` allows.
      What was built: `Chase::judge_denial` gives the lifetime to an opt-out proof as well as to a
      proven one. Before, an opt-out denial had no `Judged::ttl`, so the cache kept it for the SOA
      lifetime alone. An opt-out wildcard answer in `Chase::judge_signed` takes the least of its own
      lifetime and that of its proof, the same as a Secure one. The pipeline and the walk already
      gave `Judged::ttl` to `Cache::deny` through `Kept::with_ttl`.
      Two effects come with it. An opt-out denial now takes the SOA check as a proven one does, so
      a failed SOA signature makes it Bogus. Before, it returned Insecure before that check. A part
      of an answer that the chase did not judge alone takes the least `Judged::ttl` of the walk.
      That can now be the lifetime of an opt-out set.
      Tests: the chase judges the RFC 5155 appendix B.1 NXDOMAIN with and without opt-out, and the
      appendix B.4 wildcard answer. Each lives the 60 seconds of its NSEC3 records, and the B.1
      reply with a changed SOA is `Bogus(Fault::Signature)`. A cache test holds the contract that
      the chase feeds: `Cache::deny` stores a Secure and an opt-out denial for 60 seconds where the
      SOA allows 300.
- [x] `plan` and `Plan::verify` called at the four places of `01-chain-of-trust.md`
      (needs that file's validation step). `Chase` calls them for a denial, for DS at a cut, and for
      a wildcard answer. `denial::proof_zone` names the zone of a proof before its plan. One more
      server asked where `Missing` comes back is part of the walk's driver in that file.
- [x] `Iterator::shortened` believing a `Proven` denial of a shortened name in both modes, and
      never noting one in `Disbelieved`. What was built: `Iteration::shortened` judges the denial
      with the chase of `01-chain-of-trust.md`. A Secure one is believed and stored, and the
      fallback is not spent. The `relaxed` mode stores only a Secure one. An `OptOut` or unproven
      one runs the fallback as before.
- [x] `ariadne_core::Via`, the type, in `crates/core/src/forward.rs`.
- [x] `Via` computed in `pipeline` from `Policy::route`. What was built: `Forwarder::via`, from
      the suffix of the forwarder that `Policy::route` picked. The fill is its first caller.
- [x] The fill. The chase gives the sets, the zone and the lifetime of each `Proven` or `OptOut`
      proof. The writer calls `Cache::fill_spans` with them and the `Via`. What was built:
      `DenialSets` on `Judged::spans`, and `resolver::learn`, called by the writer of the pipeline
      and by the walk for a shortened name. A pipeline test fills each route and reads neither from
      the other. A chase test holds that an opt-out proof gives its spans with the flag, and a
      synthesis test that a Bogus verdict fills nothing.
- [x] `cache::Spans`: the zones, the two ordered maps, `Canonical`, the fill, the lifetimes with
      `MAX_SPAN_TTL`, the route, the generation, and the bound of a sixteenth with a quarter per zone.
      What was built: the store, and the caps of RFC 8198 section 5.4 and RFC 9077 section 3.4. The
      synthesis of RFC 8198 section 5, the setting and the metrics are the tasks below. A span
      past its zone's quarter is refused, and the zone keeps what it holds.
- [x] `Cache::flush` removing spans by the three rules above, and the store emptied where the
      generation moves. What was built: `Cache::retire_spans`, called from `Service::reload`, and
      `Cache::reload` setting the new bound.
- [x] Synthesis for NSEC in `resolver`: NXDOMAIN, NODATA, and wildcard NODATA. What was built:
      `resolver::synthesis::synthesize` over the spans of one zone, and `Plan::recalled`. It gives
      an `ariadne_core::Denial` with its lifetime, which the read of `assemble` turns into a reply.
- [x] Synthesis for NSEC3 in `resolver`, with a budget of 64 calls per lookup and no answer from an
      opt-out cover. What was built: `nsec3_evidence` in `resolver::synthesis`, with
      `nsec3::charged_hash`, `nsec3::top_down` and `Link::of` shared with the proof of a reply.
      Tests over the zone of RFC 5155 appendix A hold NXDOMAIN, NODATA and wildcard NODATA. Others
      hold both opt-out cases, the bound of 64 and a zone of 150 iterations. At 12 iterations a
      hash costs 13 calls, so a lookup hashes four names at most.
- [x] A Secure wildcard answer also stored under its source of synthesis, and the wildcard answer
      synthesized from it. A wildcard CNAME does not synthesize. What was built:
      `RecordSet::into_source` and `RecordSet::expanded` in `ariadne_core`, the write in the plain
      cache loop of `pipeline`, and `Synthesis::Wildcard` with `Wildcard::answer` in `resolver`.
      The read of `assemble` that calls it is the next task.
- [x] Synthesis in the read of `assemble` before `denial_above`, with the stop at a known cut and at
      a DNAME, and no synthesis at or below an active negative trust anchor (needs
      `negative_anchors` from `04-trust-anchors.md`). What was built: `resolver::Aggressive`, taken
      by `assemble` and `assemble_reaching`, and `from_spans` in `resolver::assemble`. A DS
      question reads the parent's zone. `pipeline` builds `Aggressive` in `read` from the route,
      the validator's list of negative trust anchors, and a checked wall clock. Tests hold a flood
      of names, a wildcard, a chain, each stop, and a second name answered with no question
      upstream. The synthesis runs before `denial_above`, not after, because the read checks the
      spans against the name itself. The setting that turns it off came later, in the next task.
- [x] `denial_above` returning the ancestor's evidence and state with its SOA. What was built:
      `denial_above` in `resolver::assemble` gives the records of `proof_of` and the state of the
      hit, and `lookup` folds that state into the answer. A test holds a Secure NXDOMAIN of
      `foo.example.com` that answers `a.b.foo.example.com` with the SOA, the NSEC and their
      signatures, with the state Secure.
- [x] No span written while the clock gate says the clock is wrong (needs `05-clock-sanity-gate.md`).
      What was built: the chase gives `DenialSets` only under `Wall::Checked`. A test holds that an
      unconfirmed clock keeps the proof Secure and writes no span. So does a checked time that is
      not the time `Trust::system_time` gives.
- [x] `aggressive_nsec` in `server.toml`, read in `crates/config/src/raw.rs`, default true. A test
      that it moves no cache generation. What was built: `Validator::aggressive` in `resolver`,
      which the binary sets from `Server::aggressive_nsec`. It gates three places. The read of
      `pipeline` builds no `Aggressive` without it. Neither the writer of `pipeline` nor
      `Iteration::remember` gives a verdict to `learn`. A reload with it off calls
      `Cache::clear_spans`, because the setting moves no generation. The identity of the cache
      does not read it. Tests in `pipeline` hold the kept generation, the empty store, and a second
      name that goes upstream. A test in `resolver` holds that the walk fills no span.
- [x] `manual/configuration.md` gains the row for `aggressive_nsec`, in the same commit as the
      setting. It says what off does, and the delay a new name meets while it is on.
- [x] `Source::Synthesized` with the label `synthesized`, and `manual/query-log.md` naming it.
      What was built: `CachedAnswer::synthesized`, set where the spans give the answer. The
      `pipeline` reads it in `read_answer`, which sets the source and counts no hit for a span
      answer. A denial above the name stays `cache`, because it is an entry stored in the cache. A
      `pipeline` test holds the rows of a forwarded denial, a span answer and a hit, in that order,
      and the one hit among them. `dns_cache_synthesized_total` counts a span answer in its place.
      A `state` test holds `manual/query-log.md` to every label.
- [x] The four metrics, with the prefix test in `cache::telemetry` holding the two cache names.
      What was built: `read_answer` counts `dns_cache_synthesized_total`. The rcode and the SOA
      give the kind, because a denial at the end of an alias chain carries records too. A span
      answer with neither is `wildcard`. The task that publishes the cache size sets
      `dns_cache_span_bytes` every ten seconds.

      `charged_hash` counts the SHA-1 calls where the hash runs, so a name that the memo of one
      budget holds counts nothing. `dns_dnssec_crypto_limits_total` leaves the bounds of a span
      lookup out. This counter takes its calls, because they cost the same.

      `judge` counts the proof of an answer as it stores the item. So a chase that goes on after a
      question counts it once. A set with two signers counts the proof of the signer that decides.
      The review found the first version counting four proofs for one such set. The proof of a cut
      counts where `by_denial` decides the zone. A cut that the records do not prove counts only the
      second claim, NODATA for DS. A cut proof that fails its check counts, and so does the DS
      reply that the chase asks for after it.

      A Secure zone that signed no denial record counts `none` and `missing`. A proof whose zone is
      outside the zone asked counts nothing, because it is no proof of that zone. Two labels came
      out of the work: `unverified` for a signature that failed, and `none` for the record. The
      convention test in `resolver::telemetry` takes a digit, for `nsec3`. Tests in `resolver` and
      `pipeline` hold each count, and a deliberate break of each rule failed them.
- [x] `totals.spans` in `GET /api/cache` and the count of zones in a flush, with `manual/api.md`
      generated again.
      What was built: `cached::Totals` gains `SpanTotals`, and `cached::Flushed` gains `spans`.
      `SpanTotals` splits the zones of the current generation from the `older` ones, as
      `AnswerTotals` does, because a reload leaves zones that no lookup reaches. `Spans::totals`
      counts both and sums the bytes of each zone in one pass, so the zones and the bytes agree.
      `Cache::flush` answers a `Removed` with the names and the zones, and `DnsService::flush` adds
      the other stores. The cache answers no `Flushed`, because it cannot count the stores it does
      not own, and a zero there reads as nothing removed.
      `dns_cache_flushed_total` gains the store `spans`. The command line prints neither count, as
      it prints no links. A test in `pipeline` fills the spans of one zone, browses, flushes a name
      in it, and browses again.
- [x] `manual/troubleshooting.md` gains four cases. A reply with a malformed NSEC, NSEC3 or
      NSEC3PARAM now fails whole where it passed as opaque bytes, which the design of the records
      explains. That case joins the three below. A new name stays NXDOMAIN for a while, which is
      aggressive use, and a flush of the name ends it. A signed `com` name answers without AD, which
      is opt-out. A zone answers without AD and with code 27, which is its NSEC3 iteration count.
      What was built: four sections. The malformed record case names the two counters that show a
      dropped reply, because the client sees only SERVFAIL or a stale answer. The new name
      case names the source `synthesized`, the flush and `aggressive_nsec`. The opt-out case and
      the code 27 case name the `outcome` label of `dns_dnssec_proofs_total`. The code 27 case names
      the three answers and the unsigned child zone that need a denial, because `plan` stops each
      claim at `MAX_ITERATIONS`.
- [x] The Extended DNS Errors of the table attached where `06-extended-dns-errors.md` attaches codes
      (needs that file's option). What was built: `Validation::extended_error` in `core` already
      gave codes 6, 12 and 27 for the three states. The pipeline test
      `a_denial_carries_the_code_of_its_proof` sends 27 and 12 to the wire, fresh and from the
      cache. It also holds that a proven denial and an answer from its range carry no code. A test
      in `core` already holds code 6 and the text of each spent budget.
- [ ] A benchmark of the worst NSEC3 proof on the Raspberry Pi: 150 iterations, a salt of 255 octets,
      and the whole budget spent. Recorded in `docs/99-reference/benchmarks.md` with the commit.
- [x] The `description` of `cache` in its `Cargo.toml` names the span store, and the one of
      `resolver` names the denial proofs.
- [x] `docs/00-project/03-rfc-index.md`: RFC 5155, 7129, 8198 and 9077 move to `done` where every
      task above lands. RFC 9276 gains phase 07, and its row names the deviation from section 4.
      RFC 4035 and RFC 6840 name this file for their denial sections. What was built: two of the
      four moved to `done`. RFC 5155 and RFC 9077 stay `partial`, because phase 11 signs, and RFC
      9077 gains phase 11. RFC 9276 already listed phase 07. The index carries the status alone,
      so "What landed" names the parts and the deviation.
- [x] `docs/99-reference/glossary.md` gains the terms this file uses across phases: span, covers,
      closest encloser, next closer name, source of synthesis, opt-out, and empty non-terminal.
      What was built: five of the seven were there already. Covers and source of synthesis are
      the two new rows.

## Testing

**The wire, in `dns-proto`.** Each type parsed from hand-written bytes and compared field by field
with literals. A round trip of each, byte for byte, with trailing zero octets kept. Each refused
shape refused, and a message holding one refused as a whole. The RFC 4034 section 4.3 example NSEC
record parsed, with its bitmap read as A, MX, RRSIG, NSEC and type 1234.

**The proofs, in `resolver::denial`.** Every test builds evidence by hand, runs `plan`, and gives
`finish` hand-built `Verified` values. So no signature and no clock is involved. A test per claim
also gives `finish` a failed check for one set of `uses`, and the proof ends there.

- The example responses of RFC 4035 appendix B, one test each: name error, no data, wildcard
  expansion, wildcard no data, DS child zone no data, and the referral to an unsigned zone.
- The example responses of RFC 5155 appendix B, one test each: name error, no data, no data at an
  empty non-terminal, referral to an opt-out zone, wildcard expansion, wildcard no data, and DS child
  zone no data. The hashes of appendix A are asserted as literals first. The opt-out referral
  answers `OptOut`.
- **An NXDOMAIN without its wildcard record** answers `Missing`, for NSEC and for NSEC3.
- **A NODATA with the CNAME bit set** answers `Contradicted`. A reply with its CNAME removed is the
  attack of RFC 6840 section 4.3.
- **The parent's NSEC for a name below the cut** answers `AncestorDelegation`, for NXDOMAIN and for
  NODATA of type A. The same NSEC proves a NODATA for DS at the cut.
- **An NSEC with the DNAME bit** denies nothing below its owner.
- **An insecure delegation without the NS bit** answers `Missing`, which is the attack of RFC 6840
  section 4.4.
- **The child's apex NSEC for DS** proves nothing.
- **A zone of one name.** Its NSEC, whose next name is its owner, covers every other name.
- **The wrap.** The last NSEC of a zone covers a name after it, and the last NSEC3 covers a hash
  after its owner and a hash before the first owner.
- **Two parameter sets** answer `MixedParameters`, and flags of 2 or an algorithm of 2 are dropped.
- **Iterations 151** answer `Iterations` with no hash computed. The budget is unchanged after it.
- **The budget.** A reply that needs more hashes than are left answers `Budget`. The same reply with
  a fresh budget is proven.
- **Top-down and bottom-up agree.** A test implements the search of RFC 5155 section 8.3 as written,
  from the name up, and runs both over every appendix B reply and a set of generated chains. They
  give the same closest encloser everywhere, except that top-down never answers Secure where the
  other answers Insecure.
- **Signers are not mixed.** A reply with the parent's NSEC and the child's NSEC for one proof
  answers from the child's alone.

**The span store, in `cache`.** A clock the test controls, as in `01-serve-stale.md`.

- **A span answers a name it was never asked for.** A proven NXDOMAIN of `b.example` with the span
  `a.example` to `d.example`, then a lookup for `c.example` answers NXDOMAIN with that span and the
  SOA.
- **A span ends.** At the least of its four lifetimes, the lookup misses. One test per lifetime.
- **Another route misses.** A span proven on `Via::Upstream` does not answer a name whose route is
  `Via::Forward`. Two fills of one apex on two routes keep two zones.
- **The wall clock moved.** A span whose signature ends in an hour, then the wall clock moved two
  hours forward. The span answers nothing, although its `Instant` has not come.
- **Another generation misses.**
- **An opt-out cover answers nothing**, and an opt-out match answers NODATA.
- **A NSEC3 lookup stops at 64 calls** and answers "not proven". A zone of 150 iterations never
  synthesizes.
- **A flush of a new name** removes the zone's spans, and the name misses.
- **A zone at its quarter** refuses a new span and keeps the spans it proved.
- **A smaller bound** drops each zone past its new quarter, then the zones used least recently.
- **The store past its bound** drops the zone used least recently.

**Synthesis, in `resolver` and `pipeline`.** Each test has a fixture upstream it controls.

- **A random name flood.** A signed fixture zone with NSEC, one NXDOMAIN, then a thousand random
  names inside the same span. The fixture sees one query, and each client gets NXDOMAIN with the SOA.
- **The same with NSEC3 at zero iterations.**
- **A DO client gets the proof.** The synthesized answer carries the spans and their signatures, and
  the test checks them against the fixture's keys.
- **A wildcard.** A query that gets a wildcard answer, then a query for another name under the same
  wildcard. The fixture sees one query, and the second answer has the expanded owner, the wildcard's
  signature, and the span.
- **A CD query** gets the synthesized answer, with the proof where it set DO.
- **A negative trust anchor stops it.** A span of `example` does not answer a name under an active
  NTA, and the fixture sees the query.
- **A known cut stops it.** A span of `example` does not answer a name below a cut the delegation
  store holds.
- **Off.** With `aggressive_nsec = false`, the fixture sees every query.
- **The shortened name.** In `relaxed` mode, a proven NXDOMAIN of a shortened name ends the walk with
  no fallback, and the packet capture of the fixture shows no whole name.
- **The reach carries its proof.** In the recursive mode, a DO query for a name below a proven
  NXDOMAIN gets the ancestor's NSEC records. A `resolver` test holds this. The `pipeline` test
  needs a signed fixture in the recursive mode, and no fixture of that kind exists yet.

**Live, against the public tree.** These run by hand and in the nightly job, as the blocklist fetch
does, because the public tree changes.

```sh
dig @127.0.0.1 +dnssec does-not-exist-7f3a.        # root, NSEC: NXDOMAIN, AD set
dig @127.0.0.1 +dnssec does-not-exist-7f3a.com     # com, NSEC3 opt-out: NXDOMAIN, AD clear
dig @127.0.0.1 +dnssec com. TXT                    # NODATA at an apex: AD set
dig @127.0.0.1 +dnssec does-not-exist-7f3b.        # again: synthesized, query log says so
```

The test zones under `extended-dns-errors.com` publish one name per Extended DNS Error, NSEC3
iteration counts among them. The nightly job asks each name the phase names, and compares the
code and the state with Unbound's answer.

**The exit criterion.** An NXDOMAIN and a NODATA are asked of zones signed with NSEC and with NSEC3.
Each pair is asked with RSA, ECDSA (elliptic curve) and EdDSA (Edwards curve) keys, the three
families `02-signature-validation.md` names. That is twelve fixture zones. `ldns-signzone`
signs them once with a validity of ten years. They are checked in under
`crates/resolver/tests/zones/`, with the command in a README beside them. Each answer has AD set, and each one tampered with, by a
removed record or a changed bit, answers SERVFAIL.

## References

- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) section 4 - the NSEC record, and section
  6.1, the canonical order of names.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) sections 5.2, 5.3.4 and 5.4 - what an
  NSEC proves. Appendix B holds the example responses.
- [RFC 4592](https://datatracker.ietf.org/doc/html/rfc4592) section 3.3.1 - the closest encloser and
  the source of synthesis.
- [RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155) - NSEC3. Sections 3 to 6 hold the
  records, the hash and opt-out. Section 8 holds the validator rules and section 9.2 the AD bit.
  Appendices A and B hold the test vectors.
- [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) section 4 - the clarifications that
  close the attacks, and section 6.4, the empty bitmap.
- [RFC 7129](https://datatracker.ietf.org/doc/html/rfc7129) - an explanation of NSEC, NSEC3,
  wildcards and opt-out, with worked examples.
- [RFC 8198](https://datatracker.ietf.org/doc/html/rfc8198) - aggressive use of the cache after validation.
- [RFC 9077](https://datatracker.ietf.org/doc/html/rfc9077) - the TTL of NSEC and NSEC3, and its
  section 3.4, which replaces section 5.4 of RFC 8198.
- [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) - NSEC3 parameter guidance: section 3.2
  for validators, section 4 on one limit, appendix A for the measured limits.
- [RFC 8020](https://datatracker.ietf.org/doc/html/rfc8020) - the reach of an NXDOMAIN, which
  `denial_above` already reads.
- [RFC 4648](https://datatracker.ietf.org/doc/html/rfc4648) section 7 - base32hex.
- [CVE-2023-50868](https://www.cve.org/CVERecord?id=CVE-2023-50868) - CPU exhaustion through the
  NSEC3 closest encloser proof.
- ADR-001 (crypto from ring or RustCrypto), ADR-004 (generations), ADR-009 (validation state on
  every entry) and ADR-011 (enums, newtypes) in `00-project/02-decisions.md`.
- ADR-049 (aggressive use on by default, in a store keyed by zone and route), ADR-050 (NSEC3 past
  150 iterations is Insecure) and ADR-048 (the crypto budget, which holds the hash bound).
- `01-chain-of-trust.md`, `02-signature-validation.md`, `04-trust-anchors.md`,
  `05-clock-sanity-gate.md` and `06-extended-dns-errors.md` - the five files this one fits between.
- `02-forwarder-and-cache/03-negative-caching.md` - the denial entry and the SOA lifetime.
- `05-recursive-resolver/01-iterative-resolution.md` - `Signer` and the reader.
- `05-recursive-resolver/03-qname-minimization.md` - the fallback a proven denial ends.
- `06-advanced-cache/01-serve-stale.md`, `03-persistent-cache.md` and `04-cache-api.md` - what the
  span store is kept out of, and the flush it joins.
