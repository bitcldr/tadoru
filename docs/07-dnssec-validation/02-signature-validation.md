# Signature validation

Tracked in [#60](https://github.com/bitcldr/ariadne/issues/60).

## What

This file checks one signature over one set of records. The signature is an RRSIG (Resource Record
Signature) record. The key is a DNSKEY (DNS Public Key) record. Both come from DNSSEC (DNS Security
Extensions, [RFC 4033](https://datatracker.ietf.org/doc/html/rfc4033) and
[RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034)). The check answers one question: did a
key of this zone sign exactly these records, and is the signature valid now?

The check has four parts. It writes the records in the canonical form of RFC 4034 section 6, which
is the form the signer signed. It finds the key the signature names. It compares the validity window
of the signature with the clock. And it asks a crypto library whether the signature is correct.

This file also owns three small checks that the chain of trust uses. The first is the key tag, which
is a 16-bit number that names a key. The second is the digest check of a DS (Delegation Signer)
record, which links a child zone's key into its parent. The third is the list of algorithms this
server supports.

The last part is the bounds. A hostile zone can publish many keys and many signatures, so that a
validator tries every pair. The bounds stop that.

`01-chain-of-trust.md` owns everything around this check. It decides which zone's keys apply, it
walks from the trust anchor down, and it turns an outcome into a validation state.
`03-denial-of-existence.md` calls this check for each NSEC or NSEC3 record a proof uses.

## Why

A validating resolver is only as good as its signature check. A check that accepts a bad signature
turns the AD (Authenticated Data) bit into a lie. A check that refuses a good one turns a signed
zone into SERVFAIL (server failure) for every client. Both kinds of error come from small details:
the case of one letter in a name, the order of the records, or a time that wrapped around.

The phase exit criteria need three algorithm families:

- RSA (Rivest-Shamir-Adleman, [Wikipedia](<https://en.wikipedia.org/wiki/RSA_(cryptosystem)>)).
- ECDSA (Elliptic Curve Digital Signature Algorithm,
  [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605)).
- EdDSA (Edwards-curve Digital Signature Algorithm,
  [RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080)).

Most of the signed internet uses RSA with SHA-256 (Secure Hash Algorithm 2,
[Wikipedia](https://en.wikipedia.org/wiki/SHA-2)), or ECDSA P-256.

The bounds are the other half. The KeyTrap attack of 2023 is CVE-2023-50387
([NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-50387)). CVE means Common Vulnerabilities and
Exposures. The attack showed that one response can hold a validator for hours of CPU (central
processing unit) time. The zone published many keys with the same key tag and many signatures. A
validator that tries every key for every signature makes a number of crypto calls equal to the
product of the two. Every major validator shipped a limit. This server has its limits from the first
commit.

## Spec

Sources:

- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) sections 2, 3, 5, 6 and appendix B.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) sections 5.2 and 5.3.
- [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) sections 5.1 to 5.5, 5.11 and 5.12.
- The algorithms: [RFC 3110](https://datatracker.ietf.org/doc/html/rfc3110),
  [RFC 5702](https://datatracker.ietf.org/doc/html/rfc5702),
  [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605) and
  [RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080).
- The digests and SHA-1: [RFC 4509](https://datatracker.ietf.org/doc/html/rfc4509) and
  [RFC 9905](https://datatracker.ietf.org/doc/html/rfc9905).
- The [IANA](https://www.iana.org/) (Internet Assigned Numbers Authority) registry of
  [DNSSEC algorithm numbers](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml).

[RFC 9904](https://datatracker.ietf.org/doc/html/rfc9904) moved the algorithm requirements out of
RFC 8624 and into that registry.

### The DNSKEY record

RFC 4034 section 2.1 gives the payload: a 16-bit flags field, a protocol byte, an algorithm byte and
the public key.

- Bit 7 of the flags is the Zone Key flag. A key with this bit clear MUST NOT be used to check a
  signature over a record set (section 2.1.1).
- Bit 15 is the SEP (Secure Entry Point) flag. It is a hint for signers only. A validator MUST NOT
  change its behavior because of it (section 2.1.1).
- Bit 8 is the REVOKE flag of [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) section 2.1.
  A revoked key MUST NOT be used for anything except to check its own signature over the DNSKEY set.
- The protocol byte MUST be 3. A key with another value is invalid for signature checks (section
  2.1.2).

### The RRSIG record

RFC 4034 section 3.1 gives the payload, in this order:

- The type covered, the algorithm and the label count.
- The original TTL (time to live).
- The signature expiration and the signature inception.
- The key tag, the signer's name, and the signature.

A sender MUST NOT compress the signer's name (section 3.1.7). The section says nothing about a
receiver.

The label count is the number of labels in the owner name of the signed set. It does not count the
root label, and it does not count a leftmost `*` label (section 3.1.3). A label count smaller than
the owner's shows that a wildcard made the set.

The expiration and the inception are 32-bit counts of seconds since 1970. Section 3.1.5 says every
comparison MUST use serial number arithmetic. That is the arithmetic of
[RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982). The field wraps in 2106, and serial
arithmetic keeps a window valid across the wrap.

### The rules of one check

RFC 4035 section 5.3.1 lists what MUST be true before a signature authenticates a set:

1. The RRSIG and the set have the same owner name and the same class.
2. The signer's name is the zone that holds the set.
3. The type covered is the type of the set.
4. The owner name has at least as many labels as the label count.
5. The current time is at or after the inception, and at or before the expiration.
6. The DNSKEY has the signer's name as its owner, and the same algorithm and key tag as the RRSIG.
7. That DNSKEY is in the apex DNSKEY set of the zone, and its Zone Key flag is set.

Section 5.3.3 then limits how long the set is kept. Its TTL, and the TTL of the RRSIG, MUST be no
greater than the smallest of four values: the TTL of the set as received, the TTL of the RRSIG as
received, the original TTL field, and the time left before the expiration.

### The signed data

RFC 4035 section 5.3.2 and RFC 4034 section 3.1.8.1 build the bytes the signer signed:

- First the RRSIG payload without the signature. The signer's name is in canonical form.
- Then each record of the set, in canonical order. Each record is the owner name, the type, the
  class, the original TTL from the RRSIG, the payload length and the payload.
- The owner name is in canonical form. Where the label count is smaller than the owner's label
  count, the owner is `*.` followed by the rightmost labels of the owner, as many as the label count
  says.

RFC 4034 section 6 defines the canonical form:

- Section 6.1 orders names. Compare the labels from the right. Compare each label as a string of
  bytes, with the letters in lowercase. A string that is a prefix of another comes first.
- Section 6.2 writes a record. Every name is written in full, with no compression. The letters of
  the owner name are lowercase. The letters of the names inside the payload of some types are
  lowercase too. The TTL is the original TTL.
- Section 6.3 orders the records of a set by their canonical payload, as strings of bytes. A
  duplicate record is a protocol error. A validator that accepts one MUST remove all but one copy.

The list of types whose payload names are lowercased is in section 6.2, item 3. RFC 6840 section 5.1
corrects it. The names in an NSEC payload are not lowercased. The names in an RRSIG payload are.
HINFO holds no name, so its payload is not changed. The corrected list has 23 types:
`NS MD MF CNAME SOA MB MG MR PTR MINFO MX RP AFSDB RT SIG PX NXT NAPTR KX SRV DNAME A6 RRSIG`. A
type that is not on this list keeps its payload as it arrived
([RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 7).

### More than one signature

- RFC 6840 section 5.4 recommends that a resolver accepts any valid RRSIG as enough. A set is bogus
  only after every RRSIG failed. The section gives this as a recommendation, not a requirement.
- RFC 6840 section 5.11 recommends that a validator accepts any valid path. It MUST NOT require that
  every algorithm in the DNSKEY set works.
- RFC 6840 section 5.12: a validator MUST ignore an RRSIG whose key is not in the zone's DNSKEY set,
  and an RRSIG whose algorithm no key of the set has.

### The key tag

RFC 4034 appendix B computes the key tag over the whole DNSKEY payload. It adds the payload as
16-bit big-endian words, adds the carry back once, and keeps the low 16 bits. Algorithm 1 has a
different rule, and RFC 6840 section 5.5 corrects it. This server does not support algorithm 1, so
it does not need that rule.

The key tag is a hint. Two keys can have the same tag, so a validator tries each key with that tag.

### The algorithms

The middle column is the column "Implement for DNSSEC Validation" of the IANA registry.

| Number | Name               | Implement for validation | Here                               |
| ------ | ------------------ | ------------------------ | ---------------------------------- |
| 1      | RSAMD5             | `MUST NOT`               | Unsupported                        |
| 3      | DSA                | `MUST NOT`               | Unsupported                        |
| 5      | RSASHA1            | `MUST`                   | Built, and unsupported by default  |
| 6      | DSA-NSEC3-SHA1     | `MUST NOT`               | Unsupported                        |
| 7      | RSASHA1-NSEC3-SHA1 | `MUST`                   | Built, and unsupported by default  |
| 8      | RSASHA256          | `MUST`                   | Supported                          |
| 10     | RSASHA512          | `MUST`                   | Supported                          |
| 12     | ECC-GOST           | `MUST NOT`               | Unsupported                        |
| 13     | ECDSAP256SHA256    | `MUST`                   | Supported                          |
| 14     | ECDSAP384SHA384    | `RECOMMENDED`            | Supported                          |
| 15     | ED25519            | `RECOMMENDED`            | Supported                          |
| 16     | ED448              | `RECOMMENDED`            | Unsupported until a crate is ready |
| 17     | SM2SM3             | `MAY`                    | Unsupported                        |
| 18     | MLDSA44            | `MAY`                    | Unsupported                        |
| 23     | ECC-GOST12         | `MAY`                    | Unsupported                        |
| 253    | PRIVATEDNS         | `MAY`                    | Unsupported                        |
| 254    | PRIVATEOID         | `MAY`                    | Unsupported                        |

The formats of the keys and the signatures:

- RSA, from RFC 3110 section 2. The key is an exponent length, the exponent, and the modulus. The
  length is one byte, or a zero byte and then two bytes where the exponent is longer than 255 bytes.
  Leading zero bytes are forbidden in the exponent and in the modulus. The signature is PKCS #1 v1.5
  (Public-Key Cryptography Standards, [RFC 8017](https://datatracker.ietf.org/doc/html/rfc8017)
  section 8.2), as long as the modulus.
- RSA key sizes, from RFC 5702 section 2. An algorithm 8 key has 512 to 4096 bits. An algorithm 10
  key has 1024 to 4096 bits.
- ECDSA, from RFC 6605 section 4. The key is the point as `x` then `y`: 64 bytes for P-256 and 96
  bytes for P-384. The signature is `r` then `s`, with the same lengths. The hash is SHA-256 for
  P-256 and SHA-384 for P-384.
- Ed25519, from RFC 8080 sections 3 and 4. The key is 32 bytes and the signature 64 bytes. The
  signature is over the signed data itself, with no hash first.
- Ed448, from the same sections. The key is 57 bytes and the signature 114 bytes.

### An algorithm this server does not support

RFC 4035 section 5.2 covers a zone where no DS has an algorithm the validator supports. There is no
authenticated path from the parent to the child. The validator treats the zone as though the parent
proved that it has no DS set, which makes the zone insecure rather than bogus.

RFC 6840 section 5.2 extends the rule to the digest type. A DS with a digest type the validator does
not support MUST be treated like a DS with an unsupported algorithm. Where no DS is left, the zone
is unsigned.

RFC 6840 section 5.3 covers the private algorithms 253 and 254. A validator that supports no private
algorithm needs nothing special, and this server supports none.

RFC 9905 section 2 is about SHA-1. Implementations MUST keep the ability to check signatures of
algorithms 5 and 7. Operators of validating resolvers MUST treat them as unsupported. So a zone
signed only with them is insecure. The registry still lists validation of 5 and 7 as RECOMMENDED,
and RFC 9905 section 4 tells an operator how to keep it. The two rules together make it the
operator's choice, with the RFC's side as the default.

### The DS digest

RFC 4034 section 5.1.4 gives the digest: a hash of the canonical owner name of the DNSKEY, followed
by the DNSKEY payload. Section 5.2 says the key the DS names MUST be a zone key.

| Digest type | Hash              | Here        |
| ----------- | ----------------- | ----------- |
| 1           | SHA-1             | Supported   |
| 2           | SHA-256           | Supported   |
| 3           | GOST R 34.11-94   | Unsupported |
| 4           | SHA-384           | Supported   |
| 5           | GOST R 34.11-2012 | Unsupported |
| 6           | SM3               | Unsupported |

RFC 4509 section 3 recommends that a validator ignores a DS with a SHA-1 digest where the DS set
also holds a SHA-256 digest. That stops a downgrade to the weaker hash. The IANA registry still
lists validation with digest type 1 as RECOMMENDED after RFC 9905.

### What this file does not take

- Which zone's keys apply to a set, the walk from the trust anchor, and the validation states:
  `01-chain-of-trust.md`.
- Whether a wildcard answer is proved, which needs an NSEC or NSEC3 record: RFC 4035 section 5.3.4
  and `03-denial-of-existence.md`. The NSEC3 hash and its iteration limit are there too.
- The trust anchors and the rollover of RFC 5011: `04-trust-anchors.md`.
- The source of the current time, and the policy for a wrong clock: `05-clock-sanity-gate.md`.
- The Extended DNS Error codes: `06-extended-dns-errors.md`.

## Design

Two crates change, and one setting is new. `dns-proto` writes the canonical form, because that is
wire format and has no crypto in it. `resolver` holds the check, the key handling and the bounds.
One file in `resolver` is the only code that calls the crypto library. `config` reads the SHA-1
setting.

### Which crate verifies each algorithm

ADR-001 and ADR-037 allow crypto primitives from ring or RustCrypto, and nothing else. ADR-046
records the choice below.

| Algorithm             | Crate | Item                                                        |
| --------------------- | ----- | ----------------------------------------------------------- |
| 5 and 7, RSA SHA-1    | ring  | `signature::RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY`   |
| 8, RSA SHA-256        | ring  | `signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY` |
| 10, RSA SHA-512       | ring  | `signature::RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY` |
| 13, ECDSA P-256       | ring  | `signature::ECDSA_P256_SHA256_FIXED`                        |
| 14, ECDSA P-384       | ring  | `signature::ECDSA_P384_SHA384_FIXED`                        |
| 15, Ed25519           | ring  | `signature::ED25519`                                        |
| 16, Ed448             | none  | Unsupported                                                 |
| DS digests 1, 2 and 4 | ring  | `digest::SHA1_FOR_LEGACY_USE_ONLY`, `SHA256`, `SHA384`      |

The reasons for ring:

- It is in the build already. `rustls` pulls ring 0.17 for the blocklist fetch, and the workspace
  chose the ring provider because ADR-001 names it. The TLS stack already links ring's signature
  checks for certificates, so this use adds little to the binary.
- It has every algorithm the exit criteria need, in one crate that the TLS stack already trusts.
- Its `FIXED` ECDSA items read the signature as `r` then `s`. That is exactly the format of RFC 6605
  section 4, so no conversion to ASN.1 is needed.
- `RsaPublicKeyComponents` takes the modulus and the exponent as bytes, which is what RFC 3110
  gives. No key encoding is built on the way.

The `_1024_8192_` items take keys of 1024 bits and larger. The items without `LEGACY` in the name
start at 2048 bits, and many zones still sign with a 1024-bit key. The name says "legacy" because of
the key size, and the size is a decision of this file below.

Ed448 has no ring item. RustCrypto has `ed448-goldilocks`, and its versions since 0.14 are
pre-releases only, the newest on 2026-06-24. The last stable version, 0.9, came from another author
before RustCrypto adopted the crate. A pre-release crypto crate in a security check is a risk. The
registry lists Ed448 as RECOMMENDED rather than MUST, so this server does not take that risk. So
Ed448 is unsupported, and a zone signed only with Ed448 is insecure by the rule of RFC 4035 section
5.2. A task below waits for a stable release. The exit criterion names EdDSA, and Ed25519 is EdDSA.

The workspace `Cargo.toml` gains `ring = "0.17"`, the version `rustls` already locks. The comment
beside it names this file.

### Where the code lives

```
crates/dns-proto/src/canonical.rs   the canonical form and order of RFC 4034 section 6
crates/resolver/src/crypto.rs       the only file that names ring: keys, signatures, digests
crates/resolver/src/keys.rs         the keys of one zone, the key tag lookup, the DS match
crates/resolver/src/signature.rs    one check of one set, its outcome, and the bounds
crates/resolver/src/serial_time.rs  the 32-bit time of a signature, in serial order
```

`signature.rs` and `keys.rs` do no IO (input and output) and take no lock of their own. The two
counters go through the metrics recorder, which is the one shared thing they touch, and its cost
is small beside a crypto call. They take the time as an
argument and never read the clock. So every rule below is a unit test with a hand-written record,
and the fuzz target can reach every branch.

### The canonical form, in `dns-proto`

Three functions. Each writes into a buffer the caller owns, so a check that builds the signed data
for several signatures reuses one buffer.

```rust
impl Name<'_> {
    /// The name with every ASCII letter in lowercase, written in full (RFC 4034 section 6.2).
    pub fn write_canonical(&self, out: &mut Vec<u8>);

    /// The canonical order of RFC 4034 section 6.1.
    pub fn canonical_cmp(&self, other: &Name<'_>) -> core::cmp::Ordering;
}

impl RData<'_> {
    /// The payload in canonical form: the names of the listed types in lowercase, no compression.
    pub fn write_canonical(&self, out: &mut Vec<u8>) -> Result<(), ProtoError>;
}
```

`canonical_cmp` walks the labels from the right and compares each one with its letters in lowercase.
It lowercases only the bytes `A` to `Z`, because a label is bytes rather than text. A name is at
most 255 bytes, so it compares without allocating. It agrees with `PartialEq`: two names are `Equal`
exactly where `==` says they are the same. `03-denial-of-existence.md` uses this order to decide
whether an NSEC record covers a name.

`RData::write_canonical` matches every typed variant. `Ns`, `Cname`, `Ptr`, `Soa`, `Mx`, `Minfo`,
`MailName` and `Srv` write their names in lowercase. `A`, `Aaaa` and `Txt` write their bytes. The
typed variants that `01-chain-of-trust.md` and `03-denial-of-existence.md` add follow the corrected
list. An RRSIG writes its signer's name in lowercase. An NSEC writes its next name as it arrived.
DNSKEY, DS and NSEC3 hold no name.

`Unknown` payloads split in two:

- The legacy types of `legacy_layout` (RP, AFSDB, RT, KX, PX, SIG, NXT, NAPTR) are on the list. The
  parser already rebuilt their names in full, so the canonical writer reads the same layout and
  writes each name in lowercase. It reuses `legacy_layout`, so the two lists cannot drift apart.
- DNAME and A6 are on the list and have no layout yet. DNAME is one name. A6 is a prefix length, the
  address bits the prefix does not cover, and a name where the prefix length is not zero. Both are
  added to the canonical writer. A payload that does not read by its layout is an error, and the
  check reports the signature as malformed rather than guessing.
- Every other unknown type writes its bytes as they arrived, as RFC 3597 section 7 says.

Each name on the list is read from the payload alone, because an `Unknown` payload is kept apart from
its message. A pointer in it aims at the payload's own bytes, and it reads a name the sender never
wrote. So the writer refuses a name that holds a pointer, with `ProtoError::PointerInPayload`. The
parser already rebuilt the names of the legacy types in full, so only a DNAME or an A6 can meet this.
An A6 prefix longer than 128 bits is `ProtoError::A6PrefixTooLong`. On an error the buffer is as it
was.

HINFO is not on the list, which is the correction of RFC 6840 section 5.1. It is `Unknown` in this
crate, and it holds no name, so it writes its bytes.

This is in `dns-proto` because it is wire format with no crypto: the same function serves phase 11,
which signs the same bytes this phase checks. The crate stays free of IO, async and panics.

### The signed data

`signature.rs` builds the bytes of RFC 4035 section 5.3.2 in two steps, so the costly part runs once
per set rather than once per signature.

1. **The sorted payloads, once per set.** Each payload of the set is written in canonical form into
   its own buffer. The buffers are sorted as byte strings, and exact duplicates are dropped. The
   `[u8]` order of Rust is the order of RFC 4034 section 6.3: a shorter string that is a prefix of a
   longer one sorts first. `RecordSet::new` already dropped duplicates by `RData` equality. The
   second pass is on the canonical bytes, which is the form section 6.3 speaks about.
2. **The data of one signature.** The RRSIG payload without its signature, then for each sorted
   payload: the owner, the type, the class, the original TTL of this RRSIG, the length and the
   payload. The owner depends on the label count of this RRSIG, and the TTL on its original TTL, so
   these parts are written per signature. The step is a copy of bytes already built.

The first step waits for the first signature that reaches the crypto call. A set whose signatures
all fail the cheap checks costs no canonical form.

### The key tag, and the keys of one zone

The key tag is a method on the typed DNSKEY of `01-chain-of-trust.md`:

```rust
impl Dnskey<'_> {
    /// RFC 4034 appendix B, over the whole payload. Not correct for algorithm 1, which this
    /// server does not support.
    pub fn key_tag(&self) -> u16;
}
```

`keys.rs` reads a DNSKEY set into keys that are ready for the crypto call. It reads each key once,
however many signatures name it. Two types keep an unchecked key set apart from a checked one, so a
set cannot be verified with keys nobody authenticated:

```rust
/// The keys of one DNSKEY set, before anything proved the set. Only its own signatures are
/// checked with these.
pub struct CandidateKeys { zone: Name<'static>, keys: Vec<Key> }

/// The keys of a DNSKEY set that a DS or a trust anchor authenticated. Only these verify the
/// other sets of the zone.
pub struct ZoneKeys { zone: Name<'static>, keys: Vec<Key> }

struct Key {
    tag: u16,
    algorithm: Algorithm,
    /// The whole DNSKEY payload, for the DS digest.
    rdata: Box<[u8]>,
    /// The key ready for the crypto call, or why it is not usable.
    public: Result<PublicKey, Unusable>,
    revoked: bool,
}
```

`keys` is sorted by the tag and then the algorithm, so a signature finds its keys with a binary
search. A zone has two to four keys in practice. A hostile set of hundreds of keys costs one sort,
rather than one scan per signature.

`CandidateKeys::authenticate` is the only way to build a `ZoneKeys` from records that arrived on the
wire. `ZoneKeys::from_secure` builds one from a DNSKEY set that a store already holds as secure. It
is crate-private, and only the key store of `01-chain-of-trust.md` calls it.

A key is not usable for one of these reasons. The key stays in the list with its reason, because the
chain of trust and the Extended DNS Error both need the reason:

```rust
pub enum Unusable {
    /// The algorithm is not one this server supports: the table above.
    Algorithm(Algorithm),
    /// Algorithm 5 or 7, and `dnssec_sha1` is `insecure`.
    Sha1,
    /// The Zone Key flag is clear (RFC 4034 section 2.1.1).
    NotZoneKey,
    /// The protocol byte is not 3 (RFC 4034 section 2.1.2).
    Protocol,
    /// An RSA modulus outside 1024 to 4096 bits.
    KeySize,
    /// The key does not read by the format of its algorithm.
    Malformed,
}
```

A revoked key is not `Unusable`. It is a flag, because RFC 5011 needs one use of it: its own
signature over the DNSKEY set. `ZoneKeys::verify` never uses a revoked key. One call does, for
`04-trust-anchors.md`:

```rust
impl CandidateKeys {
    /// Whether this set revokes `anchor` (RFC 5011 section 2.1). True where the set holds a key
    /// with the owner, the algorithm and the public key of `anchor` and the REVOKE flag set, and
    /// that key's own signature over `set` passes.
    pub fn revocation(
        &self,
        anchor: &Dnskey<'_>,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<bool, CryptoLimit>;
}
```

The REVOKE flag is part of the payload, so it changes the key tag. The revoked key is found by its
public key rather than by the tag of the anchor. The signature is then checked under the tag the key
has now, with the flag set. A key whose owner, algorithm or public key differs from the anchor
revokes nothing.

### Reading a key: `crypto.rs`

```rust
/// A public key in the form the crypto call takes. An enum, because the set of algorithms is
/// closed here and each needs its own bytes (ADR-006, ADR-011).
enum PublicKey {
    Rsa { hash: RsaHash, modulus: Box<[u8]>, exponent: Box<[u8]> },
    /// 0x04, then x, then y: the uncompressed point ring reads.
    EcdsaP256(Box<[u8; 65]>),
    EcdsaP384(Box<[u8; 97]>),
    Ed25519([u8; 32]),
}

enum RsaHash { Sha1, Sha256, Sha512 }

impl PublicKey {
    fn read(algorithm: Algorithm, key: &[u8], support: Support) -> Result<Self, Unusable>;
    fn verify(&self, data: &[u8], signature: &[u8]) -> bool;
}

fn digest(digest_type: DigestType, data: &[u8]) -> Option<Digest>;
```

The rules of `read`:

- **RSA.** Read the exponent length, then the exponent, then the modulus. A zero leading byte in
  either is `Malformed`, which is the rule of RFC 3110. So is the three-byte length form with a
  length under 256, which RFC 3110 keeps for longer exponents. A modulus outside 1024 to 4096 bits
  is `KeySize`. An exponent under 3, an even exponent, and one above 2 to the power 33 less one are
  `Malformed`, because ring refuses each. Refused at the read, such a key spends no crypto call.
- **ECDSA.** Exactly 64 or 96 bytes, with the `0x04` byte put in front. Whether the point is on the
  curve is ring's test, in the crypto call.
- **Ed25519.** Exactly 32 bytes.

`verify` checks the signature length first: the modulus length for RSA, 64 or 96 for ECDSA, 64 for
Ed25519. A wrong length is a failed signature with no crypto call, and it costs nothing against the
bounds. The call to ring is the only place a signature is checked, and ring's errors carry no
detail, so `verify` answers a `bool`.

The two code points are newtypes in `dns-proto`, because both registries hold unassigned values that
must round-trip (`06-rust-style.md`): `Algorithm` and `DigestType`. Each has an associated constant
per registry entry above and a `Display` that names it. `01-chain-of-trust.md` puts them beside its
typed records.

### Which algorithms are supported: `Support`

```rust
/// What this server treats as supported. Built once per configuration generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support { sha1: Sha1 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sha1 {
    /// RFC 9905: algorithms 5 and 7 are unsupported, so a zone signed only with them is insecure.
    #[default]
    Insecure,
    /// Validate algorithms 5 and 7 as RFC 4034 did.
    Validate,
}

impl Support {
    pub const fn algorithm(self, algorithm: Algorithm) -> bool;
    pub const fn digest(self, digest: DigestType) -> bool;
}
```

Each of the two methods is one `match` with the table above in it. So the table in this file and the
code say the same thing. A test holds every number from 0 to 255 to the table.

The setting is `dnssec_sha1` in `server.toml`:

```toml
# server.toml
# dnssec_sha1 = "insecure"   # algorithms 5 and 7: "insecure" (RFC 9905) or "validate"
```

The words are the ones `[[forward]]` uses for `dnssec`, so one vocabulary covers both. The setting
decides whether an answer carries the AD bit, and whether a bad SHA-1 signature is SERVFAIL. So it
decides an answer. ADR-047 records it. It joins `AnswerIdentity` (ADR-040) and moves the cache
generation (ADR-004). A cached secure answer from a SHA-1 zone is then never served after the
operator turned SHA-1 off.

Under `insecure`, a zone is insecure where no DS of it names a supported algorithm. That is the rule
of RFC 4035 section 5.2 with algorithms 5 and 7 taken out of the table. The other case is a zone
with a DS for algorithm 8 and a DS for algorithm 5. One of its sets carries only an algorithm 5
signature. That set is bogus, not insecure. RFC 9905 section 2 says a response is insecure where no
supported algorithm passes it. Read by the response alone, an on-path attacker strips the algorithm
8 signatures and leaves the SHA-1 one, and the answer passes as insecure. RFC 6840 section 5.11 has
the zone sign every set with every algorithm of its DNSKEY set. So a set without the strong
signature is already a broken zone. This file reads RFC 9905 by the zone, with the path of RFC 4035
section 5.2.

DS digest type 1 is not under this setting. The registry still lists it as RECOMMENDED, and it is
the only digest some old delegations have. The downgrade rule below keeps it from weakening a DS set
that also has SHA-256.

A key under 1024 bits is `KeySize`, although RFC 5702 allows 512 bits for algorithm 8. ring does not
check a key that small. A DS that names such a key makes the zone bogus, not insecure. That is a
deviation from RFC 5702, and it fails closed on purpose. An insecure zone accepts any unsigned
answer, so an on-path attacker needs no work at all. A bogus zone accepts nothing. The operator
reaches such a zone with a negative trust anchor (`04-trust-anchors.md`), and the Extended DNS Error
names the key size. A key over 4096 bits is past the limit of RFC 5702 section 2, and it is
`KeySize` too. Keys under 1024 bits are rare in signed zones.

### The DS match

```rust
impl CandidateKeys {
    /// Which keys of this set the DS set `ds` names, by RFC 4034 section 5.2 and RFC 6840
    /// section 5.2. `ds` is authenticated already: the parent's keys verified it.
    pub fn match_ds(self, ds: &RecordSet) -> DsMatch;

    /// The same for a trust anchor given as DNSKEY records rather than DS records. A key matches
    /// only where its owner, algorithm and whole public key equal the anchor's. The key tag is
    /// never enough, because two keys can share one.
    pub fn match_anchor(self, anchors: &[Dnskey<'_>]) -> DsMatch;
}

pub enum DsMatch {
    /// At least one supported DS names a usable key of this set, and its digest matches.
    Matched(EntryKeys),
    /// No DS has an algorithm and a digest type this server supports. The zone is insecure
    /// (RFC 4035 section 5.2).
    Unsupported(UnsupportedWhy),
    /// A supported DS exists and none matches. The zone is bogus.
    Unmatched(Unmatched),
}

pub enum UnsupportedWhy { Algorithm(Algorithm), Digest(DigestType) }
pub enum Unmatched { NoKey, DigestMismatch, NotZoneKey, Revoked, KeySize, Malformed, Algorithm }

/// A candidate set with the keys a DS or an anchor matched in it. The matches consume the
/// candidates, so the positions cannot be read against another set, and `authenticate` never takes
/// a key nobody matched.
pub struct EntryKeys { candidates: CandidateKeys, keys: Vec<usize> }
```

The steps:

1. Drop each DS whose algorithm or digest type is unsupported. Where none is left, the answer is
   `Unsupported`, with the first reason found.
2. Where a DS of digest type 2 or 4 is left, drop every DS of digest type 1. That is RFC 4509
   section 3, and SHA-384 counts as SHA-256 does.
3. For each DS left, find the keys with its key tag and algorithm. For each one, compare the digest
   of that key with the DS digest. The digest is computed once per key and digest type, and kept, so
   a hostile DS set cannot make the same hash run twice.
4. A match with a key that is usable, not revoked and a zone key goes into `EntryKeys`.
5. With no entry key, the answer is `Unmatched`, with the reason of the nearest miss. A digest that
   matched a key without the Zone Key flag gives `NotZoneKey`, which is the case of Extended DNS
   Error 11. A digest that matched a key of the wrong size gives `KeySize`.

What was built differs from this plan in four points, and review asked for each:

- `CandidateKeys` keeps the `Support` it read its keys with, and both matches use it. So a key and
  a DS cannot be judged by two tables, and neither match takes a `Support` of its own.
- A set that is not the DS set of this zone, by type, owner or class, names no key. It fails closed
  as `Unmatched::NoKey`, rather than open as insecure.
- `match_anchor` compares the algorithm and the whole public key of every key, and never the tag.
  The tag is a checksum of the flags, so the same key with or without the Secure Entry Point flag
  has another tag.
- `match_anchor` never answers `Unsupported`. The operator named the anchors, so a set they cannot
  prove fails closed, as `04-trust-anchors.md` says. A matched key of an algorithm this server does
  not support is `Unmatched::Algorithm`.

The nearest miss ranks three distances: no key, then a key whose digest differs, then a matched key
that cannot enter. Within one distance, the first found stays. Review asked for the SHA-1 downgrade
of step 2 to run before step 1. RFC 4509 section 3 says nothing about the algorithm. That was
rejected. The downgrade guards against a weak digest of the same key. A SHA-256 DS of an
algorithm this server cannot use proves nothing. Dropping the usable SHA-1 DS for it makes the zone
insecure, which is weaker.

The number of digests is at most the keys times three digest types. A DNSKEY set fits in one message
of 65535 bytes, which holds about 900 keys at the least. That is under 3000 hashes of a few hundred
bytes each, a few milliseconds at the worst. No bound is needed beyond the message size.

### Checking one set: `ZoneKeys::verify`

```rust
impl ZoneKeys {
    /// Whether a signature in `signatures` by a key of this zone verifies `set` at `now`.
    ///
    /// `signatures` is the RRSIG set at the owner of `set`. It can hold signatures over other
    /// types, and those are skipped.
    pub fn verify(
        &self,
        set: &RecordSet,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<Verified, Unverified>;
}

impl EntryKeys {
    /// Authenticate the DNSKEY set the candidates came from. A signature counts only where its key
    /// is one the DS or the anchor matched (RFC 4035 section 5.3.1, and RFC 4035 section 5.2 for the
    /// DS link).
    pub fn authenticate(
        self,
        now: SerialTime,
        budget: &mut CryptoBudget,
    ) -> Result<(ZoneKeys, Verified), Unverified>;
}
```

The signatures are the ones the set holds, the box of ADR-045 that `01-chain-of-trust.md` gives
`RecordSet`. The first plan passed the RRSIG set as a second argument. What was built reads them
from the set. `RecordSet::with_signatures` already held each one to the owner, the class and the
type, and it folded their TTL into the TTL of the set. So the shape half of step 2 below is
true by construction, and the TTL of the RRSIG set is in the set's TTL.

Each RRSIG goes through the steps below in this order. The cheap checks come first, and only the
last step calls ring. The first signature that verifies ends the check. That is RFC 6840 section
5.4.

1. **The type.** An RRSIG whose type covered is not the type of the set is about another set. It is
   skipped and leaves no trace.
2. **The shape.** The owner and the class of the RRSIG set match the set. The owner is the signer's
   name or below it. The label count is not greater than the owner's count, with a leading `*` not
   counted. A failure here is `Malformed`.
3. **The key.** The signer's name is the zone of these keys, compared without case. Keys with the
   key tag and the algorithm of the RRSIG exist, usable and not revoked. Otherwise the signature is
   skipped as `NoKey`. That is RFC 6840 section 5.12: a signature by a key the zone does not have is
   ignored rather than held against the set. An RRSIG of an unsupported algorithm is also `NoKey`,
   because no usable key has that algorithm.
4. **The time.** Inception is at or before `now`, and `now` is at or before expiration, both by
   serial arithmetic. Otherwise the signature is `NotYetValid` or `Expired`.
5. **The crypto.** Build the signed data. Then, for each key with that tag and algorithm, spend one
   crypto call on `PublicKey::verify`, until one answers `true`.

Where no signature verifies, the outcome is the reason of the signature that got furthest down the
list. A signature that reached step 5 and failed beats one that expired. One that expired beats one
with no key. So the reason says the most useful thing about the set:

```rust
pub enum Unverified {
    /// No RRSIG covers the type of the set.
    NoSignature,
    /// No RRSIG names a usable key of this zone.
    NoKey,
    /// The shape of the RRSIG or of the set is wrong, or a payload does not have a canonical form.
    Malformed,
    Expired,
    NotYetValid,
    /// A signature reached ring and failed.
    Invalid,
    /// A bound was reached before any signature verified. See "The bounds".
    Spent(CryptoLimit),
}
```

On success:

```rust
pub struct Verified {
    /// The TTL the set and its signatures can be kept for (RFC 4035 section 5.3.3).
    pub ttl: Ttl,
    /// The expiration of the signature that verified, so a stale answer is never served as
    /// secure past it (`06-advanced-cache/01-serve-stale.md`).
    pub expiration: SerialTime,
    /// Whether a wildcard made this set, which `03-denial-of-existence.md` proves.
    pub expansion: Expansion,
    pub key_tag: u16,
    pub algorithm: Algorithm,
}

pub enum Expansion {
    /// The owner name is the name that was signed.
    None,
    /// The set was made from `*.` under this name: the rightmost labels of the owner, as many as
    /// the label count.
    Wildcard { closest_encloser: Name<'static> },
}
```

`ttl` is the smallest of the set's TTL, the TTL of the RRSIG set, the original TTL, and the seconds
from `now` to the expiration. Step 4 passed, so the time left is less than 2 to the power 31. So it
is always a valid `Ttl`.

`expiration` is that of the signature that verified. A second valid signature can expire later. The
check stops at the first one, so the number is the earlier date at worst. That is safe, because it
only makes the set leave the cache sooner.

Review of what was built found eight holes, and each is closed in the code:

- A signature of the wrong length fails before a call is reserved. Without this, eight short
  signatures spent `per_set`, and a good ninth one never reached ring. A later review found that
  the signed data was still built first, which is one copy of the set per signature. It is now
  built after the first key whose length matches, once the call is reserved.
- Step 2 also needs the label count at least the signer's. Without this, `example.com` can sign a
  wildcard at `*.com`.
- A set of another class than the keys is `NoKey`.
- `SerialTime::window` closes a window whose expiration is serially before its inception.
- An original TTL with its high bit set counts as zero, by RFC 2181 section 8. The raw value stays in
  the signed data.
- A canonical payload past 65535 bytes has no signed form, so the set is `Malformed`.
- A bound latches the moment a counter reaches it. Without this, a later set that spent no call was
  judged rather than spent.
- The usable keys of one tag and algorithm sort before the unusable ones, so a signature finds them
  with a binary search. Without this, hundreds of revoked keys of one tag cost every signature a
  scan.

A review of the release found two more. A bound of zero calls let one call through, because the
charge came before the test. `CryptoBudget::reserve` now tests first. And a set dropped its repeats
by a comparison of each with each, which grows with the square of the count. `RecordSet::new`,
`RecordSet::with_signatures` and the signers of `judge_set` use a hash set past 16 items. So the
record data types of `dns-proto` derive `Hash`. `Nsec` hashes its next name byte for byte, as its
equality reads it.

Review of `authenticate` and `revocation` found five more. `CandidateKeys` keeps the DNSKEY set
it was read from, so neither call takes a set. A caller cannot check one set and take the keys of
another. The matches consume the candidates and return `EntryKeys` with them inside, so the
positions of one set cannot mark the keys of another. `revocation` answers `Err(CryptoLimit)` where a
bound ended the check. Signatures planted before the real one can spend the set's calls, and a
"no" keeps a revoked anchor in use. `check` tests the signer before it looks for keys. And
`revocation` tries every revoked key with the anchor's public key, because two can differ in their
other flags.

`authenticate` runs the same steps with two changes. The owner of the set is the zone. And the
signature must be by one of `entry`, which holds the keys the DS or the anchor matched. On success
the whole set becomes `ZoneKeys`, the other keys included, because the key that signed the set
vouches for all of it. The DNSKEY set cannot come from a wildcard, so `Expansion::Wildcard` there is
`Malformed`.

### The time

```rust
/// A moment in the 32-bit form of RFC 4034 section 3.1.5: seconds since 1970, modulo 2 to the
/// power 32, compared by serial number arithmetic (RFC 1982 section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerialTime(u32);

impl SerialTime {
    /// The low 32 bits of a Unix time.
    pub const fn from_unix(seconds: u64) -> Self;
    /// `None` where the two are exactly 2 to the power 31 apart, which RFC 1982 leaves undefined.
    pub fn serial_cmp(self, other: Self) -> Option<core::cmp::Ordering>;
    /// Where `self` stands against a validity window. It fails closed: no order is outside.
    pub fn window(self, inception: Self, expiration: Self) -> Window;
}

pub enum Window {
    Open { left: u32 },
    NotYet,
    Ended,
}
```

Step 4 reads `window` and nothing else, which review asked for. A caller that compares two
`Option<Ordering>` values by hand can let the undefined case through. And `until` alone counts the
long way round for a reversed order. So `until` is private, and nothing gives the number back.

`SerialTime` does not implement `Ord`. Serial order is not transitive over the whole circle, and an
`Ord` lets a sort produce nonsense. An undefined comparison fails step 4, so a signature at that
distance from the clock is not valid.

The check has no fudge for clock skew. Signers set the inception an hour or more in the past, so a
clock a few minutes slow still accepts a new signature. A clock that is hours wrong is the subject
of `05-clock-sanity-gate.md`. That file decides what `now` is, or that no check runs at all. This
file takes `now` as given.

### Wildcards and the label count

Step 2 compares the label count with the owner. The count of the owner leaves out a leading `*`
label, so a query for the literal name `*.example.com` is not a wildcard expansion. Where the label
count is smaller, the signed owner is `*.` and the rightmost labels. `Expansion::Wildcard` carries
the name under the `*`, which is the closest encloser of RFC 4592.

A valid signature over an expanded set proves only that the wildcard exists. It does not prove that
the name asked for does not. That proof is RFC 4035 section 5.3.4, and `03-denial-of-existence.md`
owns it. `01-chain-of-trust.md` must not call a set with `Expansion::Wildcard` secure until that
proof passed.

### The bounds

A crypto call is one call to `PublicKey::verify`. An attacker spends a resolver's time on these
calls, so three numbers bound them:

| Bound      | Value | Counted over   | Reason for the number                                                                               |
| ---------- | ----- | -------------- | --------------------------------------------------------------------------------------------------- |
| `per_set`  | 8     | one set        | An algorithm rollover during a key rollover gives four valid signatures. Eight is twice that.       |
| `calls`    | 128   | one resolution | Twice the query bound of 64, because one reply can carry two signed sets, such as DS and NS.        |
| `failures` | 16    | one resolution | A failed call is pure waste. A real resolution fails one or two in a rollover. KeyTrap is failures. |
| `hashes`   | 2400  | one resolution | The SHA-1 calls of NSEC3 hashing. `03-denial-of-existence.md` sets the number and gives its reason. |

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoLimits { pub per_set: u32, pub calls: u32, pub failures: u32, pub hashes: u32 }

/// What one resolution spent on crypto calls. Shared by every set the resolution validates, the way
/// `Walk` is shared by every nested lookup. It carries the NSEC3 hashes of the resolution too.
#[derive(Debug)]
pub struct CryptoBudget { limits: CryptoLimits, calls: u32, failures: u32, hashes: u32, memo: Memo }

impl CryptoBudget {
    /// Reserve `count` SHA-1 calls for NSEC3 hashing. One hash of a name costs its iterations plus
    /// one. `Err` where the reservation passes `hashes`, and then nothing is charged.
    pub fn hash(&mut self, count: u32) -> Result<(), CryptoLimit>;
}

/// In `ariadne_core`, beside `Fault`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoLimit { PerSet, Calls, Failures, Hashes }
```

The first three bounds are this file's. `hashes` is here because one budget covers all the crypto a
resolution spends, and one `CryptoLimit` names every bound. `CryptoLimit` is in `core`, because
`Fault::Budget` carries it and the text of Extended DNS Error 6 names it. It was `Limit` in
`resolver` until `06-extended-dns-errors.md` needed the bound in the state.
`03-denial-of-existence.md` owns the number and the calls that charge it. A signature check never charges `hashes`, and an NSEC3 hash never
charges `calls`. The budget holds the memo of NSEC3 hashes for the same reason: the work is the
resolution's, so a name that two proofs hash costs one charge. `nsec3::Memo` is the type, and
`03-denial-of-existence.md` gives its rules.

The rules:

- A call is reserved before it is made, as `Walk::permit` reserves an exchange. A bound is never
  passed by one.
- Where a bound is reached, the set is `Unverified::Spent`, and no more crypto runs for it. After
  `Calls`, `Failures` or `Hashes`, the resolution stops its checks. Every later set of the same
  resolution is `Spent` too, at no cost.
- A skipped signature costs no crypto call. Steps 1 to 4 are comparisons and a binary search. The
  size of the message bounds their cost. So a hostile response with a thousand signatures of unknown
  keys costs a thousand comparisons, not a thousand crypto calls.
- The forwarding mode runs the same checks, and it fetches keys through the upstream. One question
  there gets one `CryptoBudget` with the same limits.

What KeyTrap does against these numbers: a set with 64 keys of one tag and 64 signatures costs 8
crypto calls and ends `Spent(PerSet)`. The worst any resolution spends is 128 calls. The most
expensive call is P-384, and not RSA at 4096 bits. ring checks one P-384 signature in 352 µs on the
development machine, an Apple M5 Pro, and a failed call costs the same. So 128 calls take about 45
milliseconds of CPU there. The first estimate of this file was 64 milliseconds on a Raspberry Pi 4,
from RSA at 4096 bits. The Pi number is still open. The rate limits of phase 05 and
`max_concurrent_resolutions` bound how many of those run at once. ADR-057 records the measurement,
and `docs/99-reference/benchmarks.md` holds the numbers.

RFC 6840 section 5.4 says to try every signature before a set is bogus. `per_set` can stop earlier,
and that is a deviation. It needs a set with more than eight signatures by keys of the zone that
fail before a good one. A zone that signs that way is broken or hostile. The deviation goes in the
RFC index row of RFC 6840.

A `Spent` set is `Bogus(Fault::Budget)` in `01-chain-of-trust.md`. The answer carries Extended DNS
Error 6, and its extra text names the limit, as `06-extended-dns-errors.md` writes it. The counter
`dns_dnssec_crypto_limits_total{limit}` keeps the exact limit for the operator. The limit is per
resolution, and a later resolution can pass with the keys cached. So the chain holds a Bogus of this
fault for the failure lifetime, and it keeps no key or zone conclusion from it. ADR-048 records the
bounds and this outcome.

### Where the work runs

`verify`, `authenticate` and `revocation` are synchronous, and they take no lock. The checks run
deep inside `Chase::next`, which is synchronous too, so a caller cannot reach a single call.
`Chase::next_blocking` runs one whole step of the chase on the blocking pool of tokio, with
`spawn_blocking`. The worker that holds the resolution waits for the result. The chase moves into
the job, and it comes back with what the step needs next. The first plan moved each call, and the
depth of the calls made that plan impossible.

The reason is the worst case. Eight failed P-384 calls hold a thread for 2.8 milliseconds on the
development machine. A Raspberry Pi has four cores, and a few hostile resolutions on the workers
stop the listeners for that long. The blocking pool keeps that cost off the threads that
read sockets. A resolution runs one step at a time, so `max_concurrent_resolutions` bounds the
threads this takes. The pool of tokio holds 512 threads and the setting allows 1024, so a busy
server can queue steps. The deadline bounds that wait.

The chase carries the `CryptoBudget`, so the budget moves with it. The step owns what it reads.
Each driver clones an `Arc` of the validator, of the anchors, of the chain store and of the flush
count. So the move copies no key and no record.

The cost of the move is a thread handoff, about 6.7 microseconds on the development machine. A set
costs one crypto call in almost every case, and one RSA call at 2048 bits takes 10.7 microseconds
there. So the handoff is a third to a half of a cheap step. A step that checks nothing and names a
question costs the handoff too, which is small beside the round trip of the question. The threshold
is 100 microseconds for the 99th percentile of one set on the Pi.

Under the threshold, the chase can run its steps on the worker. One P-384 set costs 352
microseconds on the development machine, three and a half times the threshold. An RSA key of 4096
bits with the largest exponent costs 121 microseconds. A check runs deep inside `Chase::next`, so a
step cannot send one costly set to the pool and keep the cheap ones. A step on the worker carries
every set it meets, P-384 included. So the steps stay on the blocking pool (ADR-057). The numbers
of the Pi and of x86 are still open.

The walk, the forwarder and the priming run every step this way. A panic in a step goes on in the
task that waits for it, as it did on the worker. The budget bounds a single step. A resolution
dropped during a step leaves the job to finish, inside the same budget. Where the runtime stops
before a job starts, tokio drops the job and the chase in it. The caller then waits until the
runtime drops it too, so no resolution goes on with a fresh budget.

The deadline is read between steps, and the wait for a step ends at it. A late step gives the
caller a chase whose budget is spent, and the caller ends on its deadline. So a full pool holds no
permit and no single flight past the deadline. A late step still in the queue is aborted, so it
never starts. A step that already runs cannot be stopped, and the size of the pool bounds those.
The walk passes the deadline on from a second server it asks, so a late step never keeps the first
reply. A late leader still hands its reply to the waiters, which check it with their own chase.

### What an operator sees

- `dnssec_sha1` in `server.toml`, with a row in `manual/configuration.md`.
- Two counters, both with the `dns_dnssec_` prefix.
  `dns_dnssec_crypto_calls_total{algorithm, result}` counts the calls to ring. `result` is `valid`
  or `invalid`, and `algorithm` is the mnemonic of the table.
  `dns_dnssec_crypto_limits_total{limit}` counts each bound reached, with `limit` as `per_set`,
  `calls`, `failures` or `hashes`. A budget made by `CryptoBudget::uncounted` counts nothing. The
  synthesis from the span store in `03-denial-of-existence.md` uses one, because it is not a
  resolution.
- The reason of each failure, as an Extended DNS Error (EDE) code that `06-extended-dns-errors.md`
  attaches.
- A trace line at debug level per failed set, with the owner, the type, the key tag and the reason.
  An operator who asks why a name is SERVFAIL reads which signature failed and how.

### What landed

The check is built and tested in `resolver`. The walk, the forwarder and the priming of
`01-chain-of-trust.md` check answers with it. Each RFC below is `partial` in the RFC index, for the
part named here, and the entry says what keeps it there. RFC 9905 is the exception, and it is
`done`.

- RFC 1982 section 3.2: `SerialTime` compares the times of a signature. Phase 10 uses the same
  arithmetic for zone serials, which is not built.
- RFC 5702 and RFC 6605: the keys and the signatures of RSA with SHA-2 and of ECDSA are read and
  checked, against the published vectors and a root zone capture. RFC 5702 stays `partial` for the
  deviation of the next entry. RFC 6605 stays `partial` because phase 11 signs zones with ECDSA.
- RFC 3110: RSA keys are read by its layout, and RSA/SHA-1 signatures are checked against a set
  signed for the test, because the RFC prints no vector. RFC 3110 section 3 and RFC 5702 section 2
  allow an RSA key of 512 bits for algorithms 5 and 8. This server takes 1024 bits at the least. That deviation fails closed, as "An
  algorithm this server does not support" says. Both rows stay `partial` while it stands.
- RFC 8080: Ed25519 is checked, against its vectors as erratum 4935 corrects them, which the RFC
  Editor accepted. Ed448 is not built.
- RFC 4034 and RFC 4035: the key tag, the canonical form, the signed data of section 5.3.2, and the
  checks of section 5.3.1. The walk of the chain and the states are `01-chain-of-trust.md`'s.
- RFC 4509: the DS match with SHA-256, and the SHA-1 downgrade rule. The rule runs after the drop of
  unsupported algorithms. RFC 4509 section 3 says nothing about the algorithm, and the DS match
  section gives the reason for the order. The rule also drops SHA-1 where a SHA-384 DS is left,
  which RFC 4509 does not ask for. The row stays `partial`, because phase 11 writes the DS record
  of a signed zone, which is RFC 4509 section 2.
- RFC 6840: sections 5.2, 5.4 and 5.12. `per_set` can stop before every signature is tried, the
  deviation from section 5.4 that "The bounds" names. The row stays `partial` for that deviation.
- RFC 9904: the algorithms follow the column "Implement for DNSSEC Validation" of the registry, as
  the table in "The algorithms" shows. Algorithms 5 and 7 are built and off by default, which RFC
  9905 asks of an operator. The row stays `partial` because Ed448 is `RECOMMENDED` there, and it is
  not built.
- RFC 9905: algorithms 5 and 7 are unsupported by default in `Support`. In `server.toml`,
  `dnssec_sha1 = "validate"` turns them on.
- RFC 5011 section 2.1: `CandidateKeys::revocation` reads a revocation. The rollover state machine
  is `04-trust-anchors.md`'s.

### What this file needs from the other five

**From `01-chain-of-trust.md`:**

- The typed records in `dns-proto`, with these accessors:
  - `Dnskey`: `flags`, `protocol`, `algorithm` and `public_key`.
  - `Ds`: `key_tag`, `algorithm`, `digest_type` and `digest`.
  - `Rrsig`: `type_covered`, `algorithm`, `labels`, `original_ttl`, `expiration`, `inception`,
    `key_tag`, `signer_name` and `signature`.
- The two newtypes `Algorithm` and `DigestType` beside them, and `DnskeyFlags` with `zone_key` and
  `revoke`.
- The receiver rule for the signer's name. The parser reads a compressed name, and
  `RData::write_compressed` writes it in full. The check writes it in canonical form, uncompressed
  and in lowercase, so the signed data is the same bytes either way.
- The choice of which `ZoneKeys` check a set. At a zone cut the owner is in two zones. The DS set
  belongs to the parent, and so does the NSEC or NSEC3 set of the parent side. Every other set at
  the child apex belongs to the child (RFC 4035 section 2.3 and section 5.3.1).
- Sets split by zone before the check. A response can carry the parent's NSEC and the child's NSEC
  at one owner. `RecordSet::new` merges records of one name, class and type, so the reader keeps the
  two apart by the signer's name of their signatures. A merged set fails against both zones.
- A key store that keeps a `ZoneKeys` per zone, built by `authenticate`, and rebuilt from a secure
  cached set with `ZoneKeys::from_secure`.
- One `CryptoBudget` per resolution, carried in `Walk`, and one per forwarded question. `Bound` of
  `walk.rs` gains a variant for `CryptoLimit`, or `Walk` reports it next to `Bound`. That file decides.
- The mapping from `DsMatch` and `Unverified` to the states of `01-chain-of-trust.md`. This file
  proposes the table below. `DsMatch::Matched(EntryKeys)` goes to `authenticate`, and
  `ZoneKeys::verify` answering `Verified` makes the set Secure.
- The TTL of `Verified` applied to the cached set, and its `expiration` stored for the serve-stale
  rule.
- No secure state for a set with `Expansion::Wildcard` before its denial proof.

| Outcome                                                                                | State                           |
| -------------------------------------------------------------------------------------- | ------------------------------- |
| `DsMatch::Unsupported(UnsupportedWhy::Algorithm)`                                      | `Insecure(Unsigned::Algorithm)` |
| `DsMatch::Unsupported(UnsupportedWhy::Digest)`                                         | `Insecure(Unsigned::Digest)`    |
| `Unmatched::NoKey`, `Unmatched::Revoked`, `Unmatched::Malformed`                       | `Bogus(Fault::DnskeyMissing)`   |
| `Unmatched::DigestMismatch`                                                            | `Bogus(Fault::DsMismatch)`      |
| `Unmatched::NotZoneKey`                                                                | `Bogus(Fault::NoZoneKey)`       |
| `Unmatched::KeySize(bits)`                                                             | `Bogus(Fault::KeySize(bits))`   |
| `Unverified::NoSignature`                                                              | `Bogus(Fault::RrsigsMissing)`   |
| `Unverified::NoKey`                                                                    | `Bogus(Fault::DnskeyMissing)`   |
| `Unverified::Invalid`, `Unverified::Malformed`                                         | `Bogus(Fault::Signature)`       |
| `Unverified::Expired`                                                                  | `Bogus(Fault::Expired)`         |
| `Unverified::NotYetValid`                                                              | `Bogus(Fault::NotYetValid)`     |
| `Unverified::Spent(limit)`                                                             | `Bogus(Fault::Budget(limit))`   |

**From `03-denial-of-existence.md`:**

- A call to `ZoneKeys::verify` for each NSEC or NSEC3 set that a proof uses, and for no other set in
  the response. A response can carry many signed sets that no proof needs, and each check costs
  crypto calls.
- The wildcard proof for `Expansion::Wildcard`, from `closest_encloser`.
- `Name::canonical_cmp` for the NSEC order. The typed NSEC writes its next name as it arrived, and
  the canonical writer keeps it that way (RFC 6840 section 5.1).
- `PartialEq` on the typed NSEC compares the next name with `Name::eq_exact`, case included.
  `RecordSet::new` drops a record equal to one it holds. With the case-folding `==` of `Name`, it
  drops an NSEC whose next name differs only in case. The canonical form keeps that difference, so
  the check dedups on the canonical bytes and needs both records kept until then.

**From `04-trust-anchors.md`:**

- An anchor as DS records, which go to `match_ds`, or as DNSKEY records, which go to `match_anchor`.
  The anchor is trusted, so it needs no signature of its own.
- The RFC 5011 checks call `CandidateKeys::revocation` for a key with the REVOKE flag. They call
  `authenticate` with the current anchor as the entry, which is how a new key first appears in a
  checked set.

**From `05-clock-sanity-gate.md`:**

- A `SerialTime` for `now`, or the decision to skip validation. This file never reads the clock.

**From `06-extended-dns-errors.md`:**

- The code for each outcome. This file proposes the table below. The extra text for `Spent` names
  the limit, so an operator can tell a hostile zone from a broken one. The extra text for
  `Unmatched::KeySize` names the key size.

| Outcome                                                  | Code | Name                               |
| -------------------------------------------------------- | ---- | ---------------------------------- |
| `UnsupportedWhy::Algorithm`                              | 1    | Unsupported DNSKEY Algorithm       |
| `UnsupportedWhy::Digest`                                 | 2    | Unsupported DS Digest Type         |
| `Expired`                                                | 7    | Signature Expired                  |
| `NotYetValid`                                            | 8    | Signature Not Yet Valid            |
| `NoKey`, `Unmatched::NoKey`, `Unmatched::DigestMismatch` | 9    | DNSKEY Missing                     |
| `NoSignature`                                            | 10   | RRSIGs Missing                     |
| `Unmatched::NotZoneKey`                                  | 11   | No Zone Key Bit Set                |
| `Unmatched::KeySize`                                     | 9    | DNSKEY Missing, with the size named |
| `Invalid`, `Malformed`                                   | 6    | DNSSEC Bogus                       |
| `Spent`                                                  | 6    | DNSSEC Bogus, with the limit named |

## Tasks

- [x] `ring = "0.17"` in the workspace `Cargo.toml`, with a comment naming this file, and in
      `crates/resolver/Cargo.toml`. `cargo tree` shows one ring, the one `rustls` locks.
- [x] `Name::write_canonical` and `Name::canonical_cmp` in `crates/dns-proto/src/canonical.rs`, with
      the example order of RFC 4034 section 6.1 as a test of hand-written names.
- [x] `RData::write_canonical` over every typed variant, the legacy layouts, DNAME and A6. HINFO and
      every other unknown type written as they arrived.
- [x] `RData::write_canonical` for the typed DNSSEC variants (needs the typed records from
      `01-chain-of-trust.md`, and the NSEC type from `03-denial-of-existence.md`). RRSIG, DNSKEY
      and DS landed with the task above, because the writer matches every variant. NSEC, NSEC3 and
      NSEC3PARAM landed with their types. An NSEC keeps the case of its Next Domain Name.
- [x] The fuzz target `canonical_write` in `crates/dns-proto/fuzz`, with seeds from each typed
      variant and each legacy type. It holds three properties. It never panics. The canonical form
      of a parsed canonical form is the same bytes. Two payloads that differ only in the case of a
      listed name write the same bytes.
- [x] `SerialTime` with `serial_cmp` and `until`, and tests across the wrap in 2106 and at the
      undefined distance.
- [x] `Algorithm` and `DigestType` constants and their `Display` (needs the types from
      `01-chain-of-trust.md`). They landed with the typed records of that file.
- [x] `Dnskey::key_tag` by RFC 4034 appendix B, tested on the published root keys, 20326 and 19036,
      and on the keys of RFC 5702 section 6 and RFC 6605 section 6 (needs the typed DNSKEY).
- [x] `crypto.rs`: `PublicKey::read` and `PublicKey::verify` for RSA, ECDSA and Ed25519, and
      `digest` for SHA-1, SHA-256 and SHA-384. The only file that names ring, and a test that greps
      the crate for `ring::` elsewhere.
- [x] Test vectors that pass: RFC 5702 section 6.2 (RSA/SHA-512, 1024 bits), RFC 6605 section 6
      (P-256 and P-384), RFC 8080 section 6.1 (Ed25519). Each with one bit of the signature flipped,
      which fails. RFC 5702 section 6.1 uses a 512-bit key, which reads as `KeySize`. An RSA/SHA-256
      vector of 2048 bits comes from the root zone, captured with its time fixed. An RSA/SHA-1
      vector comes from a zone signed for the test. The two Ed25519 vectors are the ones verified
      erratum 4935 corrects: the signatures RFC 8080 prints cover a label count of 3, which is
      wrong for `example.com`. The captures are in `crates/resolver/testdata/dnssec/`, and the
      RSA/SHA-1 set is signed with a key openssl made, which is not kept.
- [x] `Support` and `Sha1`, with a test over every algorithm number and every digest type from 0 to
      255 against the two tables.
- [x] `CandidateKeys::new`, the sorted keys and the `Unusable` reasons, each reason with a test.
- [x] `CandidateKeys::match_ds` and `match_anchor`, with the DS examples of RFC 4034 section 5.4
      (SHA-1), RFC 4509 section 2.3 (SHA-256) and RFC 6605 section 6 (SHA-384). One test each for
      the downgrade rule of RFC 4509 section 3 and an unsupported digest. One more for a DS that
      names a key without the Zone Key flag. One more for a DS that names a 768-bit key, which is
      `Unmatched::KeySize`. `match_anchor` with two keys of one tag and one algorithm, where only
      the one whose public key equals the anchor becomes an entry key.
- [x] The signed data of RFC 4035 section 5.3.2: the sort, the duplicates, the original TTL and the
      wildcard owner. Its test compares the bytes with a hand-written literal for a two-record set.
- [x] `ZoneKeys::verify` with the five steps in their order, `Verified` with its TTL and its
      expansion, and `Unverified` with the furthest reason. The same commit removes the
      `dead_code` allowance on `mod crypto` in `crates/resolver/src/lib.rs`.
- [x] `CandidateKeys::authenticate` building `ZoneKeys`, the revoked key refused there, and
      `CandidateKeys::revocation` for `04-trust-anchors.md`.
- [x] `CryptoLimits`, `CryptoBudget` and `CryptoLimit`, reserved before each call, and the
      resolution that stops validating after a bound (needs `Walk` to carry them, from
      `01-chain-of-trust.md`). `CryptoBudget::hash` and `CryptoLimit::Hashes` land in the same
      commit, with the default of 2400 from `03-denial-of-existence.md`. A test holds that a hash never charges `calls`.
      The types, the reservation, the stop after a bound and the hash landed with
      `ZoneKeys::verify`, with their tests. The resolution that carries one budget landed with the
      walk's driver of `01-chain-of-trust.md`. `Iteration::resolve` holds one `CryptoBudget`. Each
      chase takes it with `Chase::with_budget` and gives it back with `Chase::into_budget`. The
      forwarding driver lands with the same rule.
- [x] The callers run `verify` and `authenticate` on `spawn_blocking`, with the keys behind an
      `Arc` and the budget moved in and back (needs the callers in `01-chain-of-trust.md`).
      What was built: `Chase::next_blocking`, which the walk, the forwarder and the priming use
      for every step. The tests `a_step_runs_off_the_worker`,
      `a_panic_in_a_step_reaches_the_caller` and `a_late_step_leaves_a_spent_budget` hold it.
      The wait for a step ends at the deadline of the resolution. Found by review. `revocation`
      has no caller yet, so its part of this task moved to the anchor task of
      `04-trust-anchors.md`, which is its caller.
- [x] The forward takes the time its reply arrived before the chase of the reply, so the time a
      chase takes comes off each record (RFC 1035 section 3.2.1). `Answer::arrived` carries it
      to the store, and the records the client gets lose the same seconds. A failure hold is this
      server's own lifetime, so it starts at the store. Found by review.
- [x] The walk does the same, with the time its answer arrived. The walk joins records from
      several replies, so that time is the earliest of them. What was built: `Walk::note_arrived`
      keeps the earliest time of a reply that adds records to the answer. A referral adds none,
      so it does not count. A nested walk asks for the address of a server or for a set the chase
      needs, and its records are not in the answer. So when a nested walk ends, it puts the time
      back. Found by review. `Walked::arrived` carries the time to the pipeline, which ages the
      records and gives the time to the store, the same as for a forward. A denial from the cache
      counts from the time the walk reads it. The tests
      `the_earliest_reply_is_the_time_of_the_answer` and
      `a_joined_answer_takes_the_time_of_its_earliest_reply` hold the rule.
      `the_address_of_a_server_does_not_set_the_time` holds the nested walk, and
      `a_walked_answer_carries_the_time_it_arrived` holds the pipeline.
- [x] The KeyTrap test: a zone built by the test with 64 keys of one tag and 64 signatures. The set
      ends `Spent(PerSet)` after 8 calls to ring, and a resolution of eight such sets makes at most
      16 failed calls.
- [x] The fuzz target `signature_check` in `crates/resolver/fuzz`. It reads a DNSKEY set, an RRSIG
      set and a set from one input, and holds that the check never panics and never passes its
      bounds. Its seeds are written by the tests, the way `step_read`'s are. Each input runs under
      both `dnssec_sha1` words, so the RSA/SHA-1 keys reach the crypto. Found by review.
- [x] `dnssec_sha1` in `server.toml`, read in `crates/config/src/raw.rs` with the two words, carried
      into `Support`, in `AnswerIdentity`, and moving the cache generation. A test for each. The
      words are read by `ariadne_core::Dnssec::parse`, the parser of `[[forward]] dnssec`, so the
      two cannot spell one word two ways. `config::Sha1` is the setting and
      `resolver::Sha1` the rule, for the reason `config::Minimization` gives. The identity carries
      the word only where validation is on, and its byte form moved to 4. A validating
      `[[forward]]` keeps its store of links across a reload only under the same word. A link
      proved under `validate` judges a SHA-1 zone by keys that `insecure` cannot use. Found by
      review.
- [x] `manual/configuration.md` gains the `dnssec_sha1` row in the same commit as the setting. It
      says what "insecure" means for a SHA-1 zone: it answers, without the AD bit.
- [x] `manual/troubleshooting.md` gains four cases. A zone signed with SHA-1 answers without the AD
      bit, which is `dnssec_sha1`. A zone signed only with Ed448 does the same, and this server does
      not support Ed448 yet. Those two landed with `dnssec_sha1`, in one section. A name that is
      SERVFAIL with a note about a signature limit is a zone that publishes too many keys or
      signatures. A zone with an RSA key under 1024 bits is SERVFAIL with a note that names the
      size, and a negative trust anchor reaches it. What was built for the last case: the fault
      `Fault::KeySize(bits)`, which gives code 9 with a text that names the size. `Unusable` and
      `Unmatched` carry the size from the key to it. Before it, the DS match gave `DsMismatch`, and
      code 9 said nothing of the size. The test `a_ds_that_names_a_short_rsa_key_is_key_size` holds
      it. The same review found that the DS match gave `DsMismatch` for `NoKey`, `Revoked` and
      `Malformed`, against the table above. It now gives `DnskeyMissing`, and only
      `DigestMismatch` gives `DsMismatch`. Both are code 9, so a client sees no change. An anchor
      that matches a key of a wrong size still gives `DnskeyMissing`. That is a fault of the root
      keys, and the trust anchors own it.
- [x] The two counters in `resolver::telemetry`, with a test that holds their names to the
      `dns_dnssec_` prefix.
- [x] A criterion benchmark `signature` in `crates/resolver/benches`, one case per algorithm and RSA
      at 1024, 2048 and 4096 bits. What was built also has RSA at 4096 bits with the largest
      exponent, and three cases of the handoff. A `spent/` case per algorithm fails eight calls.
      ring signs with an RSA key of 2048 bits at the least and with the exponent 65537
      alone. So `signature.py` makes the keys and the signatures with openssl, and `signature.txt` holds them. The benchmark checks
      each case once before it times anything. The numbers of the development machine are in
      `docs/99-reference/benchmarks.md`. P-384 costs 352 µs there, over the threshold, so the steps
      stay on the blocking pool (ADR-057). criterion gives a mean, and not the 99th percentile that
      the threshold names.
- [ ] The numbers of the `signature` benchmark on the Raspberry Pi and on x86, in
      `docs/99-reference/benchmarks.md` with the commit hash. They replace the estimate of the Pi
      above (needs the Pi of the homelab deployment and an x86 host).
- [x] The `description` of the `resolver` crate names the signature check and says ring is its only
      crypto (shared with `01-chain-of-trust.md`, which changes the same sentence).
- [x] `docs/00-project/03-rfc-index.md`: RFC 3110, RFC 9904 and RFC 9905 gain rows. RFC 5702 and RFC
      6605 move to `done` where the tasks above land. RFC 8080 moves to `partial`, with Ed448
      missing. RFC 4509 moves with the DS match. RFC 6840 names the deviation of `per_set` in its
      owner file, which is this one. A row must not claim more than the server does. What was
      done: the rows exist, and RFC 9905 is `done`. The plan moved RFC 3110, 4509, 5702, 6605 and
      6840 to `done` once the drivers of `01-chain-of-trust.md` checked answers. The drivers landed,
      and each of those rows still stays `partial`. RFC 3110 and 5702 allow a key of 512 bits, and
      this server does not. RFC 4509 and 6605 have a signing part in phase 11. RFC 6840 has the
      deviation of `per_set`. RFC 9904 is `partial`, with Ed448 missing. RFC 4034 and 4035 also need
      the denials of `03-denial-of-existence.md`. RFC 8080 needs Ed448. RFC 5011 needs the state
      machine of `04-trust-anchors.md`. RFC 1982 needs the zone serials of phase 10. "What landed"
      says why for each row. The IANA registry also lists algorithm 18, MLDSA44, which the table
      now lists.
- [x] `docs/99-reference/glossary.md` gains the terms this file uses across the phase: DNSKEY, key
      tag, Zone Key flag, canonical form, signed data, serial time, crypto call, entry key, and
      KeyTrap.
- [ ] Ed448 through RustCrypto `ed448-goldilocks`, with the RFC 8080 section 6.2 vectors (needs a
      stable release of that crate, and an ADR that names it).

## Testing

Every test in `resolver` passes the time as a `SerialTime`. A signature from 2000 is tested at a
moment in 2015, and a wrap in 2106 costs nothing to test.

**The canonical form, in `dns-proto`.**

- **The order of RFC 4034 section 6.1.** The nine names of its example, shuffled, sort into the
  order the section prints.
- **Case folds only letters.** `\065` and `\097` compare as the same label. `\192` and `\224` do
  not.
- **`canonical_cmp` agrees with `==`.** Over the seeds of `name_parse`, `Equal` holds exactly where
  `==` does.
- **The listed names fold.** An MX, an SRV, an SOA and each legacy type with an uppercase name write
  the same bytes as with a lowercase one.
- **The others do not.** A TXT with uppercase letters and an unknown type 65280 keep their bytes.
  HINFO keeps its bytes (RFC 6840 section 5.1).
- **No compression.** An NS target that arrived as a pointer writes in full.

**The crypto, in `resolver`.**

- **Each published vector verifies**, and fails with one bit flipped in the signature, in the data
  or in the key.
- **Wrong lengths cost nothing.** An ECDSA P-256 signature of 63 bytes fails without a call to ring,
  and `CryptoBudget` is unchanged.
- **RSA edges.** A modulus with a leading zero byte, an exponent length of zero followed by two
  bytes, a 1023-bit modulus and a 4097-bit modulus each read as the reason above.
- **SHA-1 follows the setting.** An algorithm 8 zone and an algorithm 5 zone of the same records.
  Under `insecure`, the algorithm 5 keys are `Unusable::Sha1` and the DS match is `Unsupported`.
  Under `validate`, both pass.
- **A stripped strong signature is bogus.** A zone with DS records for algorithms 8 and 5, and a set
  that carries only its algorithm 5 signature. Under `insecure`, the set is `NoKey`, and the chain
  calls it bogus rather than insecure.
- **A small key fails closed.** A DS that names a 768-bit RSA key gives `Unmatched::KeySize`.

**The check, in `resolver`.**

- **The first valid signature wins.** A set has one invalid and one valid signature. With the
  invalid one first, the set passes after two crypto calls. With it second, the set passes after
  one.
- **A signature by an unknown key is ignored.** A valid signature and one with a key tag the zone
  lacks: the set passes after one crypto call.
- **Each step has its reason.** One test per variant of `Unverified`, each with a set built to fail
  at that step alone.
- **The furthest reason wins.** One expired signature and one with no key give `Expired`. One
  invalid and one expired give `Invalid`.
- **The time bounds.** A signature checked one second before its inception is `NotYetValid`, at its
  inception is valid, at its expiration is valid, and one second after is `Expired`.
- **The wrap.** A signature with inception in 2105 and expiration in 2107 is valid in 2106, where
  the expiration field is smaller than the inception field.
- **The TTL cap.** A set with TTL 86400, an original TTL of 3600 and 600 seconds before expiration
  gets a `Verified.ttl` of 600.
- **The wildcard.** A set at `a.b.example.com` with a label count of 2 verifies against a signature
  made over `*.example.com`, and `Expansion` names `example.com`. A label count of 4 is `Malformed`.
  A query for `*.example.com` itself, with a label count of 2, is `Expansion::None`.
- **Duplicates.** A set that arrived with one record twice verifies against a signature over one
  copy.
- **The signer is the zone.** A valid signature by the keys of `com` covers a set at `example.com`.
  The check with the keys of `example.com` gives `NoKey`. `01-chain-of-trust.md` never gives the
  keys of `com` for that set.
- **A revoked key.** A signature by a key with the REVOKE flag is `NoKey` for `verify`. `revocation`
  finds that key by the public key of the anchor, although its key tag changed, and accepts its
  signature over its own DNSKEY set. A key with the flag and another public key revokes nothing.
- **The typestate.** A `compile_fail` doc test builds a `ZoneKeys` outside the crate and does not
  compile. So no caller checks a set with keys nobody authenticated.

**The bounds.**

- **KeyTrap, one set.** The 64-by-64 zone above ends `Spent(PerSet)` after 8 calls, in under 10
  milliseconds on the CI (continuous integration) machine.
- **KeyTrap, one resolution.** Eight such sets in one resolution make 16 failed calls, and the rest
  are `Spent(Failures)` with no call.
- **A thousand unknown keys cost no crypto call.** A response with a thousand signatures that name
  keys the zone lacks ends `NoKey` with `CryptoBudget` at zero.
- **A real resolution fits.** The walk tests of phase 05 that resolve a signed chain, run with
  validation, spend under 16 crypto calls each.

**Live, and against Unbound.** These are `#[ignore]` tests that need the network, run by hand and
before the phase is called done:

- One name per supported algorithm, each answered with AD=1 by this server and by Unbound. The
  fixture names them and the algorithm each zone uses.
- The zones of [extended-dns-errors.com](https://extended-dns-errors.com/), which publishes one
  subdomain per failure: an expired signature, a signature not yet valid, a bad signature, a key
  without the Zone Key flag, an unsupported algorithm and an unsupported digest. Each answers with
  the state and the EDE code above. The test takes its names from the site at the time it is
  written.
- An Ed448 zone answers without AD and without SERVFAIL, which is the unsupported rule.

## References

- [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034) - the DNSKEY, RRSIG and DS records.
  Sections 2.1, 3.1 and 5.1 for their fields, section 6 for the canonical form, appendix B for the
  key tag.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) sections 5.2 and 5.3 - the rules of one
  check, the signed data, and the TTL cap.
- [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) sections 5.1 to 5.5, 5.11 and 5.12 - the
  corrected list of lowercased types, the unsupported digest, several signatures, and the keys a
  zone does not have.
- [RFC 3110](https://datatracker.ietf.org/doc/html/rfc3110) - the RSA key format.
- [RFC 5702](https://datatracker.ietf.org/doc/html/rfc5702) - RSA with SHA-256 and SHA-512, the key
  sizes, and the examples of section 6.
- [RFC 6605](https://datatracker.ietf.org/doc/html/rfc6605) - ECDSA P-256 and P-384, and the
  examples of section 6.
- [RFC 8080](https://datatracker.ietf.org/doc/html/rfc8080) - Ed25519 and Ed448, and the examples of
  section 6.
- [RFC 4509](https://datatracker.ietf.org/doc/html/rfc4509) - SHA-256 in DS records, and the
  downgrade rule of section 3.
- [RFC 9905](https://datatracker.ietf.org/doc/html/rfc9905) - SHA-1 signing algorithms deprecated.
- [RFC 9904](https://datatracker.ietf.org/doc/html/rfc9904) - the algorithm requirements move to the
  IANA registries.
- [IANA DNSSEC algorithm numbers](https://www.iana.org/assignments/dns-sec-alg-numbers/dns-sec-alg-numbers.xhtml)
  and [DS digest types](https://www.iana.org/assignments/ds-rr-types/ds-rr-types.xhtml).
- [RFC 1982](https://datatracker.ietf.org/doc/html/rfc1982) - serial number arithmetic.
- [RFC 5011](https://datatracker.ietf.org/doc/html/rfc5011) section 2.1 - the REVOKE flag.
- [CVE-2023-50387](https://nvd.nist.gov/vuln/detail/CVE-2023-50387) - KeyTrap, and the paper "The
  Harder You Try, The Harder You Fail" by Heftrig, Schulmann, Vogel and Waidner (ATHENE, 2024).
- [ring](https://docs.rs/ring/0.17) - `signature` and `digest`.
- ADR-046 (ring, and Ed448 unsupported), ADR-047 (SHA-1 insecure by default), ADR-048 (the crypto
  budget).
- ADR-001 and ADR-037 (the crypto crates), ADR-004 and ADR-040 (the cache generation and the answer
  identity), ADR-006 and ADR-011 (enums rather than traits) in `00-project/02-decisions.md`.
- `05-recursive-resolver/01-iterative-resolution.md` - `Walk` and the bounds of one resolution,
  which `CryptoBudget` follows.
- `06-advanced-cache/01-serve-stale.md` - the rule that a secure entry is not served past its
  signatures.
