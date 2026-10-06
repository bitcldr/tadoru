# Core Record Types

Tracked in [#4](https://github.com/bitcldr/tadoru/issues/4).

## What

Typed parsing and building of the RDATA (resource data) payload for the record
types needed by phases 01-05, plus lossless pass-through for every type we do
not know yet.

## Why

The message parser (file 01) treats RDATA as raw bytes. The server needs typed
access: the cache indexes by type, the forwarder rewrites TTLs, phase 04 serves
A/AAAA/CNAME from local zones. Unknown-type pass-through (RFC 3597) is what
keeps Tadoru from breaking when the world deploys a record type we never heard
of.

## Spec

### Types in this file

| Type          | Code | RDATA layout                                                                | Source                                                    |
| ------------- | ---- | --------------------------------------------------------------------------- | --------------------------------------------------------- |
| A             | 1    | 4 bytes, IPv4 address                                                       | RFC 1035 section 3.4.1                                    |
| NS            | 2    | one name (compressible)                                                     | RFC 1035 section 3.3.11                                   |
| CNAME         | 5    | one name (compressible)                                                     | RFC 1035 section 3.3.1                                    |
| SOA           | 6    | two names + 5 x u32 (serial, refresh, retry, expire, minimum)               | RFC 1035 section 3.3.13                                   |
| PTR           | 12   | one name (compressible)                                                     | RFC 1035 section 3.3.12                                   |
| MX            | 15   | u16 preference + one name (compressible)                                    | RFC 1035 section 3.3.9                                    |
| TXT           | 16   | one or more character-strings (1 length byte + bytes each)                  | RFC 1035 section 3.3.14                                   |
| AAAA          | 28   | 16 bytes, IPv6 address                                                      | [RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596) |
| SRV (service) | 33   | u16 priority + u16 weight + u16 port + one name (NOT compressible on write) | [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782) |
| OPT           | 41   | EDNS pseudo-record, own file (04-edns.md)                                   | RFC 6891                                                  |

The rest of the catalog (TLSA, CAA, SVCB/HTTPS, NAPTR, SSHFP, URI, APL, DNAME,
DNSSEC types) arrives with the phases that need them (07, 09) - the `RData` enum
is built to grow.

### Unknown types (RFC 3597)

- RDATA of an unknown type is opaque bytes: store, cache, and re-emit unchanged.
- Never decompress or compress names inside unknown RDATA (we cannot know if
  there are names in it).
- Zone-file text form uses the `\# <len> <hex>` generic encoding - relevant in
  phase 09, but the wire rule applies now.

### Compression in RDATA

Read and write are deliberately asymmetric.

**On read we accept compression in any type we recognize**, including SRV, even
though RFC 2782 says an SRV target must not be compressed. Two reasons: RFC 3597
section 4 expects well-known types to be decompressed on receipt, and refusing a
compressed target would break resolution against senders that emit one anyway.
Being strict here punishes our users for someone else's bug. This is a
deliberate leniency with a test recording it, not an oversight.

**On write we only compress names in the types RFC 3597 section 4 permits** (NS,
CNAME, SOA, PTR, MX here). SRV and everything newer is written out in full,
because a receiver that does not recognize the type cannot know a pointer is in
there and would copy the bytes verbatim into a corrupt record.

Names inside _unknown_ RDATA are never touched in either direction.

That last rule forces a subtlety. RFC 3597 defines "well-known" as the types RFC
1035 defines, and six of those carry names we would otherwise never parse: MD,
MF, MB, MG, MR, and MINFO. Left opaque, their bytes would be copied verbatim,
carrying any compression pointer inside them to a new offset where it points at
unrelated data. They are therefore parsed - not because anyone queries them, but
because passing them through unchanged is the corruption RFC 3597 section 4
warns about.

### Known limitation: dispatch ignores CLASS

RFC 1035 section 4.1.3 says RDATA is defined by TYPE **and** CLASS, and a
CHAOS-class A record holds a name plus a 16-bit address rather than an IPv4
address. We dispatch on TYPE alone.

This is deliberate. The only classes with divergent layouts are CH and HS, both
obsolete, and the only divergent type is A; CH is seen today solely as
`version.bind TXT CH`, where TXT is class-independent. A CH-class A record
reaching this parser produces a clean length-mismatch error rather than
corruption, and nothing in a resolver serving IN-class traffic would act on it.
Threading `(Class, RecordType)` through every signature to handle a record type
that has not been used in decades is not worth the cost. Revisit if we ever
serve a non-IN class.

## Design

Crate: `dns-proto`.

```rust
pub enum RData<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(Name<'a>),
    Ns(Name<'a>),
    Ptr(Name<'a>),
    Soa(Soa<'a>),
    Mx { preference: u16, exchange: Name<'a> },
    Txt(TxtData<'a>),                 // iterator over character-strings
    Srv { priority: u16, weight: u16, port: u16, target: Name<'a> },
    Unknown(UnknownRdata<'a>),   // private fields, validated constructor
}
```

`Unknown` wraps a struct with private fields rather than exposing them, so
`UnknownRdata::new` can refuse a type that has a typed variant. Left open,
outside code could build an `Unknown` claiming to be an A record with one byte
of payload, and `write` would emit it - an invalid state the type now makes
unrepresentable (ADR-011).

- Parse dispatch is a match on `RecordType`; anything unmatched lands in
  `Unknown` losslessly. This single arm is the RFC 3597 compliance.
- `Unknown` holds a `Cow`, not a borrowed slice. The bytes are borrowed from the
  packet in almost every case. The exception is a legacy type that RFC 3597
  section 4 says a receiver must decompress: RP, AFSDB, RT, PX, NAPTR, SIG, NXT,
  and KX. A payload of one of those that carried a compression pointer is rebuilt
  with the name written in full, because the pointer keeps the offset it had in
  the packet that arrived, and that offset means something else in the packet we
  write. A small layout table (`legacy_layout`) says where the names sit; it does
  not interpret the rest of the payload.
- A payload of one of those types that does not match its layout is **refused**,
  not kept. Keeping bytes we could not read looks like the careful choice and is
  not: an unresolved pointer among them still means one thing in the packet that
  arrived and another in the packet we write, so the record would change meaning
  as it passed through. The fuzzer found this. The first version fell back to the
  raw bytes, and `message_parse` produced a payload that parsed to one value and
  reparsed to another. A type outside the list stays opaque, because there is no
  layout to read wrongly.
- A/AAAA convert to `std::net::Ipv4Addr`/`Ipv6Addr` - free, copy-sized, and
  gives Display for logs.
- `SOA` gets its own struct because it has seven fields. `TXT` gets one because
  its payload is a list of strings that has to be validated as a whole.

### Two bounds, not one

This is the design point of the file. `RData::parse` takes the **whole message**
plus the RDATA range, and applies a different bound to each kind of field:

| Field kind                                    | May read                    | Why                                                                             |
| --------------------------------------------- | --------------------------- | ------------------------------------------------------------------------------- |
| Fixed size (addresses, integers, TXT strings) | only inside the RDATA range | Reading past it would consume the next record's bytes                           |
| Names                                         | anywhere in the message     | A compression pointer aims outside the payload, usually at the question section |

A name is still not free to run long. Only the run of bytes **before its first
compression pointer** belongs to the payload, so that run is bounded by the
payload end and everything after a pointer is bounded by the message.
`Name::parse_within` takes that limit; a private `Reader` supplies it so no
individual field parser has to remember the rule.

Bounding during the read rather than checking afterwards matters. Check
afterwards and a name whose length byte lies about its size first walks into the
_next record_, and the error you get is decided by that record's bytes rather
than by the boundary that was actually violated. A test pins this down by
putting a reserved label type immediately after the payload.

Any API that hands a record parser only "its own" RDATA slice makes compressed
names inside RDATA impossible to resolve. That is the mistake this signature
avoids.

### Question-only types are rejected, not preserved

Types 251 to 255 are QTYPEs (query types): values legal in a question but never
the type of a stored record (RFC 1035 section 3.2.3).

| Value | Name  | Meaning                                                                                                                          |
| ----- | ----- | -------------------------------------------------------------------------------------------------------------------------------- |
| 251   | IXFR  | Incremental zone transfer request ([RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995))                                    |
| 252   | AXFR  | Full zone transfer request ([RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936))                                           |
| 253   | MAILB | Mailbox-related records. Obsolete, never used                                                                                    |
| 254   | MAILA | Mail agent for a domain. Obsolete, never used                                                                                    |
| 255   | ANY   | Every type held for this name. A server may answer minimally instead ([RFC 8482](https://datatracker.ietf.org/doc/html/rfc8482)) |

`RData::parse` refuses all five with `QuestionOnlyRecordType` rather than
keeping them as unknown records, because preserving one would let a peer inject
something later treated as zone or cache data. `UnknownRdata::new` refuses them
too.

These are questions, not records, so they are handled here rather than in
`RecordType` itself: the same values are perfectly valid in a question section.

### Exact fit, not "at least"

The fields must consume the payload exactly. Leftover bytes are an error, not
something to ignore: they mean the sender's idea of the record's shape differs
from ours, so whatever we did parse is suspect. `RdataLengthMismatch` reports
the declared and used lengths.

### Writing

`RData::write` emits every name in full and never compresses, for two reasons.
Compression needs the table of names already in the message, which belongs to
the message writer; and per RFC 3597 section 4 only the original RFC 1035 types
may carry compressed names in RDATA at all, so the writer needs a per-type
allowlist rather than a blanket rule.

A consequence worth remembering: writing a record whose name arrived compressed
produces **more** bytes than were read. RDLENGTH must therefore be computed from
what was written, never carried over from what was parsed.

## Tasks

- [x] `RData` enum, parse dispatch, `Unknown` fallback.
- [x] Each type: parse + write + at least one test vector.
- [x] Legacy name-bearing RFC 1035 types (MD, MF, MB, MG, MR, MINFO) parsed so
      their names decompress, per RFC 3597 section 4.
- [x] Compression-in-RDATA: parse a compressed name whose pointer leaves the
      payload.
- [x] RDLENGTH exact-fit validation tests.
- [x] Round-trip tests per type, including the unknown-type path.
- [x] Compress a name inside RDATA only for the types RFC 3597 section 4 permits,
      which are the ones RFC 1035 defines: NS, CNAME, PTR, SOA, MX, MINFO, and
      the legacy mail names. SRV and everything newer is written in full. The
      name is still recorded as a target, because the rule forbids a pointer
      inside such a payload, not a pointer that aims at one. The address record
      for an SRV target therefore costs two bytes.
- [x] Decompress the name fields of the legacy types RFC 3597 section 4 lists:
      RP, AFSDB, RT, PX, NAPTR, SIG, NXT, and KX. They still take the `Unknown`
      path, but a payload that carried a pointer is rebuilt with the name in
      full. Without that, the pointer keeps the offset it had in the packet that
      arrived, and that offset means something else in the packet we write, so
      the record resolves to the wrong name. A payload that does not match the
      layout is refused as malformed, because keeping an unresolved pointer would
      let the record change meaning as it passed through.
- [x] Presentation format (`Display`) for zone files, including TXT quoting and
      the RFC 3597 generic `\# <len> <hex>` form (needed by phase 09, not
      before). Closed by `09-authoritative-zones/02-record-catalog.md`: every variant of
      `RData` writes its master file form, and a test with no wildcard arm holds each one.

## Testing

- Hand-written payload vectors per type, with the field values asserted
  individually. Real `dig` captures come with `Message` in file 01: a capture is
  a whole packet, and there is nothing to feed a bare RDATA parser until the
  surrounding record exists.
- Variant assertions per type, not only byte round-trips. A round-trip alone
  passes even if a typed match arm is deleted, because the payload would travel
  through `Unknown` unchanged.
- The `Unknown` path: feed a TYPE64000 record, assert byte-identical
  re-emission, and assert that bytes which would be a compression pointer in a
  known type stay as data.
- Boundary tests: a fixed field stops at the declared end when more bytes
  follow; a name with a lying length byte fails at the payload boundary rather
  than reading the next record; leftover bytes produce `RdataLengthMismatch`.
- Property: parse then write then parse yields an equal value; the parser never
  panics on arbitrary payloads at arbitrary declared lengths.

## References

- [RFC 1035 section 3.3](https://datatracker.ietf.org/doc/html/rfc1035#section-3.3) -
  standard RRs
- [RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596) - AAAA
- [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782) - SRV
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) - unknown types
