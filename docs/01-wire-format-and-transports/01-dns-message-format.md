# DNS Message Format

Tracked in [#2](https://github.com/bitcldr/tadoru/issues/2).

## What

Parse bytes from the network into a DNS message structure, and build bytes from
a message structure. This is the foundation of everything: every query and every
answer passes through this code. It lives in the `dns-proto` crate, which does
no IO.

## Why

Nothing works without it. It is also the highest-risk parser in the project: it
reads untrusted bytes from the network at full line rate, so every mistake here
is either a crash, a security hole, or a performance problem.

## Spec

Source: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 4.

A DNS message has five parts, in this order. All numbers are big-endian.

```
+---------------------+
| Header              |  always present, always 12 bytes.
|                     |  Contains all four count fields.
+---------------------+
| Question            |  as many entries as the header's QDCOUNT says
+---------------------+
| Answer              |  as many records as the header's ANCOUNT says
+---------------------+
| Authority           |  as many records as the header's NSCOUNT says
+---------------------+
| Additional          |  as many records as the header's ARCOUNT says
+---------------------+
```

The counts live **in the header**, not in the sections they describe. A section
is just records laid end to end with nothing marking where it stops, so the only
way to know how many to read is the matching header field. Nothing separates one
section from the next either: the parser finishes reading ANCOUNT records and
whatever comes next is the authority section by position alone. That is why a
wrong count does not produce a missing record, it produces a misparse of
everything after it.

### Header (section 4.1.1)

```
                                1  1  1  1  1  1
  0  1  2  3  4  5  6  7  8  9  0  1  2  3  4  5
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                      ID                       |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|QR|   Opcode  |AA|TC|RD|RA| Z|AD|CD|   RCODE   |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    QDCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ANCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    NSCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
|                    ARCOUNT                    |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

- **ID**: 16-bit identifier. The client picks it; the response must echo it.
  Part of the spoofing defense later (RFC 5452).
- **QR**: 0 = query, 1 = response.
- **Opcode**: 0 = QUERY (standard), 4 = NOTIFY, 5 = UPDATE. Others get NOTIMP.
- **AA**: Authoritative Answer. We set it when answering from our own zones.
- **TC**: Truncated. Set when the answer did not fit the size limit; the client
  should retry over TCP.
- **RD**: Recursion Desired. Client asks us to recurse.
- **RA**: Recursion Available. We tell the client whether we offer recursion.
- **Z**: must be zero on send, ignored on receive.
- **AD / CD**: Authenticated Data / Checking Disabled. DNSSEC bits
  ([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035)). We parse them
  now, use them in phase 07.
- **RCODE**: 0 NOERROR, 1 FORMERR, 2 SERVFAIL, 3 NXDOMAIN, 4 NOTIMP, 5 REFUSED.
  Values above 15 exist only via EDNS (see the EDNS file).
- **QDCOUNT**: how many entries the question section holds. One in practice. The
  rule that anything else gets FORMERR is a **server policy, not a wire rule**:
  `Message` parses whatever count the bytes support, because QDCOUNT is
  structurally a count, and the request pipeline (`07-request-pipeline.md`)
  rejects what it will not serve. A permissive parser with an explicit policy
  lets a zone transfer tool or a test harness build messages the server itself
  would refuse.
- **ANCOUNT**: how many records the answer section holds.
- **NSCOUNT**: how many records the authority section holds. The name is
  historical - the section carries NS records for a delegation, but also the SOA
  record in a negative answer.
- **ARCOUNT**: how many records the additional section holds, including the EDNS
  OPT pseudo-record if there is one.

Each count is a plain 16-bit number in the header. On serialization they are
derived from the sections actually present, never set by hand, so a header
cannot promise records the message does not carry (see the Design section).

### Question (section 4.1.2)

```
QNAME  - a domain name (see the name compression file)
QTYPE  - 16-bit record type asked for (A = 1, AAAA = 28, ...)
QCLASS - 16-bit class; effectively always IN = 1
```

### Resource record (section 4.1.3)

Every record in the answer, authority, and additional sections has this shape.
RDATA is always last, and its length is declared by the field immediately before
it:

```
+--------------+----------+------------------------------------------------+
| NAME         | variable | the name this record is about, may be compressed|
| TYPE         | 2 bytes  | A, MX, TXT, ...                                 |
| CLASS        | 2 bytes  | IN                                              |
| TTL          | 4 bytes  | seconds this record may be cached               |
| RDLENGTH     | 2 bytes  | how many bytes of RDATA follow  ------------+   |
| RDATA        | RDLENGTH bytes | the payload  <------------------------+   |
+--------------+----------+------------------------------------------------+
```

Two consequences shape the parser:

- **RDATA has no terminator.** Its extent comes only from RDLENGTH. A wrong
  RDLENGTH therefore does not corrupt one record, it moves where the parser
  believes the _next_ record starts, which is the same failure the section
  counts cause at a larger scale.
- **RDATA's layout is decided by TYPE.** Four bytes are an IPv4 address in an A
  record and something else entirely elsewhere, which is why the payload parser
  is handed the type rather than guessing from length.

A worked example with real offsets, including a compression pointer that reaches
out of RDATA, is in `02-name-compression.md`.

### Where each wire field lives in the Rust types

Not every wire field becomes a struct field. Three are deliberately absent,
because storing them would allow two sources of truth for the same fact:

| Wire field           | Rust                                                 | Why                                                                                                       |
| -------------------- | ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| ID, flags            | `Header::id`, `Header::flags`                        | stored as-is                                                                                              |
| QDCOUNT and friends  | **absent from `Message`** - derived when writing     | a count is the length of a section, so storing one duplicates `questions.len()` and lets the two disagree |
| QNAME, QTYPE, QCLASS | `Question::name`, `qtype`, `qclass`                  | stored as-is; QTYPE and QCLASS are supersets, so question-only values are legal here                      |
| NAME, CLASS          | `Record::name`, `Record::class`                      | stored as-is                                                                                              |
| TYPE                 | **absent** - derived from `Record::record_type()`    | the type is a property of the payload; a stored copy could claim A over a payload holding a name          |
| TTL                  | `Record::ttl`, a plain `Ttl`                         | unconditionally a lifetime: OPT is the one type whose word means something else, and a `Record` can never be an OPT record |
| RDLENGTH             | **absent** - recomputed when writing                 | the writer decides for itself where a pointer goes, so the length that was read is the wrong length to write |
| RDATA                | `Record::rdata`, an `RData` enum                     | typed per known type, opaque and lossless for the rest (RFC 3597)                                         |

The absences are the interesting part. `Record` cannot describe a record whose
declared type disagrees with its payload, or whose declared length disagrees
with its bytes, because there is nowhere to put the disagreement.

### Why `Message` has no header field

`Message` holds `id` and `flags` rather than a `Header`, which surprises anyone
who knows the wire format, so the reasoning is worth stating.

The wire header has six fields but only two are data. The identifier and the
flags are chosen; the four counts _are_ the section lengths, written down.
Keeping a `Header` inside `Message` would store the same fact twice, and the
second copy goes stale the moment anything changes:

```rust
let mut response = Message::response_to(&query);
response.answers.push(record);

response.header.ancount()   // 0, while an answer sits in the vector
```

That is not a corner case. Building a response means constructing one and
pushing answers onto it, so the desynchronizing path is the ordinary path. The
bytes would still be right, because writing derives the counts either way; what
breaks is every in-memory read and every equality comparison, which is how the
round-trip test found it.

The alternative considered was a private `Header` field with accessors that
recompute counts on read. It keeps the familiar "message is a header plus four
sections" shape, at the cost of more code and of `Header` carrying four fields
that mean nothing in that context. Rejected as more machinery for the same
guarantee.

A header is still assembled, crate-privately, when a message is serialized. It
is not public API: callers want the identifier, the flags, or a section length,
and all three are directly available.

### Rules that matter to us

- Counts in the header are promises, not facts. A malicious packet can claim
  ANCOUNT=65535 with a 20-byte body. Parsing must trust remaining bytes, never
  counts.
- A response echoes the question section of the query.
- Unknown OPCODE: respond NOTIMP. Malformed packet: respond FORMERR if we can
  extract the ID, otherwise drop silently.
- Messages have no length field of their own: UDP gives the length via the
  datagram, TCP via a 2-byte prefix (see the TCP file).

## Design

Crate: `dns-proto`. No IO, no async, no tokio dependency.

### Types

```rust
pub struct Header {
    pub id: u16,
    pub flags: Flags,        // newtype over u16, accessors per bit
    qdcount: u16,            // questions promised
    ancount: u16,            // answer records
    nscount: u16,            // authority records, SOA included
    arcount: u16,            // additional records, OPT included
}

pub struct Question<'a> {
    pub name: Name<'a>,
    pub qtype: RecordType,   // a superset of TYPE
    pub qclass: Class,       // a superset of CLASS
}

pub struct Record<'a> {
    pub name: Name<'a>,
    pub class: Class,
    pub ttl: Ttl,            // always a lifetime: a Record is never OPT
    pub rdata: RData<'a>,    // parsed known types + opaque fallback
}

pub struct Message<'a> { ... }
```

Three things in that shape are deliberate.

**Names are the RFC's own, as one token.** `QDCOUNT` becomes `qdcount`, never
`qd_count`: an abbreviation the standard writes as one word stays one word, and
a split one sits badly beside `qtype`. The rule and the evidence behind it are
in `docs/00-project/06-rust-style.md`. Where the RFC name misleads, the doc
comment carries the warning: `nscount` counts the authority section, which holds
the SOA record of a negative answer and not only NS records.

**`Record` has no type field.** The type is a property of the payload, so
storing it separately would let the two disagree - a record claiming A over a
payload holding a name. `Record::record_type()` derives it from the payload, and
the written TYPE comes from there too.

**`Record` holds a plain `Ttl`, and cannot be an OPT record.** The 32-bit word in that
position is a lifetime for every resource record, but the OPT pseudo-record reuses it for
the extended response code, the EDNS version, and the DO flag (RFC 6891 section 6.1.3).
Reading that as a lifetime and applying the RFC 2181 rule below would zero the whole word
once the extended code reached 128, taking the version and flags with it.

Rather than give `Record` a field with two possible meanings, `Record::parse` refuses OPT
outright and `Message` routes it to `Edns` instead. Two things follow. The field is
unconditionally a lifetime, so no accessor has to return an option or a raw word. And the
answer and authority sections get their OPT check for free, since neither may contain one
and `Record::parse` is the only way in.

An earlier version did give `Record` a raw `u32` with an `Option<Ttl>` accessor, as
scaffolding until `Message` existed to lift OPT out. It is gone. Worth recording why the
obvious alternatives were not taken: storing `Option<Ttl>` would discard the OPT metadata
rather than reinterpret it, and a second field or a `Ttl | OptMetadata` enum would put
the discriminant in two places at once, the same contradiction removing the type field
eliminated.

### TTL: canonical on the way in

`Ttl` is a newtype whose invariant is the RFC 2181 section 8 rule: the top bit
is reserved, and a receiver treats any value with that bit set as zero rather
than as a lifetime of decades. `Ttl::new` refuses such a value; `Ttl::from_wire`
clamps it.

`Record::parse` applies the clamp **once, on the way in**, and stores the
canonical number. An earlier version stored the raw word and canonicalized on
write instead. That looked equivalent and was not: two records that differ only
in a TTL we both treat as zero compared unequal while producing identical bytes,
so parse-write-parse was not stable. The fuzzer found it within a minute. The
rule in `docs/00-project/06-rust-style.md` already said so - sanitize on the way
in, never as a step a later caller has to remember.

### The zero-copy decision

Parsing borrows from the input buffer (`&'a [u8]`) instead of copying into owned
`String`/`Vec`. The lifetime `'a` ties every parsed structure to the packet
buffer. This is the first serious borrow-checker exercise of the project: the
transport hands the pipeline a buffer, and the parsed `Message<'a>` must not
outlive it. Where the server needs to keep data (cache entries), it converts
explicitly to owned types (`Name<'static>` via a `to_owned()` step). Two
representations, one conversion point.

- `RecordType` is a `u16` newtype, not a Rust enum. Unknown types must flow
  through unchanged ([RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597));
  an enum would force a lossy `Unknown` bucket everywhere. Named constants
  (`RecordType::A`, `RecordType::AAAA`) give readability. `Opcode` and `Rcode`
  follow the same rule for the same reason.

### Flags: canonical newtype (implemented)

`Flags` wraps the wire `u16`. Two rules came out of an external review:

- **Canonicalize on parse.** `Flags::from_wire` clears the reserved Z bit, so
  every value that exists is safe to transmit. Relying on callers to sanitize
  before sending is a footgun, and there is no `From<u16>` because a conversion
  that silently changes the value should not look free.
- **The response code does not belong to `Flags`.** `Rcode` is a twelve-bit
  message-level value: four bits in the header, eight in the EDNS OPT record.
  `Flags` exposes only crate-private `rcode_low4` accessors; `Message` owns
  `rcode()` and `set_rcode()` and does the splitting. Setting an extended code
  with no OPT record is an error, never a silent truncation to a different
  valid-looking code.

Response construction inverts the default: `Flags::response_to(query)` inherits
only the opcode, RD, and CD. AA, TC, RA, AD, and the response code start cleared
and must be set deliberately, so untrusted client bits can never be reflected
back.

The section counts are readable but not publicly writable. A count is a claim
the sender makes, so `Header::response_to` starts every count at zero rather
than echoing the query's: on a malformed query answered with FORMERR, echoing
would promise questions the response does not carry. `Message` sets the counts
from the sections it actually holds, through a crate-private `set_counts`.

### Error and buffer conventions

- Parse errors are one enum (`ProtoError`) with position info; no panics, no
  `unwrap()` on network data. Clippy lint `unwrap_used` is denied in this crate.
- The writer takes `&mut Vec<u8>` (or a small builder over one) so response
  serialization reuses pooled buffers from the transport.

## Tasks

- [x] Crate skeleton, `ProtoError`, deny-unwrap lints.
- [x] `Header` + `Flags`: parse, write, unit tests with hand-built byte vectors.
- [x] `Opcode` and `Rcode` newtypes with constants and Display.
- [x] `RecordType` and `Class` newtypes with constants and Display.

`Name` (`02-name-compression.md`) and `RData` (`03-core-record-types.md`) have
both landed, so the next three are unblocked and should be done in this order.

- [x] `Question` parse/write: `Name` plus QTYPE and QCLASS.
- [x] `Record` parse/write: NAME, TYPE, CLASS, TTL, RDLENGTH, then
      `RData::parse` over the declared range. RDLENGTH is written as a
      placeholder and filled in from what the payload actually produced, never
      copied from the parsed value. The writer decides for itself where a
      pointer goes, so the length that was read is the wrong length to write.
- [x] `Ttl` newtype applying the RFC 2181 section 8 rule: a set top bit reads as
      zero.
- [x] `Message` parse/write: walk the four sections in count order, validating
      against remaining bytes rather than trusting the counts, and drive
      `set_counts` from the sections actually held.
- [x] Round-trip property test: parse(write(m)) == m, plus write idempotence, in the
      `message_parse` fuzz target.
- [x] `write_within` drops a whole set, wherever its records sit in the section.
      A record whose set reaches past the cut is left out even though it sits
      inside it. Compression makes one pass too few, because dropping a set can
      take away the pointer target of a record that stays, so the writer tries
      again with a smaller plan until it fits.
- [x] Bound how many times the truncating writer measures the message. It was an
      open loop, which a large message could make run once per record. It is now
      three attempts: everything, then the plan, then giving up the section that
      overflowed. The third cannot overflow in turn, and
      `giving_up_a_section_never_writes_more_than_keeping_part_of_it` checks that
      premise directly.
- [x] Settle whether a third attempt is reachable at all. It is, so it stays. A
      second is needed: dropping a set can take away the pointer target of a
      record that stays. The reasoning said a third cannot happen - dropping a set
      frees at least the bytes of the name it took away, so the records that stay
      cannot grow past what was freed - and 188 million fuzzed messages in 55
      minutes agreed. The reasoning did not cover the size limit of the offsets
      table (`MAX_ENTRIES`, 256), and that is where it fails. The dropped record
      holds entries in the first attempt, so later names go unrecorded and
      nobody points at them. Without it, the one label names take those entries,
      the table is full before the first record on the ten label name, and each of
      the four writes that name in full. The test
      `a_full_table_of_offsets_makes_the_second_attempt_overflow` builds one, in
      this order: an A record on a ten label name; 300 A records on one label
      names; four AAAA records on the ten label name; and last, a second A record
      on the ten label name. The last record is the one that overflows the first
      attempt, and its set is the one the cut drops, which takes the first A
      record with it. The limit is one byte under the whole message. Against
      the whole message, the second attempt leaves out 45 bytes of the first A
      record and 16 of the last, and adds 116 for the four AAAA records, so it
      ends 55 bytes over the whole message and 56 over the limit. Only the
      third attempt writes it. The same message with 100 one label names fits on
      the second. A compact message of 747 bytes does the same with two names of
      127 labels and one of one label in place of the 300. With the 4 control
      bytes of the `write_within` target in front, it is the 751 byte fuzz seed
      `third-attempt-full-offsets-table`. The fuzz assertion that failed on a
      third attempt is gone, since it would fail on a message that is correct. In
      its place, when `write_within` refuses a limit, the target asserts that the
      header, the question and the OPT record without its Extended DNS Errors do
      not fit, which is what the bound of three attempts rests on. The step
      stays, and the test pins it.
- [x] `write_within` puts the OPT record back where it was found, so a trailing
      TSIG record stays last (RFC 8945 section 5.2). `write` already did this.
- [x] `write_within` keeps the TC bit a message arrived with. It used to write
      `flags.with_truncated(truncated)` over whatever the message carried, so a
      truncated answer we forwarded advertised itself as complete.
- [x] Name compression on write. `Message::write` and `Message::write_within`
      own the table of names already written, because they are the only writers
      that see the whole message. Every other writer takes that table and
      consults it. The table is described in `02-name-compression.md`, and the
      rule about which payloads can hold a pointer in `03-core-record-types.md`.

- [x] `Message::rcode` and `Message::set_rcode`: join and split the twelve-bit code
      across header and OPT record; refuse an extended code when there is no OPT record,
      rather than truncating it into a different valid-looking code.

## Testing

- Byte-level unit tests: known captures of real queries (dig google.com) checked
  field by field.
- Property tests (proptest): round-trip, and "parser never panics on arbitrary
  bytes".
- Malformed corpus: truncated header, counts larger than body, TTL with top bit
  set.
- Fuzz target from day one (see the fuzzing file).

## References

- [RFC 1035 section 4](https://datatracker.ietf.org/doc/html/rfc1035#section-4) -
  message format
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) - clarifications
  (TTL rules)
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) - unknown RR types
- [Wikipedia: DNS](https://en.wikipedia.org/wiki/Domain_Name_System)
