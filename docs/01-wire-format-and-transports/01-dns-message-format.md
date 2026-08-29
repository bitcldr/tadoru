# DNS Message Format

## What

Parse bytes from the network into a DNS message structure, and build bytes from a
message structure. This is the foundation of everything: every query and every answer
passes through this code. It lives in the `dns-proto` crate, which does no IO.

## Why

Nothing works without it. It is also the highest-risk parser in the project: it reads
untrusted bytes from the network at full line rate, so every mistake here is either a
crash, a security hole, or a performance problem.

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

The counts live **in the header**, not in the sections they describe. A section is just
records laid end to end with nothing marking where it stops, so the only way to know how
many to read is the matching header field. Nothing separates one section from the next
either: the parser finishes reading ANCOUNT records and whatever comes next is the
authority section by position alone. That is why a wrong count does not produce a
missing record, it produces a misparse of everything after it.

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

- **ID**: 16-bit identifier. The client picks it; the response must echo it. Part of
  the spoofing defense later (RFC 5452).
- **QR**: 0 = query, 1 = response.
- **Opcode**: 0 = QUERY (standard), 4 = NOTIFY, 5 = UPDATE. Others get NOTIMP.
- **AA**: Authoritative Answer. We set it when answering from our own zones.
- **TC**: Truncated. Set when the answer did not fit the size limit; the client
  should retry over TCP.
- **RD**: Recursion Desired. Client asks us to recurse.
- **RA**: Recursion Available. We tell the client whether we offer recursion.
- **Z**: must be zero on send, ignored on receive.
- **AD / CD**: Authenticated Data / Checking Disabled. DNSSEC bits
  ([RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035)). We parse them now,
  use them in phase 07.
- **RCODE**: 0 NOERROR, 1 FORMERR, 2 SERVFAIL, 3 NXDOMAIN, 4 NOTIMP, 5 REFUSED.
  Values above 15 exist only via EDNS (see the EDNS file).
- **QDCOUNT**: how many entries the question section holds. One in practice, and we
  reject anything else with FORMERR.
- **ANCOUNT**: how many records the answer section holds.
- **NSCOUNT**: how many records the authority section holds. The name is historical -
  the section carries NS records for a delegation, but also the SOA record in a
  negative answer.
- **ARCOUNT**: how many records the additional section holds, including the EDNS OPT
  pseudo-record if there is one.

Each count is a plain 16-bit number in the header. On serialization they are derived
from the sections actually present, never set by hand, so a header cannot promise
records the message does not carry (see the Design section).

### Question (section 4.1.2)

```
QNAME  - a domain name (see the name compression file)
QTYPE  - 16-bit record type asked for (A = 1, AAAA = 28, ...)
QCLASS - 16-bit class; effectively always IN = 1
```

### Resource record (section 4.1.3)

```
NAME     - domain name this record belongs to
TYPE     - 16-bit record type
CLASS    - 16-bit class (IN = 1)
TTL      - 32-bit seconds this record may be cached (top bit must be 0, RFC 2181)
RDLENGTH - 16-bit length of RDATA
RDATA    - type-specific payload (see the record types file)
```

### Rules that matter to us

- Counts in the header are promises, not facts. A malicious packet can claim
  ANCOUNT=65535 with a 20-byte body. Parsing must trust remaining bytes, never counts.
- A response echoes the question section of the query.
- Unknown OPCODE: respond NOTIMP. Malformed packet: respond FORMERR if we can extract
  the ID, otherwise drop silently.
- Messages have no length field of their own: UDP gives the length via the datagram,
  TCP via a 2-byte prefix (see the TCP file).

## Design

Crate: `dns-proto`. No IO, no async, no tokio dependency.

### Types

```rust
pub struct Header {
    pub id: u16,
    pub flags: Flags,      // newtype over u16 with getters/setters per bit
    pub qd_count: u16,
    pub an_count: u16,
    pub ns_count: u16,
    pub ar_count: u16,
}

pub struct Question<'a> {
    pub name: Name<'a>,    // see name compression file
    pub qtype: RecordType, // u16 newtype with named constants, not enum (RFC 3597)
    pub qclass: Class,
}

pub struct Record<'a> {
    pub name: Name<'a>,
    pub rtype: RecordType,
    pub class: Class,
    pub ttl: u32,
    pub rdata: RData<'a>,  // parsed known types + raw bytes fallback
}

pub struct Message<'a> { ... }
```

### The zero-copy decision

Parsing borrows from the input buffer (`&'a [u8]`) instead of copying into owned
`String`/`Vec`. The lifetime `'a` ties every parsed structure to the packet buffer.
This is the first serious borrow-checker exercise of the project: the transport hands
the pipeline a buffer, and the parsed `Message<'a>` must not outlive it. Where the
server needs to keep data (cache entries), it converts explicitly to owned types
(`Name<'static>` via a `to_owned()` step). Two representations, one conversion point.

- `RecordType` is a `u16` newtype, not a Rust enum. Unknown types must flow through
  unchanged ([RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597)); an enum would
  force a lossy `Unknown` bucket everywhere. Named constants
  (`RecordType::A`, `RecordType::AAAA`) give readability. `Opcode` and `Rcode` follow
  the same rule for the same reason.

### Flags: canonical newtype (implemented)

`Flags` wraps the wire `u16`. Two rules came out of an external review:

- **Canonicalize on parse.** `Flags::from_wire` clears the reserved Z bit, so every
  value that exists is safe to transmit. Relying on callers to sanitize before sending
  is a footgun, and there is no `From<u16>` because a conversion that silently changes
  the value should not look free.
- **The response code does not belong to `Flags`.** `Rcode` is a twelve-bit
  message-level value: four bits in the header, eight in the EDNS OPT record. `Flags`
  exposes only crate-private `rcode_low4` accessors; `Message` owns `rcode()` and
  `set_rcode()` and does the splitting. Setting an extended code with no OPT record is
  an error, never a silent truncation to a different valid-looking code.

Response construction inverts the default: `Flags::response_to(query)` inherits only
the opcode, RD, and CD. AA, TC, RA, AD, and the response code start cleared and must be
set deliberately, so untrusted client bits can never be reflected back.

The section counts are readable but not publicly writable. A count is a claim the
sender makes, so `Header::response_to` starts every count at zero rather than echoing
the query's: on a malformed query answered with FORMERR, echoing would promise
questions the response does not carry. `Message` sets the counts from the sections it
actually holds, through a crate-private `set_counts`.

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

`Name` (`02-name-compression.md`) and `RData` (`03-core-record-types.md`) have both
landed, so the next three are unblocked and should be done in this order.

- [ ] `Question` parse/write: `Name` plus QTYPE and QCLASS.
- [ ] `Record` parse/write: NAME, TYPE, CLASS, TTL, RDLENGTH, then `RData::parse` over
      the declared range. RDLENGTH is written as a placeholder and filled in from what
      the payload actually produced, never copied from the parsed value, because a
      compressed name expands when written.
- [ ] `Message` parse/write: walk the four sections in count order, validating against
      remaining bytes rather than trusting the counts, and drive `set_counts` from the
      sections actually held.
- [ ] Round-trip property test: parse(write(m)) == m for arbitrary valid messages
      (needs `Message`).

Still blocked, and not on `Name`:

- [ ] `Message::rcode` and `Message::set_rcode`: join and split the twelve-bit code
      across header and OPT record; error when an extended code has no OPT record.
      Needs OPT record handling from `04-edns.md`.

## Testing

- Byte-level unit tests: known captures of real queries (dig google.com) checked
  field by field.
- Property tests (proptest): round-trip, and "parser never panics on arbitrary bytes".
- Malformed corpus: truncated header, counts larger than body, TTL with top bit set.
- Fuzz target from day one (see the fuzzing file).

## References

- [RFC 1035 section 4](https://datatracker.ietf.org/doc/html/rfc1035#section-4) - message format
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) - clarifications (TTL rules)
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) - unknown RR types
- [Wikipedia: DNS](https://en.wikipedia.org/wiki/Domain_Name_System)
