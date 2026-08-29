# Domain Names and Compression

## What

Encode and decode domain names in DNS wire format, including the pointer compression
scheme that lets one message reference the same name bytes many times.

## Why

Names are the most-touched data in DNS and the most attacked. Compression pointers are
the classic source of DNS parser exploits (infinite loops, out-of-bounds jumps,
decompression bombs). This file is where the parser earns its fuzzing.

## Spec

Sources: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) sections 2.3.1,
3.1, 4.1.4.

### Wire format of a name

A name is a sequence of labels. Each label is one length byte followed by that many
bytes. The name ends with a zero-length label (the root).

```
example.com  ->  \x07example\x03com\x00
```

Limits (section 2.3.4):

- A label is 1 to 63 bytes (length byte top two bits must be 00 for a plain label).
- A full name is at most 255 bytes on the wire, including the final zero byte.

### Compression (section 4.1.4)

A length byte with top two bits `11` is not a label; it is a pointer to an earlier byte
offset in the same message, where the rest of the name continues. The pointer is two
bytes:

```
        byte 0                  byte 1
  ┌───────────────────┐   ┌───────────────────┐
   1  1  x  x  x  x  x  x   x  x  x  x  x  x  x  x
  └──┬──┘└──────────────────────┬───────────────────┘
    tag                 OFFSET: 14 bits
   2 bits
```

Sixteen bits minus the two tag bits leaves fourteen for the offset, so the largest
reachable offset is 16383. Note where the two limits in this file come from: the same
two-bit tag costs a one-byte length field a quarter of its range, which is why a label
is capped at 63 bytes rather than 255.

Only the first byte needs masking. All eight bits of the second byte are offset:

| Byte | Bits  | Meaning                         |
| ---- | ----- | ------------------------------- |
| 0    | top 2 | the tag `11`, marking a pointer |
| 0    | low 6 | offset, high part               |
| 1    | all 8 | offset, low part                |

#### How an offset is read

Take a pointer whose bytes are `C1 2C`. **These are example bytes, not constants from
the RFC.** Any two bytes with the tag set are a valid pointer, and the values differ per
message.

```
byte 0 = 0xC1 = 1100_0001      tag 11, offset high bits 000001
byte 1 = 0x2C = 0010_1100      offset low bits

mask off the tag:   0xC1 & 0x3F  = 0x01
lift into place:    0x01 << 8    = 0x0100     (the high bits mean multiples of 256)
add the low byte:   0x0100 | 0x2C = 0x012C   = 300

target offset = 300
```

The shift is what makes the encoding big-endian, matching every other number in a DNS
message: the first byte holds the more significant half. A pointer is therefore just a
big-endian sixteen-bit value with the top two bits masked away, and
`u16::from_be_bytes([b0, b1]) & 0x3FFF` computes the same result.

Building a pointer is the reverse:

```
byte 0 = 0xC0 | (target >> 8)
byte 1 = target & 0xFF
```

#### What the offset counts from

Offsets are measured **from the first byte of the DNS message**, which is the first byte
of the header. They are not relative to the current name, the current record, or the
current section. This is why a name cannot be parsed from a slice containing only that
name: decoding needs the whole message buffer plus a starting position.

Because the header is always exactly twelve bytes, the question section always begins at
offset 12, and the QNAME is the first thing in it. That makes a pointer to offset 12 -
the bytes `C0 0C` - the most common pointer in DNS: it means "the name from the
question". **Offset 12 is a consequence of the fixed header length, not a constant
defined by the RFC**, and a pointer may target any earlier name in the message.

#### A worked example

A response to a query for `example.com MX`, where the answer names
`mail.example.com` as the mail exchanger. **Every offset and byte value below is an
example from this particular message.**

```
offset  bytes                          what
──────────────────────────────────────────────────────────────────────────
 0..11  ...                            header, 12 bytes, holds the counts
                                       (QDCOUNT=1, ANCOUNT=1 here)
12..24  07 example 03 com 00           QNAME "example.com"           ◄──┐
25..26  00 0F                          QTYPE = MX                       │
27..28  00 01                          QCLASS = IN                      │
─── answer section, ANCOUNT records ─────────────────────────────────    │
29..30  C0 0C                          record NAME, points to 12  ───────┤
31..32  00 0F                          TYPE = MX                        │
33..34  00 01                          CLASS = IN                       │
35..38  00 00 01 2C                    TTL = 300                        │
39..40  00 09                          RDLENGTH = 9                     │
41..42  00 0A                          preference = 10                  │
43..49  04 6D 61 69 6C C0 0C           exchange, points to 12  ─────────┘
        └── "\x04mail" ──┘└pointer┘
```

`example.com` is written once, in the question, and referenced twice for two bytes each.
The exchange field costs 7 bytes instead of the 18 an uncompressed
`mail.example.com` would need.

Two details this example shows:

- A pointer can appear **inside RDATA**, not only as a record's NAME. The MX exchange
  here is a name nested in the record's data, and it points outside its own RDATA. Any
  parser that is handed only "its" RDATA slice cannot resolve it.
- The bytes `04 6D 61 69 6C C0 0C` are meaningless alone. Reading them produces
  `mail.example.com` only because byte 12 of the same message is reachable.

#### How the sections relate to the header

Compression depends on the parser knowing exactly where every name starts, and that
comes from walking the message in order using the header's counts. There is no separator
between sections: the parser reads QDCOUNT questions, then ANCOUNT records, then
NSCOUNT, then ARCOUNT, and each section ends where the count says. A wrong count does
not lose one record, it misplaces every byte after it - and then a pointer computed from
those offsets lands in the middle of a label. That is the link between the header fields
and this file.

Rules:

- A pointer ends the label sequence in place; parsing continues at the offset.
- Pointers may chain (a pointer leads to labels that end in another pointer).
- Top-bit patterns `01` and `10` are reserved/obsolete: reject with FORMERR.
- A target must be the first byte of a label or the root byte. The parser cannot check
  this - it has no map of where names begin - so a target pointing into a label's
  interior is read as a length byte and produces nonsense. The other defenses below
  catch the fallout.

### Attack surface (our rules, stricter than the RFC)

1. **Pointers must point backwards only** (offset strictly less than the current
   pointer position). Forward pointers enable loops; no legitimate encoder emits them.
2. **Bound the total jumps** per name (our limit: 64, well above any real message).
3. **Enforce the 255-byte total** while decompressing, not after - a decompression
   bomb expands kilobytes from a small packet if the check happens late.
4. **Case:** names compare case-insensitively for ASCII letters (section 2.3.3).
   Preserve the original bytes (needed for 0x20 randomization checks in phase 05);
   compare and hash case-folded.

Two consequences found while implementing these rules, both worth knowing before
touching the code:

- Backwards-only makes the "pointer past the end of the message" check **unreachable**,
  because a target below the pointer's own position is inside the message by
  construction. The check stays as defence in depth, and a test records the reasoning so
  a future relaxation of rule 1 has to confront it.
- A length byte of 64 or above cannot be an oversized label, because those bit patterns
  are reserved label types. `LabelTooLong` is therefore **also unreachable** today;
  oversized labels surface as `ReservedLabelType`.

### When to write compression

Compressing is optional for the writer; correctness requires only that we can read it.
We do compress names in answers we build (bandwidth on port 53 matters at 100k qps).
Compression targets may only be names in the same message, and only at offsets that
fit 14 bits. Never compress inside RDATA of types not from RFC 1035 - per RFC 3597
section 4, only well-known types (NS, CNAME, SOA, PTR, MX, ...) use compressed names
in RDATA; newer types (SRV per its RFC, SVCB, ...) must not.

## Design

Crate: `dns-proto`.

```rust
/// A validated domain name borrowed from a packet buffer or owned.
/// Stored uncompressed as contiguous label bytes (wire form without pointers).
pub struct Name<'a> { /* Cow<'a, [u8]> of validated label bytes */ }

impl<'a> Name<'a> {
    pub fn parse(buf: &'a [u8], pos: usize) -> Result<(Name<'a>, usize), ProtoError>;
    pub fn labels(&self) -> impl Iterator<Item = &[u8]>;
    pub fn is_subdomain_of(&self, other: &Name) -> bool;
    pub fn to_owned(&self) -> Name<'static>;
    pub fn eq_ignore_case(&self, other: &Name) -> bool;
}
```

- Parsing returns the name plus the position after the name _in the original stream_
  (after the first pointer, if any) - a classic off-by-one trap worth a named test.
- A parsed `Name` holds decompressed label bytes. When the name had no pointers it
  borrows the packet slice (`Cow::Borrowed`); with pointers it assembles into a small
  owned buffer (`Cow::Owned`). Most hot-path names (the question) are pointer-free.
- Hashing/equality case-folds ASCII only; bytes 0x80+ pass through untouched (IDNA,
  phase 16, works on the presentation layer, never the wire).
- The writer keeps a `HashMap<u64, u16>` of name-hash to offset for compression
  targets while building a message.

## Tasks

- [x] Label and name validation (lengths, total, reserved bits).
- [x] Pointer-free parse (borrowed).
- [x] Pointer chase with backwards-only + jump budget + incremental length check.
- [x] Position-after-name bookkeeping test cases.
- [x] Case-insensitive equality and hash; `is_subdomain_of`.
- [x] Uncompressed writer plus round-trip tests for compressed and uncompressed
      encodings.
- [x] `parse_within`: bound the bytes read in the enclosing structure, so a name inside
      a record's RDATA cannot walk into the next record. Added for
      `03-core-record-types.md`; see the "two bounds" section there.
- [ ] Writer with compression map (needs the message writer, which owns the
      offset table; see `01-dns-message-format.md`).
- [x] Fuzz target: `Name::parse` on arbitrary buffers at every offset, asserting the
      end offset stays in the buffer and that a parsed name survives a write and
      reparse. See `08-fuzzing.md`; first run was clean over about 2.3 million
      executions.

## Testing

- Hand-crafted evil packets: self-pointer, pointer loop A->B->A, forward pointer,
  pointer past end, 255-byte overflow via chain, decompression bomb, reserved label
  types, truncated label, half-written pointer.
- Real captures come with `Message` in file 01. A capture is a whole packet, and there
  is nothing to compare a bare name parser against until the surrounding message exists.
- Property: for any valid name, write-then-parse is identity; compressed and
  uncompressed encodings parse equal; parsing never panics for any offset into any
  buffer.

## References

- [RFC 1035 section 4.1.4](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.4) - compression
- [RFC 3597 section 4](https://datatracker.ietf.org/doc/html/rfc3597#section-4) - compression in RDATA
- [RFC 9267](https://datatracker.ietf.org/doc/html/rfc9267) - catalog of DNS parser vulnerabilities (worth reading before coding)
