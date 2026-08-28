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

A length byte with top two bits `11` is not a label; it is a 14-bit pointer to an
earlier byte offset in the message where the rest of the name continues:

```
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
| 1  1|              OFFSET                     |
+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
```

So `mail.example.com` after `example.com` at offset 12 encodes as
`\x04mail\xC0\x0C` - 7 bytes instead of 18.

Rules:
- A pointer ends the label sequence in place; parsing continues at the offset.
- Pointers may chain (a pointer leads to labels that end in another pointer).
- Top-bit patterns `01` and `10` are reserved/obsolete: reject with FORMERR.

### Attack surface (our rules, stricter than the RFC)

One consequence found while implementing: enforcing backwards-only pointers makes the
"pointer past the end of the message" check unreachable, because a target below the
pointer's own position is inside the message by construction. The check stays as
defence in depth, and a test records the reasoning so a future relaxation has to
confront it.

A second: a length byte of 64 or above cannot be an oversized label, because those bit
patterns are reserved label types. `LabelTooLong` is therefore also unreachable today;
oversized labels surface as `ReservedLabelType`.

1. **Pointers must point backwards only** (offset strictly less than the current
   pointer position). Forward pointers enable loops; no legitimate encoder emits them.
2. **Bound the total jumps** per name (our limit: 64, well above any real message).
3. **Enforce the 255-byte total** while decompressing, not after - a decompression
   bomb expands kilobytes from a small packet if the check happens late.
4. **Case:** names compare case-insensitively for ASCII letters (section 2.3.3).
   Preserve the original bytes (needed for 0x20 randomization checks in phase 05);
   compare and hash case-folded.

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

- Parsing returns the name plus the position after the name *in the original stream*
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
- [ ] Writer with compression map (needs the message writer, which owns the
      offset table; see `01-dns-message-format.md`).
- [ ] Fuzz target: `Name::parse` on arbitrary buffers at arbitrary offsets
      (needs the cargo-fuzz setup in `08-fuzzing.md`). A hand-written
      never-panics corpus test covers this in the meantime.

## Testing

- Hand-crafted evil packets: self-pointer, pointer loop A->B->A, forward pointer,
  pointer past end, 255-byte overflow via chain, label length 64+.
- Real captures: verify against `dig` output parsed by a reference tool.
- Property: for any valid name, write-then-parse is identity; compressed and
  uncompressed encodings parse equal.

## References

- [RFC 1035 section 4.1.4](https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.4) - compression
- [RFC 3597 section 4](https://datatracker.ietf.org/doc/html/rfc3597#section-4) - compression in RDATA
- [RFC 9267](https://datatracker.ietf.org/doc/html/rfc9267) - catalog of DNS parser vulnerabilities (worth reading before coding)
