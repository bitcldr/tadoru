# Domain Names and Compression

Tracked in [#3](https://github.com/bitcldr/tadoru/issues/3).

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
  phase 18, works on the presentation layer, never the wire).
- The writer keeps a `NameOffsets` table of the names already in the message
  (`compress.rs`). It stores offsets only, not name bytes: a lookup compares the
  candidate with the bytes already in the output buffer.

The plan said a `HashMap<u64, u16>` of name-hash to offset. The table is first
built as a vector of `(offset, chain depth)` scanned in order, and is now a
suffix index. Two reasons hold for both forms:

- Comparing against the buffer keeps the comparison exact. A hash of the name
  cannot say whether two spellings that differ only in case are the same bytes,
  and the 0x20 defense in phase 05 depends on the case the sender chose
  surviving. A byte-keyed map can do this too, so this is a reason to compare
  bytes, not a reason against a map.
- A message holds tens of distinct names. Offsets hold no name bytes at all,
  because the bytes are already in the output buffer.

**Why the scan went.** The scan was measured
(`docs/99-reference/benchmarks.md`, "The offsets table of the name writer"). It
won on a small message, 66 ns a name against 80 for a map with the default
hasher. But it asked for each suffix of a name in turn and compared it with
every entry, label by label. A name of 127 labels that shares its leading
labels with the entries of two such names makes 1,390,015 comparisons, 5.5
milliseconds. About 246 such names fit in 65,535 bytes, and `write_within`
writes the answer twice when it overflows: 2.6 seconds over a stream transport
and 35 milliseconds in a datagram of 1232 bytes. The owner of a zone or an
upstream supplies such names, and any client that the server answers triggers
the write.

**The suffix index.** Every name in the table is one label and the name it is a
label of, its parent. The parent is in the table too, or it is the root. So the
names form a tree from the root, one node for each distinct name, and two copies
of a name are one node. A node holds where its label sits in the buffer, its
newest child, its next older sibling, and its target: the first copy of the name,
by offset, below the chain limit.

A write walks the candidate from its last label to its first, one child a level,
and stops at the first label that has no node. Of the nodes it passed, the one of
the longest suffix with a target becomes the pointer. That is the copy the scan
chose: the scan took the first entry, by offset, that held the longest suffix
below the chain limit. The labels before the pointer are written out and recorded
as the scan recorded them, in order, until the table holds 256 suffixes or offset
16383 passes. Nodes are made only for the labels below the first miss; a label
whose node the walk found gives that node a target where it had none. A name is
put in the tree only after it is written, so it never points into itself.

The walk compares a label with each node it passes, once, and the nodes it
passes are children of different parents. The read back compares each label of
the suffix and the root. So a name of `n` labels costs at most the node count
and `n + 1` comparisons. The late name of 127 labels costs 4 comparisons and
about 360 ns, against 5.5 ms for the scan, about 15,000 times less. The answer
of such names that took 2.6 s over a stream transport takes 0.5 ms. What the
index does not improve is many siblings under one parent: a late name among 254
hosts under one name still compares with every host, 1.2 to 1.5 microseconds,
as the scan did; a map takes 50 ns. A message of 65,535 bytes of records whose
name is the oldest of 240 siblings of 63 bytes under one name costs 4.0 ms,
against 0.12 ms for a map. The task list holds that as an open item.

**The pointer is read back.** Before the writer emits a pointer, it reads the
copy at the target from the buffer and compares it with the suffix, as the scan
did for every entry (`matches_at` in `compress.rs`). A wrong node therefore
costs compression, never a wrong name. On a machine at a load of 1, a small
message costs 81 to 84 ns a name against 59 to 64 for the scan, 27 to 42
percent more. Without the read back the index took 72 ns, so the read back is
about 10 ns of the difference. It stays, by a choice of 2026-10-27: about 20 ns
a name on a small answer, for a worst case about 15,000 times smaller.

The index writes the same bytes as the scan for every sequence of names,
checkpoints and rewinds. The scan stays as a reference for the tests
(`compress/scan.rs`), and the golden tests of the pipeline and the third attempt
of the truncating writer did not move. A caller that cuts the buffer without a
rewind leaves targets in removed bytes. The read back refuses such a target and
drops it, so that a later copy can take its place, and the cut only loses
compression. The scan can still find a copy that the index has forgotten, so
after such a cut the bytes can differ. No writer in the crate cuts a buffer
under a live table: the truncating writer starts a new table for each attempt,
and the record writer rewinds.

**The table has a size limit.** The table records at most 256 suffixes. The count
is of suffixes, not of names: a name of `n` labels adds up to `n`, so a few names
with very many labels fill it on their own. A full table still matches, so
compression continues against everything already in it; what stops is learning
new targets. In the worst case a name that first appears after the table filled
is written in full every time it repeats. The limit came from the cost of the
scan; it stays because the bytes depend on it.

The index holds at most 382 nodes: one for each recorded suffix, and at most 126
for the labels of the one name inside which the recording stopped. Those labels
are the parents of the ones it did record. Recording never starts again once it
stops, and a rewind returns to an earlier state, so no second name adds more.
So 382 cannot be passed: 255 names of one label and then a new name of 127
labels reach it exactly. A name that would pass it records nothing, which keeps
every node whole.

**The table has a chain limit.** A pointer can aim at a name that itself ends in
a pointer, which builds a chain. Every reader limits how far it follows one, ours
at 64 jumps, so a writer that ignores the depth produces a message its own parser
rejects. Sixty-six records named `a.`, `a.a.`, up to 66 labels do exactly that in
about 1200 bytes. Each copy that the table records therefore carries the depth
of the name written there, and the target of a node is only a copy below the
limit. The limit is 8, far inside every reader's budget.

`NameOffsets` also holds where the message starts inside the output buffer,
because a pointer names an offset from the start of the message and TCP puts a
two-byte length in front of it.

Every writer has three forms:

- `write` is public and writes names in full, with no table.
- `write_compressed` is crate-private, takes the table, and can emit a pointer.
- `write_uncompressed` is crate-private, takes the table, and never emits a
  pointer. It still records where the name landed, so a later name that is
  allowed a pointer can aim at it. The SRV target uses this: a pointer inside an
  SRV payload is forbidden, a pointer that aims at one is not.

`write` calls `write_compressed` with a disabled table, so there is one
implementation and not two. The walk of a name lives in the table:
`Name::write_compressed` and `Name::write_uncompressed` hand the name to
`NameOffsets::write_compressed` and `NameOffsets::write_uncompressed`, which take
a `Name` and so a validated name, never loose bytes.

A record whose payload overflows RDLENGTH is rolled back, and the next record
must not point at a name that the failed one recorded. `Record::write_compressed`
takes a checkpoint of the table and the buffer before it writes
(`NameOffsets::checkpoint`), and returns to it on failure
(`NameOffsets::rewind`). The rewind removes the bytes and the names in them
together. A checkpoint is taken between two names, so the cut never falls inside
one. The truncating writer of `Message` needs no rewind: each attempt starts a
new table on an empty buffer.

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
- [x] Write a name as a pointer when the message already holds it. `Message`
      owns the table of names written so far (`compress.rs`). Every suffix of a
      name is a compression target, so `a.example.com` written after
      `example.com` costs one label plus a pointer.
- [x] Bound the chain of pointers the writer builds, so it cannot produce a
      message its own parser rejects with `TooManyPointerJumps`.
- [x] Benchmark the offsets table against a byte-keyed map, on misses that share
      a prefix and on a full table. The scan wins on a small message, and a
      prefix shared inside a label costs it nothing extra. It loses by 950 times
      on names of many labels in a full table. The measurement is an ignored test
- [x] Bound the work of the offsets table on names of many labels, step 1 of 6:
      move the walk of a name into the table, with a checkpoint and a rewind in
      place of `forget_after`. Pin with hand-written bytes the copy that a
      pointer aims at: the first of two copies, a copy below the chain limit,
      the longest suffix, a name that fills the table or crosses offset 16383,
      and case. A full table and names of 127 labels that share their leading
      labels with it cost 5.5 ms a name (1,390,015 label comparisons; the bound
      by arithmetic is 2,080,768), against 6 microseconds for a map. An answer
      of such names costs 35 ms in a datagram of 1232 bytes and 2.6 s in a
      stream message of 65,535 bytes (TCP, DoT, DoH, DoQ), which `write_within`
      writes twice, and padding can write again. The owner of a zone, or an
      upstream, supplies the names; any client that the server answers triggers
      the write. The plan is a suffix index keyed by the parent name, which
      writes the same bytes as the scan.
- [x] Step 2 of 6: keep the scan as a reference, and a test that compares the
      bytes of the table with those of the scan on many sequences of names
      (`compress/scan.rs`).
- [x] Step 3 of 6: the suffix index in place of the scan. It writes the same
      bytes, and a late name of 127 labels costs about 360 ns in place of 5.5 ms.
      A small message costs 81 to 84 ns a name against 59 to 64 for the scan,
      because the writer reads each pointer back from the buffer before it
      writes it.
- [x] Step 4 of 6: hold the index to the rules that the scan kept by reading
      every entry back: a node is not made twice, the node limit leaves no node
      half made and is reached but not passed, a target that does not hold the
      name is refused, and a cut inside a name costs compression and not the
      name.
- [x] Step 5 of 6: a test with the names of the benchmark that fails on the cost,
      counted in compared labels and octets, not in time. The test
      `a_miss_on_names_of_many_labels_compares_up_to_every_label_of_every_entry`
      holds the count of the scan, and still does, against the kept scan.
      `the_index_writes_a_late_name_of_many_labels_in_four_comparisons` holds
      the index to 4 comparisons where the scan makes 1,390,015. Measured
      against the scan and the map, a message of 65,535 bytes included
      (`docs/99-reference/benchmarks.md`).
- [x] Step 6 of 6: a fuzz target that compares the index with the old scan, with
      a seed for each limit: the table, offset 16383, the chain, a rewind, and
      an origin past zero (`name_offsets`, see `08-fuzzing.md`).
- [ ] Many siblings under one parent: the index compares a name with each
      sibling until it finds it. A message of 65,535 bytes of records whose
      name is the oldest of 240 siblings of 63 bytes costs 4.0 ms, against 0.12
      ms for a map (`many_siblings_cost_the_index_a_comparison_each`). A small
      table of the children of a node, keyed by a hash of the label, would make
      the step one look; it costs a hash of every label of every name, which a
      small message pays.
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
