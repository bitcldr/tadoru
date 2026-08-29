# Rust Style

Code conventions for Ariadne. The decision behind them is ADR-011: every Rust
choice follows idiomatic Rust, never a pattern ported from another language.
This file records the specific rules that ADR-011 implies.

## Naming consistency comes first

Pick one rule per category and apply it with no exceptions. An inconsistent set
of names is worse than either convention chosen consistently, because the reader
has to remember which member of the set is the odd one.

Before adding a method to an existing type, read the names already on that type
and match them. If the new name does not fit the pattern, either rename the
whole set or choose a different name - do not add the exception.

### Boolean accessors

Name a flag accessor after the field it reads, with no prefix:

```rust
pub const fn authoritative(self) -> bool     // yes
pub const fn is_authoritative(self) -> bool  // no, in this project
```

Reasons:

- It keeps reader and writer symmetric: `authoritative()` pairs with
  `with_authoritative()`. An `is_` prefix would break the pairing on every
  setter.
- Several DNS flags are noun phrases, not adjectives. "Authentic Data" is the
  term in RFC 4035, so `authentic_data()` is the honest name and
  `is_authentic_data()` is not.
- One rule with zero exceptions beats a rule that reads well for half the set.

Use `is_` only where the predicate describes the receiver as a whole and reads
as an adjective, matching the standard library: `is_empty`, `is_response`.

### Accessors that return a fragment

Name an accessor after its field when it returns the **complete** value in its
proper type. Widths and representation details stay out of the name:

```rust
pub const fn opcode(self) -> Opcode      // the whole opcode, as an Opcode
```

When an accessor returns only **part** of a value, say so in the name and return
a raw integer rather than the semantic type:

```rust
pub(crate) const fn rcode_low4(self) -> u8   // four of the twelve bits
```

Both signals matter. A method named `rcode` returning `u8` reads as the response
code and is not one; and `Message::rcode() -> Rcode` will exist, so two methods
called `rcode` returning different types would invite exactly the mistake the
split is meant to prevent. Use one vocabulary word for the fragment across the
whole split - here `low4` appears in `Rcode::low4`, `Flags::rcode_low4`,
`Flags::with_rcode_low4`, and `Rcode::from_parts` - so the reader can follow it
end to end.

The same applies to layout constants: `wire::RCODE_LOW4`, not `wire::RCODE`,
because the flags word does not hold the whole code.

### Fields named after wire fields

In `dns-proto` and `dhcp-proto`, name a field exactly as the RFC spells it,
lowercased, **as one token**:

```rust
qdcount: u16,            // RFC 1035 section 4.1.1
pub qtype: RecordType,   // RFC 1035 section 4.1.2
```

Not `qd_count`. An abbreviation the standard writes as one word stays one word;
splitting it invents a spelling nobody else uses and, worse, invites the
inconsistency this file exists to prevent - `qd_count` beside `qtype` is two
transliteration rules in one struct.

The rule is scoped to the wire-format crates, where fidelity to the spec is the
point: someone reading RFC 1035 section 4.1.1 must be able to grep `qdcount` and
land on the field. Crates above the wire (`cache`, `resolver`, `zone`, `api`)
speak domain language instead, and translate at the boundary.

Where the RFC name is misleading, the doc comment carries the warning rather
than the identifier carrying a correction. NSCOUNT counts the authority section,
which holds the SOA record of a negative answer and not only NS records; the
field stays `nscount` and says so in its comment.

#### The evidence behind this

Both conventions are in real use, so this was a judgement call worth recording:

| Source                | Section counts                                  | Question fields  |
| --------------------- | ----------------------------------------------- | ---------------- |
| RFC 1035              | `QDCOUNT` `ANCOUNT` `NSCOUNT` `ARCOUNT`         | `QTYPE` `QCLASS` |
| `dig` output          | `QUERY` `ANSWER` `AUTHORITY` `ADDITIONAL`       | -                |
| hickory-dns           | `queries` `answers` `authorities` `additionals` | `query_type`     |
| `domain` (NLnet Labs) | `qdcount()` `ancount()` `nscount()` `arcount()` | `qtype`          |

Note what none of them do: split the abbreviation. The choice is between the RFC
token and a fully expanded name, never a half measure.

We follow `domain` rather than hickory because this crate exists to be a
faithful rendering of the wire format, and traceability to the spec is worth
more here than readability in application code - which is a concern for the
crates above, where the other convention applies.

### Builders that consume self

A setter that returns a modified copy is named `with_<field>`:

```rust
pub fn with_truncated(self, yes: bool) -> Self
```

Avoid boolean-blind setters when a type expresses the intent better. Prefer
`with_kind(MessageKind::Response)` over `with_response(true)`: at the call site,
`true` alone says nothing.

### Wire conversion

Crate-private, explicitly named, never a `From` implementation when the
conversion changes the value:

```rust
pub(crate) const fn from_wire(raw: u16) -> Self  // canonicalizes, so not `From`
pub(crate) const fn to_wire(self) -> u16
```

A `From<u16>` that silently masks bits looks lossless at the call site and is
not. Name the transformation instead.

## Where constants go

Three categories, three placements. The deciding question is "is this a value of
the type, or a number describing the type's representation?"

| Category                                         | Placement                                                               | Example                            |
| ------------------------------------------------ | ----------------------------------------------------------------------- | ---------------------------------- |
| A value **of** the type (`Self`)                 | public associated constant in the `impl`                                | `Rcode::NXDOMAIN`, `RecordType::A` |
| A bound that is part of the type's contract      | public associated constant in the `impl`                                | `Rcode::MAX`, `Opcode::MAX`        |
| Internal wire layout: bit masks, shifts, offsets | private module named after what it describes, so use sites are prefixed | `wire::AA`, `wire::OPCODE_SHIFT`   |
| Policy, not layout: which fields a rule selects  | private file-level constant                                             | `RESPONSE_INHERITED`               |

Reasons:

- Associated constants are the only way to write `Rcode::NXDOMAIN`, and callers
  need `MAX` to validate input, so both are public API on the type.
- Bit masks are not values of the type - `AA` is a `u16` position, not a
  `Flags`. As associated constants they would read `Self::AA` and share the
  namespace with the public API. Grouping them in a module keeps
  `self.0 & wire::AA` unambiguous and documents the layout as one table.
- Keep the whole layout in that module, including shifts. A mask table with the
  shift for one of its own fields sitting outside it is the kind of small
  inconsistency that makes a reader hunt.
- Do not put policy in the layout module. Which bits a response inherits is a
  decision, not a fact about the wire.

## Types

- Newtypes over primitives for anything with meaning: `Opcode(u8)`,
  `Rcode(u16)`, `Revision(u64)`. A bare `u16` count and a `u16` of flags must
  not be interchangeable.
- Newtype, not enum, for wire values with unassigned code points (opcodes,
  record types, response codes): unknown values must round-trip (RFC 3597).
  Provide associated constants for the known ones and a `Display` that names
  them.
- Enum where the set is genuinely closed and exhaustive matching helps:
  `MessageKind`, `ChangeOrigin`.
- Enforce invariants at construction so no caller has to remember a cleanup
  step. If a value must be sanitized before use, sanitize it on the way in.
- Keep the raw field private. No `pub` tuple fields, no `Deref` to the inner
  type, no public raw constructor, no generic `set_bit(n, value)`.

## Errors

- One error enum per crate, with `thiserror`. Include position or context in the
  variant, not only a message.
- No `unwrap` or `expect` outside tests; the workspace lints deny it.
- Never panic on network input.

## Tests

- Assert wire values against **hand-written literals**, never against the
  implementation's own constants. A round-trip test proves encode and decode are
  inverses, not that either matches the RFC: a symmetric mistake passes.
- Test the whole input space when it is small enough. Sixteen bits is 65536
  cases and runs in milliseconds.
- Add a locality test for setters: changing one field must leave every other bit
  unchanged, from every starting state.
- Name tests as sentences that state the property:
  `response_template_does_not_reflect_client_bits`.
