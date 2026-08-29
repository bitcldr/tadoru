# EDNS: Extension Mechanisms for DNS

## What

Support EDNS (Extension Mechanisms for DNS,
[RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)): the OPT
pseudo-record that lets DNS messages exceed 512 bytes, carry extended response
codes, and attach typed options.

## Why

Original DNS caps UDP messages at 512 bytes. DNSSEC answers, and most of the
modern internet, do not fit. EDNS is how client and server negotiate a bigger
size. Without it, phase 07 (DNSSEC) is impossible and interop with every modern
resolver suffers. It also decides when we set the TC (truncated) flag - a phase
01 exit criterion.

## Spec

Source: RFC 6891.

### The OPT pseudo-record (section 6.1)

At most one OPT record may appear, only in the additional section. It abuses the
resource record fields:

```
NAME     - must be root (single zero byte)
TYPE     - 41 (OPT)
CLASS    - the requester's maximum UDP payload size (yes, really)
TTL      - 32 bits reinterpreted:
             bits 0-7   extended RCODE upper bits
             bits 8-15  EDNS version (must be 0)
             bit  16    DO flag (DNSSEC OK, from RFC 3225)
             bits 17-31 must be zero
RDATA    - a sequence of {u16 option-code, u16 length, bytes} options
```

### Rules that matter

- **Payload size:** we advertise and honor 1232 bytes by default (the
  [DNS Flag Day 2020](http://www.dnsflagday.net/2020/) consensus value that
  avoids IP fragmentation). Configurable 512-4096. A response bigger than the
  effective limit is truncated: answer section trimmed, TC=1.
- **Effective limit** = min(client's advertised size, our configured size), and
  512 if the query had no OPT at all.
- **Extended RCODE:** the OPT TTL's top 8 bits extend the header's 4-bit RCODE
  to 12 bits. Needed for BADVERS (16) and for Extended DNS Errors in phase 07.
- **Version:** queries with version > 0 get BADVERS.
- **DO flag:** client wants DNSSEC records. Parsed now, honored in phase 07.
- A response carries an OPT if and only if the query did (section 6.1.1).
- Unknown option codes are ignored, not errors (section 6.1.2).

### Options we will care about later (parse the TLV framing now, contents per phase)

| Code | Option                         | Phase                     |
| ---- | ------------------------------ | ------------------------- |
| 8    | Client Subnet (ECS, RFC 7871)  | 05                        |
| 9    | EXPIRE (RFC 7314)              | 10                        |
| 10   | Cookie (RFC 7873)              | maybe, phase 05 hardening |
| 12   | Padding (RFC 7830)             | 08                        |
| 15   | Extended DNS Errors (RFC 8914) | 07                        |

## Design

Crate: `dns-proto`.

```rust
pub struct Edns<'a> {
    pub payload_size: u16,
    pub extended_rcode_bits: u8,
    pub version: u8,
    pub dnssec_ok: bool,
    options: &'a [u8],   // lazy: iterate as (u16 code, &[u8]) pairs
}
```

- `Message::edns()` finds and interprets the OPT record; the record list itself
  keeps OPT out of normal answer processing (it is metadata, not data).
- Lifting OPT out of the record list is what lets `Record` hold a plain `ttl: Ttl`.
  While OPT is still an ordinary `Record`, the 32-bit word in the TTL position has two
  possible meanings, so `Record` keeps it raw and `Record::ttl()` returns an
  `Option<Ttl>`. Removing that option is part of this file's work, not a leftover.
- The pipeline (file 07) owns the truncation decision: serialize, compare
  against the effective limit, trim and set TC. The writer supports "serialize
  up to N bytes, report what fit" so we do not serialize twice.
- `Rcode` type is 12-bit aware from the start: one type, header bits plus OPT
  bits combined, so no code ever handles "the two halves" separately.
  Implemented already: `Rcode::low4`, `high8`, `needs_opt`, and `from_parts` are
  crate-private, and `Flags` exposes no public response-code accessor at all.
- **`Message` owns the response code.** `Message::rcode()` joins the header
  nibble with the OPT extension byte; `Message::set_rcode()` splits it. An
  extended code (above 15) with no OPT record must return an error, never
  silently truncate into a different valid-looking code. This ownership rule
  came from an external review and is the reason `Flags` has no public rcode
  setter.

## Tasks

- [ ] OPT parse/write, TTL field bit unpacking, option TLV iterator.
- [ ] 12-bit `Rcode` combining header + OPT bits.
- [ ] Effective payload size computation.
- [ ] BADVERS response for version > 0.
- [ ] Truncation support in the message writer (budgeted serialization).
- [ ] Echo-OPT-only-if-present behavior in the pipeline.

## Testing

- `dig +bufsize=1232 +dnssec` capture: verify size, DO bit, version parse.
- Query without OPT: response must not carry one; effective limit 512 enforced.
- Oversized answer test: assert TC=1 and a well-formed (not mid-record cut)
  message.
- Fuzz: OPT with garbage options TLVs must parse (ignored), never panic.

## References

- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) - EDNS(0)
- [RFC 3225](https://datatracker.ietf.org/doc/html/rfc3225) - DO bit
- [DNS Flag Day 2020](http://www.dnsflagday.net/2020/) - the 1232 default
