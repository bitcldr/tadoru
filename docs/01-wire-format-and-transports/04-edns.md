# EDNS: Extension Mechanisms for DNS

Tracked in [#5](https://github.com/bitcldr/tadoru/issues/5).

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
  `Record::parse` refuses an OPT record outright, so the field is unconditionally a
  lifetime and the answer and authority sections get their OPT check for free.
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

### Known constraint: OPT position versus TSIG

Lifting OPT out of the additional section loses where it sat, and writing puts it last.
Lifting it out loses its position, and position matters. TSIG
([RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945) section 5.2) and SIG(0) must be
the final record in the additional section, so a message arriving as `OPT, TSIG` and
rewritten as `TSIG, OPT` is invalid - every peer rejects it before checking the signature.

An earlier version of this file claimed nothing broke yet because TSIG is not implemented.
That was wrong, and a review caught it: TSIG is type 250, which parses today through the
unknown-RDATA path, so the malformed output was already constructible. The defect was in
the code the moment OPT was lifted out, not deferred to phase 12.

`Message` therefore remembers how many ordinary additional records preceded OPT and puts
it back there when writing. A message we compose ourselves has no remembered position and
puts OPT last; a parsed one that gained or lost records has its position clamped to what
the section can still hold. Phase 12 may still want signing to own message assembly, since
it signs the bytes including OPT, but the wire format no longer depends on that happening.

### IP fragmentation (RFC 9715)

[RFC 9715](https://datatracker.ietf.org/doc/html/rfc9715) gives seven recommendations to avoid IP
fragmentation of DNS over UDP. Section 3.1 is for a server that answers (R1 to R4), and section
3.2 is for a client that asks (R5 to R7). The RFC is Informational. This file owns its row in the
RFC index, at `partial`.

| Rec | What it asks                                                     | Tadoru                                                   |
| --- | ---------------------------------------------------------------- | --------------------------------------------------------- |
| R1  | A server does not use IPv6 fragmentation.                         | Not done. No socket sets a "don't fragment" option.        |
| R2  | A server stops its kernel from fragmenting a reply, where safe.   | Not done, for the same reason.                            |
| R3  | A reply fits the smallest of the client size, the MTU, and 1400. | Done at the default. `edns_answer_payload` (512 to 4096, 1232 by default) caps a UDP reply. A value above 1400 departs from R3 by the operator's choice, and the server does not enforce the path MTU. |
| R4  | A server that sees a reply exceed the path MTU writes it again.   | Not done.                                                 |
| R5  | A client advertises at most the MTU and 1400.                    | Done at the default. `edns_upstream_payload` (512 to 4096, 1232 by default) sets what each query to a forwarder or a server of the walk offers. A value above 1400 departs from R5 by the operator's choice, and the server does not measure the path MTU. After a datagram with an OPT record that offered more than 1232 gets no reply, each later datagram of the same client question offers at most 1232, the fallback of RFC 6891 section 6.2.5 (`11-console-parity/06-transport-settings.md`, task 9b). A stream keeps the setting. The tries of one question of the refresh of a learned stub share one offer (task 9e). The parts of an alias chain across routes share the offer of their question (task 9g). The DNS-01 check starts at the setting again. A server whose datagram that offered more than 1232 waited its whole timeout with no reply is offered at most 1232 by every question for one minute (task 9f). The step to 512 is not done. |
| R6  | A client drops a fragmented reply without reassembly.            | Not done. The kernel reassembles before the server reads the datagram. |
| R7  | A client tries another transport once replies get lost.          | Partial. A truncated reply goes again over TCP. A lost reply to a query that offered more than 1232 is asked again at 1232, and goes over TCP only where that reply comes back truncated. A lost reply of 1232 or less is not asked over TCP. |

## Tasks

- [x] OPT parse/write, metadata word bit unpacking, option TLV iterator.
- [x] `Message` lifts OPT out of the additional section into `Edns`, refuses a second
      one, and puts it back when writing. `Record::parse` refuses OPT outright, which
      gives the answer and authority sections their check for free and lets `Record`
      hold a plain `Ttl`.
- [x] 12-bit `Rcode`: `Message` stores it whole and derives both wire halves when
      writing, failing when an extended code has no OPT record to carry its upper bits
      (ADR-016). `set_rcode` is infallible because whether a code is expressible depends
      on state that may still change.
- [x] Effective payload size: `min(peer advertised, server limit)`, never below the
      512-byte floor. Takes the server's limit as an argument because the configured
      ceiling lives in phase 03, not in the wire crate. `Message::effective_payload_size`
      covers the no-OPT case, which is 512 - a peer that did not ask for EDNS has not
      told us it can take more.
- [x] BADVERS for a version we do not implement, advertising the version we do.
      Applied in `Message::response_to`, so the default response to an unsupported
      version is correct rather than depending on every caller remembering a policy.
      The pipeline refuses such a query before routing it, because the routing stage
      sets the response code and would otherwise write over the BADVERS. Phase 02
      found this: without the refusal the query was forwarded, and the upstream's
      answer came back in a response the client had no agreed way to read.
- [x] Truncation: `Message::write_within` drops records until the message fits the
      budget and sets TC. It drops from the end (additional, then authority, then
      answer), keeps the question and the OPT record, and removes a record set whole
      rather than leaving it partial (RFC 2181 section 9).
- [x] A response carries OPT if and only if the query did, with the DO bit copied
      (RFC 3225 section 3) and the payload size ours rather than the peer's.
- [x] OPT keeps its position among the additional records, so a rewrite cannot move it
      behind a terminal TSIG or SIG(0).
- [ ] Verify against a real signed message once TSIG lands in phase 12. The ordering is
      right by construction now, but nothing has checked it against a signature.

## Testing

- `dig +bufsize=1232 +dnssec` capture: verify size, DO bit, version parse.
- Query without OPT: response must not carry one; effective limit 512 enforced.
- Ordering: a parsed `OPT, TSIG` message must rewrite byte-identically, and an
  `ordinary, OPT, ordinary` message must keep OPT between the two and report ARCOUNT 3.
- Response codes: all 4096 values round-trip through `Message` without disturbing the
  payload size, version, DO bit, identifier, or questions.
- Oversized answer test: assert TC=1 and a well-formed message, never cut mid-record.
- Truncation: a message that fits is untouched; a record set that does not fit whole is
  dropped whole; the OPT record survives; a budget below the question is an error; a
  40-record answer to a peer without EDNS truncates at the 512-byte floor.
- Fuzz: OPT with garbage options TLVs must parse (ignored), never panic.

## References

- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) - EDNS(0)
- [RFC 3225](https://datatracker.ietf.org/doc/html/rfc3225) - DO bit
- [DNS Flag Day 2020](http://www.dnsflagday.net/2020/) - the 1232 default
