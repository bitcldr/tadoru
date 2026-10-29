# Extended DNS Errors

Tracked in [#64](https://github.com/bitcldr/tadoru/issues/64).

## What

An answer can carry a reason beside its response code. That reason is an Extended DNS Error
(EDE), which [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) defines. It is an option in
the OPT record of EDNS, the Extension Mechanisms for DNS.
[RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) defines EDNS. The option holds a number,
which is the info code. It can also hold a short text for a person, which is the extra text.

This file owns four things. The option in `dns-proto`, with its reader and its writer. The list of
codes this server sends, and the answers each one goes on. The extra text of each code. And the
rule that no code is stored in the cache: every answer works out its codes again.

The other five files of this phase decide the facts. `01-chain-of-trust.md` decides whether an
answer is secure, and `02-signature-validation.md` and `03-denial-of-existence.md` say why validation
failed. `04-trust-anchors.md` decides which names are under a negative trust anchor (NTA, [RFC
7646](https://datatracker.ietf.org/doc/html/rfc7646)). `05-clock-sanity-gate.md` decides what an
implausible clock does. This file turns each of those facts into a code on the wire.

## Why

SERVFAIL (server failure) says that an answer failed. It does not say why. Take a signature that
expired, a DS (Delegation Signer) record with no matching key, and an upstream that is down. All
three look the same to `dig`. The operator then has to read the server's logs to learn which one it
was, and a client never learns at all.

The first exit criterion of this phase names the fix. A known-bad zone such as
`dnssec-failed.org` must answer SERVFAIL with an Extended DNS Error. The last criterion names
another: a name under a negative trust anchor answers with code 33, which names that name.

Three earlier files wait on this one:

- `06-advanced-cache/01-serve-stale.md` serves expired answers, and RFC 8914 has code 3 and
  code 19 to say so. Its task for those codes is open.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` planned the `note` of a forward as the
  text of code 33. `04-trust-anchors.md` moves NTAs to a list of their own, with a note of their
  own, and this file sends that note.
- `04-blocking-and-first-deploy/04-blocking-responses.md` answers a blocked name with a
  synthesized answer. A validating client sees an unsigned answer for a signed name. Code 4 or 15
  tells that client the answer is a block rather than an attack.

## Spec

Sources: [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) sections 2 to 6, the IANA
(Internet Assigned Numbers Authority) [registry of the
codes](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#extended-dns-error-codes),
and [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta)
version 01.

### The option

Section 2 gives the format. The option code is 15.

```
+0 (MSB)                            +1 (LSB)
+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
|                    OPTION-CODE = 15                           |
+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
|                    OPTION-LENGTH = 2 + text length            |
+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
|                    INFO-CODE                                  |
+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
/                    EXTRA-TEXT ...                             /
+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+---+
```

- INFO-CODE is 16 bits in network byte order. It is an index into the IANA registry.
- EXTRA-TEXT is UTF-8 text for a person, not for a program. It can be zero bytes long.
- The text can end in a NUL byte, and a reader MUST NOT assume that it does. The length MUST come
  from OPTION-LENGTH.
- The text is to hold no private information that an observer cannot already see, such as an
  account number.
- The option can go on any response, NOERROR included, to a query that carried an OPT record.

### Processing

Section 3 adds the rules for the sender and the receiver.

- A response too large for the requester's UDP (User Datagram Protocol) payload size is to lose
  its EDE options before it loses other data. Where the sender drops an EDE option, it is to set
  the TC (Truncated) bit. The sender is also to avoid a long extra text.
- A sender is allowed to put more than one EDE option in a response. A receiver MUST accept more
  than one.
- No code is paired with a response code. A receiver MUST NOT assume that a pair makes sense, and
  MUST go on processing the response code as its own specification says.
- A forwarder that receives an EDE option from its upstream can drop it or build a new one. The
  RFC leaves the choice to the implementation. Where a forwarder passes a code on, the extra text
  is to name where the error came from.

Section 6 is the security part. An EDE option has no authentication unless the transport has
some, such as TSIG (Transaction Signature) or TLS (Transport Layer Security). So it is diagnostic
information, and it MUST NOT change how DNS is processed. A code can also leak information: a
blocking code says that a name is on a list.

### The codes this file uses

Section 4 defines codes 0 to 24. The registry adds more, and two of the later ones matter here.

| Code | Name                               | Source                                                                | Meaning                                                                               |
| ---- | ---------------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| 1    | Unsupported DNSKEY Algorithm       | RFC 8914 section 4.2                                                  | The DNSKEY set holds only algorithms the validator does not have                      |
| 2    | Unsupported DS Digest Type         | RFC 8914 section 4.3                                                  | The DS set holds only digests the validator does not have                             |
| 3    | Stale Answer                       | RFC 8914 section 4.4                                                  | Cached data served past its time to live, because nothing newer came                  |
| 4    | Forged Answer                      | RFC 8914 section 4.5                                                  | An answer was made up for policy reasons, and an answer is still given                |
| 5    | DNSSEC Indeterminate               | RFC 8914 section 4.6                                                  | Validation ended in the state Indeterminate                                           |
| 6    | DNSSEC Bogus                       | RFC 8914 section 4.7                                                  | Validation ended in the state Bogus                                                   |
| 7    | Signature Expired                  | RFC 8914 section 4.8                                                  | No signature is valid, and some are expired                                           |
| 8    | Signature Not Yet Valid            | RFC 8914 section 4.9                                                  | No signature is valid, and some are not valid yet                                     |
| 9    | DNSKEY Missing                     | RFC 8914 section 4.10                                                 | A DS record exists, and no key of the child matches it                                |
| 10   | RRSIGs Missing                     | RFC 8914 section 4.11                                                 | Signatures were expected and none came                                                |
| 11   | No Zone Key Bit Set                | RFC 8914 section 4.12                                                 | No DNSKEY had the Zone Key bit set                                                    |
| 12   | NSEC Missing                       | RFC 8914 section 4.13                                                 | A denial came with no NSEC or NSEC3 record that proves it                             |
| 14   | Not Ready                          | RFC 8914 section 4.15                                                 | The server was not fully working at the time of the query                             |
| 15   | Blocked                            | RFC 8914 section 4.16                                                 | The name is on a list by the policy of this server's operator. No answer is given     |
| 18   | Prohibited                         | RFC 8914 section 4.19                                                 | The client is not allowed this service. Goes on REFUSED                               |
| 19   | Stale NXDOMAIN Answer              | RFC 8914 section 4.20                                                 | A cached NXDOMAIN served past its time to live                                        |
| 20   | Not Authoritative                  | RFC 8914 section 4.21                                                 | RD (Recursion Desired) clear, and this server does not hold the name. Goes on REFUSED |
| 27   | Unsupported NSEC3 Iterations Value | [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) section 3.2 | The NSEC3 iteration count is past the validator's limit                               |
| 33   | Negative Trust Anchor              | draft-farrokhi-dnsop-ede-nta                                          | The answer was made with an NTA in effect                                             |

Section 4.5 draws a line between code 4 and codes 15 to 17. Code 4 is for an answer that is still
given, made up for policy. Codes 15 to 17 are for a response that gives no answer instead.

Section 4.21 is the one place RFC 8914 asks for a code rather than offering it. A server that
receives a query with RD clear, for a name it does not hold, is to put code 20 on its REFUSED.
RFC 9276 section 3.2 asks for code 27 on an insecure or SERVFAIL answer that an NSEC3 iteration
count caused.

### Code 33

The draft, version 01 of July 2026, defines the code and its rules.

- A response that carries code 33 was made while an NTA covered it.
- An operator who applies an NTA is to return the code in the responses it affects.
- The code is for a resolver with a configured NTA, and it MUST NOT be in any other response. An
  authoritative server is not to send it.
- A resolver can put more than one code 33 in a response where more than one NTA is in effect.
  Then the extra text of each one MUST be filled in.
- The extra text can say four things: the name where the NTA is configured, why it is there,
  where to read more, and the time it ends. The operator is to keep the text readable, and is to
  keep private information out of it.
- A client MUST NOT change how it processes the answer because the code is there.

## Design

Five crates change. `dns-proto` reads and writes the option, and its writer drops the option before
it drops a record. `core` turns a validation state into a code. `pipeline` decides every other code
and puts them all on the response. `state` keeps the codes in the query log row, and `api` returns
them.

Part of this landed. The option, the writer and the mapping in `core` are built. The validation
codes 1, 2, 5 to 12, 14 and 27 go on the wire. Codes 3, 4, 15, 18, 19 and 20 go too. The query
log row, the counter and the troubleshooting page carry them. Code 33 goes out under an NTA. So
[RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) is `partial` in the index. The draft of
code 33 is `partial` too, because its JSON form of the text is not built.

### The option in `dns-proto`

A new module `ede.rs`, beside `ecs.rs`, and with the same shape:

```rust
/// The option code of an Extended DNS Error (RFC 8914 section 2).
pub const EXTENDED_ERROR: u16 = 15;

/// An INFO-CODE (RFC 8914 section 4).
///
/// A newtype and not an enum, because the registry is open. A code this build does not
/// name is read and written unchanged, as an unknown record type is (RFC 3597).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InfoCode(u16);

impl InfoCode {
    pub const OTHER: Self = Self(0);
    pub const UNSUPPORTED_DNSKEY_ALGORITHM: Self = Self(1);
    // ... every code of the registry, 0 to 35, named as the registry spells it.
    pub const NEGATIVE_TRUST_ANCHOR: Self = Self(33);

    pub const fn new(value: u16) -> Self { Self(value) }
    pub const fn value(self) -> u16 { self.0 }
}

/// One Extended DNS Error: a code, and the text where there is one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedError<'a> {
    code: InfoCode,
    /// Empty where the option carries no text.
    text: Cow<'a, str>,
    /// How much of `text` the writer keeps where the answer has no room for all of it.
    kept: usize,
}

impl<'a> ExtendedError<'a> {
    /// The code with no text.
    pub const fn new(code: InfoCode) -> Self;
    /// The same code with this text, cut at a character boundary to what the length field holds.
    pub fn with_text(self, text: impl Into<Cow<'a, str>>) -> Self;
    /// The first `kept` bytes of the text survive the second step of the writer, held to a
    /// character boundary. Zero unless this says otherwise.
    pub fn with_kept(self, kept: usize) -> Self;
    pub const fn code(&self) -> InfoCode;
    pub fn text(&self) -> &str;
    /// Read the value of an option of code [`EXTENDED_ERROR`].
    pub fn parse(value: &'a [u8]) -> Result<Self, MalformedExtendedError>;
    /// The value, for an option of code [`EXTENDED_ERROR`].
    pub fn to_value(&self) -> Vec<u8>;
}

/// Why an option of code 15 cannot be read.
pub enum MalformedExtendedError {
    /// Shorter than the two bytes of its INFO-CODE.
    TooShort,
    /// Longer than the length field of an option holds.
    TooLong,
    /// The extra text is not UTF-8.
    TextNotUtf8,
}
```

The names follow `ClientSubnet`: `parse` and `to_value`, and a `with_` setter that consumes the
value. `InfoCode` follows `RecordType`: `new` and `value`, associated constants for the known
values, and a `Display` that writes `6 (DNSSEC Bogus)`. A code the registry does not name
displays as its number alone.

The text is a `str` rather than bytes. RFC 8914 section 2 makes it UTF-8, so text that is not
UTF-8 is a malformed option. The reader keeps a NUL at the end as part of the text, because the
length field already says where the text ends.

`Edns` gains two methods, which match the two for the client subnet:

```rust
impl<'a> Edns<'a> {
    /// The Extended DNS Errors, in their order. `Err` is an option of code 15 that does
    /// not read, and the options after it still read.
    pub fn extended_errors(&self)
        -> impl Iterator<Item = Result<ExtendedError<'_>, MalformedExtendedError>>;

    /// The same record with these as its only Extended DNS Errors, in this order. Every
    /// other option is kept, in its order.
    #[must_use]
    pub fn with_extended_errors(self, errors: &[ExtendedError<'_>]) -> Edns<'static>;
}
```

`with_extended_errors(&[])` removes every option of code 15. The writer below needs exactly that.

The option bytes cannot hold the kept part of a text, which the writer below cuts to. So `Edns`
keeps one more field, the kept length of each option of code 15, in the order of the options.
`with_extended_errors` fills it, and `extended_errors` gives each error its kept part again. A
record read from the wire has an empty field, so it keeps nothing of any text. The first plan
carried the kept part only on `ExtendedError`. A review found that `with_extended_errors` then lost
it, and step 2 of the writer had nothing to cut to.

`ExtendedError::parse` also refuses a value longer than 65535 bytes, with `TooLong`. No option on
the wire is that long, but the reader takes any slice. Without the refusal, it can hold a text that
the writer cannot write back whole.

A malformed option of code 15 does not make the message malformed. Section 3 says a receiver must
accept the option in every message. So `Message::parse` still asks only that the options tile the
record, which it does today. A reader that asks for the errors gets the `Err` for the bad one.

### The writer drops the explanation first

`Message::write_within` reserves the space of the OPT record before it writes any section, and it
never drops that record. It carries the payload size and the DO (DNSSEC OK) bit, which the client
needs. That rule stays. But an EDE option is inside the OPT record, so today the writer drops an
answer record to keep an explanation. Section 3 asks for the opposite order.

It is worse than that at the edge. A code 33 text can be about 540 bytes: a name of up to 253
bytes, an end time, and a note of up to 255 bytes. A client with no EDNS gets no OPT record and so
no text. But a client that advertises 512 bytes gets both. The header, the question and that OPT
record can be larger than 512 bytes. The writer then fails with `ProtoError::MessageTooLong`, and
the pipeline answers SERVFAIL. An explanation turns a good answer into a failure.

So the writer works in three steps, and it stops at the first one that fits:

1. The message as it is.
2. The same message, with the text of every EDE option cut to its kept part. The codes stay.
3. The same message, with no EDE option at all.

A step "fits" where it drops no record and does not fail. The last step drops records the way the
writer does today, and it can still fail where the question alone is too large.

The kept part is a prefix of the text that the sender marks, with `ExtendedError::with_kept`. It is
empty unless the sender says otherwise. Code 33 needs it. The draft requires text on each code 33
where a response carries more than one, so step 2 cannot empty that text. The pipeline marks the
NTA's name as the kept part, and every other text keeps nothing. The writer knows no code. It cuts
each text to the length it was given, at a character boundary.

ADR-055 records these steps and the rule for TC. The TC bit follows section 3. Step 3 sets it,
because it drops options, and it sets it even where every record then fits. Step 2 does not set it.
Every code arrives, and what it loses is text for a person. A retry over TCP (Transmission Control
Protocol) to get a sentence costs one connection for nothing that changes an answer.

The steps live in `dns-proto` rather than in the pipeline. The order is a rule about the wire
format, and `write_within` is already where the order of what to drop is written. The writer takes
the OPT record as a parameter inside the crate, so steps 2 and 3 do not copy the message. Only the
options are rebuilt, and only for an answer that did not fit. An answer that fits the first time
pays nothing.

`Edns::cut_extended_errors` builds the record of a step, inside the crate. Step 2 cuts each value
of code 15 in its place, to the two bytes of the code and the kept part. So the order of the
options stays, and an option of another code keeps its bytes. A record read from the wire keeps
nothing of any text, so step 2 cuts each of its errors to the code. A value too short for a code
has nothing to cut and stays as it came.

A step that changes nothing is not tried. Where no text is longer than its kept part, step 2 is
the same message, and the writer goes from step 1 to step 3. A message with no EDE option has one
step, as before. The writer tries the next step after any failure, not only after a dropped record.
A failure that has nothing to do with the options fails again in each step, and the writer
reports it. A later step can also fail where an earlier step succeeded by dropping records. The
writer then sends the last step that succeeded, because that answer fits and parses.

The writer also says which step it took, because the query log row records the codes that went
out. `write_within` returns `Written` in place of the `bool` it returned before:

```rust
/// What the truncating writer did.
pub struct Written {
    /// This call set the TC bit, because it dropped a record or an Extended DNS Error.
    pub truncated: bool,
    /// How much of the Extended DNS Errors went out.
    pub extended_errors: Kept,
}

pub enum Kept {
    /// Every code, with its text. A message with no error is this too.
    Whole,
    /// Every code, with the kept part of its text (step 2).
    Codes,
    /// No code (step 3).
    Nothing,
}
```

`truncated` says what this call did, as the `bool` did. A message that arrived with TC keeps the
bit, and `truncated` stays `false` for it where the call dropped nothing. The plan said "the TC bit
went out set". With that meaning, the pipeline counter counts every forwarded answer that came
truncated. A struct rather than a second `bool`, so a call site reads what it tests (ADR-011).

### Every code this server sends

This is the whole list. A code that is not in this table is not sent.

| Code | Goes on                                                                                                            | Extra text                                                     |
| ---- | ------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| 0    | The SERVFAIL where no server gave an answer whose alias chain can be walked, and one sent such an answer (`04-blocking-and-first-deploy/08-cname-cloaking.md`) | `an upstream answer whose alias chain cannot be read` |
| 1    | An answer that is Insecure, because every DS names an algorithm this build does not have                           | none                                                           |
| 2    | An answer that is Insecure, because every DS names a digest this build does not have                               | none                                                           |
| 3    | A stale answer with records, or a stale NODATA                                                                     | none                                                           |
| 4    | A blocked answer that holds records: `zero`, `address`, and the TXT report                                         | The block report, where `block_report` is on                   |
| 5    | A grace answer of `05-clock-sanity-gate.md`, and an answer that is Indeterminate because no trust anchor is usable | The grace text of that file for a grace answer, none otherwise |
| 6    | A bogus answer with no more exact code                                                                             | Fixed text that names the work limit, none otherwise           |
| 7    | A bogus answer, because the only signatures expired                                                                | none                                                           |
| 8    | A bogus answer, because the only signatures are not valid yet                                                      | none                                                           |
| 9    | A bogus answer, because no key matches the DS set                                                                  | none                                                           |
| 10   | A bogus answer, because a set in a Secure zone has no signature                                                    | none                                                           |
| 11   | A bogus answer, because the matching key has the Zone Key flag clear                                               | none                                                           |
| 12   | A bogus answer, because a denial has no proof                                                                      | none                                                           |
| 14   | The SERVFAIL the clock gate gives a name outside the grace names                                                   | The refusal text of `05-clock-sanity-gate.md`                  |
| 15   | A blocked answer that holds no record: `nxdomain`, `nodata`, and the two built-in answers                          | The block report, where `block_report` is on                   |
| 18   | The REFUSED for a client outside `allow_recursion`, and the REFUSED of an update that a rule names, refused by its policy or its transport or by a frozen zone (`09-authoritative-zones/05-dynamic-updates.md`, `06-freeze-thaw.md`), over a connection only | `zone frozen` for a frozen zone, and else none |
| 19   | A stale NXDOMAIN                                                                                                   | none                                                           |
| 20   | The REFUSED for RD clear, and the NXDOMAIN of a server with no upstream                                            | none                                                           |
| 27   | An answer that is Insecure because of an NSEC3 iteration count (`Unsigned::Iterations`)                            | none                                                           |
| 33   | An answer made with an NTA in effect, once per NTA                                                                 | The NTA's name, its end, and its note                          |

Two rules hold for the whole table.

- A code goes only on a response to a query that carried an OPT record. Section 2 says so, and a
  response with no OPT record has nowhere to put one. `Message::response_to` already gives a
  response an OPT record only where the query had one.
- A code never changes the response code, the AA (Authoritative Answer) bit or the AD
  (Authenticated Data) bit. Section 3 keeps the two apart, and so does this server.

The order on the wire is fixed, so a test can compare bytes. The validation code goes first, and 3
or 19 next. Each code 33 follows in the order of the alias chain, and 4, 15, 18 or 20 goes last. RFC
8914 asks for no order.

### What gets no code

An answer that is not in the table carries no option. Each of these was a choice.

- **A secure answer, and an answer from a zone this server holds.** Nothing is wrong with it.
- **An insecure answer from a proven unsigned zone, or from a private suffix such as `home.lan`.**
  Insecure is the true state of that data, so there is nothing to explain. A `[[forward]]` with
  `dnssec = "insecure"` is never an NTA (`04-trust-anchors.md`).
- **A denial that aggressive use of the cache made** ([RFC 8198](https://datatracker.ietf.org/doc/html/rfc8198),
  `03-denial-of-existence.md`). Code 29 (Synthesized) fits. But the denial is proved by signed
  records, the same as a denial from the zone. So the code gives a client nothing to act on. Unbound
  sends no such code, so leaving it out also keeps one difference out of the differential test.
- **A query past a rate limit.** Over UDP it gets no reply. Over a stream it gets the bare REFUSED
  header of `limited_response`, which is built without parsing the query and has no OPT record.
  Building one to carry code 31 (Rate Limited) costs work on the path a flood takes.
- **A SERVFAIL for a network failure.** Code 22 (No Reachable Authority) and code 23 (Network
  Error) fit. But `Answer` holds `failed: bool` and no kind, and `Value::Failed` in the cache holds
  nothing. A cached failure then answers with no kind, and so without the code the first answer
  had. Two answers to one question that disagree about the reason are worse than none. The log line
  and `manual/troubleshooting.md` already say what the failure was.
- **A SERVFAIL read from the cache.** Code 13 (Cached Error) fits, for the reason above. It is left
  out with 22 and 23, so one later change can add the three together. A held Bogus failure is not
  this case. It keeps its `Fault`, so it carries the code of that fault.
- **A SERVFAIL because this server is at capacity.** Only code 0 with a text fits. The counter
  `dns_capacity_refused_total` is where an operator looks.
- **A SERVFAIL from the rebinding protection.** No code of the registry names it, and the log line
  names it already.
- **FORMERR, NOTIMP, BADVERS, and the REFUSED of a zone transfer.** The response code is the whole
  reason.

### Where each code is decided

`Answer` in `pipeline` gains one field:

```rust
/// The Extended DNS Errors this answer carries (`07-dnssec-validation/06-extended-dns-errors.md`).
/// Empty for nearly every answer, so it costs no allocation there.
extended: Vec<ExtendedError<'static>>,
```

The plan had a second field, `passed`, for the NTAs a resolution passed. What was built keeps them
on the verdict instead, in `resolver::Judged::negative`. The verdict already goes with the answer
through the single flight and the alias chase, and a second list can disagree with it.

Each code is pushed where the fact that causes it is known, as `blocked`, `costly` and `limited`
are today. `Answer::with_extended` pushes a code with no text:

- `Answer::blocked` and `built_in_answer` push code 4 or 15, with `Answer::with_block_code`. That
  method reads the records of the answer it is called on, and takes the text as a closure. `cloaked`
  and the chase out of a local zone get the code from the `Answer::blocked` they call.
- `Answer::unwalkable` pushes code 0 with its fixed text, for the forwarder's failure
  `UpstreamError::Unwalkable` and the walk's `IterationError::Unwalkable`. The maintainer chose the
  code on 2026-10-29. The failure is cached as any failure of the network is, and the SERVFAIL read
  back from the failure cache carries no code, as the rule for a cached error below says.
- `decide` pushes code 18 on the REFUSED for a client outside `allow_recursion`.
- `ask_elsewhere` pushes code 20 on the REFUSED for RD clear. It also pushes code 20 on the
  NXDOMAIN it returns where no upstream exists at all. That NXDOMAIN stays as it is, and the code
  says what it means: this server holds no zone for the name, and has nobody to ask.
- `from_cache` pushes code 3 or 19 where the source is `Source::Stale`.
- `written` pushes the validation code, with `validation_code`, for every answer that is not
  `Source::Local` or `Source::Blocked`. Then `in_wire_order` puts the codes in the order below, and
  sends each code once.

Code 33 will go in `written` too, before `in_wire_order`, so that the sort and the one-of-each rule
cover it. It is a fact about the policy and about the resolution together, so it has its own
section below.

`handle` then writes the whole list into the OPT record, with `Edns::with_extended_errors`, right
after it sets the client subnet option. The `failure` response, which replaces an answer that did
not serialize, carries none.

The plan put the validation code in `from_cache` and in the resolution, forwarded and walked. It
moved to `written`, because two facts of the client decide it. The first is the CD bit: the clock
gate does not act for a client with CD set, so that client gets no code for the clock. The second
is the response code the gate left, which picks code 5 or code 14. Both are known only as the
answer is written for one client. One place also covers the cache, the forwarder and the walk.

An answer shared by the single flight carries its codes to every waiter. That is correct, because
each waiter gets the same resolution. A waiter's own codes, such as a block by the second test, are
pushed on its own clone after the shared answer arrives.

### The validation codes

`01-chain-of-trust.md` gives `tadoru_core::Validation` the states `Unchecked`, `Secure`,
`Insecure(Unsigned)`, `Bogus(Fault)` and `Indeterminate(Undecided)`. Each reason is a unit
variant, so `Validation` stays `Copy` and small, and an entry of the cache does not grow. This file
adds one method beside the enum:

```rust
impl Validation {
    /// The Extended DNS Error that says why this state is not Secure, where there is one
    /// (`07-dnssec-validation/06-extended-dns-errors.md`).
    ///
    /// A `match` with no wildcard arm, on the state and on each reason. A new reason
    /// then fails to compile until it names its code, or says it has none. The text is
    /// a `&'static str`, so the answer allocates nothing for it.
    pub fn extended_error(self, clock: Clock, rcode: Rcode) -> Option<ExtendedError<'static>>;
}
```

`Clock` is `tadoru_core::clock::Clock`, the reading of the clock gate that
`05-clock-sanity-gate.md` defines: `Wrong`, `Unconfirmed`, `Synchronized` or `Assumed`. The pipeline
reads it once per answer, the way the validator does. It picks the text of codes 5 and 14. The
response code says which of the two the gate gave, by the rule of that file. For
`Indeterminate(Undecided::Clock)`, an answer that goes out with its data is a grace answer, and it
gets code 5. An answer that goes out as SERVFAIL is the gate's refusal of a name outside the grace
names, and it gets code 14. The method reads no other state for the choice.

`Clock::grace_text` and `Clock::refusal_text` hold the four texts of `05-clock-sanity-gate.md`,
beside the verdicts they name. Under `Synchronized` or `Assumed`, both texts are empty. The gate
makes no clock state then, so the code of such a state goes out with no text.

`Fault::Budget` carries its bound as `CryptoLimit`, so the text of code 6 can name it. The type was
`Limit` in `resolver`, and it moved to `core` because `Fault` is there. `Unproven::Budget` carries
the bound too. A budget latches the first bound it reaches, so a denial can end on `calls` as well
as on `hashes`. Each bound has its own literal text, and no answer allocates for it.

The mapping, variant by variant:

| State                                                                                                | Code                                                            | Text                                                                 |
| ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- | -------------------------------------------------------------------- |
| `Unchecked`, `Secure`                                                                                | none                                                            |                                                                      |
| `Insecure(Unsigned::Proved)`                                                                         | none                                                            |                                                                      |
| `Insecure(Unsigned::OptOut)`                                                                         | none                                                            |                                                                      |
| `Insecure(Unsigned::Operator)`                                                                       | none. Code 33 comes from the NTA, and a private suffix has none |                                                                      |
| `Insecure(Unsigned::Algorithm)`                                                                      | 1                                                               |                                                                      |
| `Insecure(Unsigned::Digest)`                                                                         | 2                                                               |                                                                      |
| `Insecure(Unsigned::Iterations)`                                                                     | 27                                                              |                                                                      |
| `Bogus(Fault::Expired)`                                                                              | 7                                                               |                                                                      |
| `Bogus(Fault::NotYetValid)`                                                                          | 8                                                               |                                                                      |
| `Bogus(Fault::DnskeyMissing)`                                                                        | 9                                                               |                                                                      |
| `Bogus(Fault::DsMismatch)`                                                                           | 9                                                               |                                                                      |
| `Bogus(Fault::KeySize(bits))`                                                                        | 9                                                               | `the key that matches the DS record is an RSA key of {bits} bits, outside 1024 to 4096` |
| `Bogus(Fault::RrsigsMissing)`                                                                        | 10                                                              |                                                                      |
| `Bogus(Fault::NoZoneKey)`                                                                            | 11                                                              |                                                                      |
| `Bogus(Fault::NsecMissing)`                                                                          | 12                                                              |                                                                      |
| `Bogus(Fault::Budget(limit))`                                                                        | 6                                                               | `validation stopped at the work limit of this server:` and the limit |
| `Bogus(Fault::Signature)`, `Bogus(Fault::SignerOutside)`, and a denial that fails for another reason | 6                                                               |                                                                      |
| `Indeterminate(Undecided::Anchor)`                                                                   | 5                                                               |                                                                      |
| `Indeterminate(Undecided::Clock)`, answered with data                                                | 5                                                               | The grace text of `05-clock-sanity-gate.md` for the `Clock`          |
| `Indeterminate(Undecided::Clock)`, answered SERVFAIL                                                 | 14                                                              | The refusal text of `05-clock-sanity-gate.md` for the `Clock`        |

Three rows carry a reason worth writing down. `02-signature-validation.md` agrees with the first
two.

- `DsMismatch`, the `DigestMismatch` of that file, is 9. The key tag and the algorithm match and
  the digest does not, so no key matches the DS set, which is the text of section 4.10. Unbound, the
  acceptance bar of this phase, answers `dnssec-failed.org` with 9.
- `Budget` is 6 with text. The state is Bogus, and the answer is SERVFAIL. A client's tools then
  count it with the other validation failures, and the text says it was a limit and not a forgery.
  The text names the limit with one of the four names of `02-signature-validation.md`: `per_set`,
  `calls`, `failures` or `hashes`. The last is the NSEC3 hash calls, 2400 for each resolution
  (ADR-048). The limit is a unit value, so `Validation` stays `Copy`.
- There is no code 25 (Signature Expired before Valid). No reason of the phase separates it, and
  such a signature fails as `Expired` or `NotYetValid` already.

An answer takes the code of its one state. `01-chain-of-trust.md` folds the states of every set of
an answer with `Validation::weakest`, and `CachedAnswer` carries the folded state. So a bogus answer
carries the code of the set that failed. An answer with two insecure sets for two reasons carries
one of the two codes. That loss is accepted. A list of states per answer costs a vector on every
answer, for a second code on an answer that is insecure either way.

A held Bogus failure keeps its `Fault` in the cache. So a second client that reads it gets the code
the first client got, from the stored state. A query with CD set receives the data of a Bogus
answer, AD clear (`01-chain-of-trust.md`). It carries the code on NOERROR, because the client asked
to see what validation hides, and the code says what that was.

### Code 33

`04-trust-anchors.md` makes an NTA an entry of `[[negative_trust_anchor]]` in `server.toml`, with a
suffix, an end time `until`, a note and a probe. `tadoru_core::NegativeAnchors::covering` finds
the entry for a name. The file says that the answer carries one code 33 for each distinct NTA that
covered a link of the answer. It also says that no client receives the `note` of a `[[forward]]`.

`handle` finds those NTAs in two places, and it takes both:

- **The NTAs the resolution passed.** The validator writes the NTA it applied to a set into
  `resolver::Judged::negative`, with a copy of the entry. `Verdict::passed` lists each NTA once, in
  the order of the sets. A waiter of the single flight gets the same list. That closes a race. A
  resolution that started under an NTA can finish after the NTA ends. Its data was not validated, so its answer says so, although the NTA is gone.
- **The NTAs that cover a name of a cached answer.** A cache read has no resolution to list them.
  So an answer whose verdict holds no set is walked, and a fresh answer never is. An NTA that
  started after a resolution did not act on it. `handle` walks the names of the answer with `chain_of`, the question's name first. It asks
  `NegativeAnchors::covering` for each name that no zone of this server answers, and keeps each
  active entry. The flush at the start and at the end of each NTA (`04-trust-anchors.md`) keeps the
  cache in step with that test.

Each NTA counts once, by its suffix. The entries of the verdict come first, in the order of the
sets, and then those of the chain walk. So two sets under one NTA name it once. A name that a zone
of this server answers is never counted, because an authoritative answer never carries the code. A
Secure answer gets none, because no NTA acted on it. A blocked answer and a refusal get none,
because nothing was resolved. An answer that goes out as SERVFAIL gets none either, because no NTA
let its data through. That includes a Bogus answer to a client with CD clear. An answer with no
verdict was not validated, so it gets none. The code goes on NXDOMAIN and NODATA as well as on
records. A query with CD set gets it as well, which is the rule `04-trust-anchors.md` chose.

The number of codes 33 is bounded twice. An alias chain has 16 links at most (`MAX_HOPS` in
`resolver::assemble`), and a revision has 32 NTAs at most.

The extra text names the NTA, its end and its reason:

```
broken.example. until 2026-10-01T18:00:00Z: DS at the parent matches no key
```

The text starts with the suffix as `Name` writes it. Then comes `until` and the end time, in the
form of [RFC 3339](https://datatracker.ietf.org/doc/html/rfc3339). Then comes `: ` and the note. Without a note,
the text ends after the time. The suffix is the kept part, so step 2 of the writer keeps
`broken.example.` on each code 33. The draft requires text on each one where there is more than
one, and the suffix is always there to keep. The text is about 540 bytes at most: a name of 253
bytes, the time, and a note of 255 bytes.

The text is plain rather than the JSON form the draft offers. RFC 8914 section 2 makes the text
for a person, and the plain form already holds the draft's two fields: the name and the time.

`config` bounds the note at the time it reads the revision. It is 255 bytes at most, and it holds
no control character (`04-trust-anchors.md`). TOML makes it UTF-8. So a note needs no second test
here.

### Codes 4 and 15, and not 16 or 17

RFC 8914 has four codes for policy, and this server uses two. Section 4.5 decides which one: code 4
where an answer is still given, and codes 15 to 17 where none is.

- A blocked answer that holds records gets code 4 (Forged Answer). That is the `zero` and
  `address` modes, and the TXT report. The records are made up for a policy reason.
- A blocked answer that holds no record gets code 15 (Blocked). That is the `nxdomain` and `nodata`
  modes, a type that `zero` or `address` has no record for, and the two built-in answers.

`Answer::blocked` reads which of the two it built, so no caller chooses the code.

Code 15 and not 16 or 17, for the same reason each time. Code 15 is a list "imposed by the operator"
of the server the client asks. Every rule this server runs is its operator's choice. That covers a
published list, because the operator chose the list. It also covers a group in `clients.toml`,
because the operator puts each client in its group. Code 16 (Censored) is a requirement from
somebody other than the operator, such as a court. This server does not know why its operator chose
a list. Code 17 (Filtered) is a filter the client asked for, and no client chooses its own filter
here.

The extra text of both codes is the block report, which `report_of` builds for a TXT question:
"blocked by tadoru: list hagezi-pro, rule ads.example.com". It follows `block_report`. With the
setting on, any client can already read that sentence with a TXT question, so the code discloses
nothing new. With it off, the code goes out with no text, and discloses the block alone. The block
is plain already, because the answer points at `0.0.0.0` or says NXDOMAIN. The two built-in answers
use the text `blocked by tadoru: canary` and `blocked by tadoru: private-relay`, which are the
labels of their origin in the query log.

The report is a string, so the code allocates on the blocked path. That path answers from memory,
and review found an allocation there once already (`04-blocking-responses.md`). So the text is
built only where the query carries an OPT record and `block_report` is on. A task below measures
the blocked path before and after.

As built, `Answer::blocked` takes a `Report` in place of the `block_report` flag. It holds two
facts: whether `block_report` is on, and whether the query carries an OPT record. The first decides
the TXT report and the text of the code. The second decides whether a code is pushed at all, so a
query with no OPT record allocates nothing for it. A TXT report and its code share one string,
which `report_record` builds once. A local alias to a blocked target keeps the code of the block,
with the aliases of the zone in front of it. The code says whether the block made a record up, and
the aliases are data of the zone. So an NXDOMAIN after an alias carries code 15. Review found this
case. A NOERROR block on that path once went through the answer-side test again, which replaced
it. The chase now marks its block as the answer-side test's own, so it keeps its code and its
alias under every mode (`04-blocking-and-first-deploy/08-cname-cloaking.md`).

### Codes 18 and 20

Two REFUSED answers carry a code, and each one has a different fix for the operator.

- A client outside `allow_recursion` gets code 18 (Prohibited). The fix is `allow_recursion` in
  `node.toml`. Section 4.19 offers the code to "an authoritative server or recursive resolver that
  receives a query from an unauthorized client".
- A query with RD clear, for a name that no zone holds and the cache does not hold, gets code 20
  (Not Authoritative). Section 4.21 asks for it. The client asked this server not to recurse, and
  the fix is on the client's side.

Section 4.21 also lists "not configured for recursion" as a case for code 20. A client outside the
list is that case from its own side. Code 18 is chosen there because it names the reason exactly.
The server does recurse, and not for this client.

Code 18 goes over a connection only: TCP, TLS, HTTPS and QUIC. The refusal over UDP carries none.
`11-first-deploy-safety.md` holds that a refusal to a stranger is no larger than its query. A
stranger is not rate limited, and the source of a datagram can be forged. The code adds six octets,
so the UDP refusal made this server an amplifier (RFC 5358). A connection proves the address, so
the code costs nothing there. Review found it. Code 20 goes on every transport, because a client
that gets it is on the list, and the rate limit counts its queries.

### The stale codes

`from_cache` builds the answer from a stale read. A stale answer with records, and a stale NODATA,
get code 3. A stale NXDOMAIN gets code 19 alone. Section 4.20 defines code 19 for exactly that
answer, so code 3 beside it says nothing more.

A stale answer also takes the validation code of its state. `01-chain-of-trust.md` ends the stale
window of a Secure set at its earliest signature expiration. So a stale Secure answer is always
inside its signatures, and it carries no validation code. A stale Insecure answer carries the code
of its reason, which is the same code the fresh answer carried.

### No code is stored, and no code is relayed

ADR-054 records this section.

The cache holds no code, and nothing writes an EDE option into the cache or the snapshot. Each code
is worked out again for each answer, from three kinds of fact:

- **What the data is.** The validation state of the answer, with its reason. The cache stores that
  state already (ADR-009), and `01-chain-of-trust.md` adds the reasons. So a cached answer and a
  fresh one carry the same validation code.
- **How the answer was read.** A stale read, a block, a refusal. These are never stored. ADR-004
  keeps blocking out of the cache, and a stale read is a fact about the moment of reading.
- **The policy in force, and what the resolution passed.** Code 33 comes from the NTAs, and codes 4
  and 15 from the lists of the running revision. A change of either reaches the next answer, and no
  stored code goes stale.

An upstream's code never reaches a client. The forwarder builds the client's OPT record anew, and
it takes only the response code and the records from the upstream's reply. That stays. Three
reasons hold together:

- Section 6 says a code has no authentication and must not change processing. A validating
  forwarder that passes an upstream's DNSSEC code on reports a validation it did not do.
- `01-chain-of-trust.md` sets CD on the queries this server sends upstream, so that it validates for
  itself. An upstream asked with CD does not validate, and so has no DNSSEC code to give.
- A code passed on has to be cached with the data it came with, or a second client gets the answer
  without it. That puts text from another server on every entry of the cache.

The cost is stated. A filtering upstream, such as a family service that answers `0.0.0.0` with code
17, loses its reason at this server. The answer still arrives. An authoritative server's code in
the recursive walk is ignored the same way.

### What an operator sees

`dig` prints the codes:

```
$ dig @127.0.0.1 dnssec-failed.org A +dnssec
;; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 4242
;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags: do; udp: 1232
; EDE: 9 (DNSKEY Missing)
```

The query log row gains a column, `extended_errors`: the codes the answer carried, as numbers in
wire order, separated by commas. It is empty for an answer that carried none. The text is not
stored. It holds a list name, a rule or a note. The other columns already hold the list and the rule,
under the rules of `store_names`. The numbers are not names, so they stay with
`store_names` off. The API returns the column as a list of integers. A row written before the column
existed has no value, and the API leaves the field out. The plan read such a row as an empty list.
Review found that the builds just before the column sent codes, so an empty list is false for them.

The row keeps the codes that went to the client. `Written::extended_errors` says whether the writer
dropped them, and the row reads that rather than `Answer::extended` alone.

A counter, `dns_extended_errors_total{code}`, counts each code sent. The label is the number. Its
values are the codes in the table above, so the label set is bounded. An operator who watches the
count of code 6 or 9 sees a validation problem before a user reports it.

`manual/troubleshooting.md` gains a section that lists each code this server sends and what the
operator does about it. That page is where somebody who reads `EDE: 9` in `dig` goes next.

### What this file needs from the other five

Each item is an interface. The owner names the details.

**From `01-chain-of-trust.md`:**

- The states and reasons of `Validation` as that file lists them, each reason a unit variant. That
  includes `Unsigned::OptOut` and `Unsigned::Iterations`, the names of `03-denial-of-existence.md`.
- The folded state of an answer on `Answer` for a resolution, and on `CachedAnswer` for a read.
- The list of NTAs a resolution passed, on the answer it returns, with a copy of each entry.
- CD set on every validating query this server sends upstream.

**From `02-signature-validation.md`:** the reasons `Expired`, `NotYetValid`, `Signature` and
`Budget`, and `Unsigned::Algorithm` for a key this build cannot use. `Budget` names the limit that
ended the work, as a unit value, and the text of code 6 names it too.

**From `03-denial-of-existence.md`:** `Fault::NsecMissing` for a denial with no proof,
`Unsigned::OptOut` for an opt-out span, and `Unsigned::Iterations` for an iteration count past
`MAX_ITERATIONS`.

**From `04-trust-anchors.md`:** `NegativeAnchors::covering`, and whether an entry is active now.
The flush at the start and at the end of each NTA. An entry with its suffix, `until` and note.

**From `05-clock-sanity-gate.md`:** `tadoru_core::clock::Clock`, read once per answer, and its
fixed texts: the grace text of code 5 and the refusal text of code 14, one of each for `Wrong` and
for `Unconfirmed`. Its rule that a grace name answers with data and any other name answers
SERVFAIL.

## Tasks

- [x] `dns-proto`: `ede.rs` with `EXTENDED_ERROR`, `InfoCode`, `ExtendedError` and
      `MalformedExtendedError`, exported from `lib.rs`. `InfoCode` names every code of the registry,
      0 to 35, with a `Display` that writes the number and the name. The tests compare with bytes
      written by hand. They cover a code with no text, a code with text, and a text with a NUL at
      its end. They also cover a one-byte option and a text that is not UTF-8.
- [x] `ExtendedError::with_text` cuts a text past 65533 bytes at a character boundary, and
      `with_kept` holds its length to a character boundary inside the text. A test holds that both
      results are UTF-8.
- [x] `Edns::extended_errors` and `Edns::with_extended_errors`. Tests: the options of other codes
      keep their order, `with_extended_errors(&[])` removes every option of code 15, and a malformed
      option of code 15 leaves the message readable.
- [x] `Message::write_within` in three steps: as it is, with each text cut to its kept part, then
      with no EDE option. TC set on the third step and not on the second. The writer takes the OPT
      record as a parameter inside the crate, so no step copies the message. It returns `Written`
      in place of `bool`, and every caller in the pipeline, the server and the fuzz targets reads
      the field it needs.
- [x] The `write_within` fuzz target asserts two more rules. No record is dropped while an EDE
      option remains. And an EDE option dropped means TC set. It also holds `Kept` to the bytes of
      the options that went out, and to the first step that fits whole. An odd message id gives
      each error its own kept part. The buffer starts with bytes the writer must leave. A seed
      with three errors and a client subnet option gives it a start.
- [x] A fuzz target `extended_error_parse` in `crates/dns-proto/fuzz`, with seeds, in the matrix of
      `.github/workflows/ci.yml` and `nightly-fuzz.yml`, and in the target list of `AGENTS.md`.
- [x] `core`: `Validation::extended_error`, a `match` with no wildcard arm, and one test per row of
      the mapping (needs the states from `01-chain-of-trust.md` and `Clock` from
      `05-clock-sanity-gate.md`). `Fault::Budget` carries its `CryptoLimit` for the text of code 6.
- [x] `pipeline`: `Answer::extended` and `Answer::passed`, empty in `Answer::code` and in every
      constructor. The code 33 task removed `passed` later, because the verdict holds the list. `handle` writes the codes into the OPT record after the client subnet option. A
      test holds that a query with no OPT record gets none, and that a code changes no response
      code and no flag.
- [x] Code 4 or 15 in `Answer::blocked`, `built_in_answer` and `cloaked`, chosen by whether the
      answer holds records, with the report as text where `block_report` is on. The text is built
      only where the query carries an OPT record.
- [ ] The blocked path measured before and after the code, with the result in
      `docs/99-reference/benchmarks.md` (needs `dnsperf`, which the machine of this change does
      not have). The run is `bench/run.sh load --local --loads blocked` at the commit before
      the code and at the commit of it.
- [x] Code 18 on the REFUSED of `decide` for a client outside `allow_recursion`, over a connection
      only. Code 20 on the
      REFUSED of `ask_elsewhere` for RD clear, and on its NXDOMAIN where no upstream exists.
- [x] Codes 3 and 19 in `from_cache` for `Source::Stale`. Tick the task for them in
      `06-advanced-cache/01-serve-stale.md` in the same commit.
- [x] The validation code in `from_cache` and on the answer of a resolution, forwarded and walked
      (needs `01-chain-of-trust.md`). A query with CD set gets no code for
      `Indeterminate(Undecided::Clock)`, because the gate gives it none (`05-clock-sanity-gate.md`).
      `Validation::extended_error` does not know the CD bit, so its caller skips that state, and a
      test holds it. Built in `written`, which covers all three, as the Design section says.
- [x] Code 33 in `written`, before `in_wire_order`, from `Answer::passed` and from
      `NegativeAnchors::covering` over the names of `chain_of`, never for a name a zone of this
      server answers. The text is the suffix, the end time and the note, and the suffix is the kept
      part. The same commit adds code 33 to the table of `manual/troubleshooting.md`, as the NTA the
      operator set. What was built: `negative_codes`, with the list of the resolution in
      `resolver::Judged::negative` rather than in `Answer::passed`. The end time is written to the
      second. Tests hold a cached alias chain with a local link, NXDOMAIN, CD, an entry that ended
      during the resolution, a Bogus answer and a refusal.
- [x] The fixed order on the wire: the validation code, then 3 or 19, then each 33 in chain order,
      then 4, 15, 18 or 20. The same code twice is sent once. What was built: `in_wire_order`
      at the end of the codes in `written`, with a stable sort. A second code 33 is the same one
      only where its text is the same, because each names one NTA.
- [x] A test that an upstream's EDE option never reaches the client, in the forwarding mode and in
      the recursive mode. The test asks each upstream first, so it fails where the upstream sent
      no code.
- [x] `state`: the `extended_errors` column in `telemetry.sqlite`, added by a migration, holding the
      codes the writer kept. The query log route returns it as a list of integers.
      `manual/query-log.md` names the column in the same commit, and `manual/api.md` is
      regenerated. What was built: migration 7, a nullable column, so an older row reads as
      `None`. `codes_received` gives the codes once, for the counter and for the row. Text that is not
      a list of numbers is refused, the same as an unknown `block_origin`. `record` keeps 64
      codes at most (`MAX_ROW_CODES`).
- [x] `dns_extended_errors_total{code}` in `pipeline::telemetry`, counted from the codes the writer
      kept. A write that dropped every code counts none.
- [x] `manual/troubleshooting.md`: a section that lists every code in the table above, what it
      means for the operator, and what to do. Codes 18 and 20 are there already, in the sections on
      the refusals they explain. What was built: the section "An `EDE:` line in `dig`", with a
      table of the codes this build sends. Code 33 is left out, because the manual says what the
      server does, and the code 33 task adds its row.
- [x] `manual/blocking.md`: a blocked answer carries code 4 or 15, and its text follows
      `block_report`.
- [x] `docs/00-project/03-rfc-index.md`: RFC 8914 and draft-farrokhi-dnsop-ede-nta move to
      `partial` as the first codes land, and to `done` where every task above is done. This
      file's Design section then says which codes landed. What was built: RFC 8914 is `partial`.
      The draft stayed `planned` until the code 33 task sent the code. It is now `partial`,
      because the text is plain rather than the JSON form it offers. The Design section explains
      why.
- [x] `docs/99-reference/glossary.md` gains "info code" and "extra text".
- [x] The exit criterion, the live half: `dnssec-failed.org` answers SERVFAIL with an EDE option.
      What was built: on 2026-09-30 the built server answered SERVFAIL with code 9 three times.
      `dnssec-failed.org` answered so under `forwarders = ["1.1.1.1"]` and under
      `resolution = "recurse"`. `brokendnssec.net` answered so under a `[[forward]]` to `8.8.8.8`.
      With CD set, each answered NOERROR with the records and code 9. `isc.org` and `ietf.org`
      answered with AD. dig 9.10 does not decode EDE, so it prints `; OPT=15: 00 09 ("..")`.
- [ ] The same names against Unbound with `ede: yes`. Each code that differs from Unbound is
      written down here with the reason (needs Unbound, which is not installed here).

## Testing

**Wire format, with bytes written by hand.** Every test asserts against literal bytes, never
against the constants of `ede.rs` (`06-rust-style.md`).

- Code 6 with no text is `00 0f 00 02 00 06`.
- Code 33 with the text `a.` is `00 0f 00 04 00 21 61 2e`.
- An option of length 1 reads as `TooShort`, and the options after it still read.
- A text of `ff fe` reads as `TextNotUtf8`.
- A text of `61 00` reads as the two characters `a` and NUL.
- Every code from 0 to 65535 survives `to_value` and then `parse` unchanged. The whole space is
  small enough to test.

**The writer.**

- An answer that fits keeps its codes and its text, and TC is clear.
- An answer one byte too large with its text keeps the codes and the kept part of each text, and TC
  stays clear.
- Two codes 33 cut in step 2 each keep their suffix as text.
- An answer too large with codes alone drops the options, keeps every record, and sets TC.
- A 512-byte client, a name under an NTA, and a note of 255 bytes: the answer arrives with its
  records, where the writer failed before and the pipeline answered SERVFAIL.
- The OPT record stays where it was, so a trailing TSIG record stays last.

**The pipeline, one test per row of the table.**

- A blocked name under `zero` and under `address` carries code 4 with the report. Under `nxdomain`
  and `nodata` it carries code 15. An MX question under `zero` gets an empty answer and code 15.
  With `block_report` off each one carries its code with no text. A query with no OPT record gets
  no option.
- A client outside `allow_recursion` gets REFUSED with code 18 over TCP, and REFUSED with no code
  over UDP, no larger than the query. A query with RD clear for a name nobody holds gets REFUSED
  with code 20.
- A stale answer carries code 3, a stale NODATA code 3, and a stale NXDOMAIN code 19 alone.
- A name under an NTA with a note carries code 33 with the suffix, the end time and the note. A name
  under a `[[forward]]` with `dnssec = "insecure"` carries nothing. An alias from a validated name
  into an NTA carries one code 33 for the target. A name answered from a zone carries none, even
  inside the NTA's suffix.
- A resolution under an NTA whose NTA ends before the answer: the leader and a waiter both carry
  code 33.
- A signed test zone for each validation code. The signature cases are an expired signature (7)
  and a signature not yet valid (8). The key cases are a DS with no matching key (9) and a key
  without the Zone Key flag (11). A set with no signature is 10, and an NXDOMAIN with no proof is 12. An NSEC3 iteration count past the limit is 27. An unsupported algorithm is 1, and an
  unsupported digest is 2. Each answer is read twice, fresh and then from the cache, and both carry
  the same code.
- A grace answer carries code 5 with the grace text of its `Clock`, and carries it again from the
  cache. A name outside the grace names, under the same `Clock`, gets SERVFAIL with code 14 and the
  refusal text.
- A forwarder whose upstream answers with code 17 gives the client the answer and no option.
- A waiter of the single flight gets the leader's codes, and a waiter whose own group blocks the
  target gets code 4 or 15 on its own answer alone.

**Live, against a running server.** The test zones under `extended-dns-errors.com`, which
`03-denial-of-existence.md` also uses, publish one name per code.

```bash
# A zone whose DS set matches no key.
dig @127.0.0.1 dnssec-failed.org A +dnssec

# A blocked name, with the report as text.
dig @127.0.0.1 ads.example.com A

# A name under an NTA, with its note as text.
dig @127.0.0.1 broken.example A

# RD clear, for a name the cache does not hold.
dig @127.0.0.1 +norecurse never-asked.example A

# The same questions, to Unbound with `ede: yes`, to compare the codes.
dig @unbound.test dnssec-failed.org A +dnssec
```

The query log row of each one shows the same codes in `extended_errors`.

## References

- [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914) - Extended DNS Errors. Section 2 is
  the format, section 3 the processing and the order of truncation, section 4 the codes, and
  section 6 the security part.
- [IANA registry of the Extended DNS Error codes](https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#extended-dns-error-codes) -
  every code after 24, with its source.
- [draft-farrokhi-dnsop-ede-nta](https://datatracker.ietf.org/doc/html/draft-farrokhi-dnsop-ede-nta) -
  version 01, code 33 and its text.
- [RFC 7646](https://datatracker.ietf.org/doc/html/rfc7646) - negative trust anchors.
- [RFC 9276](https://datatracker.ietf.org/doc/html/rfc9276) section 3.2 - code 27 for an NSEC3
  iteration count.
- [RFC 8767](https://datatracker.ietf.org/doc/html/rfc8767) - serving stale data, which codes 3 and
  19 describe.
- [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891) - EDNS and the OPT record.
- [RFC 4035](https://datatracker.ietf.org/doc/html/rfc4035) section 3.2.2 - the CD bit.
- `06-advanced-cache/01-serve-stale.md` - the stale answers, and the task this file closes.
- `04-blocking-and-first-deploy/12-reverse-forwarding.md` - `dnssec = "insecure"` and the `note`.
- `04-blocking-and-first-deploy/04-blocking-responses.md` - the blocked answer and its report.
- Unbound's `ede` setting, the reference this server is compared with.
