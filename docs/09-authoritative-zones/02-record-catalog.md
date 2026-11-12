# Record Catalog

Tracked in [#185](https://github.com/bitcldr/tadoru/issues/185).

## What

The record types that a zone of this server holds, beyond the seven of phase 04. Each type gets a
text form, which the master file reads and the export writes. It also gets a wire form and the rules
that its RFC sets. The new types are MX, SRV, HINFO, RP, NAPTR, APL, CAA, TLSA, SSHFP, SVCB, HTTPS,
URI and DHCID. DNAME and DS arrive with `01-zone-lookup.md`, because the lookup needs them.

A type outside the list can still go in a zone, in the generic form of
[RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) section 5: `\# <length> <hex>`. The server
holds a type that `dns-proto` does not know as opaque data and serves it as it came. A type that
`dns-proto` decodes, such as MB or AFSDB, reads as that type.

`tadoru zone tlsa` reads a certificate and prints the TLSA record that matches it, so that nobody
computes a hash by hand.

## Why

A homelab zone holds addresses. A real domain holds mail (MX) and services (SRV). It names the authorities
that can issue a certificate for it (CAA) and the keys of its TLS and SSH servers (TLSA and SSHFP).
It holds the service bindings that browsers ask for (HTTPS). The reader of phase 04 refuses all of them, so a
domain cannot move here from BIND or from the reference server today.

The generic form is the answer for everything else. Without it, a type that this build does not know
stops a whole zone from loading. The operator learns it from a refusal on import.

The TLSA helper exists because a wrong hash in a TLSA record makes a DANE client refuse the server.
The hash comes from a certificate that the operator already has, so the server computes it.

## Spec

### The rule that every type follows (ADR-066)

- Each type has one text form and one wire form, and a round trip through both gives the same record.
- A type written in the generic form is decoded by the codec of its type, where this build knows the
  type, and held to the rules of the type. `TYPE15 \# 7 000a046d61696c00` is an MX record. Data
  that the codec keeps opaque for a type with a variant, such as a DNAME that is not one name, is
  refused.
- A type that this build does not know is held as bytes. The server never looks inside, and never
  compresses or expands a name inside (RFC 3597 section 4).
- The writer never compresses a name inside the data of a type newer than RFC 1035 (RFC 3597
  section 4). MX keeps the compression that RFC 1035 allows.
- The canonical form of each type follows the list of [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034)
  section 6.2, as [RFC 6840](https://datatracker.ietf.org/doc/html/rfc6840) section 5.1 corrects it.
  RP, NAPTR and SRV fold their names to lower case. The newer types do not fold.

### The types

| Type  | Number | RFC                                                       | Text form                                         |
| ----- | ------ | --------------------------------------------------------- | ------------------------------------------------- |
| MX    | 15     | [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) section 3.3.9, [RFC 7505](https://datatracker.ietf.org/doc/html/rfc7505) | `10 mail.example.com.`                            |
| SRV   | 33     | [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782) | `0 5 5060 sip.example.com.`                       |
| HINFO | 13     | RFC 1035 section 3.3.2                                    | `"ARM" "Linux"`                                   |
| RP    | 17     | [RFC 1183](https://datatracker.ietf.org/doc/html/rfc1183) section 2.2 | `admin.example.com. info.example.com.`            |
| NAPTR | 35     | [RFC 3403](https://datatracker.ietf.org/doc/html/rfc3403) section 4.1 | `100 10 "S" "SIP+D2U" "" _sip._udp.example.com.`  |
| APL   | 42     | [RFC 3123](https://datatracker.ietf.org/doc/html/rfc3123) | `1:192.168.0.0/16 !1:192.168.1.0/24`              |
| CAA   | 257    | [RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659) | `0 issue "letsencrypt.org"`                       |
| TLSA  | 52     | [RFC 6698](https://datatracker.ietf.org/doc/html/rfc6698), [RFC 7218](https://datatracker.ietf.org/doc/html/rfc7218) | `3 1 1 <64 hex digits>`                           |
| SSHFP | 44     | [RFC 4255](https://datatracker.ietf.org/doc/html/rfc4255), [RFC 6594](https://datatracker.ietf.org/doc/html/rfc6594), [RFC 7479](https://datatracker.ietf.org/doc/html/rfc7479), [RFC 8709](https://datatracker.ietf.org/doc/html/rfc8709) | `4 2 <64 hex digits>`                             |
| SVCB  | 64     | [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460) | `1 svc.example.com. alpn=h2 port=8443`            |
| HTTPS | 65     | RFC 9460                                                  | `1 . alpn=h3,h2 ipv4hint=192.0.2.1`               |
| URI   | 256    | [RFC 7553](https://datatracker.ietf.org/doc/html/rfc7553) | `10 1 "https://example.com/"`                     |
| DHCID | 49     | [RFC 4701](https://datatracker.ietf.org/doc/html/rfc4701) | `AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=` |

RFC 8659 replaces RFC 6844 for CAA, and RFC 3403 replaces RFC 2915 for NAPTR. The RFC index gains
the two new numbers and marks the old ones as replaced.

### What each type refuses

- **MX.** A preference from 0 to 65535 and a host name. The name `.` with preference 0 is the null MX
  of RFC 7505, which says that the domain takes no mail. A null MX beside another MX at one name is
  refused (RFC 7505 section 3).
- **SRV.** Priority, weight and port, each from 0 to 65535, and a target. The target `.` says that the
  service is not offered here (RFC 2782).
- **HINFO.** Two character strings, each at most 255 octets.
- **RP.** Two names. `.` in either says that it is not given (RFC 1183 section 2.2).
- **NAPTR.** Order and preference from 0 to 65535, then three character strings and a name. The flags
  hold letters and digits alone (RFC 3403 section 4.1). A record with a regular expression and a
  replacement other than `.` is refused, because the two exclude each other.
- **APL.** A list of items, each a family, an address and a prefix length. Family 1 is IPv4 with a
  prefix up to 32, and family 2 is IPv6 with a prefix up to 128. Address bits past the prefix are
  refused, because the wire form drops them and the text then reads a different network.
- **CAA.** Flags from 0 to 255, a tag of letters and digits of at least one octet, and a value
  (RFC 8659 section 4.1). The tags `issue`, `issuewild` and `iodef` are read for their syntax. Another
  tag is held as written, and the flag 128 marks it as critical for a certificate authority. The text
  reader stores a tag in lower case, so a CAA whose tag has a capital letter, such as `Issue` from
  the wire, writes the generic form, which keeps its exact octets (11.03 task 11).
- **TLSA.** A usage, a selector and a matching type, then the data in hex. Each number reads with
  any value. The plan was to take only the assigned values and 255, but a client treats a value it
  does not know as unusable (RFC 6698 section 4.1), and IANA still assigns values: the selector
  C509 came in 2026. A refusal would make an operator wait for a new build. The text reader takes
  the names of RFC 7218 as well, such as `DANE-EE SPKI SHA2-256`, and the writer writes numbers. A
  matching type of 1 needs 32 octets of data, 2 needs 64, and 0 needs at least one. A matching type
  of 255, or one with no assignment, takes data of any length.
- **SSHFP.** An algorithm (1 RSA, 2 DSA, 3 ECDSA, 4 Ed25519, 6 Ed448), a fingerprint type (1 SHA-1,
  2 SHA-256) and the fingerprint in hex. Each number reads with any value, for the reason that TLSA
  gives: a client passes over a record for a key or a hash that it does not hold (RFC 4255 section
  2.1). The length must match the type: 20 octets for SHA-1 and 32 for SHA-256. Another fingerprint
  type takes a fingerprint of any length.
- **SVCB and HTTPS.** The rules of RFC 9460 sections 2.2 and 8: the keys in strictly rising order on
  the wire, no key twice, and `mandatory` never naming itself. A record in ServiceMode is
  self-consistent (section 2.4.3): every key that `mandatory` names is present, and
  `no-default-alpn` needs `alpn`. The text form takes the keys in any order and the writer puts
  them in order. The values of `port`, the hints and `mandatory` take no escape (sections 7.2, 7.3
  and 8), and a list escapes a comma and a backslash alone (Appendix A.1). key65535 is reserved as
  no key (section 14.3.2), and a `dohpath` is a relative template that starts with `/`, closes each
  expression, and holds the variable `dns` (RFC 9461 section 5). A record with priority 0 is in
  AliasMode. Section 2.4.2 tells a client to ignore its keys and lets a reader of a zone file warn
  about them. So the reader accepts the record, keeps the keys, self-consistent or not, and the
  zone warns, as `ZoneWarning::AliasKeys`. A key reads
  by the name that RFC 9460 or RFC 9461 gives it, `ech` among them, or as `keyNNNNN` with the wire
  form of its value. A value can be quoted or bare, with the escapes of RFC 9460 Appendix A, so
  `alpn="h3,h2"` and `alpn=h3,h2` are one record.
- **Hex and base64 in several words.** The hex of TLSA, SSHFP and the generic form, and the base64 of
  DHCID, can stand in any number of words. RFC 6698 section 2.2 and RFC 3597 section 5 allow it, and
  BIND writes a SHA-256 hash of a TLSA record as two words. The reader joins the words before it
  checks a length.
- **URI.** Priority and weight from 0 to 65535, and a target that is a URI of RFC 3986 (RFC 7553
  section 4.4): not empty, a scheme and a colon at its start, and the characters of RFC 3986
  section 2 alone, with `%` and two hex digits for any other byte. The plan checked only that the
  target is not empty. Review found that it then took any bytes, and section 4.4 asks for a URI.
  The check stops at the scheme and the characters. It does not parse the rest of the grammar of
  RFC 3986, such as where a bracket stands, because the client that uses the URI parses it, and
  the check is there for the mistakes a zone file makes: no scheme, and a space.
- **DHCID.** The data in base64, as one word or several (RFC 4701 section 3.2). The server never
  looks inside: a DHCP server writes it and reads it back, and section 3.1 tells a DNS server to
  treat it as opaque. So data of any length reads. The first plan refused fewer than three octets,
  and review found that a short record from the wire then had no text form that read back. Empty
  data writes the generic form, because base64 of nothing is no word.

### Rules across records (RFC 2181 section 10.3)

An NS, MX or SRV target must not be an alias, and neither must a PTR target (RFC 2181 section
10.2). A name below a DNAME owner is an alias too, reached through the mapping
([RFC 6672](https://datatracker.ietf.org/doc/html/rfc6672) section 5.1), and so is a name that a
wildcard CNAME covers. The server checks each target that a zone of this server holds. It refuses
a zone whose target is a CNAME owner, a name a wildcard CNAME covers, or a name below a DNAME
owner, in the set of zones. A target elsewhere is not checked, because the server cannot know it
while it reads.

SVCB and HTTPS records in AliasMode follow the rules of a CNAME owner where they can. A name with an
HTTPS record in AliasMode and a CNAME is refused, because the CNAME already excludes every other type.
A CNAME stands alone at its name, and a record in AliasMode stands alone in its set: a client
follows it and ignores ServiceMode records beside it (RFC 9460 section 2.4.2), and RFC 9460 asks
for one record in AliasMode at most. Records of other types stand beside it, because an apex holds
its SOA and NS records beside an HTTPS record in AliasMode.

### The additional section

The records of an SVCB or HTTPS target go in the additional section, where the same zone holds them
(RFC 9460 section 4.1): its A and AAAA records, and its SVCB or HTTPS records of the same type. A
target of `.` in ServiceMode means the owner of the record itself, so the additional section then
carries the addresses of the owner. A target of `.` in AliasMode means that the service is not
available, and adds nothing. So do those of an MX and SRV target, which `01-zone-lookup.md`
adds. A target that is an alias, which RFC 9460 allows, adds its CNAME and what the end of the chain
holds in the zone, within the bound of a chain. A DNAME on the way adds itself and the CNAME it
makes, and two chains that end at one name add its records once.

A signed answer carries the RRSIG of each set it adds here (RFC 9460 section 4.3). No zone of this
build is signed yet, so the section adds none. The signer of phase 13 owns that part.

### A TLSA record from a certificate

`tadoru zone tlsa <certificate.pem>` reads the first certificate of the file and prints one line of
the master file. Its flags choose the fields:

| Flag           | Default    | Values                                                     |
| -------------- | ---------- | ---------------------------------------------------------- |
| `--usage`      | `dane-ee`  | `pkix-ta`, `pkix-ee`, `dane-ta`, `dane-ee`                 |
| `--selector`   | `spki`     | `cert`, `spki`                                             |
| `--matching`   | `sha2-256` | `full`, `sha2-256`, `sha2-512`                             |
| `--port`       | `443`      | The port of the service                                    |
| `--protocol`   | `tcp`      | `tcp`, `udp`, `sctp`                                       |
| `--name`       | none       | The host name. Without it the line starts with the port label |

The defaults are `3 1 1`, which [RFC 7671](https://datatracker.ietf.org/doc/html/rfc7671) section 5.1
names as the common choice. A certificate that renews with the same key keeps the record valid.

## Design

### `dns-proto` holds the text (ADR-066)

`RData` gains one variant per new type. Each type is a struct in a module of its own, with the wire
reader and writer and the text pair beside them.

The wire reader of each type checks only what the wire needs: lengths that fit, and fields that
exist. The rules of "What each type refuses" run where a zone is compiled and where text is read,
never on an upstream reply. So a TLSA hash of the wrong length reads as a TLSA record.

A record from upstream whose data does not read as its type at all is kept as opaque data of that
type, where every build before phase 09 kept the type opaque. Phase 01 keeps every type it does
not know the same way. So a record that an upstream server wrote wrong never makes a whole reply
unreadable where it did not before. `opaque_when_unread`, beside `is_typed` in `rdata.rs`, names
those types: HINFO, APL, CAA, TLSA and SSHFP, and SVCB, HTTPS and URI with their variants. RP and
NAPTR are not on it. Phase 01 read them by the layouts of RFC 3597 section 4, which refuse a
payload out of shape, because a pointer in one of their names aims at another name in the next
message. The generic form of a zone file reads through `RData::parse_as_type`, which has no way
back to opaque data, so the operator learns which field is wrong.

The plan moved the checks of `ServiceBinding::parse` out of the wire reader into the zone checks.
Built, they stay in it. Keys in rising order, each once, with a `mandatory` and a
`no-default-alpn` that fit, are what a `ServiceBinding` holds, and the writer, `designation.rs`
and the rebinding check rely on it. A value that broke them would be a state that the type
promises not to hold. A record from upstream that breaks one of them stays opaque under
`opaque_when_unread`, and a client rejects such a record anyway (RFC 9460 section 2.2). The zone
checks hold the rules that a value can hold: key65535 and the form of a `dohpath`.

The rebinding check reads the hints of an SVCB or HTTPS record that reads as its type. An SVCB or
HTTPS set from upstream that holds a record which stays opaque is dropped from the answer, with
its signatures, because the check cannot read its hints
(`04-blocking-and-first-deploy/11-first-deploy-safety.md`). The plan dropped the one record. A
client rejects the whole set over one malformed record (RFC 9460 section 2.2), so the set goes
whole, and no signature is left over a set that changed. It leaves the sets the cache would keep as
well. A name of `rebind_allow` keeps such a set, because its answer can point inside anyway.


```rust
pub enum RData<'a> {
    // ... the variants of phase 01 and phase 07 ...
    Hinfo(Hinfo<'a>),
    Rp(Rp<'a>),
    Naptr(Naptr<'a>),
    Apl(Apl),
    Caa(Caa<'a>),
    Tlsa(Tlsa<'a>),
    Sshfp(Sshfp<'a>),
    Svcb(ServiceBinding<'a>),
    Https(ServiceBinding<'a>),
    Uri(Uri<'a>),
    Dhcid(Dhcid<'a>),
    Dname(Name<'a>),
}

impl<'a> RData<'a> {
    /// Read the data of one record from the words of its text form.
    pub fn from_text(
        rtype: RecordType,
        words: &[Word],
        origin: &Name<'_>,
    ) -> Result<RData<'static>, TextError>;
}

/// The writer: the text form of the data, as the master file holds it.
impl fmt::Display for RData<'_> { /* ... */ }
```

The writer is the `Display` of `RData`, which phase 01 wrote with the quoting of TXT and the generic
form of RFC 3597. The first plan named a `write_text` method. `Display` already does that job. A
second writer is a second place that must agree with the reader.

`Word` is a word of the master file: its bytes and whether it was quoted. It is a small public type
of `dns-proto`, in `dns_proto::text`, because `dns-proto` cannot depend on `zone`. The tokenizer of
`zone` produces it. A bare `key=` with a quoted value right after it, such as `alpn="h3,h2"`, is one
paired word, because RFC 9460 Appendix A writes a parameter of SVCB and HTTPS that way. The
tokenizer cuts one only where the entry so far has the type SVCB or HTTPS, and refuses the quote
anywhere else as two words with no space between them, as it did before. The quoting matters to
TXT, HINFO, NAPTR, CAA and URI. `TextError` names what
is wrong without a line number, and `zone` adds the line, as it does for `Name::from_text` today.

`from_text` reads the generic form first: a first word `\#` sends the rest to the wire reader of the
type. So a known type in the generic form is the same record as the text form.

`ServiceBinding` in `svcb.rs` exists since phase 08. It gains the text pair,
`ServiceBinding::from_words` and its `Display`, and `ServiceBinding::rule_broken`. SVCB and HTTPS
are variants, `RData::Svcb` and `RData::Https`, rather than unknown data.

### `zone` hands over the words

`master.rs` keeps the tokens, the owner, the lifetime, the class and the type. It hands the rest of
the entry to `RData::from_text`. The `HELD` list of phase 04 becomes two lists: the types that a
primary zone refuses (ADR-066) and the types that `dns-proto` reads as text. A type in neither list
reads from the generic form alone. The reader refuses a text form of it, and the message names the
generic form.

### The cross-record checks

`Zones::new` already checks chains across the zones of a set. It gains the alias check of RFC 2181
section 10.3, for NS, MX, SRV and PTR targets inside the set. `Zone::check_targets` runs the same
check with the zone alone, because `tadoru config validate` reads one zone and never builds the
set. `Zone::compile` does not run it, because a deeper zone of the set can hold a target below the
apex of the zone. The AliasMode rule is a rule of one set of records, so `Zone::compile` holds it.

### The TLSA command

The command lives in the binary, beside `tadoru/src/certificates.rs`. It reads the PEM with the reader that the
listeners use. It takes the DER of the certificate or of its SubjectPublicKeyInfo with `x509-parser`
(ADR-061), and hashes it with ring. `zone` stays free of certificates and hashes.

### The rebinding check reads the hints

`11-first-deploy-safety.md` left a task open: the addresses inside `ipv4hint` and `ipv6hint` reach a
client without the rebinding check. With SVCB and HTTPS as variants of `RData`, the check reads them.
A hint that points into this network is the same attack as an A record that does, and the answer is
dropped the same way. `Rebinding::address_inside` in `core` reads the address of an A or AAAA
record and each hint, and both the check of an upstream answer and the rule of an alias into this
network read it. The check reads the hints of an SVCB or HTTPS record whatever type the question
asked for, because an answer for another type can carry one. A record in AliasMode is the exception:
a client ignores its keys (RFC 9460 section 2.4.2), so its hints are no address. The alias rule
follows such a record to its target instead, as it follows a CNAME, because a client goes there.
The alias rule reads an SVCB or HTTPS record from upstream as an alias for an SVCB, HTTPS or ANY
question: its target leads in where the zones of this server lead that name in. A local record in
ServiceMode leads to the addresses of its target, or of its owner for a target of `.`, which is
`LeadsTo::Endpoints`.

## Tasks

- [x] The `Display` of `RData` for every type that `RData` holds, which closes the `Display` task of
      `01-wire-format-and-transports/03-core-record-types.md`. `01-zone-lookup.md` moved the reader of
      the seven types of phase 04 first. Each variant already wrote its form. The test
      `each_payload_writes_its_master_file_form` now holds every variant to a text, through a match
      with no wildcard arm, so a variant added without a case does not compile.
- [x] The generic form, read for every type and written for unknown types, with a known type in the
      generic form held to its rules. Opaque data of a type with a variant is refused.
      `RData::from_text` reads it for every type, and refuses a length that does not match its hex,
      bytes that the wire codec refuses, a compressed name, and opaque data of a type with a
      variant. A zone reads it for the types that it holds. A type that it does not hold stayed
      refused until the refusals of ADR-066 below decided what a zone takes. Since
      `04-zone-files.md`, a zone reads such a type from the generic form alone.
- [x] `RecordType` constants for HINFO, RP, NAPTR, APL, SSHFP, TLSA, URI, CAA and DHCID, with their
      names in the `NAMED` table of `record_type.rs`, so `types = ["DHCID"]` reads. A blocking rule
      reads `qtype = ["CAA"]` as well, so the examples of a type without a name in the CLI and its
      manual page move from `TYPE257` to `TYPE18`, AFSDB.
- [x] DHCID with its base64 text pair, so a zone that BIND exported from a DHCP network imports.
      `Dhcid` in `crates/dns-proto/src/catalog.rs` holds the bytes of any length, which RFC 4701
      section 3.1 tells a DNS server to treat as opaque. The base64 of DNSKEY and RRSIG moved to its own module,
      `base64.rs`, because DHCID reads and writes it too. A zone holds DHCID. RFC 4701 gains a row
      in the RFC index, `partial`: this file holds the record, and phase 15 builds the DHCP server
      that writes it.
- [x] MX and SRV in a zone, with the null MX rule. The variants of phase 01 gain their text forms,
      a zone holds both, and `ZoneError::NullMxBeside` refuses a null MX beside another MX at one
      name. The MX test of the pipeline reads its records from a zone file, so `Zone::read_with`
      and the feature `test-records` of `zone` go. RFC 7505 gains its row in the RFC index here,
      `done`, because the rule is the whole of what it asks of a zone.
- [x] HINFO and RP. `Hinfo` and `Rp` in `catalog.rs`. RP leaves the opaque layouts of RFC 3597
      section 4 for a variant: a compressed RP still reads, and goes out with both names in full.
      RFC 1183 reads `partial` in the RFC index, because RP is the one type of it that a zone
      holds. The tests that used RP as the example of an opaque legacy type move to PX.
- [x] NAPTR. `Naptr` in `catalog.rs`, with its replacement folded in the canonical form and
      restored by the 0x20 check. NAPTR leaves the opaque layouts of RFC 3597 section 4, and a
      compressed replacement still reads. The rules of RFC 3403 section 4.1 hold in the text form
      and the generic form, through `RData::from_text` and `TextError::BreaksRule`, and not on the
      wire, so a record from upstream that breaks one still reads. RFC 3403 gains its row, `done`,
      and RFC 2915 reads as replaced.
- [x] APL. `Apl` and `AplItem` in `catalog.rs`. The rules of RFC 3123 section 4 hold in both
      text forms through `TextError::BreaksRule`: family 1 or 2, a prefix within the bits of the
      address, no bits past the prefix, and no trailing zero octet in the address part. An item
      from upstream that breaks one still reads, and writes the generic form, because its text
      form would read back as another network. RFC 3123 reads `done` in the RFC index.
- [x] CAA. `Caa` in `catalog.rs`. Its value fills the rest of the payload, so the text reader takes
      a value past 255 bytes. The rules of RFC 8659 section 4 hold in both text forms: a tag of
      letters and digits, at least one, the syntax of `issue` and `issuewild` (section 4.2), and a
      `mailto`, `http` or `https` URL for `iodef` (section 4.4). A tag of another kind from upstream
      writes the generic form. RFC 8659 reads `done`, and RFC 6844 reads as replaced by it.
- [x] TLSA, with the names of RFC 7218 and the length of each matching type. `Tlsa` in `catalog.rs`.
      The reader takes a number or a name of RFC 7218 in any case for each of the three fields,
      and the hash in any number of words. The writer writes numbers. Any value of the three fields
      reads. The shared check refuses a full certificate or key with no data, and a SHA-256 or
      SHA-512 hash of another length. RFC 7218 reads `done`. RFC 6698 reads `partial`: this server
      holds and serves TLSA records, and the client side of DANE is not its job.
- [x] SSHFP, with the length of each fingerprint type. `Sshfp` in `catalog.rs`. The reader takes
      two numbers and the fingerprint in any number of words, and the writer writes the fingerprint
      in upper-case hex. Any value of the two numbers reads. The shared check refuses a SHA-1
      fingerprint that is not 20 octets and a SHA-256 fingerprint that is not 32. RFC 7479 reads
      `done`. RFC 4255 reads `partial`: this server holds and serves SSHFP records, and the check
      of a host key is the job of the SSH client. RFC 6594 reads `partial` for the same reason:
      section 4.1 tells the client to prefer SHA-256. RFC 8709 reads `partial`: an SSHFP record of
      an Ed448 key, algorithm 6, reads, and the key formats of SSH are not the job of a DNS server.
- [x] The wire readers check the wire alone, and a record from upstream that does not read as its
      type stays opaque. A test sends an upstream reply with a malformed HTTPS record and gets the
      rest of the answer. `RData::parse` keeps a payload of HINFO, APL, CAA, TLSA or SSHFP that
      does not read as its type as opaque data of that type, and `opaque_when_unread` names them.
      RP and NAPTR stay refused when out of shape, as phase 01 refused them. The generic form reads
      through `RData::parse_as_type`, which keeps the error of the field. The pipeline test sends a
      record out of shape of each of those types and of HTTPS, beside one that reads, and the
      client gets both.
- [x] The tokenizer of `zone` cuts a bare `key=` and the quoted value right after it into one
      paired word, `Word::new_paired`, where the entry so far has the type SVCB or HTTPS.
      Anywhere else the quote is refused where and as it was before, as two words with no space
      between them. `RData::from_text` refuses a paired word for every type until SVCB and HTTPS
      take it.
- [x] SVCB and HTTPS as variants of `RData`, with the text pair and the checks of RFC 9460 sections
      2.2 and 8. `crates/pipeline/src/designation.rs` builds `RData::Svcb` in place of
      `UnknownRdata::new(RecordType::SVCB, ..)`, which returns `None` for a typed type. SVCB and
      HTTPS join `opaque_when_unread`, so a record from upstream that does not read stays opaque,
      and HTTPS joins `TYPED` in the pipeline test of the wire task. The wire reader keeps its
      checks, as "`dns-proto` holds the text" says. `SvcbError` gains `NoAlpn` and `Unlisted`, so
      a refusal names the rule. The vectors of RFC 9460 Appendix D read from their text into their
      bytes, and the failures of Appendix D.3 are refused. RFC 9460 stays `partial`: the additional
      section and the AliasMode rule are tasks below.
- [x] URI, which joins `opaque_when_unread`. `Uri` in `catalog.rs`. The target fills the rest of
      the data with no length byte, so it can pass 255 octets. The text reader takes it quoted, as
      RFC 7553 section 4.4 writes it, or bare beyond the RFC, as it takes the value of CAA. The
      shared check refuses, in both forms, a target that is empty, has no scheme, or holds a byte
      that RFC 3986 does not. RFC 7553 reads `done`.
- [x] The refusals of ADR-066: the meta types, OPT and the five signer types, in both forms. The
      reader of `master.rs` refuses each by its type word, so `TYPE46 \# ...` is refused as RRSIG
      is, and before the data reads. A signer type is `Problem::SignedType`, and OPT, a type from
      128 to 255, or the reserved 0 and 65535 is `Problem::NotRecordData`, so neither reads as a
      type that a later build can hold. `SIGNED` beside `HELD` names the five, and `RecordType`
      names TKEY, MAILA and MAILB. The entry reader takes one class at most, so `IN ANY` names
      the type. `manual/troubleshooting.md` gives both messages.
- [x] The alias check of RFC 2181 section 10.3 across the zones of a set, and the AliasMode rule.
      `check_alias_targets` refuses an NS, MX, SRV or PTR target that owns a CNAME, that a
      wildcard CNAME covers, or that stands below a DNAME owner. `Zones::new` runs it with the
      set, where a deeper zone can hold the target. `Zone::check_targets` runs it with the zone
      alone, and `tadoru config validate` on one zone calls it. It reads the NS records of each
      cut too. A target at a DNAME owner reads, because the owner is no alias. The AliasMode rule
      is the CNAME rule for one SVCB or HTTPS set: a record in AliasMode stands alone in its set,
      which `Zone::compile` checks as
      `ZoneError::AliasModeBeside`. A CNAME beside an HTTPS record in AliasMode is refused as data
      beside an alias, as before.
- [x] The additional section for SVCB and HTTPS targets: their addresses, their records of the same
      type, and the meaning of `.` in each mode. `with_addresses_in` of the pipeline adds them
      beside the targets of NS, MX and SRV, one look per host and type: a named target adds its
      A, AAAA and records of the same type, a target of `.` in ServiceMode adds the addresses of
      the owner, and one in AliasMode adds nothing. A target in another zone adds nothing.
- [x] The rebinding check reads `ipv4hint` and `ipv6hint`, which closes the open task of
      `04-blocking-and-first-deploy/11-first-deploy-safety.md`. `Rebinding::address_inside` reads
      them beside the address records, for the check of an upstream answer and for the alias rule.
      With the check on, `without_unread_bindings` takes an SVCB or HTTPS set out of an upstream
      answer and out of the sets the cache keeps, where a record of it stays opaque, with its
      signatures. The rule of an alias into this network runs for SVCB and HTTPS questions too.
- [x] `tadoru zone tlsa`, with `manual/cli.md`. `tadoru/src/tlsa.rs` reads the first certificate
      of a PEM file with the reader of the listeners, takes the SubjectPublicKeyInfo with
      `x509-parser`, and hashes with ring. The line is the `Display` of the TLSA record. A fixed
      certificate in `tadoru/tests/fixtures/tlsa/` gives the hash that the `openssl` pipeline
      gives, for SHA-256 of the key and of the certificate, and for SHA-512 of the key.
- [x] The fuzz target `rdata_parse` reads every new type, and a new target `rdata_text` holds
      `from_text` to a round trip through the wire form. `SAMPLES` in the tests of `text.rs` holds
      one record of each type a zone holds, and `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p dns-proto
      seeds` writes the seeds of both targets from it. `rdata_text` cuts the input into words as the
      tokenizer of `zone` does, paired words included, and passes over text that the tokenizer
      refuses. It holds what reads to the wire round trip and to the text round trip, by bytes,
      where the type has a text form. Both targets run in CI and in the nightly fuzz.
- [x] `manual/zones.md`: the types and the generic form, held by its test to the two lists.
      `the_manual_names_every_type` holds the table and the sentence to `HELD`, and
      `the_manual_names_every_signed_type_and_the_generic_form` holds the paragraph of the signer
      to `SIGNED`, with the types that are no record data and the generic form.
- [x] `docs/00-project/03-rfc-index.md`:
      RFC 9460.
      `manual/rfcs.md` gets the same change for the operator. RFC 9460 stays `partial`. The
      server reads, writes and holds both types with the checks of sections 2.2, 2.4 and 8, and
      an answer carries the records of a target in its zone where it has room (section 4.1). Two
      parts wait: the resolver adds no records of a target to an answer it resolves (section 4.2),
      and no zone is signed to carry the signatures of section 4.3. The row of `manual/rfcs.md`
      says the same.

## Testing

- **A round trip per type.** Each example in the table above reads, writes the same text, and goes
  through the wire form and back unchanged.
- **The generic form of a known type is that type.** `TYPE5 \# 13 ...` at a name with an A record is
  refused as data beside an alias.
- **An unknown type round-trips.** `TYPE65000 \# 4 0a000001` is served with the same four octets.
- **A signer type is refused** in the text form and in the generic form.
- **Each refusal of the list above has a test.** The cases include a null MX beside another MX and a
  NAPTR with a regular expression and a replacement. They include an APL with bits past its prefix,
  and a TLSA hash or an SSHFP fingerprint of the wrong length. They include an SVCB record with a key
  twice.
- **An AliasMode record with keys reads with a warning**, from the text form and from the wire form,
  and it keeps its keys.
- **A split hash reads.** A TLSA record whose hash BIND wrote as two words reads as one hash.
- **The names of RFC 7218 read.** `DANE-EE SPKI SHA2-256` is `3 1 1`.
- **An MX target that is an alias is refused**, in the same zone and in another zone of the set.
- **A target below a DNAME owner is refused**, for NS, MX, SRV and PTR.
- **An HTTPS record with target `.` in ServiceMode** adds the addresses of its owner, and one with a
  named target adds the target's addresses and its HTTPS records.
- **The TLSA command matches a known certificate.** A fixed certificate gives the hash that
  `openssl x509 -pubkey | openssl pkey -pubin -outform DER | sha256sum` gives.
- **A hint into this network drops the answer**, for an HTTPS record from upstream with an
  `ipv4hint` of `192.168.1.1`.
- **The differential test of `01-zone-lookup.md` holds every new type**, and BIND serves the same
  bytes.

## References

- `01-wire-format-and-transports/03-core-record-types.md` - the wire forms of phase 01, and the
  `Display` task this file closes.
- `08-encrypted-transports/08-discovery-of-designated-resolvers.md` - `ServiceBinding`, built for
  discovery.
- `04-blocking-and-first-deploy/11-first-deploy-safety.md` - the rebinding check and its open task.
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) - unknown types and the generic form.
- [RFC 2181](https://datatracker.ietf.org/doc/html/rfc2181) section 10.3 - targets that must not be
  aliases.
- The RFC of each type, in the table above.
