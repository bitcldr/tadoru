# Core Record Types

## What

Typed parsing and building of the RDATA (resource data) payload for the record types
needed by phases 01-05, plus lossless pass-through for every type we do not know yet.

## Why

The message parser (file 01) treats RDATA as raw bytes. The server needs typed access:
the cache indexes by type, the forwarder rewrites TTLs, phase 04 serves A/AAAA/CNAME
from local zones. Unknown-type pass-through (RFC 3597) is what keeps Ariadne from
breaking when the world deploys a record type we never heard of.

## Spec

### Types in this file

| Type | Code | RDATA layout | Source |
|---|---|---|---|
| A | 1 | 4 bytes, IPv4 address | RFC 1035 section 3.4.1 |
| NS | 2 | one name (compressible) | RFC 1035 section 3.3.11 |
| CNAME | 5 | one name (compressible) | RFC 1035 section 3.3.1 |
| SOA | 6 | two names + 5 x u32 (serial, refresh, retry, expire, minimum) | RFC 1035 section 3.3.13 |
| PTR | 12 | one name (compressible) | RFC 1035 section 3.3.12 |
| MX | 15 | u16 preference + one name (compressible) | RFC 1035 section 3.3.9 |
| TXT | 16 | one or more character-strings (1 length byte + bytes each) | RFC 1035 section 3.3.14 |
| AAAA | 28 | 16 bytes, IPv6 address | [RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596) |
| SRV | 33 | u16 priority + u16 weight + u16 port + one name (NOT compressible) | [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782) |
| OPT | 41 | EDNS pseudo-record, own file (04-edns.md) | RFC 6891 |

The rest of the catalog (TLSA, CAA, SVCB/HTTPS, NAPTR, SSHFP, URI, APL, DNAME,
DNSSEC types) arrives with the phases that need them (07, 09) - the `RData` enum is
built to grow.

### Unknown types (RFC 3597)

- RDATA of an unknown type is opaque bytes: store, cache, and re-emit unchanged.
- Never decompress or compress names inside unknown RDATA (we cannot know if there
  are names in it).
- Zone-file text form uses the `\# <len> <hex>` generic encoding - relevant in
  phase 09, but the wire rule applies now.

### Compression in RDATA

Names inside RDATA of the RFC 1035 types above may arrive compressed and must be
decompressed on parse. On write, we only compress names in types explicitly allowed
by RFC 3597 section 4 (NS, CNAME, SOA, PTR, MX here); SRV and everything newer is
written uncompressed.

## Design

Crate: `dns-proto`.

```rust
pub enum RData<'a> {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(Name<'a>),
    Ns(Name<'a>),
    Ptr(Name<'a>),
    Soa(Soa<'a>),
    Mx { preference: u16, exchange: Name<'a> },
    Txt(TxtData<'a>),                 // iterator over character-strings
    Srv { priority: u16, weight: u16, port: u16, target: Name<'a> },
    Unknown { rtype: RecordType, data: &'a [u8] },
}
```

- Parse dispatch is a match on `RecordType`; anything unmatched lands in `Unknown`
  losslessly. This single arm is the RFC 3597 compliance.
- RDATA parsing gets the full message buffer plus the RDATA range, because
  compressed names point outside the RDATA slice - a subtle API requirement that
  shapes the parser signatures.
- `RDLENGTH` is validated twice: the RDATA must end exactly at NAME+10+RDLENGTH
  (no trailing bytes, no reads past it).
- A/AAAA convert to `std::net::Ipv4Addr`/`Ipv6Addr` - free, copy-sized, and gives
  Display for logs.

## Tasks

- [ ] `RData` enum, parse dispatch, `Unknown` fallback.
- [ ] Each type: parse + write + at least one real-capture test vector.
- [ ] Compression-in-RDATA: parse compressed NS/CNAME/SOA/PTR/MX from captures.
- [ ] Write-side compression allowlist (and SRV explicitly uncompressed).
- [ ] RDLENGTH exact-fit validation tests.
- [ ] Round-trip property tests per type.

## Testing

- Test vectors from `dig +noall +answer` captures of real domains for every type.
- The `Unknown` path: feed a TYPE64000 record, assert byte-identical re-emission.
- Property: RDATA parse/write round-trip; parser never reads outside the message.

## References

- [RFC 1035 section 3.3](https://datatracker.ietf.org/doc/html/rfc1035#section-3.3) - standard RRs
- [RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596) - AAAA
- [RFC 2782](https://datatracker.ietf.org/doc/html/rfc2782) - SRV
- [RFC 3597](https://datatracker.ietf.org/doc/html/rfc3597) - unknown types
