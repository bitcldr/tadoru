# Phase 09: Authoritative Zone Engine

Milestone: [09 Authoritative zone engine](https://github.com/bitcldr/tadoru/milestone/9). Its checklist is tracked in [#138](https://github.com/bitcldr/tadoru/issues/138).

## Goal

Host real domains. The local-zone-lite core from phase 04 grows into a full
authoritative engine.

## Exit criteria

- [ ] A real public domain is served by Tadoru with correct SOA/NS/glue.
- [ ] Wildcards and DNAME behave per spec, verified against BIND with the same zone data. ANAME
      answers as `03-aname.md` defines it, because BIND has no ANAME to compare with.
- [ ] Zone files import and export in RFC 1035 master file format.
- [x] Dynamic updates (RFC 2136) work with security policies.
- [ ] ACME DNS-01 self-solve issues a certificate using our own hosted zone.

## Features

1. `01-zone-lookup.md` - the RFC 1034 section 4.3.2 algorithm: cuts and referrals with glue
   (RFC 9471), DS at a cut, DNAME (RFC 6672), wildcards across a cut, and the additional section.
   The exact match, the CNAME, NXDOMAIN against NODATA and the wildcard landed in phase 04
   (ADR-056). The limits of a zone grow for a public domain. A cut answers a referral to a client
   that asks for no recursion, and a client that has recursion gets the answer (ADR-067).
2. `02-record-catalog.md` - MX, SRV, HINFO, RP, NAPTR, APL, CAA, TLSA (with a command that makes the
   record from a PEM certificate), SSHFP, SVCB, HTTPS, URI and DHCID, and the generic form of RFC 3597 for
   any other type. The text form of each type lives in `dns-proto` (ADR-066). DNAME and DS come with
   feature 1.
3. `03-aname.md` - ANAME, the flattening of a name at the apex and below it, with several targets per
   name. A task of its own resolves the targets, and a query reads the last result (ADR-068).
4. `04-zone-files.md` - the full master file grammar: `$ORIGIN`, `$TTL`, `$INCLUDE` with its limits,
   parentheses, comments, escapes and the generic form. These files are the source of truth of a
   primary zone (ADR-012). The checkpoint rewrites only the lines that changed, and an export and an
   import move a zone to and from other servers.
5. `05-dynamic-updates.md` - RFC 2136 through the command write path, with policies by address and
   record aging. Each change is a transaction of the zone's journal, `updates.jnl`, with a checksum.
   An incomplete tail is discarded, never half-applied. The journal is the store of the dynamic
   changes, and a change makes no generation (ADR-070). A policy by address is trust in a network.
   It takes updates over a connection, and over UDP only where a rule says so (ADR-071). TSIG arrives in phase 10, and the
   policies by key name follow it (`10-zone-replication/00-phase.md`).
6. `06-freeze-thaw.md` - `tadoru zone freeze <zone>` writes the journal into the master file and
   stops the dynamic changes. `thaw` checks the edited file, requires the SOA serial to move forward,
   and starts them again. A hand edit of a dynamic zone without a freeze is refused.
7. `07-zone-types.md` - primary and stub zones, a static stub, zones and records turned off, and the
   zone routes of the API. A conditional forwarder is a `[[forward]]`, which now takes encrypted
   destinations (ADR-072). Zone metadata lives in `zones/<zone-id>/zone.toml`, apart from the
   records.
8. `08-zone-defaults.md` - the default lifetime, the SOA of a created zone, the serial schemes
   `increment`, `unixtime` and `date`, and the query list of a zone.
9. `09-acme-dns01.md` - DNS-01 through a zone of this server: the challenge record, the wait for the
   name servers, and wildcard names, with no port 80.
10. `10-dynamic-updates-later.md` - the open tasks of feature 05 that go past the exit criterion:
    the rollback of a dynamic zone, the prune, aging, the ledger rule, the backup and restore of
    journals, and the speed of a large zone. They wait for the features of this phase.

## Key design notes

- The zone engine answers from immutable compiled zones. The config manager compiles them from the
  master file and the journal on each change (crate rule from the architecture doc). The engine
  itself never opens a file.
- Authoritative answers bypass the recursive cache entirely (ADR-004).
- DNSSEC re-signing never rewrites the unsigned source file. Signed output is a generated artifact
  in the state root (ADR-012).
