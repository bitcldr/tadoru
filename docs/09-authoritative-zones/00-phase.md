# Phase 09: Authoritative Zone Engine

Milestone: [09 Authoritative zone engine](https://github.com/bitcldr/tadoru/milestone/9). Its checklist is tracked in [#138](https://github.com/bitcldr/tadoru/issues/138).

## Goal

Host real domains. The local-zone-lite core from phase 04 grows into a full
authoritative engine.

## Exit criteria

- [ ] A real public domain is served by Tadoru with correct SOA/NS/glue.
- [ ] Wildcards, DNAME, and ANAME behave per spec (verified against BIND with the same
      zone data).
- [ ] Zone files import and export in RFC 1035 master file format.
- [ ] Dynamic updates (RFC 2136) work with security policies.
- [ ] ACME DNS-01 self-solve issues a certificate using our own hosted zone.

## Features

1. `01-zone-lookup.md` - the RFC 1034 section 4.3.2 algorithm: exact match, wildcard
   (RFC 4592), delegation, CNAME/DNAME processing, NXDOMAIN vs NODATA. The wildcard part
   landed early in phase 04's `zone` crate (ADR-056), because that engine has no
   delegation for RFC 4592's delegation rule to apply to. This feature inherits
   `Zone::wildcard_look_up` rather than writing its own, and adds the delegation rule
   once a zone here can hold one.
2. `02-record-catalog.md` - remaining RR types: NAPTR, APL, CAA, TLSA (with automatic
   hash generation from PEM certificates), SSHFP, SVCB/HTTPS, URI, DNAME.
3. `03-aname.md` - proprietary ANAME (CNAME flattening at apex and subdomains,
   multiple ANAME records).
4. `04-zone-files.md` - RFC 1035 master file parser and writer. These files are the
   **source of truth** for unsigned primary zones (ADR-012), not an import format, so
   the parser must handle the full grammar: `$ORIGIN`, `$TTL`, `$INCLUDE` (with depth
   and path-traversal limits), parentheses, comments, and the RFC 3597 generic
   `\# <len> <hex>` form. Round-trip fidelity matters: a rewrite must not destroy a
   user's comments or layout more than necessary.
5. `05-dynamic-updates.md` - RFC 2136 through the command write path (ADR-007),
   security policies, record aging (auto-remove expired records).
   Updates append to a per-zone journal (`updates.jnl`) with checksums and transaction
   boundaries; an incomplete tail is discarded, never half-applied. The master file is
   checkpointed before the journal is truncated - the BIND journal model.
   A security policy names a TSIG key, and under it the names and record types that key
   can write, which is what the reference server offers. TSIG itself arrives in phase 10. So this
   feature lands with address policies first. Once phase 10 makes a key real, the key-name
   policies follow (`10-zone-replication/00-phase.md`).
6. `06-freeze-thaw.md` - hand-editing a zone whose journal has unapplied transactions
   creates ambiguous history. `tadoru zone freeze <zone>` flushes the journal and
   marks the master editable; `thaw` validates, requires the SOA serial to have moved
   forward, and resumes dynamic updates. External review flagged this as mandatory,
   not optional.
7. `07-zone-types.md` - Primary, Stub, Conditional Forwarder zones; static stub via
   NS records; enable/disable zones and records; wildcard subdomains. Zone metadata
   lives in `zones/<zone-id>/zone.toml` (type, ACLs, update and DNSSEC policy),
   separate from the record data.
8. `08-zone-defaults.md` - default record/NS/SOA TTLs, responsible person, SOA serial
   date scheme (YYYYMMDDNN), per-zone query ACL (audit of the reference server).
9. `09-acme-dns01.md` - self-solving DNS-01: publish the challenge TXT record into our
   own zone, complete issuance without port 80.

## Key design notes

- The zone engine consumes immutable compiled zone snapshots; the config manager
  compiles them from master file plus journal on change (crate rule from architecture
  doc). The engine itself never opens a file.
- Authoritative answers bypass the recursive cache entirely (ADR-004).
- DNSSEC re-signing never rewrites the unsigned source file; signed output is a
  generated artifact in the state root (ADR-012).
