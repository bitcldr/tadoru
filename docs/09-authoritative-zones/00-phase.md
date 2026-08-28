# Phase 09: Authoritative Zone Engine

## Goal

Host real domains. The local-zone-lite core from phase 04 grows into a full
authoritative engine.

## Exit criteria

- A real public domain is served by Ariadne with correct SOA/NS/glue.
- Wildcards, DNAME, and ANAME behave per spec (verified against BIND with the same
  zone data).
- Zone files import and export in RFC 1035 master file format.
- Dynamic updates (RFC 2136) work with security policies.
- ACME DNS-01 self-solve issues a certificate using our own hosted zone.

## Features

1. `01-zone-lookup.md` - the RFC 1034 section 4.3.2 algorithm: exact match, wildcard
   (RFC 4592), delegation, CNAME/DNAME processing, NXDOMAIN vs NODATA.
2. `02-record-catalog.md` - remaining RR types: NAPTR, APL, CAA, TLSA (with automatic
   hash generation from PEM certificates), SSHFP, SVCB/HTTPS, URI, DNAME.
3. `03-aname.md` - proprietary ANAME (CNAME flattening at apex and subdomains,
   multiple ANAME records).
4. `04-zone-files.md` - RFC 1035 master file parser/writer for import/export.
5. `05-dynamic-updates.md` - RFC 2136 through the command write path (ADR-007),
   security policies, record aging (auto-remove expired records).
6. `06-zone-types.md` - Primary, Stub, Conditional Forwarder zones; static stub via
   NS records; enable/disable zones and records; wildcard subdomains.
7. `07-zone-defaults.md` - default record/NS/SOA TTLs, responsible person, SOA serial
   date scheme (YYYYMMDDNN), per-zone query ACL (audit of the reference server).
8. `08-acme-dns01.md` - self-solving DNS-01: publish the challenge TXT record into our
   own zone, complete issuance without port 80.

## Key design notes

- The zone engine consumes immutable compiled zone snapshots; the store compiles them
  on change (crate rule from architecture doc).
- Authoritative answers bypass the recursive cache entirely (ADR-004).
