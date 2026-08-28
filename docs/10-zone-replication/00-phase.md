# Phase 10: Zone Replication

## Goal

Standard zone transfer with the rest of the DNS world. Inside a future Ariadne cluster
zones replicate through the cluster log; AXFR/IXFR exists for interoperating with
external servers (ADR-007).

## Exit criteria

- Ariadne as primary: BIND secondary stays in sync via AXFR/IXFR + NOTIFY.
- Ariadne as secondary: syncs a zone from BIND, honors refresh/retry/expire, validates
  with ZONEMD when present.
- Transfers authenticate with TSIG and run over TLS (XoT).
- A catalog zone provisions member zones automatically.

## Features

1. `01-axfr.md` - RFC 5936 full transfer, serve and consume; global and per-zone
   transfer ACLs.
2. `02-ixfr.md` - RFC 1995 incremental transfer, serial arithmetic (RFC 1982),
   journal storage.
3. `03-notify.md` - RFC 1996, notify lists, allowed-notify networks.
4. `04-tsig.md` - RFC 8945, HMAC algorithms (RFC 4635), key management API.
5. `05-xfr-over-tls-quic.md` - RFC 9103 (XoT), RFC 9250 usage for transfers.
6. `06-catalog-zones.md` - RFC 9432, membership, per-member overrides.
7. `07-zonemd.md` - RFC 8976 validation for secondary zones.
8. `08-secondary-zone-types.md` - Secondary, Secondary Forwarder, Secondary Catalog;
   minimum SOA refresh/retry clamps; EDNS EXPIRE (RFC 7314).

## Key design notes

- Secondary zone state (transferred data) is node-local generated state written to
  `STATE_ROOT/zones/<zone-id>/secondary.zone`, not cluster config - it flows through
  the XFR path only. Only the zone's *definition* (primary addresses, TSIG key name,
  refresh clamps) is configuration.
- Dynamic updates received for a secondary zone forward to its primary.
