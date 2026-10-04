# Phase 10: Zone Replication

Milestone: [10 Zone replication](https://github.com/bitcldr/tadoru/milestone/10). Its checklist is tracked in [#139](https://github.com/bitcldr/tadoru/issues/139).

## Goal

Standard zone transfer with the rest of the DNS world. Inside a future Tadoru cluster
zones replicate through the cluster log; AXFR/IXFR exists for interoperating with
external servers (ADR-007).

## Exit criteria

- [ ] Tadoru as primary: BIND secondary stays in sync via AXFR/IXFR + NOTIFY.
- [ ] Tadoru as secondary: syncs a zone from BIND, honors refresh/retry/expire, validates
      with ZONEMD when present.
- [ ] Transfers authenticate with TSIG and run over TLS (XoT).
- [ ] A TSIG key signs and authenticates against BIND and against the reference server, with every
      algorithm this build offers. A wrong key, a stale time and a replayed message each get
      the RCODE and the TSIG error the RFC asks for.
- [ ] A catalog zone provisions member zones automatically.

## Features

1. `01-axfr.md` - RFC 5936 full transfer, serve and consume; global and per-zone
   transfer ACLs.
2. `02-ixfr.md` - RFC 1995 incremental transfer, serial arithmetic (RFC 1982),
   journal storage.
3. `03-notify.md` - RFC 1996, notify lists, allowed-notify networks.
4. `04-tsig.md` - RFC 8945, HMAC algorithms (RFC 4635), key management API. A key is a
   name, an algorithm and a shared secret, and the key set belongs to the server rather
   than to one zone. Any signed request is authenticated whatever it asks for, and the
   answer to a signed request is signed back. A zone names the keys allowed to transfer
   it. As a secondary, this server signs its own transfer and NOTIFY requests with the key
   its zone definition names.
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
- A TSIG shared secret is a secret, so it lives in the secret store rather than in a
  configuration file (ADR-012, ADR-023). A zone definition names the key, and the name is
  configuration. So a key travels as a secret command, and the zone that uses it travels as
  a config generation.
- RFC 8945 section 6 decides the algorithm set, and its table gives two levels per name:
  whether an implementation carries it, and whether a peer uses it. `hmac-sha1` and
  `hmac-sha256` are both mandatory to carry, and `hmac-sha256` is the one to use. SHA-1
  collisions are demonstrated, so `hmac-sha1` exists here for an old peer and is never
  chosen for a new key.
- Every other name in that table is optional, so parity with the reference server decides the rest:
  `hmac-sha224`, `hmac-sha384`, `hmac-sha512` and the truncated forms `hmac-sha256-128`,
  `hmac-sha384-192` and `hmac-sha512-256` (RFC 4635). `HMAC-MD5.SIG-ALG.REG.INT` is the
  one name of the reference server left out. The RFC forbids its use even where an implementation
  carries it, so carrying it buys nothing.
- GSS-TSIG (RFC 3645) is out of scope. It needs Kerberos, which brings a dependency this
  project has no other use for.
- TSIG covers any query, not transfers alone. A signed request for an ordinary name is
  authenticated the same way, because the signature is about the message rather than about
  what it asks for. Phase 09 uses that for RFC 2136: a zone names the keys allowed to
  update it, down to a name and a record type.
