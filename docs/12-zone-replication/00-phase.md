# Phase 12: Zone Replication

Milestone: [12 Zone replication](https://github.com/bitcldr/tadoru/milestone/10). Its checklist is tracked in [#139](https://github.com/bitcldr/tadoru/issues/139).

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
- [ ] A local copy of the root zone (RFC 8806) answers for the root and refreshes on its own.
- [ ] The API serves the TSIG keys, the secondary and catalog zones, and the transfer and NOTIFY
      configuration of each zone. Each of these routes is in the OpenAPI document.
- [ ] The console uses each route of this phase.
- [ ] The serial of an apex never goes behind one that it served, and one serial never names two
      contents. A durable witness of each apex holds its last serial and the digest of its records.
      It survives a restore, a delete and a zone made again under another id. A zone moves its
      serial past the witness before it serves where its serial is behind, equal with other records,
      or 2^31 away. Else it does not serve, an SOA query included (ADR-095 Decision 12). The rule
      holds inside half the serial space from the first serial that the apex served: a move that
      reaches 2^31 past it stops the zone until an operator resets its history (ADR-194). A test asks
      the SOA of a restored zone, and a start with nothing changed moves no serial.

## Features

1. `01-serial-witness.md` - the serial of an apex never goes behind one that it served, and one
   serial never names two contents, inside half the serial space from its first serial (ADR-095
   Decision 12, ADR-194). A durable witness per apex, its moves of a serial, its backup and restore. It comes first, because a transfer is the first thing that
   follows a serial of this server.
2. `02-axfr.md` - RFC 5936 full transfer, serve and consume; `[[transfer.allow]]` rules, global and
   per zone.
3. `03-ixfr.md` - RFC 1995 incremental transfer, serial arithmetic (RFC 1982). Each zone keeps in
   memory the differences of what it published, under a total budget, for one node. After a new
   history of its apex, it sends the whole zone until a deadline (ADR-195, ADR-196).
4. `04-notify.md` - RFC 1996, notify lists, allowed-notify networks. A zone notifies only the
   addresses of its list, at each change of the serial that it serves. A NOTIFY leaves from the
   source that `outbound_addresses` names, or that the system picks where the list is empty, in
   rounds paced near the limits of a transfer as best effort (ADR-313). The binary now sends NOTIFY:
   the task that opens it is done, and it followed the one that opens zone transfers. The
   differential test with NOTIFY is done too, and the later lines stay open. The receiving side waits for `09-secondary-zone-types.md`, and over
   UDP it answers only a sender that the zone allows (ADR-314). That file also sends NOTIFY
   downstream from a secondary, and RFC 1996 waits for it.
5. `05-tsig.md` - RFC 8945, HMAC algorithms (RFC 4635), key management API. A key is a
   name, an algorithm and a shared secret, and the key set belongs to the server rather
   than to one zone. Any signed request is authenticated whatever it asks for, and the
   answer to a signed request is signed back. A zone names the keys allowed to transfer
   it, in the condition `key` of a `[[transfer.allow]]` rule. It also names the keys allowed to
   update it, which phase 09 left to this feature. A new key with
   no secret gets a strong one that the server makes. A secret arrives as base64 or as literal
   text, as the reference server takes it. As a secondary, this server signs its own transfer and NOTIFY requests with the key
   its zone definition names.
6. `06-xfr-over-tls-quic.md` - RFC 9103 (XoT), RFC 9250 usage for transfers.
7. `07-catalog-zones.md` - RFC 9432, membership, per-member overrides.
8. `08-zonemd.md` - RFC 8976 validation for secondary zones.
9. `09-secondary-zone-types.md` - Secondary, Secondary Forwarder, Secondary Catalog;
   minimum SOA refresh/retry clamps; EDNS EXPIRE (RFC 7314). A conversion of a zone to another
   kind, such as a secondary to a primary, which the console of the reference server offers (ADR-101).
10. `10-local-root.md` - RFC 8806: a secondary zone of the root, taken by zone transfer from
    the root servers that offer it, and checked with ZONEMD. It was feature 06 of ops polish
    (ADR-101).

The maintainer put the serial witness first on 2026-10-27, and every later feature moved down by
one (ADR-191).

## Key design notes

- Secondary zone state (transferred data) is node-local generated state written to
  `STATE_ROOT/zones/<zone-id>/secondary.zone`, not cluster config - it flows through
  the XFR path only. Only the zone's *definition* (primary addresses, TSIG key name,
  refresh clamps) is configuration.
- Dynamic updates received for a secondary zone forward to its primary.
- A cut or a remake of the journal of a zone can move its SOA serial back (ADR-079). A later update
  can then repeat a serial with other records. `01-serial-witness.md` moves the serial past every
  serial that the apex served, before the zone serves again, so `03-ixfr.md` never meets a serial
  that went back.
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
  what it asks for. Phase 09 accepts updates by address alone (ADR-071). This phase adds
  update rules by key name in `zone.toml`: a zone names the keys allowed to update it, down to a
  name and a record type.
- A zone that holds an ANAME is not transferred (ADR-068). A transfer gives a secondary the ANAME,
  which it cannot read, or a flattened set that changes without a new serial. This phase can lift
  the refusal with a design of its own.
- An incremental transfer sends the differences of what a zone published while the server runs:
  each journal command and each generation that changes records, a thaw included (ADR-195). A thaw
  records no records in the journal, so the difference comes from the two versions of the zone. A
  start begins with no differences, and every `SerialMove` empties them.
- Incremental transfers are for one node. A cluster sends the whole zone for every IXFR until phase
  14 replicates the serial and the digest of each change (`14-clustering/00-phase.md`).
- A hand edit that changes records and keeps the serial is one serial with two contents. Phase 09
  only warns, because nothing reads the serial of its zones
  (`09-authoritative-zones/06-freeze-thaw.md`). The rollback of a static zone keeps the serial of
  the old file in some cases (`09-authoritative-zones/08-zone-defaults.md`). `01-serial-witness.md`
  decides both: the generation moves the serial past the witness.
