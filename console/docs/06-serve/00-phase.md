# Phase 06: Serve

## Goal

The user manages local zones and DHCP scopes in the console.

This phase waits for routes of five server phases. The zone routes come from phase 09
(`09-authoritative-zones/07-zone-types.md`), and the fields of a record from phase 11
(`11-console-parity/01-zone-editing.md`). Zone transfer and the TSIG keys come from phase 12,
the signing of a zone from phase 13, and DHCP from phase 15. The features of the phase follow
that order, so the zone editor does not wait for DHCP.

## Exit criteria

- [x] The user lists, creates and removes zones, and edits their records.
- [x] A record carries a comment and an expiry time. "Replace the records" replaces the records of
      the same name and type.
- [x] A zone file makes a new zone, and imports into a zone that exists.
- [x] "Add record" and "Edit" give fields for the data of each record type, and the data as text
      for what the fields cannot hold.
- [ ] The user adds secondary, catalog and stub zones and a local copy of the root zone. The user
      sets the zone transfer and NOTIFY of a zone, and changes the kind of a zone.
- [ ] The Shared keys page lists, creates and removes TSIG keys. When the server makes a
      secret, the page shows it once.
- [ ] The user signs a zone, manages its keys, and copies the DS record for the parent.
- [ ] The user sees DHCP scopes and leases.

## Features

1. `01-zones.md`: the Zones page and the page of one zone, on the zone routes of server phase 09.
   The user changes the records of a zone in a draft, and saves it with one review.
2. `02-zone-files-and-stubs.md`: a stub zone and a zone from a zone file in "Add zone", the
   replace of the records of a zone from a zone file, and the import of the records of a zone file
   into a zone. The import uses a route of server feature 11.01.
3. `03-record-fields.md`: fields for the data of each record type in "Add record" and "Edit",
   with the data as text for what the fields cannot hold.
4. `04-zone-replication.md`: who can transfer the zones and which servers they notify, on the DNS
   page and on the page of one zone, and the two serials that the serial witness keeps for a
   zone. Its first tasks use routes on `main`, and the rest wait for routes of server phase 12.
5. `05-replace-and-notes.md`: "Replace the records" in "Add record", and the comment and the
   expiry time of a record, in the records table and in the record dialog. The replace uses the
   routes on `main`, and so do the comment and the expiry time, from server feature 11.01.

When their server routes land, the other features get their files. Feature 4 got its file first,
because the server design of phase 12 names its routes.
