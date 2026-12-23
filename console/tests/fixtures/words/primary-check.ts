// The words of the panel "Primaries over TLS or QUIC" of a secondary zone and of its drawer. The two
// fields take their words from the table of a new secondary. tests/features/zones/words.test.ts
// reads this table. Each row is a key of common.json and its English text. A change of a word
// changes this table and common.json together.
export const PRIMARY_CHECK_WORDS: readonly (readonly [string, string])[] = [
  ["zones.primaryCheck.title", "Primaries over TLS or QUIC"],
  ["zones.primaryCheck.titleOf", "Primaries over TLS or QUIC of {{name}}"],
  [
    "zones.primaryCheck.titleInfo",
    "The zone copies its records over DNS over TLS or DNS over QUIC. Pins say which primaries this server trusts. A client certificate shows the primaries which server asks.",
  ],
  [
    "zones.primaryCheck.noPins",
    "No pins. The server checks the certificate of each primary against the trusted authorities of the machine.",
  ],
  ["zones.primaryCheck.fromCatalog", "The zone takes its primaries and both settings from its secondary catalog."],
  [
    "zones.primaryCheck.ownSettings",
    "The zone has its own primaries and settings. A change of them in its secondary catalog does not reach it. To take those of the catalog again, delete primaries, primary_pins and primary_client_certificate from its zone.toml.",
  ],
  [
    "zones.primaryCheck.leavesCatalog",
    "The zone takes its primaries and both settings from its secondary catalog. A save writes all three into the zone itself. After that, a change in the catalog, such as a new pin, no longer reaches the zone. To go back, delete primaries, primary_pins and primary_client_certificate from its zone.toml.",
  ],
  [
    "zones.primaryCheck.reachesMembers",
    "These settings also apply to each member that has no primaries in its own zone.toml, in its profile or in [member] of this catalog. After a save, the catalog needs a new full copy. Until that copy loads, the catalog adds, changes and removes no member.",
  ],
  [
    "zones.primaryCheck.memberNeedsPin",
    "The zone takes its pins from its secondary catalog, so it needs one pin at least. To use no pins, change the catalog.",
  ],
  ["zones.primaryCheck.tooManyPins", "A zone holds {{most, number}} pins at most. Remove a pin."],
  ["zones.primaryCheck.saved", "Primaries over TLS or QUIC of {{name}} saved as revision {{revision}}"],
]
