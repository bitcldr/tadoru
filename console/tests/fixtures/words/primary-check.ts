// The words of the panel "Connection to the primaries" of a secondary zone and of its drawer. The two
// fields take their words from the table of a new secondary. tests/features/zones/words.test.ts
// reads this table. Each row is a key of common.json and its English text. A change of a word
// changes this table and common.json together.
export const PRIMARY_CHECK_WORDS: readonly (readonly [string, string])[] = [
  ["zones.primaryCheck.title", "Connection to the primaries"],
  ["zones.primaryCheck.titleOf", "Connection of {{name}} to its primaries"],
  [
    "zones.primaryCheck.titleInfo",
    "How the zone copies its records: over plain DNS, DNS over TLS or DNS over QUIC. With TLS or QUIC, pins say which primaries this server trusts. A client certificate shows the primaries which server asks.",
  ],
  [
    "zones.primaryCheck.noPins",
    "No pins. The server checks the certificate of each primary against the trusted authorities of the machine.",
  ],
  ["zones.primaryCheck.plainNoPins", "No pins. The primaries use plain DNS, so the server checks no certificate."],
  ["zones.primaryCheck.fromCatalog", "The zone takes its primaries and both settings from its secondary catalog."],
  ["zones.primaryCheck.fromCatalogPlain", "The zone takes its primaries from its secondary catalog."],
  [
    "zones.primaryCheck.ownPlain",
    "The zone has its own primaries. A change of the primaries in its secondary catalog does not reach it.",
  ],
  [
    "zones.primaryCheck.ownSettings",
    "The zone has its own primaries and settings. A change of them in its secondary catalog does not reach it.",
  ],
  [
    "zones.primaryCheck.leavesCatalog",
    'The zone takes its primaries from its secondary catalog, with their pins and the certificate setting. A save writes all of them into the zone itself. After that, a change in the catalog, such as a new pin, no longer reaches the zone. To go back, click "Give back to catalog" in this panel after the save.',
  ],
  [
    "zones.primaryCheck.leavesCatalogPlain",
    'The zone takes its primaries from its secondary catalog. A save writes them into the zone itself. After that, a change of the primaries in the catalog no longer reaches the zone. To go back, click "Give back to catalog" in this panel after the save.',
  ],
  [
    "zones.primaryCheck.reachesMembers",
    "These settings also apply to each member that has no primaries in its own zone.toml, in its profile or in [member] of this catalog.",
  ],
  [
    "zones.primaryCheck.membersWait",
    "After a save, the catalog needs a new full copy. Until that copy loads, the catalog adds, changes and removes no member.",
  ],
  [
    "zones.primaryCheck.memberNeedsPin",
    "The zone takes its pins from its secondary catalog, so it needs one pin at least. To use no pins, change the catalog.",
  ],
  ["zones.primaryCheck.tooManyPins", "A zone holds {{most, number}} pins at most. Remove a pin."],
  ["zones.primaryCheck.noPrimaries", "Write one primary at least, because the zone copies its records from it."],
  ["zones.primaryCheck.tooManyPrimaries", "A zone holds {{most, number}} primaries at most. Remove a line."],
  [
    "zones.primaryCheck.mixedPrimaries",
    "Some lines use plain DNS, and others TLS or QUIC. Start every line with tls:// or quic://, or none.",
  ],
  [
    "zones.primaryCheck.memberPlain",
    "The secondary catalog of the zone uses plain DNS, and so must the zone. Write each primary with no tls:// and no quic://.",
  ],
  [
    "zones.primaryCheck.memberEncrypted",
    "The secondary catalog of the zone uses TLS or QUIC, and so must the zone. Start each line with tls:// or quic://.",
  ],
  [
    "zones.primaryCheck.losesEncryption",
    "After this save, the zone copies its records over plain DNS. Anyone on the way to a primary can then read them, and change them, unless a shared key signs the transfers.",
  ],
  [
    "zones.primaryCheck.stopsForwards",
    "The zone forwards signed updates to its primaries, and the server forwards none over TLS or QUIC. After this save, the updates of its clients no longer arrive.",
  ],
  [
    "zones.primaryCheck.oneTransport",
    "The server can refuse this save while a member of the catalog, a profile or [member] of it, or another secondary catalog has primaries of the other kind: plain DNS, or TLS and QUIC.",
  ],
  ["zones.primaryCheck.return", "Give back to catalog"],
  ["zones.primaryCheck.returnTitle", "Give {{name}} back to {{catalog}}?"],
  [
    "zones.primaryCheck.returnDescription",
    "The primaries, the pins and the certificate setting of the zone itself go. The zone takes all three from the secondary catalog {{catalog}} again, and a later change there reaches it. If the catalog has pins that do not fit its primaries, the transfers of the zone fail until you correct them in the catalog.",
  ],
  [
    "zones.primaryCheck.returnPlain",
    "The primaries of the zone itself go. The zone takes those of the secondary catalog {{catalog}} again, and a later change there reaches it.",
  ],
  [
    "zones.primaryCheck.returnWeaker",
    "If the catalog has no pins, the server checks the certificates of the primaries against the trusted authorities of the machine.",
  ],
  [
    "zones.primaryCheck.returnKey",
    "The zone keeps its own shared key {{key}}. If the primaries of the catalog do not take that key, its transfers fail.",
  ],
  ["zones.primaryCheck.returnMoved", "Another change came first. Read the line of the zone, then ask again."],
  [
    "zones.primaryCheck.returnUnknown",
    'The server did not say whether it gave the zone back. Click "Give back to catalog" again to send the same change.',
  ],
  ["zones.primaryCheck.returned", "{{name}} given back to {{catalog}} as revision {{revision}}"],
  ["zones.primaryCheck.saved", "Connection of {{name}} to its primaries saved as revision {{revision}}"],
]
