// The words of "Secondary" in "Add zone": the line of the kind, and the fields of a new secondary
// zone. Then the words of a secondary in "Change kind". tests/features/zones/words.test.ts reads this
// table. Each row is a key of common.json and its English text. A change of a word changes this
// table and common.json together.
export const NEW_SECONDARY_WORDS: readonly (readonly [string, string])[] = [
  [
    "zones.newSecondary.addLine",
    "A copy of a zone that another server holds. This server takes the records from the primaries, checks them for changes, and answers from the copy. Until the first copy loads, the zone answers with a server failure (SERVFAIL).",
  ],
  [
    "zones.newSecondary.primariesHelp",
    "The servers that hold the zone, one on each line, such as 10.0.0.53 or [2001:db8::53]:5300. One to eight. For a copy over TLS or QUIC, write tls:// or quic://, the name in the certificate and the address, such as tls://ns1.corp.example (10.0.0.53). Encrypt every line or none.",
  ],
  ["zones.newSecondary.primaryKey", "Shared key of the primaries"],
  [
    "zones.newSecondary.primaryKeyHelp",
    "For primaries that take signed requests only. Write the name of the key, such as xfr.corp.example, and not its secret. The Shared keys page lists the keys of this server. If this server does not hold the key, the zone copies nothing until you add it there. Leave it empty to send the requests unsigned.",
  ],
  ["zones.newSecondary.zonemd", "ZONEMD check"],
  [
    "zones.newSecondary.zonemdHelp",
    "A ZONEMD record holds a check value of all the records of the zone, so the server can see that a copy is complete and unchanged.",
  ],
  ["zones.newSecondary.zonemdWord.default", "The check of the DNS settings"],
  ["zones.newSecondary.zonemdWord.verify", "verify"],
  ["zones.newSecondary.zonemdWord.require", "require"],
  ["zones.newSecondary.zonemdWord.off", "off"],
  [
    "zones.newSecondary.zonemdInfo.default",
    "The zone uses the check of the DNS settings, also after a change of those settings.",
  ],
  [
    "zones.newSecondary.zonemdInfo.verify",
    "A copy with a ZONEMD record that the server can check must match it. A copy with no ZONEMD record loads. If the copy has signatures, the server also asks the parent zone, the zone above this one, which keys must sign it.",
  ],
  [
    "zones.newSecondary.zonemdInfo.require",
    "Only a copy that matches its ZONEMD record loads. The server also asks the parent zone, the zone above this one, which keys must sign the copy. If DNSSEC does not prove the answer, no copy loads. If the parent zone proves that this zone has no keys, the ZONEMD record alone decides.",
  ],
  ["zones.newSecondary.zonemdInfo.off", "The server checks nothing."],
  ["zones.newSecondary.pins", "Certificate pins of the primaries"],
  [
    "zones.newSecondary.pinsHelp",
    "For primaries over TLS or QUIC alone. A pin is the SHA-256 of the public key of a certificate in base64, 44 characters. Write one on each line, 8 at most. With pins, the key of a primary must match one of them, and nothing else of its certificate counts. Leave it empty to check the certificate against the trusted authorities of the machine.",
  ],
  ["zones.newSecondary.clientCertificate", "Show a client certificate to the primaries"],
  [
    "zones.newSecondary.clientCertificateHelp",
    "For primaries over TLS or QUIC that ask for one. The server shows its transfer identity, and makes one where it has none.",
  ],
  [
    "zones.newSecondary.plainPins",
    'These primaries use plain DNS, and pins are for primaries over TLS or QUIC alone. Start each line of "Primaries" with tls:// or quic://, or empty this field.',
  ],
  [
    "zones.newSecondary.plainCertificate",
    'These primaries use plain DNS, and a client certificate is for primaries over TLS or QUIC alone. Start each line of "Primaries" with tls:// or quic://, or turn this off.',
  ],
  ["zones.refusedField", "{{title}}: {{detail}}"],
  ["zones.refusedEntry", "{{title}}. Entry {{entry}}: {{detail}}"],
  ["zones.unreadable.address", "Entry {{entry}} is not an IP address."],
  ["zones.unreadable.entry", "The server cannot read entry {{entry}}."],
  ["zones.unreadable.value", "The server cannot read this value."],
  ["zones.convert.now.secondary", "Secondary"],
  ["zones.convert.target.secondary", "Secondary"],
  [
    "zones.convert.target.secondaryHelp",
    "This server copies the zone from its primaries, checks them for changes, and answers from the copy.",
  ],
  [
    "zones.convert.primaryRecordsCopy",
    "The zone keeps the records of its copy, and you can then change them. The server takes out a ZONEMD record at the name of the zone, because it no longer matches. If the zone holds no copy, the server refuses the change.",
  ],
  [
    "zones.convert.firstCopy",
    "The zone answers with a server failure (SERVFAIL) until its first copy from the primaries loads. If this server served the zone before, it refuses a copy whose serial is behind the last serial that it served, or a copy with that same serial and other records. The zone then answers with a server failure until the primaries have a higher serial.",
  ],
  [
    "zones.convert.secondarySettings",
    'A change of kind cannot set a shared key, certificate pins or a client certificate. For primaries over TLS or QUIC, set pins and a client certificate after the change in the panel "Connection to the primaries" of the zone. Set a shared key in the zone.toml of the zone on the server.',
  ],
  [
    "zones.convert.records.toPrimaryFromCopy",
    "The zone keeps the records of its copy. A ZONEMD record at the name of the zone goes.",
  ],
  [
    "zones.convert.records.toSecondary",
    "The servers of the stub go. The server copies the records from the primaries.",
  ],
  [
    "zones.convert.records.toListedFromCopy",
    "The copy of the zone goes. The server writes the records of the servers that you list.",
  ],
  [
    "zones.convert.records.toLearnedFromCopy",
    "The copy of the zone goes. The stub learns its servers from its primaries.",
  ],
  ["zones.convert.setting.notify_from", "notify_from: the networks that can notify the zone"],
  ["zones.convert.setting.notify_key", "notify_key: the shared key that signs the NOTIFY messages"],
  ["zones.convert.setting.primary_key", "primary_key: the shared key of the primaries"],
  ["zones.convert.setting.primary_pins", "primary_pins: the certificate pins of the primaries"],
  [
    "zones.convert.setting.primary_client_certificate",
    "primary_client_certificate: the client certificate for the primaries",
  ],
  ["zones.convert.setting.min_refresh", "min_refresh: the shortest time between two checks"],
  ["zones.convert.setting.max_refresh", "max_refresh: the longest time between two checks"],
  ["zones.convert.setting.min_retry", "min_retry: the shortest time before a new try"],
  ["zones.convert.setting.max_retry", "max_retry: the longest time before a new try"],
  ["zones.convert.setting.zonemd", "zonemd: the ZONEMD check of a copy"],
  ["zones.convert.setting.catalog", "catalog: the catalog zone that lists the zone"],
  ["zones.convert.setting.catalog_groups", "catalog_groups: the groups of the zone in the catalog"],
  ["zones.convert.setting.catalog_leaving", "catalog_leaving: the catalog zone that the zone leaves"],
  ["zones.convert.setting.catalog_epoch", "catalog_epoch: the number behind the label in the catalog"],
  [
    "zones.convert.line.primary.secondary",
    "Change {{name}} from a primary zone to a secondary that copies the zone from its primaries",
  ],
  [
    "zones.convert.line.static.secondary",
    "Change {{name}} from a stub with its servers in its files to a secondary that copies the zone from its primaries",
  ],
  [
    "zones.convert.line.learned.secondary",
    "Change {{name}} from a stub that learns its servers to a secondary that copies the zone from its primaries",
  ],
  [
    "zones.convert.line.secondary.primary",
    "Change {{name}} from a secondary zone to a primary zone with the records of its copy",
  ],
  [
    "zones.convert.line.secondary.learned",
    "Change {{name}} from a secondary zone to a stub that learns its servers from its primaries",
  ],
  [
    "zones.convert.line.secondary.listed",
    "Change {{name}} from a secondary zone to a stub with the servers that you list",
  ],
  [
    "zones.convert.saved.secondary",
    "{{name}} is now a secondary that copies the zone from its primaries, as revision {{revision}}",
  ],
]
