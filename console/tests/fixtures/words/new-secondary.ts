// The words of "Secondary" in "Add zone": the line of the kind, and the fields of a new secondary
// zone. tests/features/zones/words.test.ts reads this table. Each row is
// a key of common.json and its English text. A change of a word changes this table and common.json together.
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
    "A copy with a ZONEMD record that the server can check must match it. A copy with no ZONEMD record loads.",
  ],
  ["zones.newSecondary.zonemdInfo.require", "Only a copy that matches its ZONEMD record loads."],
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
]
