// The words of the panel "Dynamic updates" on the page of a primary zone: who can change its records
// with an update, and its aging. tests/features/zones/words.test.ts reads this table. Each row is a
// key of common.json and its English text. A change of a word changes this table and common.json together.
export const ZONE_UPDATES_WORDS: readonly (readonly [string, string])[] = [
  ["zones.updates.title", "Dynamic updates"],
  [
    "zones.updates.titleInfo",
    "A dynamic update is a DNS message that adds or removes records of the zone. A DHCP server sends one, for example, to register the name of a laptop. The server takes an update only from a sender that a rule names, and only for the names and the types of that rule. The address of the sender must also be in query_from, the networks that can ask the zone.",
  ],
  [
    "zones.updates.unread",
    'The server did not read the rules of this zone, so this page cannot say who can update it. Click "Read again".',
  ],
  ["zones.updates.noRule", "This zone takes no updates."],
  ["zones.updates.rule", "Rule {{number}}"],
  ["zones.updates.who", "Who can update"],
  ["zones.updates.whoNobody", "Nobody: the rule names no network and no key"],
  [
    "zones.updates.whoUnknown",
    "The console cannot tell: the rule names no network and no key, and has a part that the console does not show",
  ],
  ["zones.updates.anyAddress", ", from any address"],
  ["zones.updates.names", "Names"],
  [
    "zones.updates.namesInfo",
    "The names that the rule lets the sender change. A name that starts with *. covers every name under it, and not that name itself.",
  ],
  ["zones.updates.types", "Types"],
  ["zones.updates.everyType", "Every type"],
  ["zones.updates.apex", "This rule can change the SOA record or the name servers of the zone itself."],
  ["zones.updates.udp", "Over UDP"],
  ["zones.updates.udpNo", "Not taken. An update must come over TCP, TLS or QUIC."],
  ["zones.updates.udpSigned", "Taken. The key proves the sender."],
  ["zones.updates.udpForged", "Taken. A sender can forge its address over UDP."],
  ["zones.updates.more", "This rule has more parts, which the console does not show."],
  [
    "zones.updates.moreParts",
    "The update settings of this zone have more parts, which the console does not show. Read the file of the zone on the server to see who can update it.",
  ],
  ["zones.updates.aging", "Aging"],
  [
    "zones.updates.agingInfo",
    "Aging is for the removal of old records that updates added. The two times below say how long such a record stays when nobody refreshes it. This version of the server checks these times and does not use them yet: it gives no record a time and removes none.",
  ],
  ["zones.updates.agingOn", "On"],
  ["zones.updates.agingOff", "Off. A record that an update adds stays until something removes it."],
  ["zones.updates.noRefresh", "No-refresh interval"],
  ["zones.updates.refresh", "Refresh interval"],
  ["zones.updates.agingWritten", "{{time}}"],
  ["zones.updates.agingDefault", "7 days, the default of the server"],
]
