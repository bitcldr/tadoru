// The words of the local root, a copy of the root zone that the resolver reads in place of the
// root servers: its kind, the state of its copy in the list and the header of its page, the line
// of its page, its part of "Add zone", and its panel. tests/features/zones/words.test.ts reads this table. Each row is a key of
// common.json and its English text. A change of a word changes this table and common.json together.
export const LOCAL_ROOT_WORDS: readonly (readonly [string, string])[] = [
  ["zones.kindWord.localRoot", "Local root"],
  ["zones.localRoot.inUse", "In use"],
  ["zones.localRoot.notInUse", "Not in use"],
  ["zones.localRoot.forwarding", "Idle: the resolver forwards"],
  ["zones.localRoot.notValidating", "Idle: the resolver does not check DNSSEC"],
  ["zones.localRoot.pending", "Waiting for the refresh task"],
  ["zones.localRoot.unloaded", "No copy yet"],
  ["zones.localRoot.expired", "Copy expired"],
  ["zones.localRoot.withdrawn", "Copy withdrawn"],
  ["zones.localRoot.noAnchor", "No trust anchor"],
  ["zones.localRoot.clock", "Clock not trusted"],
  [
    "zones.localRoot.line",
    "A copy of the root zone. The resolver reads it in place of the root servers, and asks the root servers while the copy is not in use. Its records do not show here.",
  ],
  [
    "zones.localRoot.addLine",
    'A copy of the root zone for the resolver of this server. The resolver reads it in place of the root servers while it walks from the root and checks DNSSEC. Its name is always ".".',
  ],
  ["zones.localRoot.added", "Local root added"],
  ["zones.localRoot.sources", "Sources"],
  [
    "zones.localRoot.sourcesHelp",
    "Leave it empty to copy from the built-in list: 16 addresses of 8 servers that offer the root zone to anybody. Or write 1 to 16 addresses, one on each line, such as 192.0.32.132 or [2620:0:2d0:202::132]:53. Without a port, the server uses port 53.",
  ],
  [
    "zones.localRoot.sourcesBuiltIn",
    "The built-in list: 16 addresses of 8 servers that offer the root zone to anybody",
  ],
  ["zones.localRoot.sourcesListed", "The addresses that you list"],
  ["zones.localRoot.sourcesOther", "{{sources}}"],
  ["zones.localRoot.addresses", "Addresses"],
  ["zones.localRoot.serial", "Serial in the resolver"],
  [
    "zones.localRoot.serialHelp",
    "The serial of the copy that the resolver reads or withdrew, else of the copy that the server holds. The header gives the serial of the copy that the server holds, so the two can differ.",
  ],
  ["zones.localRoot.withdrawnAt", "Withdrawn"],
  ["zones.localRoot.tryOf.loaded", "New copy loaded"],
  ["zones.localRoot.tryOf.current", "Copy is current"],
  ["zones.localRoot.tryOf.failed", "Failed"],
  ["zones.localRoot.tryOf.other", "{{state}}"],
]
