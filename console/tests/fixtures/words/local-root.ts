// The words of the local root, a copy of the root zone that the resolver reads in place of the
// root servers: its kind, the state of its copy in the list and the header of its page, and the
// line of its page. tests/features/zones/words.test.ts reads this table. Each row is a key of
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
]
