// The words of a catalog zone: its line in the header of its page, its members, "Add member", "Remove
// from catalog" and the toast of a catalog zone that still lists zones. tests/features/zones/words.test.ts
// reads this table. Each row is a key of common.json and its English text. A change of a word changes
// this table and common.json together.
export const CATALOG_ZONES_WORDS: readonly (readonly [string, string])[] = [
  ["zones.kindWord.catalog", "Catalog"],
  ["zones.stateWord.catalog", "Built from its members"],
  [
    "zones.catalog.addLine",
    "The server builds the records of a catalog zone from the zones that you add to it. A secondary that reads it copies each of those zones.",
  ],
  [
    "zones.catalog.nameHelp",
    "Any name that nobody asks for, such as catalog.invalid. The catalog cannot list a zone at its name or below it.",
  ],
  ["zones.catalog.header_one", "Catalog. {{count}} member. Serial {{serial}}."],
  ["zones.catalog.header", "Catalog. {{count}} members. Serial {{serial}}."],
  ["zones.catalog.headerState_one", "Catalog. {{state}}. {{count}} member. Serial {{serial}}."],
  ["zones.catalog.headerState", "Catalog. {{state}}. {{count}} members. Serial {{serial}}."],
  ["zones.catalog.inUse_one", "A zone is a member of {{name}}: {{zones}}. Take it out of the catalog first."],
  ["zones.catalog.inUse", "Zones are members of {{name}}: {{zones}}. Take each zone out of the catalog first."],
  [
    "zones.catalog.inUseMore_one",
    "Zones are members of {{name}}: {{zones}} and {{count}} more zone. Take each zone out of the catalog first.",
  ],
  [
    "zones.catalog.inUseMore",
    "Zones are members of {{name}}: {{zones}} and {{count}} more zones. Take each zone out of the catalog first.",
  ],
  ["zones.catalog.added", "{{name}} added to {{catalog}}."],
  ["zones.catalog.left", "{{name}} taken out of {{catalog}}."],
  ["zones.catalog.thawFirst", "Thaw {{name}} first."],
  ["zones.catalog.salt", "Its label has a salt, because without one it meets the label of {{name}}."],
  ["zones.catalog.saltAlone", "Its label has a salt, because without one it meets the label of another member."],
]
