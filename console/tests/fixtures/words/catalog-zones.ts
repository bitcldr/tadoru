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
  ["zones.catalog.members", "Members"],
  ["zones.catalog.zone", "Zone"],
  ["zones.catalog.groups", "Groups"],
  ["zones.catalog.label", "Label"],
  [
    "zones.catalog.labelInfo",
    "The name of the member inside the catalog. A new label makes each secondary copy the zone again.",
  ],
  [
    "zones.catalog.saltInfo",
    "The label moves if the zone that it meets leaves the catalog, or if a new member whose name comes first meets it. Each secondary then copies the zone again.",
  ],
  ["zones.catalog.moving", "Moving to {{name}}."],
  ["zones.catalog.movingHere", "Moving here from {{name}}."],
  ["zones.catalog.empty", "No zone is a member yet. A secondary that reads this catalog copies each member."],
  ["zones.catalog.off", "The catalog is off, so no secondary can read it. Its members stay in its list."],
  ["zones.catalog.stopped", "The catalog is stopped, so no secondary can read it now. The line above says why."],
  ["zones.catalog.noRule", "No secondary can read this catalog. Add a transfer rule."],
  [
    "zones.catalog.queryFrom",
    "Unless its zone.toml names query_from, a catalog zone answers only this host. A secondary must also be inside query_from to transfer it.",
  ],
  ["zones.catalog.recordsLine", "The server builds these records from the members of the catalog."],
  [
    "zones.catalog.removeDescription",
    "The server stops answering for {{name}}. The server deletes the files of the zone, and keeps its journal: the file where it writes the changes of the zone. Each secondary that reads the catalog stops following its list.",
  ],
]
