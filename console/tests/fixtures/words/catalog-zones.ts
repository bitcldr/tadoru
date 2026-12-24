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
    "Its zone.toml names no query_from, so this catalog answers only this host. A secondary must also be inside query_from to transfer it.",
  ],
  [
    "zones.catalog.queryFromSet",
    "Its zone.toml names query_from: <networks>{{networks}}</networks>. A secondary must also be inside one of them to transfer this catalog.",
  ],
  [
    "zones.catalog.queryFromNone",
    "Its zone.toml names an empty query_from, so this catalog answers no host, and no secondary can read it.",
  ],
  ["zones.catalog.recordsLine", "The server builds these records from the members of the catalog."],
  [
    "zones.catalog.removeDescription",
    "The server stops answering for {{name}}. The server deletes the files of the zone, and keeps its journal: the file where it writes the changes of the zone. Each secondary that reads the catalog stops following its list, and keeps each copy that it still has.",
  ],
  ["zones.catalog.add", "Add member"],
  ["zones.catalog.addTitle", "Add a member to {{name}}"],
  ["zones.catalog.catalog", "Catalog"],
  [
    "zones.catalog.groupsHelp",
    "One group on each line, up to 8. A secondary can give the members of one group their own settings.",
  ],
  ["zones.catalog.pickZone", "Pick a zone."],
  [
    "zones.catalog.noFree",
    "No primary zone is free to add. A frozen zone, a zone that a catalog lists, and a zone at or below the name of the catalog cannot join.",
  ],
  [
    "zones.catalog.pinned",
    "The server did not say whether it added {{name}}, so the zone and its groups stay as they were. Send the change again to learn the outcome.",
  ],
  [
    "zones.catalog.reviewFailed",
    'The console could not read the other catalog zones, so it cannot tell whether {{name}} is still free. Go back, and click "Try again".',
  ],
  ["zones.catalog.reviewLoading", 'The console reads the other catalog zones. "Add member" waits for them.'],
  [
    "zones.catalog.pinnedGone",
    "The server did not say whether it added the last zone, and that zone is gone from the list. Pick a zone to add.",
  ],
  ["zones.catalog.joinLine", "Add {{name}} to {{catalog}}"],
  [
    "zones.catalog.joinNote",
    "Each secondary that reads this catalog copies {{name}}. That secondary also needs the right to transfer {{name}}.",
  ],
  [
    "zones.catalog.moved",
    "Another change came first, and the catalog read again. Look at the change, then save it again.",
  ],
  [
    "zones.catalog.unknown",
    'The server did not say whether it added the member. Click "Add member" again to send the same change.',
  ],
  ["zones.catalog.othersFailed", "The other catalog zones did not load. Until they do, no member can change."],
  ["zones.catalog.leave", "Remove from catalog"],
  ["zones.catalog.leaveTitle", "Take {{name}} out of {{catalog}}?"],
  [
    "zones.catalog.leaveDescription",
    "Each secondary that reads the catalog deletes its copy of {{name}}. The zone stays on this server.",
  ],
  ["zones.catalog.leaveMoved", "Another change came first. Read the catalog, then ask again."],
  [
    "zones.catalog.leaveUnknown",
    'The server did not say whether it took the zone out. Click "Remove from catalog" again to send the same change.',
  ],
]
