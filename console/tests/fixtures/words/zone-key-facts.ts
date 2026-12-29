// The words of the two facts that a person states about a key change (features/zones/signing/key-facts.ts). Each row is
// a key of common.json and its English text. A change of a word changes this table and common.json together.
export const ZONE_KEY_FACTS_WORDS: readonly (readonly [string, string])[] = [
  ["zones.signing.keyFacts.openServer", "State that it is current"],
  ["zones.signing.keyFacts.openServerLabel", "State that it is current: {{server}}"],
  ["zones.signing.keyFacts.openParent", "State what the parent zone has"],
  ["zones.signing.keyFacts.openParentPrivate", "State which trust anchors your resolvers have"],
  ["zones.signing.keyFacts.title", "State that {{server}} is current"],
  ["zones.signing.keyFacts.send", "State this"],
  ["zones.signing.keyFacts.stated", "Stated on {{at}}. The next look shows what is still missing."],
  ["zones.signing.keyFacts.done", "The statement about {{name}} is kept"],
  ["zones.signing.keyFacts.late", "The server kept this statement. The steps show what stands now."],
  ["zones.signing.keyFacts.made", "This is stated for this step. The next look shows what is still missing."],
  ["zones.signing.keyFacts.closed", "Nobody can state this now. Look at the state of the zone."],
  [
    "zones.signing.keyFacts.unsureClosed",
    "It is not known yet if the statement about {{name}} was kept. Open the form again to send the same request.",
  ],
  [
    "zones.signing.keyFacts.leaveText",
    "It is not known yet if a statement about a key change was kept. If you leave, the console can no longer send the same request again. The page of the zone then says what stands.",
  ],
]
