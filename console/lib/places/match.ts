// The match of the search box: which places a query finds, in what order,
// and in which group. The design is in docs/01-foundation/09-search.md,
// under "The match" (ADR-064, ADR-077).

import { type Prepared, prepare, single } from "fuzzysort"

import type { Place, PlaceKind } from "./table.ts"

// "pages" holds the pages and the tabs, "settings" the settings, and
// "zones" the zones. The box shows the groups in this order. The zones come
// last, so the list of the server never moves the results above it when it
// comes in.
export type PlaceGroup = { value: "pages" | "settings" | "zones"; items: Place[] }

// The score of a word of the query, for the best part of a place that it
// matches. A word of the label always beats a word of the help.
const SCORE = {
  keyWhole: 8,
  labelStart: 8,
  keyPartStart: 6,
  labelInside: 4,
  keyInside: 4,
  trailStart: 3,
  helpStart: 1,
  // A label that starts with the whole query, and a label that is the whole
  // query, add these on top. A key that is the whole query adds both.
  queryStart: 4,
  queryWhole: 8,
} as const

// A word of the query shorter than this does not look in the help, because
// most words of a long help start with one or two letters of any query.
const HELP_LEAST = 3

// A word that no rule above matches can still match fuzzily: fuzzysort finds
// its letters in their order in the label or the key, such as "sl" in
// "Server log". Its score runs from 0 to 1, where 1 is the whole text. The
// entries of the box score 0.55 or more where each letter starts a word or
// the letters run together, and 0.4 or less where they hide inside words.
// So a fuzzy match counts from 0.5. A group keeps its best ten fuzzy
// matches, which cuts the long tail of a short query, such as the 21 of
// "aa". docs/01-foundation/09-search.md gives the counts.
const FUZZY_LEAST = 0.5
const FUZZY_LIMIT = 10

// The text in lower case and without accents, so "Zone" matches "zones" and
// "e" matches "é".
export function fold(text: string): string {
  return text.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase()
}

// The words of the text, folded, such as ["oisd", "ads"] for "oisd Ads".
export function wordsOf(text: string): string[] {
  return fold(text).match(/[\p{L}\p{N}]+/gu) ?? []
}

// A place in the folded form that the match reads. The parts of a key are
// split at "." and "_".
type Folded = {
  place: Place
  label: string
  labelWords: string[]
  key: string
  keyParts: string[]
  trailWords: string[]
  helpWords: string[]
  // The label and the key, prepared for fuzzysort. A key that is "" is not
  // there, so it matches nothing.
  fuzzy: Prepared[]
}

function folded(place: Place): Folded {
  const key = fold(place.key)
  return {
    place,
    label: fold(place.label),
    labelWords: wordsOf(place.label),
    key,
    keyParts: key === "" ? [] : key.split(/[._]/),
    trailWords: place.trail.flatMap(wordsOf),
    helpWords: wordsOf(place.help),
    fuzzy: [place.label, place.key].filter((text) => text !== "").map((text) => prepare(text)),
  }
}

// The score of one word of the query, or 0 where no part matches.
function wordScore(place: Folded, word: string): number {
  const starts = (words: readonly string[]) => words.some((each) => each.startsWith(word))
  if (place.key !== "" && place.key === word) return SCORE.keyWhole
  if (starts(place.labelWords)) return SCORE.labelStart
  if (starts(place.keyParts)) return SCORE.keyPartStart
  if (place.label.includes(word)) return SCORE.labelInside
  if (place.key.includes(word)) return SCORE.keyInside
  if (starts(place.trailWords)) return SCORE.trailStart
  if (word.length >= HELP_LEAST && starts(place.helpWords)) return SCORE.helpStart
  return 0
}

// The best fuzzy score of the word in the label or the key, or 0 under
// FUZZY_LEAST.
function fuzzyScore(place: Folded, word: string): number {
  const best = Math.max(0, ...place.fuzzy.map((target) => single(word, target)?.score ?? 0))
  return best < FUZZY_LEAST ? 0 : best
}

// The score of the place for the query, or null where one word matches no
// part. fuzzy says that a word matched only fuzzily.
type Scored = { place: Place; score: number; fuzzy: boolean }

function placeScore(place: Folded, words: readonly string[], whole: string): Scored | null {
  let total = 0
  let fuzzy = false
  for (const word of words) {
    let score = wordScore(place, word)
    if (score === 0) {
      score = fuzzyScore(place, word)
      if (score === 0) return null
      fuzzy = true
    }
    total += score
  }
  const key = place.key !== "" && place.key === whole
  if (key || place.label === whole) total += SCORE.queryWhole
  if (key || place.label.startsWith(whole)) total += SCORE.queryStart
  return { place: place.place, score: total, fuzzy }
}

// The groups of the results for the query. With no query, the pages alone,
// in the order of the sidebar. Else each place whose every word of the query
// matches. In each group, the matches of the rules come first, highest score
// first. Then come the best FUZZY_LIMIT places where a word matched only
// fuzzily, highest score first. A tie keeps the order of the table. A group
// with no result is not in the answer.
export function searchPlaces(places: readonly Place[], query: string): PlaceGroup[] {
  const typed = fold(query).trim().replace(/\s+/g, " ")
  if (typed === "") {
    return grouped(places.filter((place) => place.kind === "page").map((place) => ({ place, score: 0, fuzzy: false })))
  }
  // A word loses a final dot, so "home.lan." finds the zone home.lan. The
  // word "." stays, so it finds the root zone.
  const words = typed.split(" ").map((word) => (word.length > 1 && word.endsWith(".") ? word.slice(0, -1) : word))
  const whole = words.join(" ")
  const found = places
    .map((place) => placeScore(folded(place), words, whole))
    .filter((entry) => entry !== null)
    .sort((a, b) => b.score - a.score)
  return grouped(found)
}

const GROUPS = ["pages", "settings", "zones"] as const

function inGroup(place: Place, value: PlaceGroup["value"]): boolean {
  if (value === "pages") return place.kind === "page" || place.kind === "tab"
  return value === "settings" ? place.kind === "setting" : place.kind === "zone"
}

function grouped(found: readonly Scored[]): PlaceGroup[] {
  return GROUPS.map((value): PlaceGroup => {
    const mine = found.filter((entry) => inGroup(entry.place, value))
    const fuzzy = mine.filter((entry) => entry.fuzzy).slice(0, FUZZY_LIMIT)
    return { value, items: [...mine.filter((entry) => !entry.fuzzy), ...fuzzy].map((entry) => entry.place) }
  }).filter((group) => group.items.length > 0)
}

// What the box says under the results about the read of the zones:
// "reading" while the first read runs, and "failed" when the read failed
// with no list to show. The pages and the settings match all the same. With
// no query, the box lists the pages only, so it says nothing.
export type ZonesNote = "reading" | "failed" | null

export function zonesNote(read: { loading: boolean; failed: boolean }, query: string): ZonesNote {
  if (query.trim() === "") return null
  if (read.loading) return "reading"
  return read.failed ? "failed" : null
}

// The key of the line of no result. While the zones read, the note says so
// in its place. After a failed read, the box searched no zone, so the line
// names the pages and the settings only.
export function noneKey(note: ZonesNote): "searchBox.none" | "searchBox.noneWithoutZones" | null {
  if (note === "reading") return null
  return note === "failed" ? "searchBox.noneWithoutZones" : "searchBox.none"
}

// The key of the words in the footer of the box, which say what Enter does
// for the active result.
const ENTER_KEYS = {
  page: "searchBox.openPage",
  tab: "searchBox.openTab",
  setting: "searchBox.openSetting",
  zone: "searchBox.openZone",
} as const satisfies Record<PlaceKind, string>

export function enterKey(kind: PlaceKind): (typeof ENTER_KEYS)[PlaceKind] {
  return ENTER_KEYS[kind]
}
