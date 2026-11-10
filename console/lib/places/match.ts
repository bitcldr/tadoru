// The match of the search box: which places a query finds, in what order,
// and in which group. The design is in docs/01-foundation/09-search.md,
// under "The match" (ADR-064).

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

// The score of the place for the query, or 0 where one word matches no part.
function placeScore(place: Folded, words: readonly string[], whole: string): number {
  let total = 0
  for (const word of words) {
    const score = wordScore(place, word)
    if (score === 0) return 0
    total += score
  }
  const key = place.key !== "" && place.key === whole
  if (key || place.label === whole) total += SCORE.queryWhole
  if (key || place.label.startsWith(whole)) total += SCORE.queryStart
  return total
}

// The groups of the results for the query. With no query, the pages alone,
// in the order of the sidebar. Else each place whose every word of the query
// matches, highest score first. A tie keeps the order of the table. A group
// with no result is not in the answer.
export function searchPlaces(places: readonly Place[], query: string): PlaceGroup[] {
  const typed = fold(query).trim().replace(/\s+/g, " ")
  if (typed === "") return grouped(places.filter((place) => place.kind === "page"))
  // A word loses a final dot, so "home.lan." finds the zone home.lan. The
  // word "." stays, so it finds the root zone.
  const words = typed.split(" ").map((word) => (word.length > 1 && word.endsWith(".") ? word.slice(0, -1) : word))
  const whole = words.join(" ")
  const found = places
    .map((place) => ({ place, score: placeScore(folded(place), words, whole) }))
    .filter((entry) => entry.score > 0)
    .sort((a, b) => b.score - a.score)
    .map((entry) => entry.place)
  return grouped(found)
}

function grouped(places: readonly Place[]): PlaceGroup[] {
  const groups: PlaceGroup[] = [
    { value: "pages", items: places.filter((place) => place.kind === "page" || place.kind === "tab") },
    { value: "settings", items: places.filter((place) => place.kind === "setting") },
    { value: "zones", items: places.filter((place) => place.kind === "zone") },
  ]
  return groups.filter((group) => group.items.length > 0)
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
