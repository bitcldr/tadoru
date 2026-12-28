// The rules of the form of the rights: the draft of a set of rights, its checks, the set that the save
// sends, and the draft over a newer set. The form serves any holder of rights, so nothing here names one.
// This file gives keys of common.json and no English.
import type { RightsList } from "../../lib/api/account-groups.ts"
import { BAD_BODY_PROBLEM_TYPE, NETWORK_PROBLEM_TYPE, type Problem } from "../../lib/api/problem.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { zoneName } from "../../lib/record-line.ts"
import { LEVELS, plainZone, type Section, SECTIONS } from "../../lib/session/rights.ts"
import { levelPhrase, sectionPhrase } from "./group-view.ts"

// The choice of a part of the server with no right.
export const NO_LEVEL = ""

// One part of the server. `was` is its level on the server, which stays a choice, also one that the
// console does not know.
export type SectionRow = { section: string; level: string; was: string }
// One zone. A `fresh` row takes the name of its zone from the user. The others are on the server.
export type ZoneRow = { id: string; zone: string; level: string; was: string; fresh: boolean }
// `made` counts the fresh rows, so each has its own id.
export type RightsDraft = { sections: readonly SectionRow[]; zones: readonly ZoneRow[]; made: number }

// The words of the server, also those of a newer one.
type Right = { level: string }
type AnyRights = {
  sections: readonly (Right & { section: string })[]
  zones: readonly (Right & { zone: string })[]
}

const levelsOf = (rights: AnyRights) => new Map(rights.sections.map(({ section, level }) => [section, level]))
const zoneRow = ({ zone, level }: { zone: string; level: string }): ZoneRow => ({
  id: `zone-${plainZone(zone)}`,
  zone,
  level,
  was: level,
  fresh: false,
})

// Each part that the console knows, then the others that the set names.
function sectionNames(...sets: readonly ReadonlyMap<string, string>[]): string[] {
  return [...new Set<string>([...SECTIONS, ...sets.flatMap((set) => [...set.keys()])])]
}

export function rightsDraft(rights: AnyRights): RightsDraft {
  const levels = levelsOf(rights)
  return {
    sections: sectionNames(levels).map((section) => {
      const level = levels.get(section) ?? NO_LEVEL
      return { section, level, was: level }
    }),
    zones: rights.zones.map(zoneRow),
    made: 0,
  }
}

const isSection = (section: string): section is Section => Object.hasOwn(LEVELS, section)
const withWas = (levels: readonly string[], was: string) =>
  was === NO_LEVEL || levels.includes(was) ? [...levels] : [...levels, was]

// The choices of a part: none, the levels that it has, and its level on the server.
export function sectionLevels({ section, was }: SectionRow): string[] {
  return [NO_LEVEL, ...withWas(isSection(section) ? LEVELS[section] : [], was)]
}

// The levels of a right on a zone are those of the part "zones".
export function zoneLevels({ was }: ZoneRow): string[] {
  return withWas(LEVELS.zones, was)
}

// A new right starts with the lowest level.
export function withNewZone(draft: RightsDraft): RightsDraft {
  const row = { id: `new-${draft.made}`, zone: "", level: "view", was: NO_LEVEL, fresh: true }
  return { ...draft, zones: [...draft.zones, row], made: draft.made + 1 }
}

// The set that the save sends. The words that the console does not know go back as they came, so the
// save takes no right away in silence.
export function rightsOfDraft({ sections, zones }: RightsDraft): RightsList {
  const set: AnyRights = {
    sections: sections.filter(({ level }) => level !== NO_LEVEL).map(({ section, level }) => ({ section, level })),
    zones: zones.map(({ zone, level }) => ({ zone: zone.trim(), level })),
  }
  return set as RightsList
}

// Whether the two sets give the same, in any order and with any spelling of a zone.
export function sameRights(one: AnyRights, other: AnyRights): boolean {
  const lines = ({ sections, zones }: AnyRights) =>
    [
      ...sections.map(({ section, level }) => `section ${section} ${level}`),
      ...zones.map(({ zone, level }) => `zone ${plainZone(zone)} ${level}`),
    ].sort()
  return JSON.stringify(lines(one)) === JSON.stringify(lines(other))
}

// The first row that cannot go to the server, with the key of its words, or null.
export function zoneMistake({ zones }: RightsDraft): { id: string; key: string } | null {
  const seen = new Set<string>()
  for (const { id, zone } of zones) {
    if (zone.trim() === "") return { id, key: "rights.zoneMissing" }
    const name = plainZone(zone.trim())
    if (seen.has(name)) return { id, key: "rights.zoneTwice" }
    seen.add(name)
  }
  return null
}

const INVALID = "/problems/invalid-rights"
const STALE = "/problems/stale-rights"

// Somebody changed the rights since the read of the tag.
export const isStale = (problem: Problem) => problem.type === STALE

// The save can have reached the store, because its answer got lost or the server failed.
export const isUnknown = ({ type, status }: Problem) =>
  type === NETWORK_PROBLEM_TYPE || type === BAD_BODY_PROBLEM_TYPE || status >= 500

// The row that a refusal names: a part by its word, or a zone by the id of its row. The place counts the
// entries of the set that the save sent. Null for a refusal that names no row.
export function refusedRow(problem: Problem, draft: RightsDraft): { section: string } | { zone: ZoneRow } | null {
  if (problem.type !== INVALID) return null
  const [, list, at] = /^(sections|zones)\[(\d+)\]/.exec(problem.setting ?? "") ?? []
  if (list === undefined) return null
  if (list === "zones") {
    const zone = draft.zones[Number(at)]
    return zone === undefined ? null : { zone }
  }
  const right = rightsOfDraft(draft).sections[Number(at)]
  return right === undefined ? null : { section: right.section }
}

// One right that somebody else changed: what it is about, its level now, and the level of the form where
// the user changed it too.
export type Moved = { what: Phrase | string; level: Phrase; mine: Phrase | null }

const levelWords = (section: string | null, level: string): Phrase =>
  level === NO_LEVEL ? { key: "rights.nothing", values: {} } : levelPhrase(section, level)

// The draft over a newer set of the server. A right that the user changed keeps the choice of the user,
// and each other right follows the server. `moved` names what the server changed since `base`.
export function rebase(
  base: AnyRights,
  next: AnyRights,
  draft: RightsDraft,
): { draft: RightsDraft; moved: readonly Moved[] } {
  const moved: Moved[] = []
  // What the user has, over what the user started from and what the server has now.
  const settle = (what: Phrase | string, section: string | null, old: string, now: string, mine: string) => {
    const kept = mine !== old
    if (now !== old) {
      const other = kept && mine !== now
      moved.push({ what, level: levelWords(section, now), mine: other ? levelWords(section, mine) : null })
    }
    return kept ? mine : now
  }

  const [oldLevels, newLevels] = [levelsOf(base), levelsOf(next)]
  const mineLevels = new Map(draft.sections.map(({ section, level }) => [section, level]))
  const sections = sectionNames(oldLevels, newLevels).map((section) => {
    const [old, now] = [oldLevels.get(section) ?? NO_LEVEL, newLevels.get(section) ?? NO_LEVEL]
    const level = settle(sectionPhrase(section), section, old, now, mineLevels.get(section) ?? old)
    return { section, level, was: now }
  })

  const byZone = <Row extends { zone: string }>(rows: readonly Row[]) =>
    new Map(rows.map((row) => [plainZone(row.zone.trim()), row]))
  // A fresh row with no name yet stays as it is.
  const named = draft.zones.filter(({ zone }) => zone.trim() !== "")
  const [oldZones, newZones, mineZones] = [byZone(base.zones), byZone(next.zones), byZone(named)]
  const settled = (name: string, zone: string) =>
    settle(
      zoneName(zone.trim()),
      null,
      oldZones.get(name)?.level ?? NO_LEVEL,
      newZones.get(name)?.level ?? NO_LEVEL,
      mineZones.get(name)?.level ?? NO_LEVEL,
    )
  const zones: ZoneRow[] = []
  for (const [name, right] of newZones) {
    const level = settled(name, right.zone)
    if (level !== NO_LEVEL) zones.push({ ...zoneRow(right), level })
  }
  for (const row of draft.zones) {
    const name = plainZone(row.zone.trim())
    if (row.zone.trim() === "") zones.push(row)
    else if (!newZones.has(name) && settled(name, row.zone) !== NO_LEVEL) {
      zones.push({ ...row, was: NO_LEVEL })
    }
  }
  // A zone that the user and somebody else both removed has no row, and nothing to say.
  return { draft: { sections, zones, made: draft.made }, moved }
}
