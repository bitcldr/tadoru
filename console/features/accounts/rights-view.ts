// What one account can do, and what gives it: the rows of the sum, each with its givers. This file gives keys
// of common.json and no English.
import type { RightsList } from "../../lib/api/account-groups.ts"
import type { AccountRights } from "../../lib/api/accounts.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { zoneName } from "../../lib/record-line.ts"
import { higherLevel, levelOfRole, plainZone } from "../../lib/session/rights.ts"
import { levelPhrase, sectionPhrase } from "./group-view.ts"
import { rolePhrase } from "./view.ts"

// The name of a giver. A role is a phrase of its own: the component gives `role` its text first, and passes
// that text as the value `role` of `who`.
type Name = { who: Phrase; role?: Phrase }
// `level` is there only where the giver gives less than its row says.
export type Giver = Name & { level: Phrase | null }
// One part of the server or one zone. The name of a zone is data, and shows in the mono face.
export type SumRow = { id: string; what: Phrase | string; level: Phrase; from: Giver[] }

const byRole = (role: string): Name => ({ who: { key: "rights.fromRole", values: {} }, role: rolePhrase(role) })
const OWN: Name = { who: { key: "rights.fromOwn", values: {} } }
const byGroup = (name: string): Name => ({ who: { key: "rights.fromGroup", values: { name } } })

type Level = string | null
type Source = { name: Name; onSection: (section: string) => Level; onZone: (zone: string) => Level }

const sectionLevel = (rights: RightsList, section: string): Level =>
  rights.sections.find((right) => right.section === section)?.level ?? null
const zoneLevel = (rights: RightsList, zone: string): Level =>
  rights.zones.find((right) => plainZone(right.zone) === zone)?.level ?? null

// Each source of rights, in the order that a row names them. A group gives by its role and by its rights, and
// stands in a row once, with the higher level of the two.
function sources({ role, own, groups }: AccountRights): Source[] {
  return [
    { name: byRole(role), onSection: (section) => levelOfRole(role, section), onZone: () => null },
    {
      name: OWN,
      onSection: (section) => sectionLevel(own.rights, section),
      onZone: (zone) => zoneLevel(own.rights, zone),
    },
    ...groups.map((group) => ({
      name: byGroup(group.name),
      onSection: (section: string) =>
        higherLevel(levelOfRole(group.role, section), sectionLevel(group.rights, section)),
      onZone: (zone: string) => zoneLevel(group.rights, zone),
    })),
  ]
}

function givers(section: string | null, sum: string, given: readonly { name: Name; level: Level }[]): Giver[] {
  return given.flatMap(({ name, level }) =>
    level === null ? [] : [{ ...name, level: level === sum ? null : levelPhrase(section, level) }],
  )
}

// The rows of the sum in the order of the server, the parts first. A right on every zone also holds for a zone
// with a lower right of its own, so the row of that zone says the higher level and names "Every zone".
export function sumRows(rights: AccountRights): SumRow[] {
  const from = sources(rights)
  const { sections, zones } = rights.effective
  const everyZone = sections.find(({ section }) => section === "zones")?.level ?? null
  return [
    ...sections.map(({ section, level }) => ({
      id: `section-${section}`,
      what: sectionPhrase(section),
      level: levelPhrase(section, level),
      from: givers(
        section,
        level,
        from.map(({ name, onSection }) => ({ name, level: onSection(section) })),
      ),
    })),
    ...zones.map(({ zone, level: own }) => {
      const name = plainZone(zone)
      const level = higherLevel(own, everyZone) ?? own
      const single = from.map((source) => ({ name: source.name, level: source.onZone(name) }))
      const every = level === own ? [] : [{ name: { who: sectionPhrase("zones") }, level }]
      return {
        id: `zone-${name}`,
        what: zoneName(zone),
        level: levelPhrase(null, level),
        from: givers(null, level, [...every, ...single]),
      }
    }),
  ]
}

// What makes the account an administrator: its role, and each group with that role. Empty for an account that
// is none.
export function adminGivers({ effective, role, groups }: AccountRights): Giver[] {
  if (!effective.admin) return []
  const names = [
    ...(role === "admin" ? [byRole(role)] : []),
    ...groups.filter((group) => group.role === "admin").map(({ name }) => byGroup(name)),
  ]
  return names.map((name) => ({ ...name, level: null }))
}
