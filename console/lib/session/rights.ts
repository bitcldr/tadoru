// What the account of a session can do, as the server judges it. The console asks here to show no page
// and no part that the server would refuse. The server judges each request by itself.

import type { Rights, Role, Session } from "./store.ts"

export type Level = "view" | "modify" | "delete"

// The levels, from the lowest. Each one holds the ones before it.
const ORDER: readonly string[] = ["view", "modify", "delete"] satisfies Level[]

// The parts of the server that a right names, each with the levels that it has. The API document has
// this table in words only. A level that a section does not have is refused, whoever asks.
export const LEVELS = {
  zones: ["view", "modify", "delete"],
  blocking: ["view", "modify"],
  clients: ["view", "modify"],
  resolver: ["view", "modify"],
  node: ["view", "modify"],
  cache: ["view", "modify"],
  queries: ["view", "delete"],
  logs: ["view"],
  dns_client: ["modify"],
  history: ["view", "modify"],
} as const satisfies Record<string, readonly Level[]>

export type Section = keyof typeof LEVELS

export const SECTIONS = Object.keys(LEVELS) as readonly Section[]

// What each role gives, for a session of an older server, which sends no rights.
const NOTHING: Rights = { admin: false, sections: [], zones: [] }
const EVERYTHING: Rights = {
  ...NOTHING,
  sections: SECTIONS.map((section) => ({ section, level: String(LEVELS[section].at(-1)) })),
}
const OF_ROLE: Record<Role, Rights> = {
  admin: { ...EVERYTHING, admin: true },
  operator: EVERYTHING,
  viewer: {
    ...NOTHING,
    sections: SECTIONS.filter((section) => section !== "logs" && section !== "dns_client").map((section) => ({
      section,
      level: "view",
    })),
  },
  limited: NOTHING,
}

// The level that a role gives on a section, or null. A role of a newer server gives none that is known.
export function levelOfRole(role: string, section: string): string | null {
  const rights = Object.hasOwn(OF_ROLE, role) ? OF_ROLE[role as Role] : NOTHING
  return rights.sections.find((right) => right.section === section)?.level ?? null
}

// The rights of the session: those that the server sent, or else those of its role.
export function rightsOf(session: Session | null): Rights {
  return session === null ? NOTHING : (session.rights ?? OF_ROLE[session.identity.role])
}

// Whether the level that a right gives holds the wanted one. A level of a newer server holds nothing.
function holds(given: string, wanted: Level): boolean {
  const at = ORDER.indexOf(wanted)
  return at >= 0 && ORDER.indexOf(given) >= at
}

// The higher one of two levels, where null gives nothing. A level of a newer server is under each known one.
export function higherLevel(one: string | null, other: string | null): string | null {
  if (one === null || other === null) return one ?? other
  return ORDER.indexOf(other) > ORDER.indexOf(one) ? other : one
}

// Whether the account has the level on the section. A right on one zone is no right on "zones".
export function can(session: Session | null, section: Section, level: Level): boolean {
  if (!Object.hasOwn(LEVELS, section) || !(LEVELS[section] as readonly Level[]).includes(level)) return false
  const { admin, sections } = rightsOf(session)
  return admin || sections.some((right) => right.section === section && holds(right.level, level))
}

// One spelling for each name of a zone: lower case, with no final dot.
export const plainZone = (zone: string) => zone.toLowerCase().replace(/\.$/, "")

// Whether the account has the level on the zone with this name, by a right on the section "zones" or on
// the zone. A right on a zone says nothing about a zone below it.
export function canZone(session: Session | null, zone: string, level: Level): boolean {
  if (can(session, "zones", level)) return true
  // No zone has an empty name. It would read as the root zone.
  if (zone === "") return false
  const name = plainZone(zone)
  return rightsOf(session).zones.some((right) => plainZone(right.zone) === name && holds(right.level, level))
}

// Whether the account has the level on one zone at least.
export function canSomeZone(session: Session | null, level: Level): boolean {
  return can(session, "zones", level) || rightsOf(session).zones.some((right) => holds(right.level, level))
}

// Whether the account can use its own account and nothing else.
export function hasNoRight(session: Session | null): boolean {
  return (
    !rightsOf(session).admin &&
    !canSomeZone(session, "view") &&
    !SECTIONS.some((section) => LEVELS[section].some((level) => can(session, section, level)))
  )
}
