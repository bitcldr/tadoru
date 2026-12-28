// The rules of the tab "Groups" of the Accounts page: the rows of the groups, the short sum of the rights
// of a group, and where a refusal shows. This file gives keys of common.json and no English.
import type { AccountGroup, ChangeAccountGroup, GroupRole, RightsList } from "../../lib/api/account-groups.ts"
import type { AccountRow } from "../../lib/api/accounts.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { rolePhrase } from "./view.ts"

// One group. `rights` is the short sum of its rights, such as "Blocking" and "2 zones", or nothing.
export type GroupViewRow = {
  id: string
  name: string
  role: Phrase
  members: number
  rights: Phrase[]
}

const say = (key: string, values: Phrase["values"] = {}): Phrase => ({ key, values })

const SECTIONS: ReadonlySet<string> = new Set([
  "zones",
  "blocking",
  "clients",
  "resolver",
  "node",
  "cache",
  "queries",
  "logs",
  "dns_client",
  "history",
])
const LEVELS: ReadonlySet<string> = new Set(["view", "modify", "delete"])
// The levels whose words differ in one part of the server: a query log is cleared, and the DNS client only
// asks.
const OWN_WORDS: ReadonlySet<string> = new Set(["queries.delete", "dns_client.modify"])

// The words of a part of the server. One that a newer server adds shows as it comes.
export function sectionPhrase(section: string): Phrase {
  return SECTIONS.has(section) ? say(`groups.section.${section}`) : say("groups.other", { word: section })
}

export function levelPhrase(section: string | null, level: string): Phrase {
  if (OWN_WORDS.has(`${section}.${level}`)) return say(`groups.levelOf.${section}.${level}`)
  return LEVELS.has(level) ? say(`groups.level.${level}`) : say("groups.other", { word: level })
}

// The sum names each part of the server, and counts the zones.
export function rightsSum({ sections, zones }: RightsList): Phrase[] {
  const parts = sections.map(({ section }) => sectionPhrase(section))
  return zones.length === 0 ? parts : [...parts, say("groups.zones", { count: zones.length })]
}

// One right in full. The name of a zone is data, and shows in the mono face.
export type RightLine = { what: Phrase | string; level: Phrase }

export function rightLines({ sections, zones }: RightsList): RightLine[] {
  return [
    ...sections.map(({ section, level }) => ({ what: sectionPhrase(section), level: levelPhrase(section, level) })),
    ...zones.map(({ zone, level }) => ({ what: zone, level: levelPhrase(null, level) })),
  ]
}

// The rows in the order of the server, which is by name.
export function groupRows(groups: readonly AccountGroup[]): GroupViewRow[] {
  return groups.map((group) => ({
    id: group.id,
    name: group.name,
    role: rolePhrase(group.role),
    members: group.members.length,
    rights: rightsSum(group.rights),
  }))
}

// "Limited" gives nothing by itself, so a new group starts with it.
export const NEW_GROUP_ROLE: GroupRole = "limited"
const GROUP_ROLES: readonly string[] = [NEW_GROUP_ROLE, "viewer", "operator", "admin"]

// The roles that the form of a group offers. A role that the console does not know stays a choice, so
// "Edit" does not change it by mistake.
export function groupRoleChoices(current: string): string[] {
  return GROUP_ROLES.includes(current) ? [...GROUP_ROLES] : [...GROUP_ROLES, current]
}

// The fields of the form that changed, or null when none did.
export function groupChange(
  before: { name: string; role: GroupRole },
  after: { name: string; role: GroupRole },
): ChangeAccountGroup | null {
  const change: ChangeAccountGroup = {}
  if (after.name !== before.name) change.name = after.name
  if (after.role !== before.role) change.role = after.role
  return Object.keys(change).length === 0 ? null : change
}

const NAME_TAKEN = "/problems/name-taken"

// The words of the server for a refusal of the name, which show under the field, or null for any other
// refusal. The detail of an invalid name says what is wrong with it.
export function nameProblem(problem: Problem): string | null {
  if (problem.type === NAME_TAKEN) return problem.title
  return problem.status === 422 && problem.setting === "name" ? (problem.detail ?? problem.title) : null
}

// The text of the question "Delete the group?", which says who loses what the group gives.
export function deletePhrase(members: number): Phrase {
  return members === 0 ? say("groups.deleteEmpty") : say("groups.deleteText", { count: members })
}

// The accounts that are not in the group, by name, as "Add member" offers them.
export function accountsToAdd(accounts: readonly AccountRow[], group: AccountGroup): AccountRow[] {
  const members = new Set(group.members.map(({ id }) => id))
  return accounts.filter(({ id }) => !members.has(id)).sort((one, other) => (one.name < other.name ? -1 : 1))
}

const GROUP_UNREAD = "/problems/group-unread"

// The key of the words of the console for a refusal of a new member, or null where the words of the server
// show.
export function memberProblemKey(problem: Problem): string | null {
  return problem.type === GROUP_UNREAD ? "groups.unread" : null
}
