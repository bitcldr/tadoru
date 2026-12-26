// The panel "Members" of a secondary catalog: where the catalog stands, the names and the limit
// that it makes its members inside, a change that waits, its last sync, the members that it made,
// and the zones of its list that it refused. A secondary catalog copies a catalog zone of another
// server, and its sync makes and deletes the members, so nothing here changes one. A user can only release a
// change that waits (release.ts). The component
// calls `t`, so this file gives keys of common.json and no English, except the words of the
// server. The server gives times in seconds since the Unix epoch.
import type { ConsumerRow, HeldRow, ZoneRow } from "../../../lib/api/zones.ts"
import { formatDateTime } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { withoutFinalDot, zoneName } from "../../../lib/record-line.ts"
import { stateOf } from "../stub/stub.ts"
import { idFromName, type StateWord } from "../view.ts"
import type { MemberRow } from "./catalog.ts"

// One zone of the list that the last plan refused, and why.
export type RefusedMember = { name: string; why: Phrase }

// What the panel shows.
// - `reason`: the words of the server for a state that needs them. A change that waits has its own
//   row in place of them, because the server gives only a code there.
// - `names`: the names at or below which the catalog makes members, with "." for every name.
// - `builtIn`: the zones that the server answers itself, such as 10.in-addr.arpa. A wider name keeps
//   no member in one of them. An older server lists none.
// - `held`: the change that waits for the operator: why, its counts, and the plan as the server
//   gives it, for the release.
// - `lastSync`: the last sync, with its counts where it has some to tell, or null before the first since the start of the server.
// - `freesAt`: when a sync that waits for the bound of the day can run, or null.
// - `refused` and `more`: the zones that the last plan refused, and how many the read leaves out.
export type MadeMembers = {
  state: StateWord
  reason: string | null
  names: string[]
  limit: number
  builtIn: string[]
  held: { why: Phrase; counts: Phrase; plan: HeldRow } | null
  lastSync: { at: string; outcome: StateWord; counts: Phrase | null } | null
  freesAt: string | null
  rows: MemberRow[]
  refused: RefusedMember[]
  more: number
}

// A catalog in step is green. A state that ends by itself, or that waits for the operator, is
// ochre. A state in which no member changes until somebody acts is crimson, and off is a choice.
const STATES: Readonly<Record<ConsumerRow["state"], StateWord["color"]>> = {
  valid: "pine",
  broken: "crimson",
  expired: "crimson",
  unloaded: "ochre",
  stopped: "crimson",
  off: null,
  "over-limit": "crimson",
  held: "ochre",
  paced: "ochre",
  failed: "crimson",
  pending: "ochre",
}

const OUTCOMES: Readonly<Record<string, StateWord["color"]>> = {
  applied: "pine",
  unchanged: "pine",
  held: "ochre",
  paced: "ochre",
  failed: "crimson",
  unknown: "ochre",
}

const HELD_REASONS = new Set(["removals", "changed-elsewhere"])

const REFUSALS = new Set([
  "reserved",
  "out-of-scope",
  "not-taken",
  "clash",
  "below-zone",
  "below-forward",
  "above-forward",
  "above-stub",
  "below-dname",
  "id-taken",
  "witness-budget",
  "withheld",
])

// A code that the console knows has its words. A code of a newer server shows as it comes.
function known(prefix: string, codes: ReadonlySet<string>, code: string): Phrase {
  return codes.has(code)
    ? { key: `${prefix}.${code}`, values: {} }
    : { key: `${prefix}.other`, values: { reason: code } }
}

// The object `catalog` of a secondary catalog, or null for a zone of another kind. A catalog zone
// has an object with no state, and a member of one has the id of its catalog zone.
export function consumerOf(zone: Pick<ZoneRow, "catalog">): ConsumerRow | null {
  const { catalog } = zone
  return typeof catalog === "object" && "state" in catalog ? catalog : null
}

// The state of `row` with what the zone itself says. The server plans the catalog again only a moment
// after a turn off or a turn on, so the read right after it can still hold the state of before.
function stateNow(row: ConsumerRow, enabled: boolean): ConsumerRow["state"] {
  if (!enabled) return "off"
  return row.state === "off" ? "pending" : row.state
}

// `enabled` is that of the zone.
export function madeMembers(row: ConsumerRow, enabled: boolean): MadeMembers {
  const { last_sync: last } = row
  const state = stateNow(row, enabled)
  // The reason and the time of a sync belong to the state of the read.
  const moved = state !== row.state
  const time = (seconds: number) => formatDateTime(seconds * SECOND_MS)
  // The read can keep the plan of before in another state, such as over the limit.
  const held = state === "held" ? row.held : null
  return {
    state: stateOf("zones.made.stateOf", STATES, state),
    reason: held === null && !moved ? (row.reason ?? null) : null,
    names: row.member_names.map(zoneName),
    limit: row.max_members,
    // The type says that the field is always there, but an older server leaves it out.
    builtIn: ((row.built_in_zones as string[] | undefined) ?? []).map(zoneName),
    held:
      held === null
        ? null
        : {
            why: known("zones.made.heldWhy", HELD_REASONS, held.reason),
            counts: {
              key: "zones.made.heldCounts",
              values: {
                serial: held.serial,
                adds: held.adds,
                removes: held.removes,
                changes: held.changes,
                members: held.members,
              },
            },
            plan: held,
          },
    lastSync:
      last === undefined
        ? null
        : {
            at: time(last.at),
            outcome: stateOf("zones.made.syncOf", OUTCOMES, last.outcome),
            counts: last.outcome === "applied" ? syncCounts(last) : null,
          },
    freesAt: row.frees_at === undefined || moved ? null : time(row.frees_at),
    rows: row.members.map((member) => {
      const name = withoutFinalDot(member.name)
      return {
        zone: member.zone,
        name,
        id: idFromName(name) === member.zone ? null : member.zone,
        groups: member.groups,
        profile: member.profile,
        label: member.label,
        salt: null,
        moving: member.leaving_to === null ? null : withoutFinalDot(member.leaving_to),
        movingHere: null,
        menu: false,
      }
    }),
    refused: row.refused.map((refused) => ({
      name: zoneName(refused.name),
      why: known("zones.made.refusedWhy", REFUSALS, refused.reason),
    })),
    more: row.refused_more ?? 0,
  }
}

// What a sync that applied did. The counts of any other outcome are of a plan that changed nothing.
function syncCounts(last: NonNullable<ConsumerRow["last_sync"]>): Phrase {
  const { added, removed, changed } = last
  return { key: "zones.made.syncCounts", values: { added, removed, changed } }
}
