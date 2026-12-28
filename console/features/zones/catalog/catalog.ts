// The rules of the page of a catalog zone: the rows of its members, the reads
// of the other catalog zones, the zones that "Add member" offers, the bodies
// of a join and of a removal, and what the drawer and the question do with
// each answer. A catalog zone (RFC 9432) lists zones of this server, and the
// server builds its records from them. The component calls `t`, so this file
// gives keys of common.json and no English, except the words of the server.
import type { Problem } from "../../../lib/api/problem.ts"
import type { Applied, ServerSettings } from "../../../lib/api/settings.ts"
import type { CatalogMemberRow, MemberChange, ZoneRow } from "../../../lib/api/zones.ts"
import type { SentOutcome } from "../../../lib/drafts/save.ts"
import type { Notice } from "../../../lib/feedback/toast.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { withoutFinalDot } from "../../../lib/record-line.ts"
import type { ZoneRights } from "../../../lib/zone-rights.ts"
import { dnsView, type TransfersLine } from "../transfers/transfers.ts"
import { idFromName, insideZone } from "../view.ts"

// Where another catalog zone lists a zone: the id and the name of that
// catalog zone, and the `coo` of the member there, the name of the catalog
// zone that the member moves to.
export type Listing = { catalog: string; name: string; coo: string | null }

// What the reads of the other catalog zones give. A row of the list names the
// catalog zone of a primary in `member_of`, but not the catalog zone that it
// leaves, so the page reads each other catalog zone of the list for the
// members that move here from one: the mark "Moving here" and the rows with
// no menu. "Add member" waits for the same reads, as the rows do.
export type OtherCatalogs =
  | { kind: "loading" }
  // The first read that failed. Until "Try again" reads it again, no row
  // knows whether its member moves here, so nothing counts on the reads.
  | { kind: "failed"; problem: Problem }
  // The listings of each zone id that another catalog zone lists.
  | { kind: "ready"; listings: ReadonlyMap<string, readonly Listing[]> }

// One read, as a query gives it: its data, or none yet, and its error.
export type Read<T> = { data: T | undefined; error: Problem | null }

// The members of a catalog zone, from its read. `catalog` holds the members
// on a catalog zone, and the id of its catalog zone on a primary, so a zone
// that is not a catalog zone, or no zone, has none. The object of a secondary
// catalog zone has a state, and its members are not members of this server.
export function membersOf(zone: Pick<ZoneRow, "catalog"> | undefined): readonly CatalogMemberRow[] {
  const catalog = zone?.catalog
  return typeof catalog === "object" && !("state" in catalog) ? catalog.members : []
}

// The ids of the other catalog zones of the list, to read.
export function otherCatalogIds(list: readonly ZoneRow[], catalog: string): string[] {
  return list.filter((zone) => zone.kind === "catalog" && zone.id !== catalog).map((zone) => zone.id)
}

// The state of the reads: the list, then the read of each other catalog
// zone. A read with an error fails the whole, also where it kept older data.
export function otherCatalogs(list: Read<readonly ZoneRow[]>, reads: readonly Read<ZoneRow>[]): OtherCatalogs {
  if (list.error !== null) return { kind: "failed", problem: list.error }
  const failed = reads.find((read) => read.error !== null)
  if (failed?.error) return { kind: "failed", problem: failed.error }
  if (list.data === undefined || reads.some((read) => read.data === undefined)) return { kind: "loading" }
  const listings = new Map<string, Listing[]>()
  for (const read of reads) {
    const other = read.data
    if (other === undefined) continue
    for (const member of membersOf(other)) {
      const listing = { catalog: other.id, name: withoutFinalDot(other.name), coo: member.coo }
      listings.set(member.zone, [...(listings.get(member.zone) ?? []), listing])
    }
  }
  return { kind: "ready", listings }
}

// One row of the table of the members. `name` has no final dot. `id` is the
// id of the zone where it is not the id that the name gives, else null.
// `salt` is the mark of a salt, `moving` the name of the catalog zone that
// the member moves to, and `movingHere` the name of the catalog zone that it
// moves here from. `profile` is the group whose settings a member of a
// secondary catalog takes, and null for a member of a catalog zone of this
// server. `menu` is true where the row offers "Remove from catalog".
export type MemberRow = {
  zone: string
  name: string
  id: string | null
  groups: readonly string[]
  profile: string | null
  label: string
  salt: Phrase | null
  moving: string | null
  movingHere: string | null
  menu: boolean
}

// The rows, in the order of the read, which is the order of the labels. A
// row is read-only where the member moves between two catalog zones: its own
// `coo` names another, or another catalog zone lists it with a `coo` to this
// one. A removal there takes `catalog_leaving` out too, so the user writes
// the keys of a move by hand. Until the reads of the other catalog zones are
// in, no row has a menu. A change of the members is a change of the settings.
export function memberRows(catalog: ZoneRow, others: OtherCatalogs, rights: Pick<ZoneRights, "settings">): MemberRow[] {
  const apex = sameName(catalog.name)
  return membersOf(catalog).map((member) => {
    const name = withoutFinalDot(member.name)
    const here =
      others.kind === "ready"
        ? (others.listings.get(member.zone) ?? []).find(
            (listing) => listing.coo !== null && sameName(listing.coo) === apex,
          )
        : undefined
    const writes = rights.settings && others.kind === "ready"
    return {
      zone: member.zone,
      name,
      id: idFromName(name) === member.zone ? null : member.zone,
      groups: member.groups,
      profile: null,
      label: member.label,
      salt: member.salt > 0 ? saltMark(member.meets) : null,
      moving: member.coo === null ? null : withoutFinalDot(member.coo),
      movingHere: here === undefined ? null : here.name,
      menu: writes && member.coo === null && here === undefined,
    }
  })
}

function saltMark(meets: string | undefined): Phrase {
  if (meets === undefined) return { key: "zones.catalog.saltAlone", values: {} }
  return { key: "zones.catalog.salt", values: { name: withoutFinalDot(meets) } }
}

// A name to compare: no final dot, lower case.
function sameName(name: string): string {
  return withoutFinalDot(name).toLowerCase()
}

// The zones that "Add member" offers, by name: each primary that is not
// frozen, that names no catalog zone, and that is not at the name of the
// catalog zone or below it. The server refuses a stub, a frozen zone and a
// zone at or below the name of its catalog zone. A zone that another catalog
// zone lists would leave it, and each secondary of that catalog zone would
// delete its copy. `member_of` of the row names the catalog zone that lists
// a primary, also one that is off. The members of the read of the catalog
// zone stay out too, where the list is older than that read.
export function freeZones(list: readonly ZoneRow[], catalog: ZoneRow): ZoneRow[] {
  const members = new Set(membersOf(catalog).map((member) => member.zone))
  return list
    .filter(
      (zone) =>
        zone.kind === "primary" &&
        zone.state !== "frozen" &&
        zone.member_of === undefined &&
        !members.has(zone.id) &&
        !insideZone(zone.name, catalog.name),
    )
    .sort((a, b) => withoutFinalDot(a.name).localeCompare(withoutFinalDot(b.name), "en", { sensitivity: "base" }))
}

// The groups of the text area: one on each line, trimmed, with no empty
// line. The server checks each value and their count.
export function groupsOf(text: string): string[] {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "")
}

// The body of "Add member": the id of the catalog zone, and the groups where
// the user typed one.
export function joinBody(catalog: string, groups: string): MemberChange {
  const values = groupsOf(groups)
  return values.length === 0 ? { catalog } : { catalog, catalog_groups: values }
}

// The body of "Remove from catalog": each member key as null. A key that the
// file does not hold changes nothing, and the last three need `catalog`, so
// the server refuses a body that keeps one of them.
export function leaveBody(): MemberChange {
  return { catalog: null, catalog_groups: null, catalog_leaving: null, catalog_epoch: null }
}

// Where the drawer of "Add member" shows the words of a refusal.
export type MemberPlace = "groups" | "above"

export type MemberStep =
  // It closes with the toast. A member is never the zone of the page, so the
  // page stays.
  | { kind: "close"; notice: Notice; leave: false }
  // Back to the form, with the words at `place`.
  | { kind: "form"; text: Problem | Phrase; place: MemberPlace }
  // Another change came first. The review stays with the line of a stale
  // read, and the catalog zone reads again.
  | { kind: "moved"; revision: number | null }
  // The review stays, with the words of the server.
  | { kind: "review"; problem: Problem }
  // The review stays, with the line of an outcome that is not known.
  | { kind: "unknown"; problem: Problem }
  | { kind: "aborted" }

const ZONE_FROZEN = "/problems/zone-frozen"

// What the drawer of "Add member" does with the outcome of its save. `name`
// is the name of the member and `catalog` the name of the catalog zone, both
// with no final dot.
export function memberStep(outcome: SentOutcome<Applied>, name: string, catalog: string): MemberStep {
  switch (outcome.kind) {
    case "saved": {
      const { revision } = outcome.answer
      const phrase = { key: "zones.catalog.added", values: { name, catalog, revision } }
      return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
    }
    case "conflict":
      return { kind: "moved", revision: outcome.problem.current_revision ?? null }
    case "refused": {
      // A replay holds the first refusal in its detail, so it shows above.
      const place = !outcome.replay && outcome.problem.setting === "catalog_groups" ? "groups" : "above"
      return { kind: "form", text: outcome.problem, place }
    }
    case "failed":
      return failedMember(outcome.problem, name)
    case "unknown":
      return { kind: "unknown", problem: outcome.problem }
    case "aborted":
      return { kind: "aborted" }
  }
}

function failedMember(problem: Problem, name: string): MemberStep {
  if (problem.status === 409 && problem.type === ZONE_FROZEN) {
    return { kind: "form", text: { key: "zones.catalog.thawFirst", values: { name } }, place: "above" }
  }
  if (problem.status === 404) return { kind: "form", text: { key: "zones.gone", values: { name } }, place: "above" }
  return { kind: "review", problem }
}

export type LeaveStep =
  // It closes with the toast.
  | { kind: "close"; notice: Notice; leave: false }
  // It stays, with the words of the server, or with the line of a stale read
  // or of an outcome that is not known.
  | { kind: "stay"; problem: Problem | null; line: "unknown" | null }
  | { kind: "stay"; problem: null; line: "moved"; revision?: number | null }
  | { kind: "aborted" }

// What the question of "Remove from catalog" does with the outcome of its
// send. `name` is the name of the member and `catalog` the name of the
// catalog zone, both with no final dot.
export function leaveStep(outcome: SentOutcome<Applied>, name: string, catalog: string): LeaveStep {
  switch (outcome.kind) {
    case "saved": {
      const { revision } = outcome.answer
      const phrase = { key: "zones.catalog.left", values: { name, catalog, revision } }
      return { kind: "close", notice: { kind: "saved", phrase, revision }, leave: false }
    }
    case "conflict":
      return { kind: "stay", problem: null, line: "moved", revision: outcome.problem.current_revision ?? null }
    case "unknown":
      return { kind: "stay", problem: outcome.problem, line: "unknown" }
    case "refused":
      return { kind: "stay", problem: outcome.problem, line: null }
    case "failed": {
      const { problem } = outcome
      if (problem.status === 409 && problem.type === ZONE_FROZEN) {
        const phrase = { key: "zones.catalog.thawFirst", values: { name } }
        return { kind: "close", notice: { kind: "failedPhrase", phrase }, leave: false }
      }
      if (problem.status === 404) {
        return {
          kind: "close",
          notice: { kind: "info", phrase: { key: "zones.gone", values: { name } } },
          leave: false,
        }
      }
      return { kind: "stay", problem, line: null }
    }
    case "aborted":
      return { kind: "aborted" }
  }
}

// The names of the zones by their ids, with no final dot: the rows of the
// list, then the members of a read of a catalog zone. The toast of a catalog
// zone in use names its members by them.
export function zoneNames(list: readonly Pick<ZoneRow, "id" | "name">[] = [], catalog?: ZoneRow): Map<string, string> {
  const names = new Map(list.map((zone) => [zone.id, withoutFinalDot(zone.name)]))
  for (const member of membersOf(catalog)) names.set(member.zone, withoutFinalDot(member.name))
  return names
}

// True where the panel "Transfers and NOTIFY" shows the reach of a catalog: the
// line of no transfer rule and the line of `query_from`. A catalog zone and a
// secondary catalog both answer this host alone with no `query_from`, and a
// client of a transfer must be inside it too.
export function showsCatalogReach(kind: ZoneRow["kind"]): boolean {
  return kind === "catalog" || kind === "secondary_catalog"
}

// True where no secondary can transfer the catalog zone: the zone names no
// rule, or it takes the rules of [zones] and they hold none. While the read of
// the DNS settings runs or fails, the panel does not know, so it is false.
export function noTransferRule(
  lines: readonly TransfersLine[],
  dns: { data: { settings: ServerSettings } | undefined; error: unknown },
): boolean {
  const transfer = lines.find((line) => line.row === "transfer")
  if (transfer === undefined || transfer.choice === "these") return false
  if (transfer.choice === "nobody") return true
  const view = dnsView("transfer", dns)
  return (view.kind === "entries" || view.kind === "stale") && view.entries.length === 0
}

// The line of `query_from` under the panel "Transfers and NOTIFY" of a
// catalog zone. A secondary needs to be inside it to transfer the catalog
// zone. The read gives it where `zone.toml` writes it, and else the catalog
// zone answers this host alone. An empty list answers no host, so no
// secondary can read the catalog zone: that line is a warning. The value
// `networks` goes in the mono face, in the tag <networks> of the words.
export function queryFromLine(zone: Pick<ZoneRow, "query_from">): { phrase: Phrase; warn: boolean } {
  const from = zone.query_from
  if (from === undefined) return { phrase: { key: "zones.catalog.queryFrom", values: {} }, warn: false }
  if (from.length === 0) return { phrase: { key: "zones.catalog.queryFromNone", values: {} }, warn: true }
  return { phrase: { key: "zones.catalog.queryFromSet", values: { networks: from.join(", ") } }, warn: false }
}
