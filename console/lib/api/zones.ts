// The zone routes: list, read, add, remove and change a zone, read its
// records in pages and change them, export it as a zone file, and freeze and
// thaw it. Also make a zone from a zone file, replace the records of one, and
// import the records of a zone file into one. Change the kind of a zone, check
// that change first, ask a learned stub to refresh, release the plan of a
// secondary catalog that waits, and resume the zone clock.
// The client sends the forgery token. Tests give their own fetch as the last
// parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import {
  change,
  check,
  convert,
  create,
  delete_,
  export_,
  freeze,
  import_,
  list,
  merge,
  one,
  patch,
  records,
  refresh,
  release,
  resume,
  thaw,
} from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import type { Applied, Guard, KeyGuard } from "./settings.ts"

export type ZoneRow = Gen.ZoneRow
export type NewZone = Gen.NewZone
export type NewStubServer = Gen.NewStubServer
export type NewZoneKind = Gen.NewZoneKind
export type SerialScheme = Gen.SerialScheme
// The query of the import of a new zone: its apex, and the scheme of its
// serial where the user chose one.
export type NewImport = NonNullable<Gen.ImportData["query"]> & { name: string }
export type RecordsPage = Gen.RecordsPage
export type RecordLine = Gen.RecordLine
export type RecordChange = Gen.RecordChange
export type RecordsChanged = Gen.RecordsChanged
export type RecordsImported = Gen.RecordsImported
export type SetTtl = Gen.SetTtl
export type ReplaceItem = Gen.ReplaceItem
export type NoteItem = Gen.NoteItem
export type Frozen = Gen.Frozen
export type Thawed = Gen.Thawed
export type ThawAsked = Gen.ThawAsked
export type StubRow = Gen.StubRow
export type AnameRow = Gen.AnameRow
export type ReplicationRow = Gen.ReplicationRow
export type TransferRow = Gen.TransferRow
export type TransferRuleRow = Gen.TransferRuleRow
// A rule of transfers as a change sends it. A read rule always names
// `encrypted`, and a rule that a change sends can leave it out, which the
// server reads as false.
export type TransferRuleBody = Omit<TransferRuleRow, "encrypted"> & { encrypted?: boolean }
export type NsTtlRow = Gen.NsTtlRow
export type DefaultTtlRow = Gen.DefaultTtlRow
export type SerialSchemeRow = Gen.SerialSchemeRow
export type UpdateRow = Gen.UpdateRow
export type UpdateAllowRow = Gen.UpdateAllowRow
export type UpdateAgingRow = Gen.UpdateAgingRow
export type ConvertZone = Gen.ConvertZone
export type Converted = Gen.Converted
export type ConvertChecked = Gen.ConvertChecked
export type RefreshAsked = Gen.RefreshAsked
export type LastTryRow = Gen.LastTryRow
export type LocalRootRow = Gen.LocalRootRow
export type LocalRootSources = Gen.LocalRootSources
export type SecondaryRow = Gen.SecondaryRow
export type ZonemdPolicy = Gen.ZonemdPolicy
export type CopyTryOutcome = Gen.CopyTryOutcome
export type CatalogRow = Gen.CatalogRow
export type CatalogMemberRow = Gen.CatalogMemberRow
export type ConsumerRow = Gen.ConsumerRow
export type HeldRow = Gen.HeldRow
export type Released = Gen.Released
export type RevisionWarning = Gen.RevisionWarning
export type ZoneExpiryRow = Gen.ZoneExpiryRow
export type ZoneClockResumed = Gen.ZoneClockResumed

// The body of a change of zone.toml: `enabled`, or
// the rules of zone transfers and the notify list of a primary or a catalog
// zone, or the defaults of a primary for a new record, a new NS set and its serial, or whether the records of a
// primary take expiry times, or the member keys of a primary that a catalog
// zone lists, where null takes the key out of the file. `signing.enabled` ends the signing of a primary, and
// only the route of the signing turns it on. The
// schema types the body as any object, so the console names the keys that it
// sends.
export type ZoneChange =
  | { enabled: boolean }
  | { "transfer.allow"?: TransferRuleBody[] | null; notify?: string[] | null }
  | { default_ttl?: number | null; ns_ttl?: number | null; serial?: SerialScheme | null }
  | { record_expiry?: boolean }
  | { "signing.enabled": false }
  | {
      "update.allow"?: UpdateAllowRow[]
      "update.aging"?: null
      "update.aging.no_refresh_interval"?: string | null
      "update.aging.refresh_interval"?: string | null
    }
  | { primaries?: string[] | null; primary_pins?: string[] | null; primary_client_certificate?: boolean | null }
  | { member_names?: string[]; max_members?: number | null }
  | MemberChange

// The member keys of a primary: the id of the catalog zone that lists it, its
// groups, the catalog that it leaves, and the epoch of its label.
export type MemberChange = {
  catalog?: string | null
  catalog_groups?: string[] | null
  catalog_leaving?: string | null
  catalog_epoch?: number | null
}

// Where a page of records starts: nothing for the first page, and `next` and
// `version` of the page before for the rest.
export type RecordsCursor = { from?: number; version?: string }

// Each zone of an operator, sorted by id. The answer carries no ETag,
// because the states of the rows move with no new revision.
export function readZones(signal?: AbortSignal, send?: typeof fetch): Promise<Result<ZoneRow[]>> {
  return call(list({ signal, fetch: send }))
}

// The list with the time of its read, because the time of a freeze is counted from it.
export type ZonesRead = { data: ZoneRow[]; at: number }

// The query of the list, which the Zones page and the search box of the shell read. It is in the
// core, so both read one answer of one shape under one key. send and now are the fetch
// and the clock of a test. They do not change what the read means, so they stay out of the key.
export function zonesQuery(send?: typeof fetch, now: () => number = Date.now) {
  return {
    queryKey: keys.zones,
    queryFn: async ({ signal }: QueryFunctionContext): Promise<ZonesRead> => ({
      data: unwrap(await readZones(signal, send)),
      at: now(),
    }),
  }
}

// One zone, with `stub` for a stub zone, `anames` for a zone with ANAME
// records, and `replication`, `ns_ttl` and `update` for a primary zone: its rules of
// zone transfers, its notify list, the lifetime of its new NS sets, and who can update it. The answer carries the tag of its revision in its
// ETag, which a change of the zone sends back in If-Match.
export function readZone(id: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<ZoneRow>> {
  return call(one({ path: { id }, signal, fetch: send }))
}

// Makes a primary zone with the defaults of [zones] in server.toml. The list
// has no tag, so the add sends a key and no If-Match.
export function addZone(zone: NewZone, guard: KeyGuard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(create({ body: zone, ...keyed(guard), fetch: send }))
}

// A removal always sends the tag of a read of the zone in If-Match, so a
// stale list never removes a zone that changed or came again under the same
// id. The list has no tag, so a removal from the list reads the zone first.
export function removeZone(id: string, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(delete_({ path: { id }, ...guarded(guard), fetch: send }))
}

export function changeZone(id: string, body: ZoneChange, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(patch({ path: { id }, body, ...guarded(guard), fetch: send }))
}

// At most 1000 lines a page. A 409 says that the records moved since the
// page before, and the reader starts again from the first page.
export function readRecords(
  id: string,
  { from, version }: RecordsCursor,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<RecordsPage>> {
  return call(records({ path: { id }, query: { from, version }, signal, fetch: send }))
}

// Adds, removes, turns off and turns on records, and sets the TTL of a whole
// set, as one change of the zone. Each line is a record as readRecords gives
// it, with every name absolute. The change sends the ETag of a read of the
// records in If-Match, so a change made since that read is a 409
// `version-moved`. The server keeps each refusal of the zone under the key, so
// a change sent again after such a refusal needs a new key.
export function changeRecords(
  id: string,
  body: RecordChange,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<RecordsChanged>> {
  return call(change({ path: { id }, body, ...guarded(guard), fetch: send }))
}

// The zone as the text of a master file. The text is read as it came,
// whatever the Content-Type of the answer says.
export function exportZone(id: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<string>> {
  return call(export_({ path: { id }, headers: { accept: "text/dns" }, parseAs: "text", signal, fetch: send }))
}

export function freezeZone(id: string, guard: KeyGuard, send?: typeof fetch): Promise<Result<Frozen>> {
  return call(freeze({ path: { id }, ...keyed(guard), fetch: send }))
}

// Makes the primary zone `id` at the apex `name` of the query from the text
// of a master file, with the scheme `serial` of the query where it names one.
// The list has no tag, so the import sends a key and no If-Match.
export function importZone(
  id: string,
  query: NewImport,
  text: string,
  guard: KeyGuard,
  send?: typeof fetch,
): Promise<Result<Applied>> {
  const { headers, signal } = keyed(guard)
  return call(import_({ path: { id }, query, body: text, headers: { ...headers, ...TEXT }, signal, fetch: send }))
}

// Replaces every record of the zone `id` with the text of a master file. It
// sends the tag of a read of the zone in If-Match.
export function replaceRecords(id: string, text: string, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { headers, signal } = guarded(guard)
  return call(import_({ path: { id }, body: text, headers: { ...headers, ...TEXT }, signal, fetch: send }))
}

// Merges the records of the text of a zone file into the zone `id`, as one
// change of its records. With `replace`, each name and type that the file
// adds to keeps only the records of the file. It sends the version of the
// records in If-Match, as changeRecords does, and a key, which the route
// needs.
export function importRecords(
  id: string,
  text: string,
  replace: boolean,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<RecordsImported>> {
  const { headers, signal } = guarded(guard)
  return call(
    merge({ path: { id }, query: { replace }, body: text, headers: { ...headers, ...TEXT }, signal, fetch: send }),
  )
}

// With serialBump, the server moves the serial of the edited file first.
// Without it, the thaw sends no body, and so no Content-Type.
export function thawZone(
  id: string,
  serialBump: boolean,
  guard: KeyGuard,
  send?: typeof fetch,
): Promise<Result<Thawed>> {
  const body: ThawAsked | undefined = serialBump ? { serial_bump: true } : undefined
  return call(thaw({ path: { id }, body, ...keyed(guard), fetch: send }))
}

// Changes the kind of the zone `id`, or the source of a stub, in one revision.
// With `id` in the body, the zone moves to that id too. It sends the tag of a
// read of the zone in If-Match and a key.
export function convertZone(
  id: string,
  body: ConvertZone,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<Converted>> {
  return call(convert({ path: { id }, body, ...guarded(guard), fetch: send }))
}

// The dry run of convertZone: the same body, tag and key. It records nothing,
// so the key stays free for the convert. A key of a convert that landed
// answers `unchanged` with its command and its lists.
export function checkConvert(
  id: string,
  body: ConvertZone,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<ConvertChecked>> {
  return call(check({ path: { id }, body, ...guarded(guard), fetch: send }))
}

// Asks a learned stub or a secondary zone to refresh now. The route reads no
// key and no If-Match. The body is empty, or `{"full": true}` with `full`,
// which asks a secondary zone for the whole zone with no check of the serial
// first. The answer says what the ask did.
export function refreshZone(
  id: string,
  signal?: AbortSignal,
  send?: typeof fetch,
  full = false,
): Promise<Result<RefreshAsked>> {
  return call(refresh({ path: { id }, ...(full ? { body: { full: true } } : {}), signal, fetch: send }))
}

// Releases the plan of the secondary catalog `id` that waits for the operator:
// the server applies the plan of this digest alone, and refuses the release
// where another plan waits. The route reads no key and no If-Match, and a
// digest that applied waits no more, so a second send never applies a second plan.
export function releasePlan(
  id: string,
  digest: string,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Released>> {
  return call(release({ path: { id }, body: { digest }, signal, fetch: send }))
}

// Resumes the zone clock of this node: the server trusts the wall clock as it
// reads now, and ends a hold of the clock and the wait of the records whose
// expiry time came while the server was stopped. It changes no configuration,
// so it takes no key and no If-Match, and the body is empty.
export function resumeZoneClock(signal?: AbortSignal, send?: typeof fetch): Promise<Result<ZoneClockResumed>> {
  return call(resume({ signal, fetch: send }))
}

// The text of a zone file goes as it is, in UTF-8. The generated route says
// text/plain alone, so this names the charset, as the console always sent it.
const TEXT = { "content-type": "text/plain; charset=utf-8" }

// The headers of a change that sends the tag of a read and a key, and its signal.
function guarded({ ifMatch, idempotencyKey, signal }: Guard) {
  return { headers: { "if-match": ifMatch, "idempotency-key": idempotencyKey }, signal }
}

// The headers of a change that sends a key and no If-Match, and its signal.
function keyed({ idempotencyKey, signal }: KeyGuard) {
  return { headers: { "idempotency-key": idempotencyKey }, signal }
}
