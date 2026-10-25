// The zone routes: list, read, add, remove and change a zone, read its
// records in pages and change them, export it as a zone file, and freeze and
// thaw it. Also
// make a zone from a zone file, and replace the records of one. The design is
// in docs/06-serve/01-zones.md and 02-zone-files-and-stubs.md. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components } from "./schema.d.ts"
import type { Applied, Guard, KeyGuard } from "./settings.ts"

export type ZoneRow = components["schemas"]["ZoneRow"]
export type NewZone = components["schemas"]["NewZone"]
export type NewStubServer = components["schemas"]["NewStubServer"]
export type NewZoneKind = components["schemas"]["NewZoneKind"]
export type RecordsPage = components["schemas"]["RecordsPage"]
export type RecordLine = components["schemas"]["RecordLine"]
export type RecordChange = components["schemas"]["RecordChange"]
export type RecordsChanged = components["schemas"]["RecordsChanged"]
export type SetTtl = components["schemas"]["SetTtl"]
export type Frozen = components["schemas"]["Frozen"]
export type Thawed = components["schemas"]["Thawed"]
export type ThawAsked = components["schemas"]["ThawAsked"]

// The body of a change of zone.toml. The pages change `enabled` alone, the
// one setting that a read of the zone gives (06-serve/01-zones.md).
export type ZoneChange = { enabled: boolean }

// Where a page of records starts: nothing for the first page, and `next` and
// `version` of the page before for the rest.
export type RecordsCursor = { from?: number; version?: string }

function zonePath(id: string): string {
  return `/api/zones/${encodeURIComponent(id)}`
}

// Each zone of an operator, sorted by id. The answer carries no ETag,
// because the states of the rows move with no new revision.
export function readZones(signal?: AbortSignal, send?: typeof fetch): Promise<Result<ZoneRow[]>> {
  return request<ZoneRow[]>("GET", "/api/zones", { signal }, send)
}

// One zone, with `stub` for a stub zone and `anames` for a zone with ANAME
// records. The answer carries the tag of its revision in its ETag, which a
// change of the zone sends back in If-Match.
export function readZone(id: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<ZoneRow>> {
  return request<ZoneRow>("GET", zonePath(id), { signal }, send)
}

// Makes a primary zone with the defaults of [zones] in server.toml. The list
// has no tag, so the add sends a key and no If-Match. request sends the
// forgery token.
export function addZone(zone: NewZone, guard: KeyGuard, send?: typeof fetch): Promise<Result<Applied>> {
  const { idempotencyKey, signal } = guard
  return request<Applied>("POST", "/api/zones", { body: zone, idempotencyKey, signal }, send)
}

// A removal always sends the tag of a read of the zone in If-Match, so a
// stale list never removes a zone that changed or came again under the same
// id. The list has no tag, so a removal from the list reads the zone first.
export function removeZone(id: string, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  return request<Applied>("DELETE", zonePath(id), { ifMatch, idempotencyKey, signal }, send)
}

export function changeZone(
  id: string,
  change: ZoneChange,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  return request<Applied>("PATCH", zonePath(id), { body: change, ifMatch, idempotencyKey, signal }, send)
}

// At most 1000 lines a page. A 409 says that the records moved since the
// page before, and the reader starts again from the first page.
export function readRecords(
  id: string,
  { from, version }: RecordsCursor,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<RecordsPage>> {
  const path = withQuery(`${zonePath(id)}/records`, { from, version })
  return request<RecordsPage>("GET", path, { signal }, send)
}

// Adds, removes, turns off and turns on records, and sets the TTL of a whole
// set, as one change of the zone. Each line is a record as readRecords gives
// it, with every name absolute. The change sends the ETag of a read of the
// records in If-Match, so a change made since that read is a 409
// `version-moved`. The server keeps each refusal of the zone under the key, so
// a change sent again after such a refusal needs a new key.
export function changeRecords(
  id: string,
  change: RecordChange,
  guard: Guard,
  send?: typeof fetch,
): Promise<Result<RecordsChanged>> {
  const { ifMatch, idempotencyKey, signal } = guard
  return request<RecordsChanged>(
    "POST",
    `${zonePath(id)}/records`,
    { body: change, ifMatch, idempotencyKey, signal },
    send,
  )
}

// The zone as the text of a master file. request gives the text of a body
// that is not JSON.
export function exportZone(id: string, signal?: AbortSignal, send?: typeof fetch): Promise<Result<string>> {
  return request<string>("GET", `${zonePath(id)}/export`, { accept: "text/dns", signal }, send)
}

export function freezeZone(id: string, guard: KeyGuard, send?: typeof fetch): Promise<Result<Frozen>> {
  const { idempotencyKey, signal } = guard
  return request<Frozen>("POST", `${zonePath(id)}/freeze`, { idempotencyKey, signal }, send)
}

// Makes the primary zone `id` at the apex `name` from the text of a master
// file. The list has no tag, so the import sends a key and no If-Match.
export function importZone(
  id: string,
  name: string,
  text: string,
  guard: KeyGuard,
  send?: typeof fetch,
): Promise<Result<Applied>> {
  const { idempotencyKey, signal } = guard
  const path = withQuery(`${zonePath(id)}/import`, { name })
  return request<Applied>("PUT", path, { text, idempotencyKey, signal }, send)
}

// Replaces every record of the zone `id` with the text of a master file. It
// sends the tag of a read of the zone in If-Match.
export function replaceRecords(id: string, text: string, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  const { ifMatch, idempotencyKey, signal } = guard
  return request<Applied>("PUT", `${zonePath(id)}/import`, { text, ifMatch, idempotencyKey, signal }, send)
}

// With serialBump, the server moves the serial of the edited file first.
// Without it, the thaw sends no body.
export function thawZone(
  id: string,
  serialBump: boolean,
  guard: KeyGuard,
  send?: typeof fetch,
): Promise<Result<Thawed>> {
  const { idempotencyKey, signal } = guard
  const body: ThawAsked | undefined = serialBump ? { serial_bump: true } : undefined
  return request<Thawed>("POST", `${zonePath(id)}/thaw`, { body, idempotencyKey, signal }, send)
}
