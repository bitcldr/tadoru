// GET /api/forwarders/catalog: the public forwarders of "Add a public forwarder". The table is
// built into the server, and `in_use` of each profile reads the running revision. The design is in
// docs/07-parity/02-forwarders.md, under "The read". Tests give their own fetch as the last
// parameter.
import { call, type Result } from "./client.ts"
import { readForwarderCatalog as readForwarderCatalogRoute } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type ForwarderProfile = Gen.ForwarderCatalogEntry
export type ForwarderCatalog = ForwarderProfile[]

// The profiles, in the order of the server. The route has no ETag.
export function readForwarderCatalog(signal?: AbortSignal, send?: typeof fetch): Promise<Result<ForwarderCatalog>> {
  return call(readForwarderCatalogRoute({ signal, fetch: send }))
}
