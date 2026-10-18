// GET /api/queries: the rows of the query log, newest first. A range with
// `from` after `to` answers 400, and a query log that does not run answers
// 503. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components } from "./schema.d.ts"

export type Queries = components["schemas"]["Queries"]
export type Query = components["schemas"]["Query"]

// Each part is optional, and the read leaves out each part that it does not
// get. With no `to`, the server reads up to its own clock. `device` is one IP
// address, and the server calls it `client`.
export type QueryFilter = { from?: number; to?: number; device?: string; limit?: number }

export function readQueries(
  { from, to, device, limit }: QueryFilter,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Queries>> {
  const path = withQuery("/api/queries", { from, to, client: device, limit })
  return request<Queries>("GET", path, { signal }, send)
}
