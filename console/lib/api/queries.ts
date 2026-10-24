// GET /api/queries: the rows of the query log, newest first. A range with
// `from` after `to` answers 400, and a query log that does not run answers
// 503. POST /api/queries/redact clears one column in every row. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components } from "./schema.d.ts"

export type Queries = components["schemas"]["Queries"]
export type Query = components["schemas"]["Query"]
export type Cleared = components["schemas"]["Redacted"]
// The names or the devices. The server calls the device `client`.
export type ClearColumn = "name" | "client"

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

// The server takes no Idempotency-Key here, because a second clear of a
// column leaves what the first left. request sends the forgery token.
// `purge` also drops the top lists that the column feeds.
export function clearColumn(column: ClearColumn, purge: boolean, send?: typeof fetch): Promise<Result<Cleared>> {
  return request<Cleared>("POST", "/api/queries/redact", { body: { column, purge } }, send)
}
