// GET /api/queries: the rows of the query log, newest first. A range with
// `from` after `to` answers 400, and a query log that does not run answers
// 503. POST /api/queries/redact clears one column in every row. Tests give
// their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { queries, redact } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Queries = Gen.Queries
export type Query = Gen.Query
export type Cleared = Gen.Redacted
export type QuerySort = Gen.QuerySort
export type QueryOrder = Gen.QueryOrder
export type QuerySource = Gen.QuerySource
// The names or the devices. The server calls the device `client`.
export type ClearColumn = "name" | "client"

// Each part is optional, and the read leaves out each part that it does not
// get. With no `to`, the server reads up to its own clock. `device` is one IP
// address, and the server calls it `client`. `sort` and `order` give another
// order than newest first, and `before` is the cursor of the next page in
// that order. `after` reads the rows written since an answer. `name` is one
// name, and `subtree` adds the names under it. The server calls the types
// `qtype`, and `sources` `source`: any value of a list matches. `failure`
// true finds the failed answers, and false every other row.
export type QueryFilter = {
  from?: number
  to?: number
  device?: string
  name?: string
  subtree?: boolean
  types?: string[]
  failure?: boolean
  sources?: QuerySource[]
  limit?: number
  sort?: QuerySort
  order?: QueryOrder
  before?: string
  after?: string
}

export function readQueries(
  { from, to, device, name, subtree, types, failure, sources, limit, sort, order, before, after }: QueryFilter,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Queries>> {
  const query = { from, to, client: device, name, subtree, qtype: types, failure, source: sources }
  return call(queries({ query: { ...query, limit, sort, order, before, after }, signal, fetch: send }))
}

// The server takes no Idempotency-Key here, because a second clear of a
// column leaves what the first left. The client sends the forgery token.
// `purge` also drops the top lists that the column feeds.
export function clearColumn(column: ClearColumn, purge: boolean, send?: typeof fetch): Promise<Result<Cleared>> {
  return call(redact({ body: { column, purge }, fetch: send }))
}
