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
export type QueryPolicy = Gen.QueryPolicy
// The names or the devices. The server calls the device `client`.
export type ClearColumn = "name" | "client"

// Each part is optional, and the read leaves out each part that it does not
// get. With no `to`, the server reads up to its own clock. `device` is one IP
// address, and the server calls it `client`. `sort` and `order` give another
// order than newest first, and `before` is the cursor of the next page in
// that order. `after` reads the rows written since an answer. `nameContains`
// finds each name that holds the text, in any case, and the server calls it
// `name_contains`. The server calls the types
// `qtype`, the codes `rcode`, the sources `source` and the policies `policy`:
// any value of a list matches. `failure` true finds the failed answers, and
// false every other row. `group` is one group of clients.toml.
export type QueryFilter = {
  from?: number
  to?: number
  device?: string
  nameContains?: string
  types?: string[]
  codes?: string[]
  failure?: boolean
  sources?: QuerySource[]
  policies?: QueryPolicy[]
  group?: string
  limit?: number
  sort?: QuerySort
  order?: QueryOrder
  before?: string
  after?: string
}

export function readQueries(
  { from, to, device, nameContains, types, codes, failure, sources, policies, group, ...page }: QueryFilter,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<Queries>> {
  const query = { from, to, client: device, name_contains: nameContains, qtype: types, rcode: codes, failure }
  const { limit, sort, order, before, after } = page
  return call(
    queries({
      query: { ...query, source: sources, policy: policies, group, limit, sort, order, before, after },
      signal,
      fetch: send,
    }),
  )
}

// The server takes no Idempotency-Key here, because a second clear of a
// column leaves what the first left. The client sends the forgery token.
// `purge` also drops the top lists that the column feeds.
export function clearColumn(column: ClearColumn, purge: boolean, send?: typeof fetch): Promise<Result<Cleared>> {
  return call(redact({ body: { column, purge }, fetch: send }))
}
