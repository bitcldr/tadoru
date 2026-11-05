// GET /api/blocking/search: what the blocking test does with one name for one device. It writes
// nothing. The server runs one search at a time, and answers a second one with a 429 of type
// `search-busy`. The query is in features/search-lists/reads.ts. Tests give their own fetch as
// the last parameter.
import { call, type Result } from "./client.ts"
import { search } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type SearchAnswer = Gen.Search
export type SearchMatch = Gen.SearchMatch

// What to search: a name in ASCII, and a device by its address or by its name in clients.toml,
// or `default`. `type` is the record type as the user typed it, and its absence means A. The API
// says `client` for the address and `client_name` for the name, and it takes one of the two, so
// the type cannot hold both.
export type SearchAsk =
  | { name: string; device: string; client?: never; type?: string }
  | { name: string; client: string; device?: never; type?: string }

export function searchLists(ask: SearchAsk, signal?: AbortSignal, send?: typeof fetch): Promise<Result<SearchAnswer>> {
  const query =
    ask.device === undefined
      ? { name: ask.name, client_name: ask.client, qtype: ask.type }
      : { name: ask.name, client: ask.device, qtype: ask.type }
  return call(search({ query, signal, fetch: send }))
}
