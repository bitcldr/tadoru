// GET /api/cache, GET /api/cache/names and POST /api/cache/flush: look into the
// cache, search its names and flush it. A second read while a browse or a search
// runs answers 429, and so does a second flush while one runs. A flush that
// answers 500 of type `snapshot-not-removed` flushed the memory and not the
// file on disk. Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { browse, find, flush } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type CacheView = Gen.CacheView
export type CacheFlushed = Gen.CacheFlushed
export type FlushCounts = Gen.FlushCounts
export type CacheEntry = Gen.CacheEntry
export type EntryKind = Gen.EntryKind
export type ValidationState = Gen.ValidationState
export type BelowEntry = Gen.BelowEntry
export type CachedName = Gen.CachedName
export type CachedNames = Gen.CachedNames
export type NameState = Gen.NameState
export type LabelOrder = Gen.LabelOrder
export type TroubleState = Gen.TroubleState
type FlushCache = Gen.FlushCache

// Each part is optional, and the browse leaves out each part that it does
// not get. With no `name`, the server shows the root. `after` is the `more`
// of the page before. The order "most-names" has one page and takes no `after`.
export type CacheBrowse = { name?: string; after?: string; limit?: number; order?: LabelOrder }

// Which cached names to find: a text that is anywhere in the name, and one
// state that a type of the name must have. Each part is optional.
export type CacheSearch = { text?: string; state?: TroubleState; after?: string; limit?: number }

// What to flush: one name, a name and every name below it, or everything.
export type FlushTarget = { kind: "name"; name: string } | { kind: "below"; name: string } | { kind: "all" }

export function browseCache(
  { name, after, limit, order }: CacheBrowse,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<CacheView>> {
  return call(browse({ query: { name, after, limit, order }, signal, fetch: send }))
}

export function findCachedNames(
  { text, state, after, limit }: CacheSearch,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<CachedNames>> {
  return call(find({ query: { text, state, after, limit }, signal, fetch: send }))
}

// The server takes no Idempotency-Key here, because a second flush of one
// name leaves what the first left. The client sends the forgery token.
export function flushCache(target: FlushTarget, send?: typeof fetch): Promise<Result<CacheFlushed>> {
  return call(flush({ body: flushBody(target), fetch: send }))
}

// The body that the server accepts. It never sends `name` with `all`.
function flushBody(target: FlushTarget): FlushCache {
  switch (target.kind) {
    case "name":
      return { name: target.name }
    case "below":
      return { name: target.name, below: true }
    case "all":
      return { all: true }
  }
}
