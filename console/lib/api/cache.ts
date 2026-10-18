// GET /api/cache and POST /api/cache/flush: look into the cache and flush
// it. A second browse or flush while one runs answers 429. A flush that
// answers 500 of type `snapshot-not-removed` flushed the memory and not the
// file on disk. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import { withQuery } from "./query-string.ts"
import type { components } from "./schema.d.ts"

export type CacheView = components["schemas"]["CacheView"]
export type CacheFlushed = components["schemas"]["CacheFlushed"]
export type FlushCounts = components["schemas"]["FlushCounts"]
export type CacheEntry = components["schemas"]["CacheEntry"]
export type EntryKind = components["schemas"]["EntryKind"]
export type ValidationState = components["schemas"]["ValidationState"]
type FlushCache = components["schemas"]["FlushCache"]

// Each part is optional, and the browse leaves out each part that it does
// not get. With no `name`, the server shows the root. `after` is the `more`
// of the page before.
export type CacheBrowse = { name?: string; after?: string; limit?: number }

// What to flush: one name, a name and every name below it, or everything.
export type FlushTarget = { kind: "name"; name: string } | { kind: "below"; name: string } | { kind: "all" }

export function browseCache(
  { name, after, limit }: CacheBrowse,
  signal?: AbortSignal,
  send?: typeof fetch,
): Promise<Result<CacheView>> {
  const path = withQuery("/api/cache", { name, after, limit })
  return request<CacheView>("GET", path, { signal }, send)
}

// The server takes no Idempotency-Key here, because a second flush of one
// name leaves what the first left. request sends the forgery token.
export function flushCache(target: FlushTarget, send?: typeof fetch): Promise<Result<CacheFlushed>> {
  return request<CacheFlushed>("POST", "/api/cache/flush", { body: flushBody(target) }, send)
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
