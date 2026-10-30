// GET /api/health. The route is open, so it needs no session. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Health = Gen.Health

export function readHealth(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Health>> {
  return request<Health>("GET", "/api/health", { signal }, send)
}
