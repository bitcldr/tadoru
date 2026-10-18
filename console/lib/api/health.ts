// GET /api/health. The route is open, so it needs no session. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type Health = components["schemas"]["Health"]

export function readHealth(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Health>> {
  return request<Health>("GET", "/api/health", { signal }, send)
}
