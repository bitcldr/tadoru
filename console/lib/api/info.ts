// GET /api/info: what runs, and since when. Any role reads it. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type Info = components["schemas"]["Info"]

export function readInfo(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Info>> {
  return request<Info>("GET", "/api/info", { signal }, send)
}
