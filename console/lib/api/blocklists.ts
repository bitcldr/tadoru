// GET /api/blocking/sources. A server that keeps no lists answers 503.
// Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type SourceReport = components["schemas"]["SourceReport"]

export function readBlocklists(signal?: AbortSignal, send?: typeof fetch): Promise<Result<SourceReport[]>> {
  return request<SourceReport[]>("GET", "/api/blocking/sources", { signal }, send)
}
