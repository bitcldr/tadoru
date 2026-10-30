// GET /api/info: what runs, and since when. Any role reads it. Tests give
// their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Info = Gen.Info

export function readInfo(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Info>> {
  return request<Info>("GET", "/api/info", { signal }, send)
}
