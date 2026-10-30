// GET /api/info: what runs, and since when. Any role reads it. Tests give
// their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { read } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Info = Gen.Info

export function readInfo(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Info>> {
  return call(read({ signal, fetch: send }))
}
