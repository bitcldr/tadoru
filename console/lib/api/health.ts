// GET /api/health. The route is open, so it needs no session. Tests give
// their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { health } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"

export type Health = Gen.Health

// The server gives Liveness alone on a TCP door with no credential. The
// console reads the API with its session, so it gets the whole report, as it
// did before the SDK.
export function readHealth(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Health>> {
  return call(health({ signal, fetch: send })) as Promise<Result<Health>>
}
