// GET /api/health. The route is open, so it needs no session. Tests give
// their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { health } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"

export type Health = Gen.Health

// The server gives Liveness alone on a TCP door with no credential. The
// console reads the API with its session, so it gets the whole report, as it
// did before the SDK.
export function readHealth(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Health>> {
  return call(health({ signal, fetch: send })) as Promise<Result<Health>>
}

export function healthQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.health,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readHealth(signal, send)),
  }
}
