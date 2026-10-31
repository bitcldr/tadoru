// GET /api/info: what runs, and since when. Any role reads it. Tests give
// their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { read } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"

export type Info = Gen.Info

export function readInfo(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Info>> {
  return call(read({ signal, fetch: send }))
}

export function infoQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.info,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readInfo(signal, send)),
  }
}
