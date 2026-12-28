// GET /api/info: what runs, and since when. It needs the right to view the node (hooks/use-info.ts). Tests give
// their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { read } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"

export type Info = Gen.Info

// What the update check found, the field update of Info, and why its last check failed.
export type Update = Gen.Update
export type UpdateReason = Gen.UpdateReason

export function readInfo(signal?: AbortSignal, send?: typeof fetch): Promise<Result<Info>> {
  return call(read({ signal, fetch: send }))
}

export function infoQuery(send?: typeof fetch) {
  return {
    queryKey: keys.info,
    queryFn: async ({ signal }: QueryFunctionContext) => unwrap(await readInfo(signal, send)),
  }
}
