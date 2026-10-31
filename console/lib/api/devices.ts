// GET /api/clients: the devices and the groups that the server runs. The
// path of one answer uses it to name the group of a query that no rule
// blocked. Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { clients } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import type { Settings } from "./settings.ts"

// The console says "device" where the API says "client", so the type takes
// the word of the console.
export type DevicePolicy = Gen.ClientPolicy

export function readDevices(signal?: AbortSignal, send?: typeof fetch): Promise<Result<DevicePolicy>> {
  return call(clients({ signal, fetch: send }))
}

// The query of the devices, under the key of clients.toml, which the devices page and the
// dialogs that name groups read. Its data is the Settings of the file, with the tag of the read, as
// for each settings file, and `select` gives the policy.
export function devicesQuery(send?: typeof fetch) {
  // send is the fetch of a test. It does not change what the read means, so it stays out of the key.
  // eslint-disable-next-line @tanstack/query/exhaustive-deps
  return {
    queryKey: keys.settings("clients"),
    queryFn: async ({ signal }: QueryFunctionContext): Promise<Settings<DevicePolicy>> => {
      const result = await readDevices(signal, send)
      return { settings: unwrap(result), etag: result.ok ? result.etag : undefined }
    },
    select: (read: Settings<DevicePolicy>) => read.settings,
  }
}
