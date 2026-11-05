// GET /api/clients: the devices and the groups that the server runs. The
// path of one answer uses it to name the group of a query that no rule
// blocked. PATCH /api/clients changes the lists of clients.toml, and POST
// /api/clients/check runs the checks of that save and changes nothing
// (ADR-062). The console never sends the file as text with PUT (ADR-008).
// Tests give their own fetch as the last parameter.
import type { QueryFunctionContext } from "@tanstack/query-core"

import { call, type Result, unwrap } from "./client.ts"
import { checkClients, clients, patchClients } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import { keys } from "./keys.ts"
import type { Applied, CheckedChange, Guard, Settings } from "./settings.ts"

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

// The body of a change of clients.toml: `client`, `group` or both. Each list
// goes whole, as `file` of the read gives it (ADR-033). The draft of lists
// holds open entries, and the server checks each member.
export type DevicesBody = Readonly<Record<string, readonly Readonly<Record<string, unknown>>[]>>

export function changeDevices(body: DevicesBody, guard: Guard, send?: typeof fetch): Promise<Result<Applied>> {
  return call(patchClients({ body: body as Gen.ClientsPatch, ...guarded(guard), fetch: send }))
}

// The dry run of a change, with the If-Match and the key that the save
// sends. A stale tag answers 409 stale-revision, as on the save.
export function checkDevices(body: DevicesBody, guard: Guard, send?: typeof fetch): Promise<Result<CheckedChange>> {
  return call(checkClients({ body: body as Gen.ClientsPatch, ...guarded(guard), fetch: send }))
}

// The headers of a change and its signal. The client sends the forgery token.
function guarded({ ifMatch, idempotencyKey, signal }: Guard) {
  return { headers: { "if-match": ifMatch, "idempotency-key": idempotencyKey }, signal }
}
