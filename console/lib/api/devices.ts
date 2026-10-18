// GET /api/clients: the devices and the groups that the server runs. The
// path of one answer uses it to name the group of a query that no rule
// blocked. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

// The console says "device" where the API says "client", so the type takes
// the word of the console.
export type DevicePolicy = components["schemas"]["ClientPolicy"]

export function readDevices(signal?: AbortSignal, send?: typeof fetch): Promise<Result<DevicePolicy>> {
  return request<DevicePolicy>("GET", "/api/clients", { signal }, send)
}
