// GET /api/clients: the devices and the groups that the server runs. The
// path of one answer uses it to name the group of a query that no rule
// blocked. Tests give their own fetch as the last parameter.
import { type Result, request } from "./client.ts"
import type { components } from "./schema.d.ts"

export type ClientPolicy = components["schemas"]["ClientPolicy"]

export function readDevices(signal?: AbortSignal, send?: typeof fetch): Promise<Result<ClientPolicy>> {
  return request<ClientPolicy>("GET", "/api/clients", { signal }, send)
}
