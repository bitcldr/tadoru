// The filters of the query log that wait for a later server (request D4,
// ADR-015). The server filters by time and device only today.
import { type Probe, type ProbeState, probeState } from "../api/capabilities.ts"
import type { ApiState, OpenApiDocument } from "../api/openapi.ts"

export type WaitingFilter = "name" | "type" | "result"

export const FILTER_PROBES: Readonly<Record<WaitingFilter, Probe>> = {
  name: { kind: "parameter", method: "GET", path: "/api/queries", name: "name" },
  type: { kind: "parameter", method: "GET", path: "/api/queries", name: "qtype" },
  result: { kind: "parameter", method: "GET", path: "/api/queries", name: "rcode" },
}

export function filterState(spec: OpenApiDocument, filter: WaitingFilter): ProbeState {
  return probeState(spec, FILTER_PROBES[filter])
}

// What the bar shows for a waiting filter: gray bars while the OpenAPI
// document loads, or the state of its probe. A document that cannot be read
// keeps the filter waiting, as a server without the parameter does.
export function filterView(api: ApiState, filter: WaitingFilter): "loading" | ProbeState {
  if (api.kind === "loading") return "loading"
  if (api.kind === "error") return "waiting"
  return filterState(api.spec, filter)
}
