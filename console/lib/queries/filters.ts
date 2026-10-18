// The filters of the query log that wait for a later server (request D4,
// ADR-015). The server filters by time and device only today. probeView in
// ../api/capabilities.ts gives what the bar shows for each one.
import type { Probe } from "../api/capabilities.ts"

export type WaitingFilter = "name" | "type" | "result"

export const FILTER_PROBES: Readonly<Record<WaitingFilter, Probe>> = {
  name: { kind: "parameter", method: "GET", path: "/api/queries", name: "name" },
  type: { kind: "parameter", method: "GET", path: "/api/queries", name: "qtype" },
  result: { kind: "parameter", method: "GET", path: "/api/queries", name: "rcode" },
}
