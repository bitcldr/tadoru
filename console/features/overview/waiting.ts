// The panels of the overview that wait for a later server (ADR-013,
// ADR-015). Each probe names the route or the field of the server that fills
// its panel. A wrong name keeps a panel waiting, and a change of one line here
// fixes it.
// probeView in ../../lib/api/capabilities.ts gives what a panel shows.
import { type Probe, probeView } from "../../lib/api/capabilities.ts"
import type { ApiState } from "../../lib/api/openapi.ts"

export type PanelName =
  "topBlocked" | "devicesPerHour" | "recordTypes" | "responseCodes" | "transports" | "answerParts" | "latency"

export const PANEL_PROBES: Readonly<Record<PanelName, Probe>> = {
  // Request D7: a top list of blocked names.
  topBlocked: { kind: "route", method: "GET", path: "/api/stats/top-blocked" },
  // Request D8: a count of active devices per hour.
  devicesPerHour: { kind: "field", schema: "Hour", field: "devices" },
  // Request D9: a split by record type.
  recordTypes: { kind: "field", schema: "Hour", field: "qtypes" },
  // A split by response code (10.07 of the server).
  responseCodes: { kind: "field", schema: "Hour", field: "rcodes" },
  transports: { kind: "field", schema: "Hour", field: "transports" },
  // The split of "How answered" into authoritative, resolved and forwarded.
  answerParts: { kind: "field", schema: "Hour", field: "forwarded" },
  // The response times of the whole range, for the card "Response time" (10.07 of the server).
  latency: { kind: "route", method: "GET", path: "/api/stats/latency" },
}

// Whether the server can fill the panel. A page reads the route of a panel only then, because a
// server without the route answers 404, which would fail the panel in place of its waiting line.
export function panelReady(api: ApiState, panel: PanelName): boolean {
  return probeView(api, PANEL_PROBES[panel]) === "ready"
}
