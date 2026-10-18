// The panels of the overview that wait for a later server (ADR-013,
// ADR-015). Each probe guesses the name that the server will use. A wrong
// guess keeps a panel waiting, and a change of one line here fixes it.
import { type Probe, type ProbeState, probeState } from "../api/capabilities.ts"
import type { OpenApiDocument } from "../api/openapi.ts"

export type WaitingPanel = "topBlocked" | "devicesPerHour" | "recordTypes" | "transports" | "answerParts"

export const PANEL_PROBES: Readonly<Record<WaitingPanel, Probe>> = {
  // Request D7: a top list of blocked names.
  topBlocked: { kind: "route", method: "GET", path: "/api/stats/top-blocked" },
  // Request D8: a count of active devices per hour.
  devicesPerHour: { kind: "field", schema: "Hour", field: "devices" },
  // Request D9: a split by record type.
  recordTypes: { kind: "field", schema: "Hour", field: "qtypes" },
  transports: { kind: "field", schema: "Hour", field: "transports" },
  // The split of "How answered" into authoritative, resolved and forwarded.
  answerParts: { kind: "field", schema: "Hour", field: "forwarded" },
}

export function panelState(spec: OpenApiDocument, panel: WaitingPanel): ProbeState {
  return probeState(spec, PANEL_PROBES[panel])
}
