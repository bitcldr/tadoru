// "Refresh now" of a learned stub: who sees the button, and the line that
// says what an ask did. The component calls `t`, so this file gives keys of
// common.json and no English, except the words of the server. The server
// gives times in seconds since the Unix epoch.
import type { Result } from "../../../lib/api/client.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import type { RefreshAsked, ZoneRow } from "../../../lib/api/zones.ts"
import { formatClock } from "../../../lib/format.ts"
import { SECOND_MS } from "../../../lib/hours.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { canWrite, type Role } from "../../../lib/session/store.ts"

// "Refresh now" is for a writing role on a learned stub that is on. The route
// refuses a static stub and a stub that is off, so they get no button.
export function canRefresh(zone: Pick<ZoneRow, "kind" | "enabled" | "stub">, role: Role | null): boolean {
  return role !== null && canWrite(role) && zone.kind === "stub" && zone.stub?.source === "learned" && zone.enabled
}

// The line under the button, in its color, or the words of the server in
// crimson.
export type RefreshLine = { tone: "pine" | "ochre" | "crimson"; phrase: Phrase } | { tone: "crimson"; problem: Problem }

// What the page does after an ask.
// - line: it shows the line, and reads the zone again.
// - read: it reads the zone again with no line, because the zone changed
//   under the page, such as a stub that went off or became static.
// - gone: no zone has this id. The page goes back to the list.
export type RefreshStep = { kind: "line"; line: RefreshLine } | { kind: "read" } | { kind: "gone" }

const ZONE_PENDING = "/problems/zone-pending"
const ZONE_KIND = "/problems/zone-kind"
const ZONE_OFF = "/problems/zone-off"
const REFRESH_BUSY = "/problems/refresh-busy"
const NOT_RUNNING = "/problems/refresh-not-running"

const line = (tone: "pine" | "ochre" | "crimson", key: string, values: Phrase["values"] = {}): RefreshStep => ({
  kind: "line",
  line: { tone, phrase: { key: `zones.stub.refreshNow.${key}`, values } },
})

// The step of the answer to an ask. The server owns the minute between two
// tries: an ask inside it starts nothing, and the line names the time from
// which an ask can start one.
export function refreshStep(result: Result<RefreshAsked>): RefreshStep {
  if (result.ok) {
    const { started, running, queued, next_refresh_at: next } = result.data
    if (started) return line("pine", "started")
    if (queued) return line("ochre", "queued")
    if (running) return line("ochre", "running")
    if (next === undefined) return line("ochre", "floorSoon")
    return line("ochre", "floor", { time: formatClock(next * SECOND_MS) })
  }
  const { problem } = result
  if (problem.status === 404) return { kind: "gone" }
  if (problem.type === ZONE_PENDING) return line("ochre", "pending")
  if (problem.type === REFRESH_BUSY) return line("ochre", "busy")
  if (problem.type === NOT_RUNNING) return line("crimson", "notRunning")
  if (problem.status === 409 && (problem.type === ZONE_KIND || problem.type === ZONE_OFF)) return { kind: "read" }
  return { kind: "line", line: { tone: "crimson", problem } }
}
