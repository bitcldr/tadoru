// "Refresh now" of a learned stub and of a secondary zone: who sees the
// button, and the line that says what an ask did. The component calls `t`, so
// this file gives keys of common.json and no English, except the words of the
// server. The server gives times in seconds since the Unix epoch.
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { RefreshAsked, ZoneRow } from "../../lib/api/zones.ts"
import { formatClock } from "../../lib/format.ts"
import { SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { ZoneRights } from "../../lib/zone-rights.ts"

// The kinds that copy from their primaries: a secondary zone, and a secondary
// catalog zone, which is a secondary zone that lists other zones.
export function copiesZone(kind: ZoneRow["kind"]): boolean {
  return kind === "secondary" || kind === "secondary_catalog"
}

// "Refresh now" is for an account with `write` on a zone that is on and that asks its
// primaries: a learned stub or a secondary zone. The route refuses a static
// stub and a zone that is off, so they get no button.
export function canRefresh(
  zone: Pick<ZoneRow, "kind" | "enabled" | "stub">,
  rights: Pick<ZoneRights, "write">,
): boolean {
  if (!rights.write || !zone.enabled) return false
  if (zone.kind === "stub") return zone.stub?.source === "learned"
  return copiesZone(zone.kind)
}

// True where a read after an ask holds another copy than the read before it,
// so the records that the page shows are those of the old copy: a zone that
// copies from its primaries, with another serial, another end of transfer, or
// another state of serving, as an expired copy that a check brings back with
// its serial and its transfer. A stub holds no records. With no read before or
// after, nothing is known to have moved.
type CopyRead = Pick<ZoneRow, "kind" | "serial" | "serving" | "secondary">
export function copyMoved(before: CopyRead | undefined, after: CopyRead | undefined): boolean {
  if (before === undefined || after === undefined || !copiesZone(after.kind)) return false
  return (
    before.serial !== after.serial ||
    before.serving !== after.serving ||
    before.secondary?.copy?.transferred !== after.secondary?.copy?.transferred
  )
}

// "Transfer the whole zone" asks a secondary zone or a secondary catalog for
// its whole zone, with no check of the serial first, for the same accounts and
// the same zones as "Refresh now". A stub has no zone to transfer.
export function canTransferWhole(
  zone: Pick<ZoneRow, "kind" | "enabled" | "stub">,
  rights: Pick<ZoneRights, "write">,
): boolean {
  return copiesZone(zone.kind) && canRefresh(zone, rights)
}

// Whose words the lines take: a stub asks for its servers, a secondary zone
// for its copy, and `whole` for its whole zone.
export type RefreshWords = "stub" | "secondary" | "whole"

export function refreshWords(kind: ZoneRow["kind"]): RefreshWords {
  return kind === "stub" ? "stub" : "secondary"
}

// The line under the button, in its color, or the words of the server in
// crimson.
export type RefreshLine = { tone: "pine" | "ochre" | "crimson"; phrase: Phrase } | { tone: "crimson"; problem: Problem }

// What the page does after an ask.
// - line: it shows the line, and reads the zone again.
// - read: it reads the zone again with no line, because the zone changed
//   under the page, such as a zone that went off or a stub that became static.
// - gone: no zone has this id. The page goes back to the list.
export type RefreshStep = { kind: "line"; line: RefreshLine } | { kind: "read" } | { kind: "gone" }

const ZONE_PENDING = "/problems/zone-pending"
const ZONE_KIND = "/problems/zone-kind"
const ZONE_OFF = "/problems/zone-off"
const REFRESH_BUSY = "/problems/refresh-busy"
const NOT_RUNNING = "/problems/refresh-not-running"

// The answers whose lines a whole transfer words in its own way. While a try
// runs, the task starts nothing and keeps no mark of the ask, so the whole
// transfer does not come after it. An ask that waits for a free place marks
// the zone, and the try that it starts is whole. Each other answer takes the
// line of "Refresh now" of a secondary zone.
const WHOLE_LINES: ReadonlySet<string> = new Set(["started", "queued", "running"])

function lineKey(words: RefreshWords, key: string): string {
  if (words !== "whole") return `zones.${words}.refreshNow.${key}`
  return WHOLE_LINES.has(key) ? `zones.secondary.wholeNow.${key}` : `zones.secondary.refreshNow.${key}`
}

// The step of the answer to an ask. The server owns the minute between two
// tries: an ask inside it starts nothing, and the line names the time from
// which an ask can start one.
export function refreshStep(result: Result<RefreshAsked>, words: RefreshWords): RefreshStep {
  const line = (tone: "pine" | "ochre" | "crimson", key: string, values: Phrase["values"] = {}): RefreshStep => ({
    kind: "line",
    line: { tone, phrase: { key: lineKey(words, key), values } },
  })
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
