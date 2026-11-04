// The note under a top list that says how far back the list names its keys. The rule is in
// docs/02-monitor/02-overview.md, "How far back a list reaches".
import type { Hour, Range } from "../../lib/api/stats.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"
import { hourTime } from "./card-data.ts"

// What a top list says about its own reach, with the range that its read asked for.
// `names_since` is the start of the oldest hour of the range whose list names a key, and is
// absent where no hour names one.
export type ListReach = Range & { names_since?: number }

// The note of a list, or null where the list lost no name. A later `names_since` alone is no
// loss, because a quiet hour has no list either. A name was lost only in two cases:
//
// - An hour of the range with questions starts before `names_since`, or the list has no
//   `names_since` at all. The note gives the hour where the list starts.
// - A later hour with questions holds no list. GET /api/stats/top has no field that says so,
//   so the note misses this case.
//
// Only the hours of the read of the list count. A poll that crosses the start of an hour can read
// the hours one hour earlier than the list, and that hour is not part of the list.
export function namesNote(hours: readonly Hour[], reach: ListReach, range: OverviewRange): Phrase | null {
  const since = reach.names_since
  const lostBefore = hours.some(
    (hour) =>
      hour.queries > 0 &&
      hour.hour >= reach.from &&
      hour.hour <= reach.to &&
      (since === undefined || hour.hour < since),
  )
  if (lostBefore) {
    return since === undefined
      ? { key: "overview.top.reachNone", values: {} }
      : { key: "overview.top.reachSince", values: { time: hourTime(since, range) } }
  }
  return null
}
