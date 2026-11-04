// The notes under a top list that say which hours the list does not name. The rule is in
// docs/02-monitor/02-overview.md, "How far back a list reaches".
import type { Hour, Range, TopRanks } from "../../lib/api/stats.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"
import { hourTime } from "./card-data.ts"

// What a top list says about its own reach, with the range that its read asked for.
// `names_since` is the start of the oldest hour of the range whose list names a key, and is
// absent where no hour names one. `names_missing` is true where a later hour with questions
// names no key. A server before it leaves it out, and then it gives no note.
export type ListReach = Range & Pick<TopRanks, "names_since" | "names_missing">

// The notes of a list, older hours first, or none where the list lost no name. A later
// `names_since` alone is no loss, because a quiet hour has no list either. A name was lost only
// in two cases:
//
// - An hour of the range with questions starts before `names_since`, or the list has no
//   `names_since` at all. The note gives the hour where the list starts. It needs the hours.
// - A later hour with questions holds no list, which `names_missing` of the server says. The
//   note gives the hour after which the list has holes. It needs no hours.
//
// Only the hours of the read of the list count. A poll that crosses the start of an hour can read
// the hours one hour earlier than the list, and that hour is not part of the list.
export function namesNotes(hours: readonly Hour[] | undefined, reach: ListReach, range: OverviewRange): Phrase[] {
  const since = reach.names_since
  const lostBefore = (hours ?? []).some(
    (hour) =>
      hour.queries > 0 &&
      hour.hour >= reach.from &&
      hour.hour <= reach.to &&
      (since === undefined || hour.hour < since),
  )
  if (since === undefined) return lostBefore ? [{ key: "overview.top.reachNone", values: {} }] : []
  const time = hourTime(since, range)
  const notes: Phrase[] = []
  if (lostBefore) notes.push({ key: "overview.top.reachSince", values: { time } })
  if (reach.names_missing) notes.push({ key: "overview.top.reachMissing", values: { time } })
  return notes
}

// The notes of a list as the page shows them. A list with no read yet has no note. A list whose
// hours are not read, or failed, still gets the note of `names_missing`, because the server gives it.
export function listNotes(
  read: ListReach | undefined,
  hours: readonly Hour[] | undefined,
  range: OverviewRange,
): Phrase[] {
  return read ? namesNotes(hours, read, range) : []
}
