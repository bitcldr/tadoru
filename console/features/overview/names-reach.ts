// The notes under a top list that say which hours the list does not name. The rule is in
// docs/02-monitor/02-overview.md, "How far back a list reaches".
import type { Hour, Range, TopBlocked, TopRanks } from "../../lib/api/stats.ts"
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
  const notes = beforeNotes(hours, reach, range, (hour) => hour.queries, LIST_KEYS)
  if (reach.names_since !== undefined && reach.names_missing) {
    notes.push({ key: "overview.top.reachMissing", values: { time: hourTime(reach.names_since, range) } })
  }
  return notes
}

// The keys of the notes of the hours before `names_since`, for the lists of names and devices.
const LIST_KEYS = { since: "overview.top.reachSince", none: "overview.top.reachNone" }

// The note of the hours before `names_since`: an hour of the read of the list that counted
// questions of the list, and starts before `names_since`, or a list with no `names_since` at all.
// `count` gives the questions of an hour that the list counts, and `keys` the words of the list.
function beforeNotes(
  hours: readonly Hour[] | undefined,
  reach: Range & { names_since?: number },
  range: OverviewRange,
  count: (hour: Hour) => number,
  keys: { since: string; none: string },
): Phrase[] {
  const since = reach.names_since
  const lost = (hours ?? []).some(
    (hour) =>
      count(hour) > 0 && hour.hour >= reach.from && hour.hour <= reach.to && (since === undefined || hour.hour < since),
  )
  if (!lost) return []
  if (since === undefined) return [{ key: keys.none, values: {} }]
  return [{ key: keys.since, values: { time: hourTime(since, range) } }]
}

// What the top blocked names say about their own reach, with the range that their read asked
// for. `names_since` follows the blocked names. `exact` is false where any hour of the range holds
// a part of its list of blocked names, or none.
export type BlockedReach = Range & Pick<TopBlocked, "names_since" | "exact">

// The keys of the notes of the hours before `names_since`, for the top blocked names. An older
// release counted no list of blocked names, so their words name it too.
const BLOCKED_KEYS = { since: "overview.top.blockedSince", none: "overview.top.blockedNone" }

// The notes of the top blocked names. The hours before `names_since` count the blocked questions,
// not all of them, because a range can block nothing in its first hours and lose no name. `exact`
// false gives its own note, because the server does not say which hours hold a part of a list.
// An hour of blocked questions before `names_since` holds no list, so `exact` is false for it
// too, and the list keeps one note. The note of `names_since` then does not say whether a later
// hour lost names too, because the server gives no `names_missing` for this list.
export function blockedNotes(hours: readonly Hour[] | undefined, reach: BlockedReach, range: OverviewRange): Phrase[] {
  const notes = beforeNotes(hours, reach, range, (hour) => hour.blocked, BLOCKED_KEYS)
  if (notes.length === 0 && !reach.exact) notes.push({ key: "overview.top.blockedInexact", values: {} })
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

// The notes of the top blocked names as the page shows them. No read yet gives no note.
export function blockedListNotes(
  read: BlockedReach | undefined,
  hours: readonly Hour[] | undefined,
  range: OverviewRange,
): Phrase[] {
  return read ? blockedNotes(hours, read, range) : []
}
