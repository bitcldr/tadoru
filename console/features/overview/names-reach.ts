// The notes under a top list that say which hours the list does not name.
import type { Hour, Range, TopBlocked, TopRanks } from "../../lib/api/stats.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { OverviewRange } from "../../lib/polling/overview-range.ts"
import { hourTime } from "./card-data.ts"
import { aloneNote, type Sampled, sampleNote } from "./sample-notes.ts"

// What a top list says about its own reach, with the range that its read asked for.
// `names_since` is the start of the oldest hour of the range whose list names a key, and is
// absent where no hour names one. `names_missing` is true where a later hour with questions
// names no key. A server before it leaves it out, and then it gives no note.
// `kept` and `one_in` say how its rows were kept (`sample-notes.ts`).
export type ListReach = Range & Pick<TopRanks, "names_since" | "names_missing"> & Sampled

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
  return withAlone(
    [...beforeNotes(hours, reach, range, (hour) => hour.queries, LIST_KEYS), ...missingNotes(reach, range, LIST_KEYS)],
    reach,
  )
}

// The notes of the hours, and the note of a range of counts alone where no other note says that
// the list lost its names: the four notes of the hours already name "Keep one query in".
function withAlone(notes: Phrase[], reach: Sampled): Phrase[] {
  const alone = aloneNote(reach)
  return notes.length === 0 && alone ? [alone] : notes
}

// The keys of the notes of a list: `since` and `none` for the hours before `names_since`, and
// `missing` for the later hours that `names_missing` says.
type NoteKeys = { since: string; none: string; missing: string }

// The keys of the notes of the lists of names and devices.
const LIST_KEYS: NoteKeys = {
  since: "overview.top.reachSince",
  none: "overview.top.reachNone",
  missing: "overview.top.reachMissing",
}

// The note of the later hours: `names_missing` true, with `names_since`. The note gives the hour
// of `names_since`, because the lost hours come after it. The server answers false where
// `names_since` is absent, and a true there names no hour to start from. A server before
// `names_missing` leaves it out, and then it gives no note.
function missingNotes(
  reach: Range & { names_since?: number; names_missing?: boolean },
  range: OverviewRange,
  keys: NoteKeys,
): Phrase[] {
  if (reach.names_since === undefined || !reach.names_missing) return []
  return [{ key: keys.missing, values: { time: hourTime(reach.names_since, range) } }]
}

// The note of the hours before `names_since`: an hour of the read of the list that counted
// questions of the list, and starts before `names_since`, or a list with no `names_since` at all.
// `count` gives the questions of an hour that the list counts, and `keys` the words of the list.
function beforeNotes(
  hours: readonly Hour[] | undefined,
  reach: Range & { names_since?: number },
  range: OverviewRange,
  count: (hour: Hour) => number,
  keys: NoteKeys,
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
// for. `names_since` and `names_missing` follow the blocked names, and count the blocked questions
// of each hour. `exact` is false where any hour of the range holds a part of its list of blocked
// names, or none. So it is false too where an hour before `names_since` had blocked questions, and
// where `names_missing` is true.
export type BlockedReach = Range & Pick<TopBlocked, "names_since" | "names_missing" | "exact"> & Sampled

// The keys of the notes of the top blocked names. An older release counted no list of blocked
// names, so their words name it too.
const BLOCKED_KEYS: NoteKeys = {
  since: "overview.top.blockedSince",
  none: "overview.top.blockedNone",
  missing: "overview.top.blockedMissing",
}

// The notes of the top blocked names, older hours first. They follow the rule of the other lists,
// with the blocked questions of the hours, not all of them, because a range can block nothing in
// its first hours and lose no name. Each case has one note:
//
// - An hour with blocked questions before `names_since`, or no `names_since`: `blockedSince` or
//   `blockedNone`. It needs the hours.
// - `names_missing` true: `blockedMissing`. It can show under `blockedSince`.
// - `exact` false, and neither of these: `blockedInexact`. A note above already says that the
//   list is not exact, so this one shows only where no other note shows. With the hours, it then
//   means an hour that holds a part of its list, such as an hour of more than 1000 blocked names.
//   Without the hours, it can also mean an hour before `names_since`, so it names no cause. The
//   server sets `exact` false for every range with a sampled hour, so this note shows only where
//   `kept` is `all`, or where a sampled range has no hours and no `names_since`, so its empty list
//   cannot say that nothing was blocked. Else the note of the sample says the list is an estimate
//   (`sampleNote`), and `counts_alone` has its own note (`aloneNote`).
export function blockedNotes(hours: readonly Hour[] | undefined, reach: BlockedReach, range: OverviewRange): Phrase[] {
  const notes = [
    ...beforeNotes(hours, reach, range, (hour) => hour.blocked, BLOCKED_KEYS),
    ...missingNotes(reach, range, BLOCKED_KEYS),
  ]
  // A sampled range is never exact, so `exact` says nothing there, and the note of the sample says
  // that the list is an estimate. One case stays: with no hours and no `names_since`, the list
  // can be empty because it lost its names, and "No blocked queries in this range" would be false.
  // `counts_alone` has its own note.
  const sampled = reach.kept !== undefined && reach.kept !== "all"
  const unknown = sampled && reach.kept !== "counts_alone" && hours === undefined && reach.names_since === undefined
  if (notes.length === 0 && !reach.exact && (!sampled || unknown)) {
    notes.push({ key: "overview.top.blockedInexact", values: {} })
  }
  // A range of counts alone says so only where blocked queries could be in it: the hours are not
  // read, or one hour of the range blocked some. Else the counts say that nothing was blocked, and
  // the list says so.
  const blockedHere =
    hours === undefined || hours.some((h) => h.blocked > 0 && h.hour >= reach.from && h.hour <= reach.to)
  return blockedHere ? withAlone(notes, reach) : notes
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

// The note of a list that its rows are an estimate, which shows under the rows only. A list with no
// read yet has none.
export function listSample(read: Sampled | undefined): Phrase | null {
  return read ? sampleNote(read) : null
}
