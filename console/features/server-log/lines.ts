// One page of the server log, and the rule of the poll. reads.ts runs the reads on the
// cache of queries, and lib/page-walk.ts holds the walk of the pages. Only the newest page takes
// new lines, while the reader sees its top. Anywhere else the lines do not move, and the poll
// counts the new lines.
import { format } from "date-fns"

import type { LogAnswer, LogAsk, LogFilter, LogLevel, LogLine } from "../../lib/api/logs.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { formatClock, formatDayClock } from "../../lib/format.ts"
import { NEWEST, newerWalk, olderWalk, type Walk } from "../../lib/page-walk.ts"
import {
  SERVER_LOG_RANGE_MS,
  type ServerLogFilters,
  type ServerLogRange,
} from "../../lib/polling/server-log-filters.ts"

// The read of one page. `before` is null for the newest page. A range sends `since`: the clock of
// the browser at the read, less the range, in whole seconds, rounded down. "Everything" sends no
// `since`. No read sends `until`, so the server reads up to its own clock.
export function logRead(filters: ServerLogFilters, before: string | null, now: number): LogAsk {
  return before === null ? filterRead(filters, now) : { ...filterRead(filters, now), before }
}

// The filters of a read, which a page and a count share: the level, `since`, the size, the text
// and the source. A count sends the text and the source too, so it counts only the lines that the
// page can show.
function filterRead({ level, range, size, text, source }: ServerLogFilters, now: number): LogFilter {
  const read: LogFilter = { level }
  const length = SERVER_LOG_RANGE_MS[range]
  if (length !== null) read.since = Math.floor((now - length) / 1000)
  read.limit = size
  if (text !== undefined && text !== "") read.text = text
  if (source !== undefined && source !== "") read.source = source
  return read
}

// The new lines since the newest page was read. `after` is the cursor of the next count, or null
// where the ring was empty. `full` says that the count reached the size of a page, so the poll
// only probes for one more line until the newest page reads again. `more` says that the last
// count or probe found more lines than the count holds.
export type Fresh = { after: string | null; count: number; full: boolean; more: boolean }

// One page. `older` reads the next page, and is null on the last page. `oldestAt` is the time of
// the oldest line of the ring. `reset` says that the cursor was of another run of the server.
// `fresh` counts on the newest page only.
export type LogPage = {
  lines: readonly LogLine[]
  older: string | null
  lost: number
  stopped: boolean
  oldestAt: number | null
  reset: boolean
  fresh: Fresh
}

export function firstPage(answer: LogAnswer): LogPage {
  return {
    lines: answer.lines,
    older: answer.older ?? null,
    lost: answer.lost,
    stopped: answer.stopped,
    oldestAt: answer.oldest_at_ms ?? null,
    reset: answer.reset,
    fresh: { after: answer.newer ?? null, count: 0, full: false, more: false },
  }
}

// What the page shows in place of the table, if it has no line: nothing on a page with lines.
// The newest page says "empty" for no line of the level in the range, and "none" for an empty
// ring. An older page with no line says "gone" under "Everything", because the ring dropped its
// lines, and "endRange" under a range, because the range starts later at each read.
export function pageParts(
  page: LogPage,
  newest: boolean,
  range: ServerLogRange,
): "rows" | "empty" | "none" | "gone" | "endRange" {
  if (page.lines.length > 0) return "rows"
  if (newest) return page.oldestAt === null ? "none" : "empty"
  return range === "all" ? "gone" : "endRange"
}

// The line under the last row of the last page, or null on a page with an older one. "end" names
// the time of the oldest line of the ring, where the ring and not the range ends the list:
// under "Everything", and where the range starts before that line.
export function lastLine(
  page: LogPage,
  range: ServerLogRange,
  now: number,
): { kind: "end"; at: number } | { kind: "endRange" } | null {
  if (page.older !== null || page.lines.length === 0) return null
  if (page.oldestAt === null) return { kind: "endRange" }
  const length = SERVER_LOG_RANGE_MS[range]
  if (length === null || now - length < page.oldestAt) return { kind: "end", at: page.oldestAt }
  return { kind: "endRange" }
}

// The time of a line in the zone of the browser: the time of day for the short ranges, and the
// month and the day too where the ring can hold more than one day. `full` is for the hover.
export function lineTime(at: number, range: ServerLogRange): { text: string; full: string } {
  const text = range === "15m" || range === "1h" ? formatClock(at) : formatDayClock(at)
  return { text, full: fullTime(at) }
}

// The date and the time of a line with its milliseconds, in the zone of the browser.
export function fullTime(at: number): string {
  return format(at, "yyyy-MM-dd HH:mm:ss.SSS")
}

// The message of a line. The form "text" of the log writes the time, the level and the source before
// the message, and the page has a column for each of them, so the message leaves them out. What the
// log writes between the level and the source, such as the request that the line is about, stays. A
// line in another form, such as JSON, is its own message.
export function messageOf({ target, line }: LogLine): string {
  const head = /^\d{4}-\d\d-\d\dT\S+ +(?:ERROR|WARN|INFO|DEBUG|TRACE) /.exec(line)
  if (head === null) return line
  const rest = line.slice(head[0].length)
  const source = `${target}: `
  return rest.startsWith(source) ? rest.slice(source.length) : rest
}

// A count of new lines: the lines since `after`, at most `limit`, so the count stops at the size
// of a page. A probe asks for one line after a count that filled a page, to learn whether more
// lines wait.
export type CountStep = { ask: LogAsk; after: string; size: number; probe: boolean }

// Where the reader is: whether the newest page shows, and whether the reader sees the top of the
// table.
export type Place = { newest: boolean; atTop: boolean }

// What the next poll does. `first` reads the newest page again: before its first read, for an
// empty ring, which has no cursor, and at the top of the newest page. `count` counts the lines
// since the last count. After a count that filled a page with no more lines, it is a probe of one
// line. `wait` reads nothing once a full count knows that more lines wait.
export type PollPlan = { kind: "first" } | { kind: "count"; step: CountStep } | { kind: "wait" }

export function pollPlan(newest: LogPage | undefined, filters: ServerLogFilters, place: Place, now: number): PollPlan {
  if (newest === undefined || newest.fresh.after === null || (place.newest && place.atTop)) return { kind: "first" }
  const { after, count, full, more } = newest.fresh
  if (full && more) return { kind: "wait" }
  const limit = full ? 1 : filters.size - count
  const ask = { ...filterRead(filters, now), after, limit }
  return { kind: "count", step: { ask, after, size: filters.size, probe: full } }
}

// The answer of a count adds its lines to the count of the newest page, and moves the cursor to
// its `newer`. If the newest page read again, or another count moved the cursor first, the answer
// no longer fits, and nothing changes. A count that the bound of 1 MiB cut has `more_newer` and
// fewer lines than its limit, and the next poll goes on from its `newer`.
// A probe adds no line to the count: a line back says that more lines wait than the count holds.
//
// Each count also carries the notes of the log into the newest page: the largest `lost`, and
// `stopped` once it is true. So the notes are those of the newest answer wherever the reader is.
export function applyCount(page: LogPage, step: CountStep, answer: LogAnswer): LogPage {
  const { fresh } = page
  if (fresh.after !== step.after) return page
  const noted = withNotes(page, answer)
  const after = answer.newer ?? step.after
  if (after === step.after && answer.lines.length === 0) return noted
  if (step.probe) return { ...noted, fresh: answer.lines.length > 0 ? { ...fresh, more: true } : { ...fresh, after } }
  const count = fresh.count + answer.lines.length
  return { ...noted, fresh: { after, count, full: count >= step.size, more: answer.more_newer } }
}

// The page with the notes of a newer answer: the larger `lost`, and `stopped` once either says
// so. The same page where nothing changes.
function withNotes(page: LogPage, answer: LogAnswer): LogPage {
  const lost = Math.max(page.lost, answer.lost)
  const stopped = page.stopped || answer.stopped
  return lost === page.lost && stopped === page.stopped ? page : { ...page, lost, stopped }
}

// What the answer of the page that shows does to the walk. A page with a cursor whose answer has
// `reset` holds the newest lines of a new run of the server, not an older page. The walk then
// goes to the newest page, and the panel shows the note of a restart.
export function afterReset(walk: Walk, page: LogPage | undefined): { walk: Walk; restart: boolean } {
  return walk.length > 0 && page?.reset === true ? { walk: NEWEST, restart: true } : { walk, restart: false }
}

// Whether a new read of the newest page comes from a new run of the server. In one run a `seq`
// only grows, so a newest line whose `seq` is below the newest one that the page held is of a new
// run. A new run that already passed the old `seq` gives false.
export function restartedAt(before: LogPage | undefined, after: LogPage): boolean {
  const held = before?.lines[0]?.seq
  const fresh = after.lines[0]?.seq
  return held !== undefined && fresh !== undefined && fresh < held
}

// The key of the word of a level, and its color: crimson for an error, ochre for a warning, and gray
// for each quieter level, so the two that need a look stand out.
export function levelWord(level: LogLevel): { key: string; color: "crimson" | "ochre" | "muted" } {
  const key = `serverLog.level.${level}`
  if (level === "error") return { key, color: "crimson" }
  if (level === "warn") return { key, color: "ochre" }
  return { key, color: "muted" }
}

// What one poll found: a problem, "restarted" where a count found a new run of the server, so the
// walk restarts, "newRun" where a new read of the newest page found one, or nothing.
export type PollOutcome = Problem | "restarted" | "newRun" | null

// What the panel does with a poll. `restart` ends the walk and reads the newest page again with no
// cursor page left. `note` shows the note of a restart. `problem` goes to the poll bar.
export function pollOutcome(outcome: PollOutcome): { restart: boolean; note: boolean; problem: Problem | null } {
  if (outcome === "restarted") return { restart: true, note: true, problem: null }
  if (outcome === "newRun") return { restart: false, note: true, problem: null }
  return { restart: false, note: false, problem: outcome }
}

// The problem of a failed poll, with the newest page of its read. It shows while that page is the
// same, so a new read of the newest page drops it.
export type PollProblem = { problem: Problem; newest: LogPage | undefined }

export function shownPollProblem(polled: PollProblem | null, newest: LogPage | undefined): Problem | null {
  return newest !== undefined && polled !== null && polled.newest === newest ? polled.problem : null
}

// The moves of the pager from the walk and the page that shows. Each move is the walk after it, or
// null where the pager cannot make it. The pager hides only while the newest page has no line.
export function pagerOf(
  walk: Walk,
  page: LogPage | undefined,
): { shown: boolean; newer: Walk | null; older: Walk | null; toNewest: boolean } {
  const onNewest = walk.length === 0
  return {
    shown: !(onNewest && page !== undefined && page.lines.length === 0),
    newer: newerWalk(walk),
    older: page?.older ? olderWalk(walk, page.older) : null,
    toNewest: !onNewest,
  }
}

// The line of new lines above the table, or null where no new line waits. A count that reached
// the size of a page and knows of more says "More than" the size.
export function freshLine(fresh: Fresh, size: number): { key: string; values: Record<string, number> } | null {
  if (fresh.count === 0) return null
  if (fresh.full && fresh.more) return { key: "serverLog.newMore", values: { size } }
  return { key: "serverLog.newLines", values: { count: fresh.count } }
}
