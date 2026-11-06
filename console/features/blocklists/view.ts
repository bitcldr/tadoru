// The rules of the blocklists page: the word and the color of each state, the
// totals of the header, the lines under a row, the counts of "Details", the
// question of "Accept this copy" and the toast after a pass. The design is in
// docs/03-filter/02-blocklists.md. The component calls `t`, so this file
// gives keys of common.json and no English. The server gives each time in
// seconds since the Unix epoch.
import type { PassAnswer, SourceReport } from "../../lib/api/blocklists.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { formatDayClock } from "../../lib/format.ts"
import { hoursOrMinutes, SECOND_MS } from "../../lib/hours.ts"
import type { Phrase } from "../../lib/phrase.ts"

type Serving = NonNullable<SourceReport["serving"]>
type LastAttempt = NonNullable<SourceReport["last_attempt"]>
type Counts = Serving["counts"]
type Unread = Counts["unread"]

export type StateWord = Phrase & { color: "pine" | "crimson" | "ochre" }

export type Totals = { lists: number; rules: number; bytes: number }

// One line under a row. A `server` line holds the words of the server as
// they come. A `phrase` line is a text of common.json.
export type RowLine = { kind: "server"; text: string } | (Phrase & { kind: "phrase"; color: "ochre" | null })

// "Accept this copy" with the checksum to send, or `no-checksum` for a
// refused pass with no checksum, which shows a line in place of the button.
export type AcceptOf = { kind: "accept"; checksum: string } | { kind: "no-checksum" }

// A toast of the page, after a refresh, an accept or "Refresh all". `problem`
// is the problem of the server for the `failed` toast, or null. `detail` is
// a second line: a text of common.json, the words of the server as they
// come, or null.
export type PassToast = Phrase & {
  toast: "saved" | "info" | "failed"
  problem: Problem | null
  detail: Phrase | string | null
}

const STATE_COLORS: Readonly<Record<string, StateWord["color"]>> = {
  ok: "pine",
  refused: "crimson",
  empty: "crimson",
}

// The word and the color of the state of a source. A state that a newer
// server sends shows as it comes, in `ochre`.
export function stateOf(source: SourceReport): StateWord {
  const color = STATE_COLORS[source.state]
  if (color === undefined) {
    return { key: "blocklists.stateOf.other", values: { state: source.state }, color: "ochre" }
  }
  return { key: `blocklists.stateOf.${source.state}`, values: {}, color }
}

// The tip of a word of the State column or of the last read, as a key of
// common.json, or null for a word that needs none. "Refused" alone has a tip,
// because it does not say what was refused, and whether the list still blocks.
const STATE_INFO: Readonly<Record<string, string>> = {
  "blocklists.stateOf.refused": "blocklists.stateInfo.refused",
  "blocklists.attempt.refused": "blocklists.attemptInfo.refused",
}

export function stateInfoKey(word: Phrase): string | null {
  return STATE_INFO[word.key] ?? null
}

const ATTEMPT_STATES = new Set(["read", "unchanged", "recompiled", "refused", "unreachable", "failed"])

// The word of the last pass. A state that a newer server sends shows as it
// comes. A source with no pass yet gives "Not read yet".
export function attemptOf(last: LastAttempt | null | undefined): Phrase {
  if (!last) return { key: "blocklists.attempt.none", values: {} }
  if (!ATTEMPT_STATES.has(last.state)) return { key: "blocklists.attempt.other", values: { state: last.state } }
  return { key: `blocklists.attempt.${last.state}`, values: {} }
}

// The time of the last pass, "10-18 21:40:12", in the zone of the browser.
export function lastReadTime(last: LastAttempt | null | undefined): string | null {
  return last ? formatDayClock(last.at * SECOND_MS) : null
}

// "The copy of 10-18 21:40:12": the time of the body that the source serves.
export function fetchedPhrase(serving: Serving | null | undefined): Phrase | null {
  const at = serving?.fetched_at
  if (typeof at !== "number") return null
  return { key: "blocklists.fetchedAt", values: { time: formatDayClock(at * SECOND_MS) } }
}

// The totals of the header. A rule in two lists counts twice, as on the
// overview card. A source that serves nothing adds no rules and no bytes.
export function totalsOf(sources: readonly SourceReport[]): Totals {
  let rules = 0
  let bytes = 0
  for (const source of sources) {
    rules += source.serving?.rules ?? 0
    bytes += source.serving?.bytes ?? 0
  }
  return { lists: sources.length, rules, bytes }
}

// The lines under a row, only those that apply, in this order: the problem
// of the last pass, the list with the same body, a list that the disk did
// not get, and how often the server reads the source. The server leaves out
// a `stored` of true.
export function rowLines(source: SourceReport): RowLine[] {
  const lines: RowLine[] = []
  const last = source.last_attempt
  if (last?.problem) lines.push({ kind: "server", text: last.problem })
  if (last?.same_body_as) {
    lines.push({ kind: "phrase", key: "blocklists.sameAs", values: { id: last.same_body_as }, color: null })
  }
  if (last?.stored === false) lines.push({ kind: "phrase", key: "blocklists.notStored", values: {}, color: "ochre" })
  const interval = intervalPhrase(source.interval_minutes)
  if (interval) lines.push({ kind: "phrase", ...interval, color: null })
  return lines
}

// "Read every 8 hours" for a count of whole hours, and "Read every 90
// minutes" for another count. No interval, or one of 0, gives null.
export function intervalPhrase(minutes: number | null | undefined): Phrase | null {
  if (typeof minutes !== "number" || minutes <= 0) return null
  const { unit, count } = hoursOrMinutes(minutes)
  return { key: unit === "hours" ? "blocklists.everyHours" : "blocklists.everyMinutes", values: { count } }
}

// The counts of "Details" in the order of the server, each with its key.
const COUNT_KEYS: readonly [Exclude<keyof Counts, "unread">, string][] = [
  ["lines", "lines"],
  ["candidates", "candidates"],
  ["duplicates", "duplicates"],
  ["ignored", "ignored"],
  ["unsupported", "unsupported"],
  ["invalid", "invalid"],
  ["cancelled", "cancelled"],
  ["cancels_unmatched", "cancelsUnmatched"],
]

const UNREAD_KEYS: readonly [keyof Unread, string][] = [
  ["modifier", "modifier"],
  ["regex", "regex"],
  ["wildcard", "wildcard"],
  ["leading_dot", "leadingDot"],
  ["cosmetic", "cosmetic"],
  ["url", "url"],
  ["other", "other"],
]

// One part for each count of the body above 0. The unread shapes are in
// unreadParts.
export function countParts(counts: Counts): Phrase[] {
  return COUNT_KEYS.filter(([field]) => counts[field] > 0).map(([field, key]) => ({
    key: `blocklists.counts.${key}`,
    values: { count: counts[field] },
  }))
}

// One part for each shape of rule that the server cannot read, such as "9
// rules with a modifier". A shape of 0 is left out.
export function unreadParts(unread: Unread): Phrase[] {
  return UNREAD_KEYS.filter(([field]) => unread[field] > 0).map(([field, key]) => ({
    key: `blocklists.unread.${key}`,
    values: { count: unread[field] },
  }))
}

// "Accept this copy" shows for each source whose last pass holds the
// checksum of a refused body, whatever the state of the source. The server
// accepts that body: a gate that refuses an update keeps the old copy
// serving, and a host that does not answer keeps the checksum of the pass
// before. A refused pass with no checksum shows a line in place of the
// button, because the server cannot accept a copy that it did not read in
// full. Another source shows neither. The server checks the checksum.
export function acceptOf(source: SourceReport): AcceptOf | null {
  const last = source.last_attempt
  if (last?.refused) return { kind: "accept", checksum: last.refused }
  if (source.state === "refused" || last?.state === "refused") return { kind: "no-checksum" }
  return null
}

// The question that `Ask` asks before an accept, and its description with
// the problem of the server. A pass with no problem gives the description
// without it.
export function acceptQuestion(source: SourceReport): { question: Phrase; detail: Phrase } {
  const problem = source.last_attempt?.problem
  return {
    question: { key: "blocklists.askAccept", values: { id: source.id } },
    detail: problem
      ? { key: "blocklists.askAcceptDetail", values: { problem: sentence(problem) } }
      : { key: "blocklists.askAcceptDetailNone", values: {} },
  }
}

// The words of the server as a sentence: a capital at the start, and a
// period at the end when they have no mark of their own. Another sentence
// follows them in the question of an accept.
function sentence(text: string): string {
  const start = text.charAt(0).toUpperCase() + text.slice(1)
  return /[.!?]$/.test(start) ? start : `${start}.`
}

// The states of a pass that did not take a new body.
const FAILED_ATTEMPTS = new Set(["refused", "unreachable", "failed"])

// The toast after a refresh or an accept of the source `id`. A list that
// serves with a pass that worked gives the `saved` toast. A list that keeps
// its old copy, because the server refused the new body or did not reach
// the host, gives the `info` toast with the problem of the server. So does a
// list that serves nothing, because the request worked and the list did
// not. A pass that goes on gives the `info` toast.
export function passPhrase(id: string, answer: PassAnswer): PassToast {
  if (answer.kind === "running") {
    return { key: "blocklists.running", values: { id }, toast: "info", problem: null, detail: null }
  }
  const { source } = answer
  const last = source.last_attempt
  if (source.state === "ok" && last && FAILED_ATTEMPTS.has(last.state)) {
    return {
      key: "blocklists.keepsOld",
      values: { id: source.id },
      toast: "info",
      problem: null,
      detail: last.problem || null,
    }
  }
  if (source.state === "ok") {
    return {
      key: "blocklists.serves",
      values: { id: source.id, count: source.serving?.rules ?? 0 },
      toast: "saved",
      problem: null,
      detail: null,
    }
  }
  return {
    key: "blocklists.servesNone",
    values: { id: source.id },
    toast: "info",
    problem: null,
    detail: last?.problem || null,
  }
}

// The rows after a refresh or an accept. A `done` answer replaces the row of
// its source at once, and keeps the order. A failure, a 202, or a report of
// a source that the page does not show gives null: the state on the server
// can differ, so the page reads the whole list again.
export function afterPass(sources: readonly SourceReport[], result: Result<PassAnswer>): SourceReport[] | null {
  if (!result.ok || result.data.kind !== "done") return null
  const report = result.data.source
  if (!sources.some((source) => source.id === report.id)) return null
  return sources.map((source) => (source.id === report.id ? report : source))
}

// A server that keeps no blocklists answers 503 with the type
// blocking-not-running. The first read then gives the empty state "This
// server keeps no blocklists.", not an error. A 503 of a proxy is an error.
export function isNotRunning(problem: Problem): boolean {
  return problem.status === 503 && problem.type.endsWith("/blocking-not-running")
}
