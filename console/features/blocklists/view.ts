// The rules of the blocklists page: the word and the color of each state, the
// totals of the header, the lines under a row, the counts of "Details", the
// question of "Accept this copy" and the toast after a pass. The component
// calls `t`, so this file gives keys of common.json and no English. The
// server gives each time in seconds since the Unix epoch.
import type { WriteFact } from "../../components/forms/write-review.tsx"
import type { PassAnswer, SourceReport } from "../../lib/api/blocklists.ts"
import type { Result } from "../../lib/api/client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Applied, BlockingSettings } from "../../lib/api/settings.ts"
import { formatDayClock } from "../../lib/format.ts"
import { hoursOrMinutes, SECOND_MS } from "../../lib/hours.ts"
import type { Entry } from "../../lib/drafts/list-changes.ts"
import type { SentOutcome } from "../../lib/drafts/save.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { canWrite, type Role } from "../../lib/session/store.ts"
import { actionOf, actionWords, isUploaded } from "./sources.ts"

type Serving = NonNullable<SourceReport["serving"]>
type LastAttempt = NonNullable<SourceReport["last_attempt"]>
type Counts = Serving["counts"]
type Unread = Counts["unread"]

export type StateWord = Phrase & { color: "pine" | "crimson" | "ochre" }

// `byAction` sums the rules of the lists that block and of the lists that
// allow. It is null where every list blocks, so the header says "rules" as
// before. `rules` sums the rules of every list.
export type Totals = {
  lists: number
  rules: number
  bytes: number
  byAction: { block: number; allow: number } | null
}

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
  detail: Phrase | string | readonly (Phrase | string)[] | null
}

const STATE_COLORS: Readonly<Record<string, StateWord["color"]>> = {
  ok: "pine",
  refused: "crimson",
  empty: "crimson",
}

// The word and the color of the state of a source. A list whose last read failed still serves its old
// copy, and says so in `ochre`. A state that a newer server sends shows as it comes, in `ochre`.
export function stateOf(source: SourceReport): StateWord {
  if (source.state === "ok" && source.last_attempt && FAILED_ATTEMPTS.has(source.last_attempt.state)) {
    return { key: "blocklists.stateOf.old", values: {}, color: "ochre" }
  }
  const color = STATE_COLORS[source.state]
  if (color === undefined) {
    return { key: "blocklists.stateOf.other", values: { state: source.state }, color: "ochre" }
  }
  return { key: `blocklists.stateOf.${source.state}`, values: {}, color }
}

// The tip of a word of the State column, as a key of
// common.json, or null for a word that needs none. "Refused" and "Serves its old copy" have a tip,
// because they do not say what was refused, and whether the list still blocks.
// The tip of "Refused" in the State column follows the action of the list,
// because a list that allows blocks nothing.
const STATE_INFO: Readonly<Record<string, string>> = {
  "blocklists.stateOf.refused": "blocklists.stateInfo.refused",
  "blocklists.stateOf.old": "blocklists.stateInfo.old",
}

export function stateInfoKey(word: Phrase, action: SourceReport["action"]): string | null {
  if (word.key === "blocklists.stateOf.refused" && action === "allow") return "blocklists.stateInfo.refusedAllow"
  return STATE_INFO[word.key] ?? null
}

// The labels beside the id of a row, from the entry of the draft. An
// uploaded list says so (isUploaded), also one that a person wrote by hand at
// the place of an upload. A list that allows says so. A list that blocks has
// no label, because a list blocks by default. An action that a newer server
// writes shows as it comes. A row can carry two labels.
export function rowLabels(entry: Entry): Phrase[] {
  const labels: Phrase[] = isUploaded(entry) ? [{ key: "blocklists.label.uploaded", values: {} }] : []
  const { action } = entry
  if (action === "allow") labels.push({ key: "blocklists.label.allows", values: {} })
  else if (typeof action === "string" && action !== "block") {
    labels.push({ key: "blocklists.label.actionOther", values: { action } })
  }
  return labels
}

// An item of the menu of a row, in the order of the menu.
export type RowItem =
  "refresh" | "accept" | "edit" | "moveUp" | "moveDown" | "download" | "uploadNew" | "remove" | "delete"

// The items of the menu of a row. "Refresh" comes first for a row that the server reported (`report`), and
// then "Accept this copy" where the server holds a refused copy that it can serve.
// `read` is the entry of the read of
// blocking.toml for the row, or null for a row that the draft added, which
// has no file on the server yet. `place` gives the moves that the place of
// the row allows. The rule needs no report of the source.
// - "Download the file" reads the file of the running revision, so it needs
//   a path in the read. Every role reads it, so a viewer
//   sees a menu with this item alone.
// - An uploaded list of the read takes "Upload a new version" and "Delete",
//   and never "Remove": a removal through the draft leaves its file in the
//   configuration folder.
export function rowMenu(
  read: Entry | null,
  place: { up: boolean; down: boolean },
  role: Role,
  report: SourceReport | null = null,
): RowItem[] {
  const download = read !== null && typeof read.path === "string"
  if (!canWrite(role)) return download ? ["download"] : []
  const uploaded = read !== null && isUploaded(read)
  const items: RowItem[] = report === null ? [] : ["refresh"]
  if (report !== null && acceptOf(report)?.kind === "accept") items.push("accept")
  items.push("edit")
  if (place.up) items.push("moveUp")
  if (place.down) items.push("moveDown")
  if (download) items.push("download")
  if (uploaded) items.push("uploadNew", "delete")
  else items.push("remove")
  return items
}

// The pending key of a delete after a read of blocking.toml. The server names
// the command of a delete by the id alone, so a repeat of the key replays its
// first answer. The key matters only while the read has not moved, so a read
// whose tag is not the tag of the key drops it. A read that holds no uploaded
// list of that id drops it too: the delete landed, or another change removed
// the list, so the outcome is known. So a later delete of a new list of the
// same name, also one that another session uploaded before this page read
// again, takes a new key and the new tag, and never gets the old 200. `read`
// is null before the first read, and a read with no tag yet, while the page
// reads again, changes nothing.
export function deleteKept<Pending extends { request: { id: string }; etag: string }>(
  pending: Pending | null,
  read: { entries: readonly Entry[]; etag: string | undefined } | null,
): Pending | null {
  if (pending === null || read === null) return pending
  if (read.etag !== undefined && read.etag !== pending.etag) return null
  const { id } = pending.request
  return read.entries.some((entry) => entry.id === id && isUploaded(entry)) ? pending : null
}

export type DeleteReview = { line: Phrase; facts: WriteFact[]; notes: Phrase[] }

// The review of "Delete" of the uploaded list `entry`: the line "Delete ours
// and its file", the list, what it does and where its file is, then what the
// delete stops, and the groups that name the list, because the server then
// refuses the delete.
export function deleteReview(entry: Entry, groups: readonly string[]): DeleteReview {
  const id = String(entry.id ?? "")
  const action = actionOf(entry.action)
  const facts: WriteFact[] = [
    { label: { key: "blocklists.review.list", values: {} }, value: id, mono: true },
    {
      label: { key: "blocklists.dialog.action", values: {} },
      value: { key: `blocklists.dialog.actionOf.${action}`, values: {} },
    },
    { label: { key: "blocklists.review.where", values: {} }, value: String(entry.path ?? ""), mono: true },
  ]
  const notes: Phrase[] = [{ key: actionWords(action).askDeleteDetail, values: {} }]
  if (groups.length > 0) {
    notes.push({ key: "blocklists.askDeleteGroups", values: { count: groups.length, groups: groups.join(", ") } })
  }
  return { line: { key: "blocklists.review.deleteLine", values: { id } }, facts, notes }
}

// What the page does with the outcome of a delete of the list `id`.
// - `deleted`: the `saved` toast, and the drawer closes. The row has gone, so
//   the focus goes to "Add a list".
// - `gone`: a 404, so another change deleted it. The `info` toast, the
//   drawer closes, and the page reads both answers again.
// - `notice`: the review stays with its line: a 409 stale-revision, whose
//   read marks the file stale, or an unknown outcome, whose key stays.
// - `refused`: the review stays with the words of the server, such as a 409
//   list-shared or a 422 that names a group.
// - `aborted`: nothing, because the page went.
export type DeleteAnswer =
  | { kind: "deleted"; phrase: Phrase; revision: number }
  | { kind: "gone"; phrase: Phrase }
  | { kind: "notice"; phrase: Phrase; readAgain: boolean }
  | { kind: "refused"; problem: Problem }
  | { kind: "aborted" }

// The answer of a delete of `id` that landed as `revision`: by its 200, or by
// the row of its command in the history after an unknown outcome.
export function deletedAnswer(id: string, revision: number): DeleteAnswer & { kind: "deleted" } {
  return { kind: "deleted", phrase: { key: "blocklists.deleted", values: { id } }, revision }
}

export function deleteAnswer(outcome: SentOutcome<Applied>, id: string): DeleteAnswer {
  switch (outcome.kind) {
    case "saved":
      return deletedAnswer(id, outcome.answer.revision)
    case "conflict":
      return { kind: "notice", phrase: { key: "blocklists.deleteStale", values: {} }, readAgain: false }
    case "unknown":
      return { kind: "notice", phrase: { key: "blocklists.deleteUnknown", values: {} }, readAgain: true }
    case "aborted":
      return outcome
    case "refused":
    case "failed":
      if (outcome.problem.status === 404)
        return { kind: "gone", phrase: { key: "blocklists.deleteGone", values: { id } } }
      return { kind: "refused", problem: outcome.problem }
  }
}

// The toast of a failed "Download the file" of the list `id`, with the words
// of the server on its second line. A 404 or a 409 no-list-file says that the
// running revision moved, so the page reads the list again too.
export function downloadProblem(problem: Problem, id: string): { phrase: Phrase; readAgain: boolean } {
  const moved = problem.status === 404 || problem.type.endsWith("/no-list-file")
  return { phrase: { key: "blocklists.downloadFailed", values: { id } }, readAgain: moved }
}

// The rules of the header line: "224,572 rules" where every list blocks,
// else "224,572 block rules" and "1,240 allow rules".
export function ruleParts(totals: Totals): Phrase[] {
  if (totals.byAction === null) return [{ key: "blocklists.totalRules", values: { count: totals.rules } }]
  return [
    { key: "blocklists.totalBlockRules", values: { count: totals.byAction.block } },
    { key: "blocklists.totalAllowRules", values: { count: totals.byAction.allow } },
  ]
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

// The longest wait that setTimeout keeps, 2^31 - 1 ms, about 24.8 days. A
// longer wait fires at once.
export const LONGEST_WAIT_MS = 2 ** 31 - 1

// When the timer of the server reads the list next, "10-19 05:47:30", in the
// zone of the browser. With no time, the server reads the list at its next
// chance, so the row says "Soon". So does a time that passed while the page
// was open: after the answer came (`receivedAtMs`) and by the clock of the
// cell (`nowMs`). The page does not poll, so it gets the new time at its next
// read. A time that was already behind the clock of the browser when the
// answer came shows as it is, because the clock of the browser and the clock
// of the server can differ. A row with no report gives null, because its
// state says why.
export function nextReadOf(source: SourceReport | null, nowMs: number, receivedAtMs: number): Phrase | string | null {
  if (source === null) return null
  const at = source.next_at
  if (typeof at !== "number") return { key: "blocklists.nextReadSoon", values: {} }
  const atMs = at * SECOND_MS
  if (receivedAtMs < atMs && atMs <= nowMs) return { key: "blocklists.nextReadSoon", values: {} }
  return formatDayClock(atMs)
}

// How long the cell of "Next read" waits before it reads the clock again:
// until the time of the next read, when the time turns to "Soon", and at
// most LONGEST_WAIT_MS. `clockMs` is the clock of the browser now. Null
// where nothing can change, so no timer runs: a row with no time, a time
// that was behind the browser clock when the answer came, and a time that
// the cell already passed (`nowMs`).
export function nextReadWait(
  source: SourceReport | null,
  nowMs: number,
  receivedAtMs: number,
  clockMs: number,
): number | null {
  const at = source?.next_at
  if (typeof at !== "number") return null
  const atMs = at * SECOND_MS
  if (atMs <= receivedAtMs || atMs <= nowMs) return null
  return Math.min(Math.max(atMs - clockMs, 0), LONGEST_WAIT_MS)
}

// "The copy of 10-18 21:40:12": the time of the body that the source serves.
export function fetchedPhrase(serving: Serving | null | undefined): Phrase | null {
  const at = serving?.fetched_at
  if (typeof at !== "number") return null
  return { key: "blocklists.fetchedAt", values: { time: formatDayClock(at * SECOND_MS) } }
}

// The totals of the header. A rule in two lists counts twice, as on the
// overview card. A source that serves nothing adds no rules and no bytes.
// The rules of each action add up apart, and `byAction` shows where a list
// does not block. A report with no action comes from a server before the
// action, so it blocks. The rules of an action that a newer server sends
// count in `rules` and in neither part, as the rules of a row with no report
// count in neither. Its row names the action.
export function totalsOf(sources: readonly SourceReport[]): Totals {
  let rules = 0
  let bytes = 0
  const byAction = { block: 0, allow: 0 }
  let split = false
  for (const source of sources) {
    const count = source.serving?.rules ?? 0
    const sent: string | undefined = source.action
    const action = sent ?? "block"
    rules += count
    bytes += source.serving?.bytes ?? 0
    if (action === "block" || action === "allow") byAction[action] += count
    if (action !== "block") split = true
  }
  return { lists: sources.length, rules, bytes, byAction: split ? byAction : null }
}

// The kinds of `unreached` that the console has words for. Another kind,
// from a newer server, gets the words of `other` with its own name.
const UNREACHED = new Set([
  "inside",
  "redirected_inside",
  "forbidden",
  "unresolved",
  "unconnected",
  "proxy",
  "status",
  "redirects",
  "answer",
  "file",
  "defect",
])

// Why the last pass reached no list, in plain words, or null where it kept
// a body or a gate refused it.
export function unreachedPhrase(last: LastAttempt | undefined | null): Phrase | null {
  const kind: string | null | undefined = last?.unreached
  if (typeof kind !== "string") return null
  return { key: `blocklists.unreached.${UNREACHED.has(kind) ? kind : "other"}`, values: { kind } }
}

// Why the last pass kept nothing: the words of its kind, and for an admin
// the problem of the server under them, which names the address and the
// reason. Every other role reads the words of the server for the kind in the
// problem, so the console gives its own words of the kind alone. A pass with
// no kind, such as a gate that refused the body, gives the problem of the
// server to every role. The row and the toast after a pass use it.
export function failureLines(last: LastAttempt | undefined | null, role: Role): (Phrase | string)[] {
  const kind = unreachedPhrase(last)
  const text = last?.problem || null
  if (kind === null) return text === null ? [] : [text]
  return role === "admin" && text !== null ? [kind, text] : [kind]
}

// What is wrong with a list, only the lines that apply: why the last pass kept nothing, a refused copy that
// the server cannot serve because it did not read all of it, and a list that the disk did not get. A pass that reached no list gives its kind in plain words, and for an admin the
// text of the server under it, with the address. The server leaves out a `stored` of true.
export function troubleLines(source: SourceReport, role: Role): RowLine[] {
  const last = source.last_attempt
  const lines = failureLines(last, role).map((line): RowLine =>
    typeof line === "string" ? { kind: "server", text: line } : { kind: "phrase", ...line, color: null },
  )
  if (acceptOf(source)?.kind === "no-checksum") {
    lines.push({ kind: "phrase", key: "blocklists.noChecksum", values: {}, color: null })
  }
  if (last?.stored === false) lines.push({ kind: "phrase", key: "blocklists.notStored", values: {}, color: "ochre" })
  return lines
}

// True for a list that needs a look: it serves nothing, it serves an old copy, or a restart loses it.
export function needsLook(source: SourceReport | null): boolean {
  return source !== null && (stateOf(source).color !== "pine" || source.last_attempt?.stored === false)
}

// The rows of the table: the lists that need a look first, and then the others. Each part keeps the order
// of the file, in which the server tries the lists.
export function troubledFirst<Row extends { report: SourceReport | null }>(rows: readonly Row[]): Row[] {
  return [...rows.filter((row) => needsLook(row.report)), ...rows.filter((row) => !needsLook(row.report))]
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

// The menu has "Accept this copy" for each source whose last pass holds the
// checksum of a refused body, whatever the state of the source. The server
// accepts that body: a gate that refuses an update keeps the old copy
// serving, and a host that does not answer keeps the checksum of the pass
// before. A refused pass with no checksum shows a line under the row in place of the
// item, because the server cannot accept a copy that it did not read in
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

function orNone(lines: (Phrase | string)[]): (Phrase | string)[] | null {
  return lines.length > 0 ? lines : null
}

// The toast after a refresh or an accept of the source `id`. A list that
// serves with a pass that worked gives the `saved` toast. A list that keeps
// its old copy, because the server refused the new body or did not reach
// the host, gives the `info` toast with why (failureLines, by the role). So
// does a list that serves nothing, because the request worked and the list
// did not. A pass that goes on gives the `info` toast.
export function passPhrase(id: string, answer: PassAnswer, role: Role): PassToast {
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
      detail: orNone(failureLines(last, role)),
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
    detail: orNone(failureLines(last, role)),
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

// True where the setting `enabled = false` of blocking.toml turns blocking
// off for every device, so the page says that no list blocks now. `null`
// and an absent key, which an older server gives, are on, as is `true`.
export function settingOffShown(blocking: Pick<BlockingSettings, "enabled">): boolean {
  return blocking.enabled === false
}
