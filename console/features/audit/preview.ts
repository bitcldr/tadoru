// The preview of a rollback: what a rollback to a revision changes now, file
// by file, with the value that runs and the value that comes back. The
// question of "Roll back to this" reads it as it opens. The rollback sends
// the tag of the list in If-Match, and only where the preview has the same
// tag, so the user rolls back from the list that they see. The component
// calls `t`, so this file gives keys of common.json and no English. A file
// name, a setting name and a value are data.
import type { Difference, DifferencePage, FileDifference, Revision } from "../../lib/api/revisions.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Outcome } from "../../lib/polling/panel.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { FileLine } from "./changes.ts"
import { rollBackTag, runningRevision } from "./revision-view.ts"

// The first page of the preview. "Show more files" reads the next one.
export const PREVIEW_PAGE: DifferencePage = { limit: 200 }

// The state of the preview. `ready` holds the files of the pages read so
// far, the revision that runs and its tag, the `after` of the next page, and
// the problem of a next page that failed. `unknown` is a server that answers
// 404 or 405: an older server without the route, or a revision that it no
// longer keeps, with the detail of the server. Then the rollback sends the
// tag of the list, as before, and a revision that is gone gets the 422 of
// the rollback.
export type Preview =
  | { kind: "reading" }
  | {
      kind: "ready"
      running: number
      tag: string
      files: FileDifference[]
      next: string | null
      problem: Problem | null
    }
  | { kind: "unknown"; detail: string | null }
  | { kind: "failed"; problem: Problem }

export const READING: Preview = { kind: "reading" }

const UNAVAILABLE = "/problems/unavailable"

// The running row of the list that the page shows: its revision and its tag.
// Null where the list holds no running row with a tag.
export type Listed = { revision: number; tag: string }

export function listedRunning(revisions: readonly Revision[]): Listed | null {
  const running = runningRevision(revisions)
  const tag = rollBackTag(revisions)
  return running === null || tag === null ? null : { revision: running.revision, tag }
}

// The preview after its first page.
export function previewOf(outcome: Outcome<Difference>): Preview {
  if (outcome.ok) {
    const { running, tag, files, next } = outcome.data
    return { kind: "ready", running, tag, files, next: next ?? null, problem: null }
  }
  const { status } = outcome.problem
  if (status === 404 || status === 405) return { kind: "unknown", detail: outcome.problem.detail ?? null }
  return { kind: "failed", problem: outcome.problem }
}

// The state of the query of the preview (differenceQuery of reads.ts).
export type DifferenceRead = {
  status: "pending" | "error" | "success"
  fetchStatus: "fetching" | "paused" | "idle"
  isFetchingNextPage: boolean
  isFetchNextPageError: boolean
  data?: { pages: readonly Difference[] }
  error: Problem | null
}

// The preview of the pages read so far. While the first page reads, it is "reading", also over
// pages in the cache. A next page that reads keeps the files on the screen. A failed next page keeps
// the files with its problem. Any other failed read shows its failure, and no old file as current. "again" means that a change landed between two pages, and the preview
// reads its first page alone again (restartPreview).
export function previewOfPages(read: DifferenceRead): Preview | { kind: "again" } {
  if (read.status === "pending" || (read.fetchStatus === "fetching" && !read.isFetchingNextPage)) return READING
  if (read.error !== null && !read.isFetchNextPageError) return previewOf({ ok: false, problem: read.error })
  const [first, ...rest] = read.data?.pages ?? []
  if (first === undefined) return READING
  let preview: Preview | { kind: "again" } = previewOf({ ok: true, data: first })
  for (const page of rest) {
    if (preview.kind !== "ready") return preview
    preview = afterPage(preview, { ok: true, data: page })
  }
  if (read.error === null || preview.kind !== "ready") return preview
  return afterPage(preview, { ok: false, problem: read.error })
}

// The preview after a next page. A page that names another running revision
// means that a change landed between the pages. So does a 503 `unavailable`:
// the running revision went while the server read it. Then the files of the
// pages before are out of date, and the preview starts again at the first
// page. Another failed page, such as a 503 `busy-comparing`, keeps the files
// with its problem.
export function afterPage(
  preview: Preview & { kind: "ready" },
  outcome: Outcome<Difference>,
): Preview | { kind: "again" } {
  if (!outcome.ok) {
    const { status, type } = outcome.problem
    if (status === 503 && type === UNAVAILABLE) return { kind: "again" }
    return { ...preview, problem: outcome.problem }
  }
  const page = outcome.data
  if (page.running !== preview.running || page.tag !== preview.tag) return { kind: "again" }
  return { ...preview, files: [...preview.files, ...page.files], next: page.next ?? null, problem: null }
}

// The tag that the rollback sends in If-Match: the tag of the list, where
// the preview compared with the same running revision. A preview of another
// running revision gives none, because the rollback would also undo changes
// that the list does not show. Where the server shows no
// preview, the tag of the list goes, as before. While the preview reads, or
// after it failed, there is none, and "Roll back" waits.
export function previewTag(preview: Preview, listed: Listed | null): string | null {
  if (listed === null) return null
  if (preview.kind === "ready") return preview.tag === listed.tag ? listed.tag : null
  if (preview.kind === "unknown") return listed.tag
  return null
}

// "Revision 45 runs now. The list shows revision 43. Read the list again to
// see the changes in between." Null where the preview and the list agree.
// The same number with another tag means that a restore brought the number
// back with other content. Then the line says only that the list is out of
// date.
export function staleList(preview: Preview, listed: Listed | null): Phrase | null {
  if (preview.kind !== "ready" || listed === null || preview.tag === listed.tag) return null
  if (preview.running === listed.revision) return { key: "revisions.preview.outOfDate", values: {} }
  return { key: "revisions.preview.staleList", values: { running: preview.running, listed: listed.revision } }
}

// A value as the preview shows it: the JSON of the value, as the server
// gives it, so a string keeps its quotes and a list its brackets. An absent
// value means that the default applies.
export type ValueText = string | Phrase

export type SettingLine = { setting: string; now: ValueText; after: ValueText }

// One file of the preview: the line of the file, in the words of the What
// column, and its settings. `settings` is null for a master file such as
// records.zone, and for a file whose text does not read.
export type PreviewFile = { line: FileLine; settings: SettingLine[] | null }

const VERBS = new Set(["added", "replaced", "removed"])

const DEFAULT: Phrase = { key: "revisions.preview.default", values: {} }

export function previewFiles(files: readonly FileDifference[]): PreviewFile[] {
  return files.map((change) => ({
    line: fileLineOf(change),
    settings:
      change.settings?.map((difference) => ({
        setting: difference.setting,
        now: valueText(difference.running),
        after: valueText(difference.restored),
      })) ?? null,
  }))
}

// The line of a file with its settings under it, so the line names no setting: "Changed server.toml".
export function fileLineOf({
  file,
  change,
  settings,
}: Pick<FileDifference, "file" | "change"> & { settings?: unknown[] }): FileLine {
  if (settings !== undefined && settings.length === 0 && change === "replaced") {
    return { text: { key: "revisions.change.layout", values: { file } }, more: null }
  }
  const verb = VERBS.has(change) ? change : "other"
  const values: Record<string, string> = verb === "other" ? { file, change } : { file }
  return { text: { key: `revisions.change.${verb}`, values }, more: null }
}

export function valueText(value: unknown): ValueText {
  return value === undefined ? DEFAULT : jsonText(value)
}

// JSON on one line, with a space after each comma, so a list breaks between
// its items: ["10.0.0.0/8", "192.168.0.0/16"].
export function jsonText(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(jsonText).join(", ")}]`
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value).map(([key, item]) => `${JSON.stringify(key)}: ${jsonText(item)}`)
    return entries.length === 0 ? "{}" : `{ ${entries.join(", ")} }`
  }
  return JSON.stringify(value)
}

// "Compared with revision 43, which runs now."
export function comparedPhrase(preview: Preview & { kind: "ready" }): Phrase {
  return { key: "revisions.preview.compared", values: { running: preview.running } }
}
