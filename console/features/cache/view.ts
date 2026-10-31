// The rules of the cache page: the A-label of a name, the labels of the
// breadcrumb, the keys of an entry, and the question and the toast of a
// flush. The design is in docs/02-monitor/04-cache.md. The component calls
// `t`, so this file gives keys of common.json and no English.
import type { CacheView, EntryKind, FlushCounts, FlushTarget, ValidationState } from "../../lib/api/cache.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import type { Phrase } from "../../lib/phrase.ts"

export type AsciiName = { ok: true; name: string } | { ok: false; error: Phrase }

// One link of the breadcrumb: the label to show, and the name it opens.
export type Crumb = { label: string; name: string }

export type ValidationWord = Phrase & { color: "pine" | "crimson" | null }

// The name of the root of DNS. The page opens it when no name is given.
export const ROOT = "."

const INVALID: AsciiName = { ok: false, error: { key: "cache.nameInvalid", values: {} } }

// Characters that make the URL API cut the host or decode it, such as a
// path, a port, a user or a percent sign. A name with one is refused.
const CUTS_THE_HOST = /[\s/?#@:\\[\]%]/

// A last label that the URL API reads as a part of an IPv4 address: digits
// only, or "0x" and hex digits.
const NUMBER_LABEL = /^(\d+|0x[0-9a-f]*)$/i

// The longest label and the longest name of DNS (RFC 1035), in octets. The
// longest name holds no trailing dot here.
const MAX_LABEL = 63
const MAX_NAME = 253

// The name that the user typed, as the ASCII name that the server takes. A
// Unicode label becomes its A-label with the URL API. The root and a
// trailing dot stay. A last label of digits only is refused, because the URL
// API reads the host as an IPv4 address and can change it.
export function toAsciiName(text: string): AsciiName {
  const typed = text.trim()
  if (typed === ROOT) {
    return { ok: true, name: ROOT }
  }
  const dotted = typed.endsWith(".")
  const bare = dotted ? typed.slice(0, -1) : typed
  if (bare === "" || CUTS_THE_HOST.test(bare) || NUMBER_LABEL.test(bare.split(".").at(-1) ?? "")) {
    return INVALID
  }
  let host: string
  try {
    host = new URL(`http://${bare}`).hostname
  } catch {
    return INVALID
  }
  const labels = host.split(".")
  if (host.length > MAX_NAME || labels.some((label) => label === "" || label.length > MAX_LABEL)) {
    return INVALID
  }
  return { ok: true, name: dotted ? `${host}.` : host }
}

// Printable ASCII with no space: the bytes of a name in the presentation
// form that the server writes.
const PRESENTATION = /^[\x21-\x7e]+$/

// A name that the server wrote, such as a label of "Below this name". The
// server writes a byte that is not printable as an escape such as \032, and
// a label can hold a character that toAsciiName refuses. Such a name goes to
// the server as it is, with no URL API, so nothing changes it. A name of
// printable ASCII with no empty label and at most 254 characters passes, the
// root and a trailing dot included. The server checks the rest.
export function serverName(text: string): AsciiName {
  if (text === ROOT) return { ok: true, name: ROOT }
  const bare = text.endsWith(".") ? text.slice(0, -1) : text
  if (!PRESENTATION.test(text) || bare.length > MAX_NAME || bare.split(".").some((label) => label === "")) {
    return INVALID
  }
  return { ok: true, name: text }
}

// The crumbs of a name from the root down. Each crumb opens its own name,
// with a trailing dot, as the server writes names.
export function crumbsOf(name: string): Crumb[] {
  const labels = name.split(".").filter((label) => label !== "")
  const crumbs: Crumb[] = [{ label: ROOT, name: ROOT }]
  for (let i = labels.length - 1; i >= 0; i--) {
    crumbs.push({ label: labels[i] ?? "", name: `${labels.slice(i).join(".")}.` })
  }
  return crumbs
}

// The key of the line under the root. It names the list of the names below
// only when the page shows that list: with names below, or with names that
// the server hides.
export function rootHelp(view: Pick<CacheView, "below" | "names_hidden">): string {
  return view.names_hidden || view.below.length > 0 ? "cache.rootHelp" : "cache.rootHelpAlone"
}

const KIND_KEYS: Readonly<Record<string, string>> = {
  records: "cache.records",
  "no-records": "cache.noRecords",
  failed: "cache.failed",
}

// What an entry holds. A kind that a newer server sends shows as it comes.
export function entryWhat(kind: EntryKind): Phrase {
  const key = KIND_KEYS[kind]
  return key ? { key, values: {} } : { key: "cache.kindOther", values: { kind } }
}

// The part of the cache that holds an entry, when it is not the part of the
// whole name. The server names the part of a validating forwarder by its
// suffix, and names none for the main part of the cache.
export type EntryPart = { kind: "forward"; name: string } | { kind: "main" }

export function entryPart(entry: { forward?: string | null }, name: { forward?: string | null }): EntryPart | null {
  const own = entry.forward || null
  if (own === (name.forward || null)) return null
  return own ? { kind: "forward", name: own } : { kind: "main" }
}

const VALIDATION_COLORS: Readonly<Record<string, ValidationWord["color"]>> = {
  unchecked: null,
  secure: "pine",
  insecure: null,
  bogus: "crimson",
  indeterminate: null,
}

// The DNSSEC word of an entry: Secure in `pine`, Bogus in `crimson`, and the
// other states as words with no color.
export function validationOf(state: ValidationState): ValidationWord {
  const color = VALIDATION_COLORS[state]
  if (color === undefined) {
    return { key: "cache.validation.other", values: { state }, color: null }
  }
  return { key: `cache.validation.${state}`, values: {}, color }
}

// The question that `Ask` asks before a flush, and the key of its button,
// which has the words of the button that opened the question. A flush of
// everything says how many names the cache holds.
export function flushQuestion(target: FlushTarget, view: CacheView): { question: Phrase; button: string } {
  switch (target.kind) {
    case "name":
      return { question: { key: "cache.askName", values: { name: target.name } }, button: "cache.flushName" }
    case "below":
      return { question: { key: "cache.askBelow", values: { name: target.name } }, button: "cache.flushBelow" }
    case "all":
      return {
        question: { key: "cache.askAll", values: { count: view.totals.answers.names } },
        button: "cache.flushAll",
      }
  }
}

const FLUSH_PARTS: readonly (keyof FlushCounts)[] = ["answers", "tailored", "delegations", "links", "spans"]

// The parts of the toast after a flush, in the order of the server. A part
// of 0 is left out, so a flush of nothing gives no part.
export function flushSummary(counts: FlushCounts): Phrase[] {
  return FLUSH_PARTS.filter((part) => counts[part] > 0).map((part) => ({
    key: `cache.flushedPart.${part}`,
    values: { count: counts[part] },
  }))
}

// The words of the toast after a flush, such as "Cache flushed: 3 answers
// and 2 links of trust". The parts join in the form of the language. A flush
// that removed nothing says so.
export function flushedMessage(counts: FlushCounts, t: Translate, language: string): string {
  const parts = flushSummary(counts).map((part) => t(part.key, part.values))
  if (parts.length === 0) return t("cache.flushedNone")
  const joined = new Intl.ListFormat(language, { style: "long", type: "conjunction" }).format(parts)
  return t("cache.flushed", { parts: joined })
}

// The link target of the cache page for a name. The root needs no query
// string. `fromServer` says that the server wrote the name. If toAsciiName
// would refuse it, `server=1` tells the page to read it with serverName.
export function cacheHref(name: string, fromServer = false) {
  const search: { name?: string; server?: string } = {}
  if (name !== ROOT) search.name = name
  if (name !== ROOT && fromServer && !toAsciiName(name).ok) search.server = "1"
  return { to: "/cache/", search } as const
}

// The name of a label below `parent`, as the list "Below this name" opens it.
export function childName(parent: string, label: string): string {
  return parent === ROOT ? `${label}.` : `${label}.${parent}`
}

// The view with the next page of "Below this name" at its end. A page of
// another name belongs to an old read, and changes nothing.
export function appendBelow(view: CacheView, next: CacheView): CacheView {
  if (next.name !== view.name) return view
  return { ...view, below: [...view.below, ...next.below], more: next.more ?? null, names_hidden: next.names_hidden }
}

// The view of the pages of a read: the first page, with the labels of each next page at its end.
// A read with data has at least one page.
export function viewOf(pages: readonly CacheView[]): CacheView {
  return pages.reduce((view, next) => appendBelow(view, next))
}

// The problem of the alert above the totals, from the state of the query. A failed page of "Show
// more" has its toast instead. While "Read again" runs, the problem of the read before is old.
export function alertProblem(query: {
  error: Problem | null
  isFetchNextPageError: boolean
  isRefetching: boolean
}): Problem | null {
  return query.isFetchNextPageError || query.isRefetching ? null : query.error
}

// The server refuses a second browse or flush while one runs, with a 429.
export function isBusy(problem: Problem): boolean {
  return problem.status === 429
}

// How long the page waits after the first 429 of a read.
const BUSY_RETRY_MS = 1000

// A browse that the page stopped still runs on the server, so the next
// browse can get a 429. After the first 429 of a read, the page waits
// BUSY_RETRY_MS and reads once more. A second 429 shows.
export function busyRetryMs(problem: Problem, tries: number): number | null {
  return isBusy(problem) && tries === 0 ? BUSY_RETRY_MS : null
}
