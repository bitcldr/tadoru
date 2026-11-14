// The rules of the cache page: a name that the server wrote, the labels of
// the breadcrumb, the keys of an entry, the question and the toast of a
// flush, and the keys of the query string. The A-label of a typed name is
// toAsciiName of lib/dns-name.ts. The design is in
// docs/02-monitor/04-cache.md. The component calls `t`, so this file gives
// keys of common.json and no English.
import type { CacheView, EntryKind, FlushCounts, FlushTarget, ValidationState } from "../../lib/api/cache.ts"
import type { Problem } from "../../lib/api/problem.ts"
import type { Translate } from "../../lib/feedback/problem-message.ts"
import { type AsciiName, nameLabels, ROOT, toAsciiName } from "../../lib/dns-name.ts"
import { spanParts } from "../../lib/format.ts"
import { textKeys } from "../../lib/nav-target.ts"
import type { Phrase } from "../../lib/phrase.ts"

// One link of the breadcrumb: the label to show, and the name it opens.
export type Crumb = { label: string; name: string }

export type ValidationWord = Phrase & { color: "pine" | "crimson" | null }

const INVALID: AsciiName = { ok: false }

// Printable ASCII with no space: the bytes of a name in the presentation
// form that the server writes.
const PRESENTATION = /^[\x21-\x7e]+$/

// A name that the server wrote, such as a label of "Names below". The
// server writes a byte that is not printable as an escape such as \032, and
// a label can hold a character that toAsciiName refuses. Such a name goes to
// the server as it is, with no URL API, so nothing changes it. A name of
// printable ASCII whose labels read in the text form passes, the root and a
// trailing dot included. The server checks the rest.
//
// The length of the name is the count of nameLabels, in the octets of the
// wire form, as the server counts it (decision 555). A name with no escape
// passes at 253 characters without the trailing dot, and fails at 254, as
// before. A name with escapes is longer
// in characters than in octets, and passes up to its 255 octets.
export function serverName(text: string): AsciiName {
  if (text === ROOT) return { ok: true, name: ROOT }
  if (!PRESENTATION.test(text) || !nameLabels(text).ok) {
    return INVALID
  }
  return { ok: true, name: text }
}

// The crumbs of a name from the root down. Each crumb opens its own name,
// with a trailing dot, as the server writes names. A name that the text form
// refuses has no labels, so it gives the root alone: the page refuses such a
// name before it reads it.
export function crumbsOf(name: string): Crumb[] {
  const read = nameLabels(name)
  const labels = read.ok ? read.labels : []
  const crumbs: Crumb[] = [{ label: ROOT, name: ROOT }]
  for (let i = labels.length - 1; i >= 0; i--) {
    crumbs.push({ label: labels[i] ?? "", name: `${labels.slice(i).join(".")}.` })
  }
  return crumbs
}

// The crumbs of the breadcrumb: the names above the name, from the root
// down. The heading under the breadcrumb names the name itself, so the
// breadcrumb does not say it again. The root has nothing above it, so the
// page shows no breadcrumb there (decision 502).
export function crumbsAbove(name: string): Crumb[] {
  return crumbsOf(name).slice(0, -1)
}

// The flushes of one name that show beside its heading. "Flush all" beside
// the title flushes the whole cache.
export type NameFlush = "name" | "below"

// Each name has "Flush this name" and "Flush with below". At the root,
// "Flush with below" would flush the whole cache, the same as "Flush all",
// so only "Flush this name" shows there (decision 504).
export function nameFlushes(name: string): readonly NameFlush[] {
  return name === ROOT ? ["name"] : ["name", "below"]
}

// A time left, such as the TTL of an entry or the time left of a zone cut, as
// a key of common.json for each part: "23 h 56 min" for 86,200 seconds.
export function spanPhrases(seconds: number): Phrase[] {
  return spanParts(seconds).map(({ unit, count }) => ({ key: `cache.span.${unit}`, values: { n: count } }))
}

// The words of spanPhrases, joined with a space.
export function spanText(seconds: number, t: Translate): string {
  return spanPhrases(seconds)
    .map((part) => t(part.key, part.values))
    .join(" ")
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

// The SOA that came with a denial of the whole name, as one master file
// line, or null where the denial came with none. The server leaves the key
// out for such a denial (11.05 task 11 of the server). An empty line counts
// as none, so the page never draws a label over an empty record.
export function denialSoa(denial: { soa?: string | null }): string | null {
  return denial.soa || null
}

// Each DNSSEC state, in the order of the tip of the column DNSSEC, which
// says what each one means (the maintainer, 2026-11-07).
export const VALIDATION_STATES = [
  "secure",
  "insecure",
  "bogus",
  "indeterminate",
  "unchecked",
] as const satisfies readonly ValidationState[]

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

// The keys of the query string that the cache page reads (validateSearch):
// the name, the mark of a name that the server wrote, and the tab. A tab
// that does not show gives the default tab (features/cache/tabs.ts).
export function cacheSearch(search: Record<string, unknown>) {
  return textKeys(search, ["name", "server", "tab"])
}

// The link target of the cache page for a name. It carries no tab, so a
// link to another name opens that name on its own default tab. The root
// needs no query string. `fromServer` says that the server wrote the name.
// If toAsciiName would refuse it, `server=1` tells the page to read it with
// serverName.
export function cacheHref(name: string, fromServer = false) {
  const search: { name?: string; server?: string } = {}
  if (name !== ROOT) search.name = name
  if (name !== ROOT && fromServer && !toAsciiName(name).ok) search.server = "1"
  return { to: "/cache/", search } as const
}

// The name of a label below `parent`, as the list "Names below" opens it.
// The label comes from the server with its escapes, and a dot inside it is
// `\.`, so a dot in front of the parent still names one label.
export function childName(parent: string, label: string): string {
  return parent === ROOT ? `${label}.` : `${label}.${parent}`
}

// The view with the next page of "Names below" at its end. A page of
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
