// The parts of a donut and of its legend. The rules are in
// docs/02-monitor/02-overview.md.
import type { Hour, HourTransports } from "../../lib/api/stats.ts"
import { formatCount, formatShare } from "../../lib/format.ts"
import type { Phrase } from "../../lib/phrase.ts"
import { recordTypeInfoKey, responseCodeInfoKey } from "../../lib/query-rows.ts"
import { partsOf, SERIES, type SeriesKey } from "./series.ts"

export type DonutInput<Key extends string = string> = { key: Key; count: number }

// `percent` has one decimal, and the percents of one donut add up to 100.
export type DonutPart<Key extends string = string> = DonutInput<Key> & { percent: number }

// Every part, biggest first. A part of 0 is left out. The donut "How answered" of an older server
// has the four parts of the chart, in this order.
export function donutParts<Key extends string>(parts: readonly DonutInput<Key>[]): DonutPart<Key>[] {
  return withPercents(parts.filter((part) => part.count > 0).toSorted((a, b) => b.count - a.count))
}

// Every part, in the order given. A part of 0 is left out. A donut of categories, such as the
// record types, keeps one order, so each part keeps its place on the ring and its color (ADR-058).
export function fixedParts<Key extends string>(parts: readonly DonutInput<Key>[]): DonutPart<Key>[] {
  return withPercents(parts.filter((part) => part.count > 0))
}

function withPercents<Key extends string>(kept: readonly DonutInput<Key>[]): DonutPart<Key>[] {
  const tenths = tenthsOf(kept.map((part) => part.count))
  return kept.map((part, index) => ({ ...part, percent: (tenths[index] ?? 0) / 10 }))
}

// One row of what a part holds, in the popover of the part: its words or its code, its count, and
// a line that says what it is, where the row needs one.
export type GroupRow = { label: Phrase | string; count: number; info?: Phrase }

// A donut: its parts, and the number in its hole.
// `missing` is the count of queries that no part counts, where the donut knows it. `groups` gives
// the rows of a part that holds other parts, such as Cached, which holds the stale answers.
export type Donut<Key extends string = string> = {
  parts: DonutPart<Key>[]
  total: number
  missing?: number
  groups?: Partial<Record<Key, readonly GroupRow[]>>
}

// The "How answered" donut: the parts of the chart, summed over the range.
// Each part is keyed by its part of the chart, so it takes its words and its
// color from SERIES. The parts that wait for the server are not here.
//
// The hole gives the queries of the server, as the card "Queries" does. The
// percents are shares of the sum of the parts, which can be more: the server
// can count one query in two parts, such as a cached failure, and the
// Answered of an hour never goes below 0 (`partsOf`).
export function answeredDonut(hours: readonly Hour[]): Donut<SeriesKey> {
  const counts = SERIES.map(({ key }) => ({ key, count: 0 }))
  let total = 0
  for (const hour of hours) {
    const parts = partsOf(hour)
    for (const part of counts) part.count += parts[part.key]
    total += hour.queries
  }
  return { parts: donutParts(counts), total }
}

// The look of one part: its words, the line that says what it means, and its color. `color`
// fills the ring, and `swatch` is the class of the same color, for the legend and the tip.
// Tailwind finds a class name only when it is written in full. A code, such as the record type
// `AAAA`, is data and shows as it is. `facts` are the lines of the popover of the part under its
// meaning, such as what the part says about the server.
export type PartLook = {
  label: Phrase | string
  meaning: Phrase
  color: string
  swatch: string
  facts?: readonly Phrase[]
}

const phrase = (key: string): Phrase => ({ key, values: {} })

// The parts of "How answered" take the words and the colors of their parts of the chart (ADR-018).
export const ANSWER_LOOKS = Object.fromEntries(
  SERIES.map((series) => [
    series.key,
    { label: phrase(series.label), meaning: phrase(series.meaning), color: series.color, swatch: series.swatch },
  ]),
) as Record<SeriesKey, PartLook>

// The parts of "How answered" by source, in their order on the ring (decision 140, ADR-059). Each
// query has one source, so the parts add up to the queries.
export type SourceKey = "cached" | "authoritative" | "written" | "blocked" | "forwarded" | "resolved"

// Cached and Blocked keep the words and the colors of their parts of the chart. Cached holds the
// answers past their time to live and those made from proven denials too, so it says so. The other
// parts take neutral category shades (ADR-060). Each part keeps its shade and place on the ring.
// The words and counts of the legend name each part even where neighboring shades are close.
// Each part by source has its facts in its popover, from the words of the server for its count:
// what the part means in plain words, then an example of when it happens (decision 241). Cached
// also says what its kinds of answer are. Forwarded and Resolved say that an answer that fails the
// DNSSEC check counts in them. Written by this server has a line for each of three of its codes,
// each with its example.
const SOURCE_FACTS: Readonly<Partial<Record<SourceKey, readonly string[]>>> = {
  cached: ["fact", "kinds", "example"],
  forwarded: ["fact", "dnssec", "example"],
  resolved: ["fact", "dnssec", "example"],
  written: ["fact", "refused", "servfail", "formerr"],
}

const sourceFacts = (key: SourceKey) =>
  (SOURCE_FACTS[key] ?? ["fact", "example"]).map((name) => phrase(`overview.parts.${key}.${name}`))

const sourceLook = (key: SourceKey, look: { color: string; swatch: string }): PartLook => ({
  label: phrase(`overview.parts.${key}.label`),
  meaning: phrase(`overview.parts.${key}.meaning`),
  facts: sourceFacts(key),
  ...look,
})

export const SOURCE_LOOKS: Readonly<Record<SourceKey, PartLook>> = {
  cached: { ...ANSWER_LOOKS.cached, meaning: phrase("overview.parts.cached.meaning"), facts: sourceFacts("cached") },
  authoritative: sourceLook("authoritative", { color: "var(--category-1)", swatch: "bg-category-1" }),
  written: sourceLook("written", { color: "var(--category-2)", swatch: "bg-category-2" }),
  blocked: { ...ANSWER_LOOKS.blocked, facts: sourceFacts("blocked") },
  forwarded: sourceLook("forwarded", { color: "var(--category-5)", swatch: "bg-category-5" }),
  resolved: sourceLook("resolved", { color: "var(--category-4)", swatch: "bg-category-4" }),
}

const SOURCE_KEYS = Object.keys(SOURCE_LOOKS) as SourceKey[]

// The donut by source, `failed`, the SERVFAIL answers of the range, and `failures`, the answers of
// the range with any code of a failure, or null where an hour that an older build counted has none.
// A failure is a response code, not a source, so it is a line under the ring and not a part.
export type SourcesDonut = CountedDonut<SourceKey> & { failed: number; failures: number | null }

// The three kinds of answer that Cached holds, in the order of its popover: in its time to live
// (`cached`), past it (`stale`), and made from a denial proved before (`synthesized`).
const CACHED_KINDS = ["fresh", "stale", "synthesized"] as const

// The parts by source of the range. Cached sums `cached`, `stale` and `synthesized`. Written by this
// server is `local` less `authoritative`: the answers that the server wrote with no zone, such as
// its own REFUSED. An hour that an older build counted has no sources: its cached and blocked
// queries keep their parts, and the rest go to `missing`, as does what the sources of an hour do
// not cover.
export function sourcesDonut(hours: readonly Hour[]): SourcesDonut {
  const counts = new Map<SourceKey, number>(SOURCE_KEYS.map((key) => [key, 0]))
  const add = (key: SourceKey, count: number) => counts.set(key, (counts.get(key) ?? 0) + count)
  let missing = 0
  let failed = 0
  let failures: number | null = 0
  // The rows of Cached, where an hour of the range has sources. An older hour has its cached
  // answers alone, and they are all in their time to live.
  const cachedKinds = { fresh: 0, stale: 0, synthesized: 0 }
  let sourced = false
  for (const hour of hours) {
    failed += hour.failed
    failures = failures !== null && typeof hour.failures === "number" ? failures + hour.failures : null
    cachedKinds.fresh += hour.cached
    cachedKinds.stale += hour.stale ?? 0
    cachedKinds.synthesized += hour.synthesized ?? 0
    sourced ||= typeof hour.forwarded === "number"
    const parts: Record<SourceKey, number> =
      typeof hour.forwarded === "number"
        ? {
            cached: hour.cached + (hour.stale ?? 0) + (hour.synthesized ?? 0),
            authoritative: hour.authoritative ?? 0,
            written: Math.max(0, (hour.local ?? 0) - (hour.authoritative ?? 0)),
            blocked: hour.blocked,
            forwarded: hour.forwarded,
            resolved: hour.recursed ?? 0,
          }
        : { cached: hour.cached, authoritative: 0, written: 0, blocked: hour.blocked, forwarded: 0, resolved: 0 }
    let counted = 0
    for (const key of SOURCE_KEYS) {
      add(key, parts[key])
      counted += parts[key]
    }
    missing += Math.max(0, hour.queries - counted)
  }
  const donut = { ...countedDonut(counts, missing), failed, failures }
  if (!sourced || (counts.get("cached") ?? 0) === 0) return donut
  const rows = CACHED_KINDS.map((kind) => ({
    label: phrase(`overview.parts.cachedKinds.${kind}`),
    count: cachedKinds[kind],
  }))
  return { ...donut, groups: { cached: rows } }
}

// The line of the failed queries under the ring, or null where none failed. It counts every code
// of a failure, where each hour of the range has `failures`, and SERVFAIL alone where not.
export function failedPhrase({ failed, failures }: Pick<SourcesDonut, "failed" | "failures">): Phrase | null {
  if (failures !== null) return failures > 0 ? { key: "overview.parts.failures", values: { count: failures } } : null
  return failed > 0 ? { key: "overview.parts.failed", values: { count: failed } } : null
}

// The record types of the donut, in their order on the ring. Each other type goes to `other`,
// with the `other` of the server.
export type TypeKey = "A" | "AAAA" | "HTTPS" | "PTR" | "TXT" | "other"

const TYPE_KEYS: readonly TypeKey[] = ["A", "AAAA", "HTTPS", "PTR", "TXT"]

// The neutral category shades, in their fixed order on the ring (ADR-060), with Other last. Only
// the transports have six parts besides Other, so only they take the sixth shade (ADR-078).
// Tailwind finds a class name only when it is written in full, so each swatch is written out.
const CATEGORY = {
  1: { color: "var(--category-1)", swatch: "bg-category-1" },
  2: { color: "var(--category-2)", swatch: "bg-category-2" },
  3: { color: "var(--category-3)", swatch: "bg-category-3" },
  4: { color: "var(--category-4)", swatch: "bg-category-4" },
  5: { color: "var(--category-5)", swatch: "bg-category-5" },
  6: { color: "var(--category-6)", swatch: "bg-category-6" },
  other: { color: "var(--category-other)", swatch: "bg-category-other" },
} as const

// A record type is a code, shown as it is, with its plain description of the query log beside it.
// Its popover says what a record of the type holds, then when a device asks for it (decision 241).
const typeLook = (code: string, category: { color: string; swatch: string }): PartLook => ({
  label: code,
  meaning: phrase(`queries.path.typeInfo.${code}`),
  facts: [phrase(`overview.typeParts.facts.${code}`), phrase(`overview.typeParts.examples.${code}`)],
  ...category,
})

// The plain line of a record type in the rows of Other: its description of the query log, or a
// line that says it is a number with no name, such as `TYPE65280`, or a type that the console
// does not describe, such as one that a later server names.
export function typeInfo(name: string): Phrase {
  const key = recordTypeInfoKey(name)
  if (key) return phrase(key)
  return phrase(/^TYPE\d+$/.test(name) ? "overview.typeParts.numbered" : "overview.typeParts.unknown")
}

// The rows of Other in its popover: the five biggest names, the first by name in a tie, then the
// rest as one row, and the `other` of the server last: the types past the 32 most frequent of an
// hour, or the codes past the 16 most frequent. `info` gives the plain line of a name, and `words`
// is the part of common.json with the texts `more`, `serverOther` and `serverOtherInfo`, such as
// `overview.typeParts`.
const SHOWN_NAMES = 5

function otherRows(others: ReadonlyMap<string, number>, info: (name: string) => Phrase, words: string): GroupRow[] {
  const named = [...others]
    .filter(([name, count]) => name !== "other" && count > 0)
    .toSorted(([a, x], [b, y]) => y - x || a.localeCompare(b))
  const rows: GroupRow[] = named
    .slice(0, SHOWN_NAMES)
    .map(([name, count]) => ({ label: name, count, info: info(name) }))
  const rest = named.slice(SHOWN_NAMES)
  if (rest.length > 0) {
    const count = rest.reduce((sum, [, n]) => sum + n, 0)
    rows.push({ label: { key: `${words}.more`, values: { count: rest.length } }, count })
  }
  const server = others.get("other") ?? 0
  if (server > 0) {
    rows.push({ label: phrase(`${words}.serverOther`), count: server, info: phrase(`${words}.serverOtherInfo`) })
  }
  return rows
}

export const TYPE_LOOKS: Readonly<Record<TypeKey, PartLook>> = {
  A: typeLook("A", CATEGORY[1]),
  AAAA: typeLook("AAAA", CATEGORY[2]),
  HTTPS: typeLook("HTTPS", CATEGORY[3]),
  PTR: typeLook("PTR", CATEGORY[4]),
  TXT: typeLook("TXT", CATEGORY[5]),
  other: {
    label: phrase("overview.typeParts.other"),
    meaning: phrase("overview.typeParts.otherMeaning"),
    facts: [phrase("overview.typeParts.otherExample")],
    ...CATEGORY.other,
  },
}

// The response codes of the donut, in their order on the ring. Each other code goes to `other`,
// with the `other` of the server.
export type CodeKey = "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "FORMERR" | "other"

const CODE_KEYS: readonly CodeKey[] = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"]

// A response code is a code, shown as it is, with its plain description of the query log beside
// it. Its popover says what it means on this server, then when it comes, with the example of the
// query log where it has one (decision 241).
const codeLook = (code: string, category: { color: string; swatch: string }, facts: readonly Phrase[]): PartLook => ({
  label: code,
  meaning: phrase(`queries.path.rcodeInfo.${code}`),
  facts,
  ...category,
})

// The plain line of a response code in the rows of Other: its description of the query log, or a
// line that says it is a number with no name, such as `RCODE23`, or a code that the console does
// not describe, such as one that a later server names.
export function codeInfo(name: string): Phrase {
  const key = responseCodeInfoKey(name)
  if (key) return phrase(key)
  return phrase(/^RCODE\d+$/.test(name) ? "overview.codeParts.numbered" : "overview.codeParts.unknown")
}

export const CODE_LOOKS: Readonly<Record<CodeKey, PartLook>> = {
  NOERROR: codeLook("NOERROR", CATEGORY[1], [phrase("overview.codeParts.facts.NOERROR")]),
  NXDOMAIN: codeLook("NXDOMAIN", CATEGORY[2], [
    phrase("overview.codeParts.facts.NXDOMAIN"),
    phrase("queries.path.rcodeExample.NXDOMAIN"),
  ]),
  SERVFAIL: codeLook("SERVFAIL", CATEGORY[3], [
    phrase("overview.codeParts.facts.SERVFAIL"),
    phrase("queries.path.rcodeExample.SERVFAIL"),
  ]),
  REFUSED: codeLook("REFUSED", CATEGORY[4], [phrase("queries.path.rcodeExample.REFUSED")]),
  FORMERR: codeLook("FORMERR", CATEGORY[5], [phrase("queries.path.rcodeExample.FORMERR")]),
  other: {
    label: phrase("overview.codeParts.other"),
    meaning: phrase("overview.codeParts.otherMeaning"),
    facts: [phrase("overview.codeParts.otherExample")],
    ...CATEGORY.other,
  },
}

// The transports of the donut, by their names in `HourTransports`. A transport that a newer server
// adds fails the type check of TRANSPORT_LOOKS until it has its look. Until then, and on a console
// older than its server, such a transport goes to `other`, with its name in the popover.
export type TransportKey = keyof HourTransports
export type TransportPart = TransportKey | "other"

// The settings of the node where the server answers each transport, and the port that an address
// there takes where it names none. The server answers plain DNS on port 5300 by default, not 53.
// DNS over HTTPS also comes over plain HTTP from a proxy. DNS over HTTPS on HTTP/3 is `h3`, a
// transport of its own since server 11.05 task 21. A test holds each port to the description of
// its setting in the OpenAPI document.
export const TRANSPORT_LISTENERS: Readonly<Record<TransportKey, readonly { setting: string; port: number }[]>> = {
  udp: [{ setting: "listen", port: 5300 }],
  tcp: [{ setting: "listen", port: 5300 }],
  tls: [{ setting: "tls_listen", port: 853 }],
  https: [
    { setting: "https_listen", port: 443 },
    { setting: "http_listen", port: 8053 },
  ],
  h3: [{ setting: "http3_listen", port: 443 }],
  quic: [{ setting: "quic_listen", port: 853 }],
}

// A transport has a short name, such as DoT, a meaning that says what it is, and the facts of its
// popover: how it works in plain words, an example of a device that uses it (decision 241), then
// its settings and their ports. DNS over HTTPS has one fact for each of its two settings, and a
// last one that says that an hour of an older release holds its queries over HTTP/3 too.
const TRANSPORT_FACTS: Readonly<Partial<Record<TransportKey, readonly string[]>>> = {
  https: ["about", "example", "fact", "proxyFact", "olderFact"],
}

const transportLook = (key: TransportKey, category: { color: string; swatch: string }) => {
  const values = Object.fromEntries(TRANSPORT_LISTENERS[key].map(({ setting, port }) => [setting, String(port)]))
  return {
    label: phrase(`overview.transportParts.${key}.label`),
    meaning: phrase(`overview.transportParts.${key}.meaning`),
    facts: (TRANSPORT_FACTS[key] ?? ["about", "example", "fact"]).map((name) => ({
      key: `overview.transportParts.${key}.${name}`,
      values,
    })),
    ...category,
  }
}

export const TRANSPORT_LOOKS: Readonly<Record<TransportPart, PartLook & { label: Phrase }>> = {
  udp: transportLook("udp", CATEGORY[1]),
  tcp: transportLook("tcp", CATEGORY[2]),
  tls: transportLook("tls", CATEGORY[3]),
  https: transportLook("https", CATEGORY[4]),
  h3: transportLook("h3", CATEGORY[5]),
  quic: transportLook("quic", CATEGORY[6]),
  other: {
    label: phrase("overview.transportParts.other.label"),
    meaning: phrase("overview.transportParts.other.meaning"),
    ...CATEGORY.other,
  },
}

// The transports in their order on the ring, the order of TRANSPORT_LOOKS, Other last.
const TRANSPORT_PARTS = Object.keys(TRANSPORT_LOOKS) as TransportPart[]

// Each donut of categories with its looks and the key of its line of the queries with no part, so
// the page gives each donut its own words.
export const TYPES_DONUT = { looks: TYPE_LOOKS, missingKey: "overview.typeParts.missing" } as const
export const CODES_DONUT = { looks: CODE_LOOKS, missingKey: "overview.codeParts.missing" } as const
export const TRANSPORT_DONUT = { looks: TRANSPORT_LOOKS, missingKey: "overview.transportParts.missing" } as const
export const SOURCES_DONUT = { looks: SOURCE_LOOKS, missingKey: "overview.parts.missing" } as const

// The donut that "How answered" shows. While the OpenAPI document loads, it shows gray bars. A
// server without the sources (the probe `answerParts` waits) gives the four parts of the chart, with
// the line that names the parts that wait. Otherwise the parts by source, with the line of the
// failed queries where some failed. `failedLink` is true where that line counts every failure, so
// the page links it to the failed queries of the query log. `donut` is undefined until the hours
// are read.
export type HowAnswered =
  | { kind: "loading" }
  | { kind: "chart"; donut: Donut<SeriesKey> | undefined; looks: typeof ANSWER_LOOKS; note: Phrase }
  | {
      kind: "sources"
      donut: SourcesDonut | undefined
      looks: typeof SOURCE_LOOKS
      missingKey: string
      note: Phrase | null
      failedLink: boolean
    }

export function howAnswered(view: "loading" | "waiting" | "ready", hours: readonly Hour[] | undefined): HowAnswered {
  if (view === "loading") return { kind: "loading" }
  if (view === "waiting") {
    return {
      kind: "chart",
      donut: hours && answeredDonut(hours),
      looks: ANSWER_LOOKS,
      note: phrase("overview.donut.waitingParts"),
    }
  }
  const donut = hours && sourcesDonut(hours)
  const note = donut ? failedPhrase(donut) : null
  return { kind: "sources", donut, ...SOURCES_DONUT, note, failedLink: note?.key === "overview.parts.failures" }
}

// A donut of categories: its parts, the queries in its hole, which are the sum of its parts, and
// `missing`, the queries that the hours count in no part.
export type CountedDonut<Key extends string> = Donut<Key> & { missing: number }

// The record types of the range. An hour that an older build counted has no `qtypes`, so its
// queries go to `missing`. Within an hour, the types sum to its queries.
export function typesDonut(hours: readonly Hour[]): CountedDonut<TypeKey> {
  return namedDonut(
    hours,
    (hour) => hour.qtypes,
    TYPE_KEYS,
    (others) => otherRows(others, typeInfo, "overview.typeParts"),
  )
}

// The response codes of the range. An hour that an older build counted has no `rcodes`, so its
// queries go to `missing`. Within an hour, the codes sum to its queries.
export function codesDonut(hours: readonly Hour[]): CountedDonut<CodeKey> {
  return namedDonut(
    hours,
    (hour) => hour.rcodes,
    CODE_KEYS,
    (others) => otherRows(others, codeInfo, "overview.codeParts"),
  )
}

// A donut of the counts by name of each hour, such as the record types: a part for each of `keys`,
// in their order, and `other` for every other name, with the `other` of the server. `rows` gives
// the rows of Other from its names and their counts.
function namedDonut<Key extends string>(
  hours: readonly Hour[],
  countsOf: (hour: Hour) => Readonly<Record<string, number>> | null | undefined,
  keys: readonly Key[],
  rows: (others: ReadonlyMap<string, number>) => GroupRow[],
): CountedDonut<Key | "other"> {
  const counts = new Map<Key | "other", number>([...keys, "other" as const].map((key) => [key, 0]))
  // The names of Other, with the `other` of the server, for the rows of its popover.
  const others = new Map<string, number>()
  let missing = 0
  for (const hour of hours) {
    const named = countsOf(hour)
    if (!named) {
      missing += hour.queries
      continue
    }
    for (const [name, count] of Object.entries(named)) {
      const key = (keys as readonly string[]).includes(name) ? (name as Key) : "other"
      counts.set(key, (counts.get(key) ?? 0) + count)
      if (key === "other") others.set(name, (others.get(name) ?? 0) + count)
    }
  }
  return withOthers(countedDonut(counts, missing), rows(others))
}

// The transports of the range. A question of an older build, or one written with
// `store_clients` off, has no transport, so the queries of an hour that its transports do not
// cover go to `missing`, and so do all the queries of an hour with no `transports`.
// A transport that the console does not know goes to `other`, and its name and count are the rows
// of the popover of Other.
export function transportsDonut(hours: readonly Hour[]): CountedDonut<TransportPart> {
  const counts = new Map<TransportPart, number>(TRANSPORT_PARTS.map((key) => [key, 0]))
  const others = new Map<string, number>()
  let missing = 0
  for (const hour of hours) {
    const transports = hour.transports
    if (!transports) {
      missing += hour.queries
      continue
    }
    let counted = 0
    for (const [name, count] of Object.entries(transports)) {
      if (typeof count !== "number") continue
      const key =
        name !== "other" && (TRANSPORT_PARTS as readonly string[]).includes(name) ? (name as TransportKey) : "other"
      counts.set(key, (counts.get(key) ?? 0) + count)
      if (key === "other" && count > 0) others.set(name, (others.get(name) ?? 0) + count)
      counted += count
    }
    missing += Math.max(0, hour.queries - counted)
  }
  const rows = [...others]
    .toSorted(([a, x], [b, y]) => y - x || a.localeCompare(b))
    .map(([label, count]): GroupRow => ({ label, count }))
  return withOthers(countedDonut(counts, missing), rows)
}

// The donut with the rows of its Other, where Other has some.
function withOthers<Key extends string>(donut: CountedDonut<Key>, rows: readonly GroupRow[]): CountedDonut<Key> {
  if (rows.length === 0) return donut
  return { ...donut, groups: { ...donut.groups, other: rows } as Partial<Record<Key, readonly GroupRow[]>> }
}

function countedDonut<Key extends string>(counts: ReadonlyMap<Key, number>, missing: number): CountedDonut<Key> {
  const parts = fixedParts([...counts].map(([key, count]) => ({ key, count })))
  return { parts, total: parts.reduce((sum, part) => sum + part.count, 0), missing }
}

// What one part shows in its row of the legend and in its tip. `count` and `share` are the
// number and the percent, in the forms of the language, such as "48,210" and "18.0%". A part too
// small for one tenth of a percent shows "<0.1%", so a part that is there never reads as "0.0%".
// `facts` are the lines of its popover under the meaning, none where the look has none.
export type PartDetail = Pick<PartLook, "label" | "meaning" | "swatch"> & {
  key: string
  count: string
  share: string
  facts: readonly Phrase[]
}

export function partDetail(part: DonutPart, look: PartLook, lang: string): PartDetail {
  const { label, meaning, swatch, facts = [] } = look
  const share =
    part.count > 0 && part.percent === 0 ? `<${formatShare(0.1, 100, lang)}` : formatShare(part.percent, 100, lang)
  return { key: part.key, label, meaning, swatch, count: formatCount(part.count, lang), share, facts }
}

// The part whose popover is open after a row asks to open or to close (decision 216). A row that
// opens takes the place of another. A row that closes clears only itself, so the close of the old
// popover, which can come after the open of the new one, keeps the new one.
export function openedAfter(now: string | null, key: string, open: boolean): string | null {
  if (open) return key
  return now === key ? null : now
}

// The part that the ring and the legend light: the part under the pointer, or else the part of
// the open popover. A part that left the ring, such as one that fell to 0 at a poll, lights
// nothing, so the other parts do not fade with no part lit. Its popover closes too, because the
// page draws it open only where `openPart` gives its key.
export function openPart(parts: readonly DonutPart[], opened: string | null): string | null {
  return opened !== null && parts.some((part) => part.key === opened) ? opened : null
}

export function litPart(parts: readonly DonutPart[], pointed: string | null, opened: string | null): string | null {
  return pointed ?? openPart(parts, opened)
}

// Each count as tenths of a percent, so that they add up to exactly 1,000.
// Each one is first rounded down. The tenths that are left go to the counts
// with the biggest remainders, the first count winning a tie.
function tenthsOf(counts: readonly number[]): number[] {
  const total = counts.reduce((sum, count) => sum + count, 0)
  if (total === 0) return counts.map(() => 0)
  const exact = counts.map((count) => (count * 1000) / total)
  const tenths = exact.map(Math.floor)
  let left = 1000 - tenths.reduce((sum, tenth) => sum + tenth, 0)
  const order = exact
    .map((value, index) => ({ index, remainder: value - Math.floor(value) }))
    .toSorted((a, b) => b.remainder - a.remainder)
  for (const { index } of order) {
    if (left === 0) break
    tenths[index] = (tenths[index] ?? 0) + 1
    left -= 1
  }
  return tenths
}

// The line of the queries that a donut counts in no part, or null where it counts them all. `key`
// has a form for one, `_one`, and for more.
export function missingPhrase(key: string, missing: number): Phrase | null {
  return missing > 0 ? { key, values: { count: missing } } : null
}

// The line of a donut for a screen reader: the queries of the hole, "in all" where every query
// has a part, and the biggest part with its percent, the first in the order of the parts in a tie.
// Null for a donut with no part.
export type DonutSummary = { total: Phrase; biggest: { label: Phrase | string; share: string } }

export function donutSummary<Key extends string>(
  donut: Donut<Key>,
  looks: Readonly<Record<Key, PartLook>>,
  missing: number,
  lang: string,
): DonutSummary | null {
  const biggest = donut.parts.reduce<DonutPart<Key> | undefined>(
    (best, part) => (best && best.count >= part.count ? best : part),
    undefined,
  )
  if (!biggest) return null
  const { label, share } = partDetail(biggest, looks[biggest.key], lang)
  const key = missing > 0 ? "overview.donut.counted" : "overview.donut.total"
  return { total: { key, values: { count: donut.total } }, biggest: { label, share } }
}
