import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import {
  ANSWER_LOOKS,
  answeredDonut,
  CODE_LOOKS,
  codeInfo,
  CODES_DONUT,
  codesDonut,
  type DonutPart,
  donutParts,
  donutSummary,
  failedPhrase,
  howAnswered,
  litPart,
  missingPhrase,
  openedAfter,
  openPart,
  partDetail,
  SOURCE_LOOKS,
  SOURCES_DONUT,
  sourcesDonut,
  TRANSPORT_DONUT,
  TRANSPORT_LISTENERS,
  TRANSPORT_LOOKS,
  transportsDonut,
  TYPES_DONUT,
  typeInfo,
  TYPE_LOOKS,
  typesDonut,
} from "../../../features/overview/donuts.ts"
import { overviewCards } from "../../../features/overview/card-data.ts"
import { recordTypeInfoKey } from "../../../lib/query-rows.ts"
import { SERIES } from "../../../features/overview/series.ts"
import { english } from "../../helpers.ts"

function tenthsOf(parts: readonly DonutPart[]): number {
  return parts.reduce((sum, part) => sum + Math.round(part.percent * 10), 0)
}

function hour(index: number, counts: Partial<Hour>): Hour {
  return {
    hour: index * 3_600_000,
    queries: 0,
    blocked: 0,
    cached: 0,
    failed: 0,
    counting: false,
    behind: false,
    p50_us: 0,
    p95_us: 0,
    p99_us: 0,
    ...counts,
  }
}

test("donutParts keeps every part, biggest first", () => {
  const input = [
    { key: "a", count: 10 },
    { key: "b", count: 40 },
    { key: "c", count: 20 },
    { key: "d", count: 5 },
    { key: "e", count: 15 },
    { key: "f", count: 10 },
  ]
  const parts = donutParts(input)
  assert.deepEqual(
    parts.map((part) => part.key),
    ["b", "c", "e", "a", "f", "d"],
  )
  assert.deepEqual(
    parts.map((part) => part.percent),
    [40, 20, 15, 10, 10, 5],
  )
})

test("donutParts leaves out a part of 0", () => {
  const parts = donutParts([
    { key: "a", count: 0 },
    { key: "b", count: 3 },
    { key: "c", count: 0 },
  ])
  assert.deepEqual(parts, [{ key: "b", count: 3, percent: 100 }])
})

test("the percents add up to 100 with one decimal", () => {
  const thirds = donutParts([
    { key: "a", count: 1 },
    { key: "b", count: 1 },
    { key: "c", count: 1 },
  ])
  assert.equal(tenthsOf(thirds), 1000)
  assert.deepEqual(
    thirds.map((part) => part.percent),
    [33.4, 33.3, 33.3],
  )
  const odd = donutParts([1, 2, 3, 4, 5, 6, 7, 8, 9].map((count, index) => ({ key: `k${index}`, count })))
  assert.equal(tenthsOf(odd), 1000)
})

test("donutParts gives no parts when all are 0", () => {
  assert.deepEqual(donutParts([]), [])
  assert.deepEqual(donutParts([{ key: "a", count: 0 }]), [])
})

test("the How answered parts sum the hours by answer", () => {
  const hours = [
    hour(0, { queries: 100, cached: 40, blocked: 10, failed: 0 }),
    // A cached failure counts twice, so answered of this hour is 0.
    hour(1, { queries: 10, cached: 6, blocked: 2, failed: 4 }),
  ]
  const { parts } = answeredDonut(hours)
  assert.deepEqual(
    parts.map((part) => [part.key, part.count]),
    [
      ["answered", 50],
      ["cached", 46],
      ["blocked", 12],
      ["failed", 4],
    ],
  )
  assert.equal(tenthsOf(parts), 1000)
})

test("the How answered parts leave out an answer of 0", () => {
  const { parts } = answeredDonut([hour(0, { queries: 8, cached: 8 })])
  assert.deepEqual(parts, [{ key: "cached", count: 8, percent: 100 }])
})

test("partDetail gives the words, the number and the percent of a part", () => {
  const [answered, cached] = answeredDonut([hour(0, { queries: 48_210, cached: 8_678, blocked: 0, failed: 0 })]).parts
  assert.deepEqual(partDetail(answered as DonutPart, ANSWER_LOOKS.answered, "en"), {
    key: "answered",
    label: { key: "overview.series.answered", values: {} },
    meaning: { key: "overview.meaning.answered", values: {} },
    swatch: "bg-series-answered",
    count: "39,532",
    share: "82.0%",
    facts: [],
  })
  assert.equal(partDetail(cached as DonutPart, ANSWER_LOOKS.cached, "en").share, "18.0%")
  assert.equal(partDetail(cached as DonutPart, ANSWER_LOOKS.cached, "de").count, "8.678")
})

test("each part of How answered has a meaning", () => {
  for (const series of SERIES) {
    const detail = partDetail({ key: series.key, count: 1, percent: 100 }, ANSWER_LOOKS[series.key], "en")
    const meaning = detail.meaning
    assert.equal(typeof english(meaning.key), "string", meaning.key)
    assert.notDeepEqual(meaning, detail.label)
  }
})

test("a part below one tenth of a percent shows <0.1%, never 0.0%", () => {
  const { parts } = answeredDonut([hour(0, { queries: 100_000, failed: 3 })])
  const failed = parts.find((part) => part.key === "failed")
  assert.equal(failed?.percent, 0)
  assert.equal(partDetail(failed as DonutPart, ANSWER_LOOKS.failed, "en").share, "<0.1%")
  // One tenth is shown as it is.
  assert.equal(partDetail({ key: "failed", count: 1, percent: 0.1 }, ANSWER_LOOKS.failed, "en").share, "0.1%")
})

test("the hole gives the queries of the server, as the card does", () => {
  assert.equal(answeredDonut([]).total, 0)
  // A cached failure is in two parts: the parts add up to 12, the queries are 10.
  const twice = answeredDonut([hour(0, { queries: 10, cached: 6, blocked: 2, failed: 4 })])
  assert.equal(
    twice.parts.reduce((sum, part) => sum + part.count, 0),
    12,
  )
  assert.equal(twice.total, 10)
  // An hour whose counts pass its queries gives an Answered of 0, not below.
  const clamped = answeredDonut([
    hour(0, { queries: 5, cached: 5, blocked: 3, failed: 2 }),
    hour(1, { queries: 20, cached: 4 }),
  ])
  assert.equal(clamped.parts.find((part) => part.key === "answered")?.count, 16)
  assert.equal(clamped.total, 25)
})

test("the hole gives the same number as the card Queries", () => {
  const hours = [
    hour(0, { queries: 100, cached: 40, blocked: 10, failed: 0 }),
    hour(1, { queries: 10, cached: 6, blocked: 2, failed: 4 }),
    hour(2, { queries: 5, cached: 5, blocked: 3, failed: 2 }),
  ]
  assert.equal(answeredDonut(hours).total, overviewCards(hours).queries)
})

// The record types of the range: A, AAAA, HTTPS, PTR and TXT, and Other for the rest, in this
// order, so each type keeps its color and its place on the ring.
test("typesDonut sums the record types of the hours, in a fixed order with Other last", () => {
  const donut = typesDonut([
    hour(0, { queries: 100, qtypes: { A: 50, AAAA: 30, SVCB: 5, other: 1, HTTPS: 14 } }),
    hour(1, { queries: 20, qtypes: { A: 10, MX: 6, TXT: 4 } }),
  ])
  assert.deepEqual(
    donut.parts.map(({ key, count }) => [key, count]),
    [
      ["A", 60],
      ["AAAA", 30],
      ["HTTPS", 14],
      ["TXT", 4],
      ["other", 12],
    ],
  )
  assert.equal(tenthsOf(donut.parts), 1000)
  assert.equal(donut.total, 120)
  assert.equal(donut.missing, 0)
})

// An hour that an older build counted has no `qtypes`. Its queries are in no part, and the
// donut says how many.
test("typesDonut counts the queries of the hours without record types apart", () => {
  const donut = typesDonut([hour(0, { queries: 40 }), hour(1, { queries: 10, qtypes: { A: 10 } }), hour(2, {})])
  assert.deepEqual(donut.parts, [{ key: "A", count: 10, percent: 100 }])
  assert.equal(donut.total, 10)
  assert.equal(donut.missing, 40)
  assert.deepEqual(typesDonut([]), { parts: [], total: 0, missing: 0 })
})

test("each part of the record types has words, a meaning and a neutral category color", () => {
  for (const look of Object.values(TYPE_LOOKS)) {
    if (typeof look.label !== "string") assert.equal(typeof english(look.label.key), "string", look.label.key)
    assert.equal(typeof english(look.meaning.key), "string", look.meaning.key)
    assert.match(look.color, /^var\(--category-(1|2|3|4|5|other)\)$/)
    assert.equal(look.swatch, `bg-${look.color.slice(6, -1)}`)
  }
  // The record types are codes, shown as they are, with their plain description beside them.
  assert.equal(TYPE_LOOKS.AAAA.label, "AAAA")
  assert.equal(english(TYPE_LOOKS.AAAA.meaning.key), "IPv6 address")
  // Each category keeps its shade in the order of the ring, Other last.
  assert.deepEqual(
    Object.values(TYPE_LOOKS).map((look) => look.color),
    ["1", "2", "3", "4", "5", "other"].map((slot) => `var(--category-${slot})`),
  )
  const css = readFileSync(new URL("../../../app/globals.css", import.meta.url), "utf8")
  for (const slot of ["1", "2", "3", "4", "5", "6", "other"]) {
    assert.equal(css.match(new RegExp(`--category-${slot}: #[0-9a-f]{6};`, "g"))?.length, 2, slot)
    assert.match(css, new RegExp(`--color-category-${slot}: var\\(--category-${slot}\\);`))
  }
})

test("category shades stay neutral and ordered in both themes", () => {
  const css = readFileSync(new URL("../../../app/globals.css", import.meta.url), "utf8")
  const slots = ["1", "2", "3", "4", "5", "6", "other"]
  const channels = slots.map((slot) => {
    const values = [...css.matchAll(new RegExp(`--category-${slot}: #([0-9a-f]{6});`, "g"))]
    assert.equal(values.length, 2, slot)
    return values.map(([, hex]) => {
      assert.ok(hex, `${slot}: missing color value`)
      const red = Number.parseInt(hex.slice(0, 2), 16)
      const green = Number.parseInt(hex.slice(2, 4), 16)
      const blue = Number.parseInt(hex.slice(4, 6), 16)
      assert.equal(red, green, `${slot}: #${hex} has a hue`)
      assert.equal(green, blue, `${slot}: #${hex} has a hue`)
      return red
    })
  })
  for (let index = 1; index < channels.length; index++) {
    const current = channels[index]
    const previous = channels[index - 1]
    assert.ok(current && previous, "each shade has its preceding shade")
    const [light, dark] = current
    const [previousLight, previousDark] = previous
    assert.ok(light !== undefined && dark !== undefined, "each shade has light and dark theme values")
    assert.ok(previousLight !== undefined && previousDark !== undefined, "preceding shade has both theme values")
    assert.ok(light > previousLight, "light shades grow lighter in ring order")
    assert.ok(dark < previousDark, "dark shades grow darker in ring order")
  }
})

test("each part of a donut gives its words through the look of its donut", () => {
  const detail = partDetail({ key: "other", count: 3, percent: 2.5 }, TYPE_LOOKS.other, "en")
  assert.deepEqual(detail.label, { key: "overview.typeParts.other", values: {} })
  assert.equal(detail.share, "2.5%")
  assert.equal(partDetail({ key: "A", count: 3, percent: 2.5 }, TYPE_LOOKS.A, "en").label, "A")
})

// The ring is hidden from a screen reader, and the legend holds its words. A line for a screen
// reader sums the donut up: its queries, and its biggest part.
test("donutSummary gives the queries in all and the biggest part with its percent", () => {
  const donut = typesDonut([hour(0, { queries: 10, qtypes: { A: 3, AAAA: 7 } })])
  assert.deepEqual(donutSummary(donut, TYPE_LOOKS, 0, "en"), {
    total: { key: "overview.donut.total", values: { count: 10 } },
    biggest: { label: "AAAA", share: "70.0%" },
  })
  const answered = answeredDonut([hour(0, { queries: 4, cached: 3 })])
  assert.deepEqual(donutSummary(answered, ANSWER_LOOKS, 0, "en")?.biggest, {
    label: { key: "overview.series.cached", values: {} },
    share: "75.0%",
  })
})

test("donutSummary takes the first part in the order of the parts in a tie", () => {
  const donut = typesDonut([hour(0, { queries: 10, qtypes: { AAAA: 5, A: 5 } })])
  assert.equal(donutSummary(donut, TYPE_LOOKS, 0, "en")?.biggest.label, "A")
})

test("donutSummary is null for a donut with no part", () => {
  assert.equal(donutSummary(typesDonut([]), TYPE_LOOKS, 0, "en"), null)
  assert.equal(donutSummary(typesDonut([hour(0, { queries: 9 })]), TYPE_LOOKS, 9, "en"), null)
})

// Where some queries have no part, the hole is not all the queries, so the line does not say "in
// all".
test("donutSummary says the ring counts its queries where some queries have no part", () => {
  const donut = typesDonut([hour(0, { queries: 6, qtypes: { A: 6 } }), hour(1, { queries: 4 })])
  assert.deepEqual(donutSummary(donut, TYPE_LOOKS, donut.missing, "en")?.total, {
    key: "overview.donut.counted",
    values: { count: 6 },
  })
  assert.match(english("overview.donut.total") as string, /in all/)
  assert.doesNotMatch(english("overview.donut.counted") as string, /in all/)
})

test("missingPhrase gives the line of the missing queries, with its count, only where there are some", () => {
  assert.equal(missingPhrase("overview.typeParts.missing", 0), null)
  assert.deepEqual(missingPhrase("overview.typeParts.missing", 1), {
    key: "overview.typeParts.missing",
    values: { count: 1 },
  })
  // i18next picks the form for one by the count.
  assert.equal(
    english("overview.typeParts.missing_one"),
    "{{count, number}} query has no record type. An older Tadoru release counted it, but not by record type.",
  )
  assert.equal(
    english("overview.typeParts.missing"),
    "{{count, number}} queries have no record type. An older Tadoru release counted them, but not by record type.",
  )
  for (const key of ["overview.donut.total", "overview.donut.counted"]) {
    assert.equal(typeof english(`${key}_one`), "string", key)
    assert.equal(typeof english(key), "string", key)
  }
})

// Tailwind writes a class only where the source holds its whole name, so each swatch of a look
// is a literal of the source.
test("each swatch of a donut is written out in full in the source", () => {
  const source = readFileSync(new URL("../../../features/overview/donuts.ts", import.meta.url), "utf8")
  for (const look of Object.values(TYPE_LOOKS)) {
    assert.ok(source.includes(`swatch: "${look.swatch}"`), look.swatch)
  }
  const series = readFileSync(new URL("../../../features/overview/series.ts", import.meta.url), "utf8")
  for (const look of Object.values(ANSWER_LOOKS)) {
    assert.ok(series.includes(`swatch: "${look.swatch}"`), look.swatch)
  }
})

// Decision 216: the popover of a record type says what a record of that type holds. Decision 241:
// then an example of when a device asks for it.
test("each record type of the ring has a fact and an example for its popover, with their text", () => {
  for (const key of ["A", "AAAA", "HTTPS", "PTR", "TXT"] as const) {
    assert.deepEqual(TYPE_LOOKS[key].facts, [
      { key: `overview.typeParts.facts.${key}`, values: {} },
      { key: `overview.typeParts.examples.${key}`, values: {} },
    ])
    assert.equal(typeof english(`overview.typeParts.facts.${key}`), "string", key)
    assert.match(english(`overview.typeParts.examples.${key}`) as string, /^For example, /, key)
  }
  // Other says what it holds in its rows, and gives examples of the types that it can hold.
  assert.deepEqual(TYPE_LOOKS.other.facts, [{ key: "overview.typeParts.otherExample", values: {} }])
  assert.match(english("overview.typeParts.otherExample") as string, /^For example, /)
})

// The popover of Other names the types that it holds, biggest first, the first five by name in a
// tie, then the rest as one row, and the other of the server last.
test("typesDonut gives the rows of Other: its types, the rest, and the rarer types of the server", () => {
  const donut = typesDonut([
    hour(0, { queries: 30, qtypes: { A: 10, MX: 6, NS: 5, other: 2, SRV: 4, CAA: 1 } }),
    hour(1, { queries: 6, qtypes: { MX: 2, DS: 1, TYPE65280: 1, NEWTYPE: 1, AAAA: 1 } }),
  ])
  assert.deepEqual(donut.groups?.other, [
    { label: "MX", count: 8, info: { key: "queries.path.typeInfo.MX", values: {} } },
    { label: "NS", count: 5, info: { key: "queries.path.typeInfo.NS", values: {} } },
    { label: "SRV", count: 4, info: { key: "queries.path.typeInfo.SRV", values: {} } },
    { label: "CAA", count: 1, info: { key: "queries.path.typeInfo.CAA", values: {} } },
    { label: "DS", count: 1, info: { key: "queries.path.typeInfo.DS", values: {} } },
    { label: { key: "overview.typeParts.more", values: { count: 2 } }, count: 2 },
    {
      label: { key: "overview.typeParts.serverOther", values: {} },
      count: 2,
      info: { key: "overview.typeParts.serverOtherInfo", values: {} },
    },
  ])
  const rows = donut.groups?.other ?? []
  assert.equal(
    rows.reduce((sum, row) => sum + row.count, 0),
    donut.parts.find((part) => part.key === "other")?.count,
  )
  for (const key of ["more_one", "more", "serverOther", "serverOtherInfo"]) {
    assert.equal(typeof english(`overview.typeParts.${key}`), "string", key)
  }
  assert.equal(typesDonut([hour(0, { queries: 10, qtypes: { A: 10 } })]).groups, undefined)
})

// A type that a later server names, or a number with no name, still gets a plain line.
test("typeInfo gives the description of a type, or a plain line for a type that it does not know", () => {
  assert.deepEqual(typeInfo("MX"), { key: "queries.path.typeInfo.MX", values: {} })
  assert.deepEqual(typeInfo("TYPE65280"), { key: "overview.typeParts.numbered", values: {} })
  assert.deepEqual(typeInfo("NEWTYPE"), { key: "overview.typeParts.unknown", values: {} })
  assert.equal(english("overview.typeParts.numbered"), "A type with no name, by its number")
  assert.equal(english("overview.typeParts.unknown"), "A type that this console does not describe")
})

test("the meaning of each record type is its description in the query log", () => {
  for (const key of ["A", "AAAA", "HTTPS", "PTR", "TXT"] as const) {
    assert.equal(TYPE_LOOKS[key].meaning.key, recordTypeInfoKey(key))
  }
})

// The transports of the range: UDP, TCP, DoT, DoH, DoH3 and DoQ, in this order, so each
// transport keeps its color and its place on the ring.
test("transportsDonut sums the transports of the hours, in a fixed order", () => {
  const donut = transportsDonut([
    hour(0, { queries: 100, transports: { udp: 70, tcp: 5, tls: 20, https: 5, h3: 0, quic: 0 } }),
    hour(1, { queries: 10, transports: { udp: 4, tcp: 0, tls: 0, https: 6, h3: 0, quic: 0 } }),
  ])
  assert.deepEqual(
    donut.parts.map(({ key, count }) => [key, count]),
    [
      ["udp", 74],
      ["tcp", 5],
      ["tls", 20],
      ["https", 11],
    ],
  )
  assert.equal(tenthsOf(donut.parts), 1000)
  assert.equal(donut.total, 110)
  assert.equal(donut.missing, 0)
})

// Server 11.05 task 21: a query over DNS over HTTPS on HTTP/3 counts in `h3`, its own part between
// DoH and DoQ, and not in Other. An hour that an older build counted has h3 at 0 and holds those
// queries in `https`, so they stay in DoH.
test("transportsDonut counts h3 as its own part, after DoH", () => {
  const donut = transportsDonut([
    hour(0, { queries: 27, transports: { udp: 10, tcp: 0, tls: 0, https: 4, h3: 9, quic: 4 } }),
    hour(1, { queries: 8, transports: { udp: 0, tcp: 0, tls: 0, https: 8, h3: 0, quic: 0 } }),
  ])
  assert.deepEqual(
    donut.parts.map(({ key, count }) => [key, count]),
    [
      ["udp", 10],
      ["https", 12],
      ["h3", 9],
      ["quic", 4],
    ],
  )
  assert.equal(donut.groups, undefined)
  assert.equal(donut.total, 35)
  assert.equal(donut.missing, 0)
})

// A question of an older build, or one written with store_clients off, has no transport. So the
// transports of an hour can sum to less than its queries, and an older hour has none.
test("transportsDonut counts the queries with no transport apart", () => {
  const donut = transportsDonut([
    hour(0, { queries: 50, transports: { udp: 30, tcp: 0, tls: 0, https: 0, h3: 0, quic: 0 } }),
    hour(1, { queries: 12 }),
  ])
  assert.equal(donut.total, 30)
  assert.equal(donut.missing, 32)
  assert.deepEqual(transportsDonut([]), { parts: [], total: 0, missing: 0 })
  // Where some queries have no transport, the line for a screen reader does not say "in all".
  assert.equal(donutSummary(donut, TRANSPORT_LOOKS, donut.missing, "en")?.total.key, "overview.donut.counted")
  assert.deepEqual(missingPhrase("overview.transportParts.missing", donut.missing), {
    key: "overview.transportParts.missing",
    values: { count: 32 },
  })
})

test("each transport has its words, its meaning and a neutral shade in the order of the ring", () => {
  assert.deepEqual(
    Object.entries(TRANSPORT_LOOKS).map(([key, look]) => [key, english(look.label.key), look.color]),
    [
      ["udp", "UDP", "var(--category-1)"],
      ["tcp", "TCP", "var(--category-2)"],
      ["tls", "DoT", "var(--category-3)"],
      ["https", "DoH", "var(--category-4)"],
      ["h3", "DoH3", "var(--category-5)"],
      ["quic", "DoQ", "var(--category-6)"],
      ["other", "Other", "var(--category-other)"],
    ],
  )
  for (const look of Object.values(TRANSPORT_LOOKS)) {
    assert.equal(typeof english(look.meaning.key), "string", look.meaning.key)
    assert.equal(look.swatch, `bg-${look.color.slice(6, -1)}`)
  }
  const source = readFileSync(new URL("../../../features/overview/donuts.ts", import.meta.url), "utf8")
  for (const look of Object.values(TRANSPORT_LOOKS)) {
    assert.ok(source.includes(`swatch: "${look.swatch}"`), look.swatch)
  }
  assert.equal(
    english("overview.transportParts.missing_one"),
    "{{count, number}} query has no transport. An older Tadoru release did not record its transport, or the privacy settings left it out.",
  )
  assert.equal(
    english("overview.transportParts.missing"),
    "{{count, number}} queries have no transport. An older Tadoru release did not record their transports, or the privacy settings left them out.",
  )
})

// Decision 216: the popover of a transport names the settings of the node where the server
// answers it, with the port that an address there takes where it names none. The server answers
// plain DNS on 5300 by default, not 53. Each port is held to the description of its setting in the
// OpenAPI document, and each setting is named by its label on the page of the node.
test("each transport names its settings and their ports, as the OpenAPI document gives them", () => {
  const document = JSON.parse(readFileSync(new URL("../../fixtures/openapi.json", import.meta.url), "utf8")) as {
    components: { schemas: { Node: { properties: Record<string, { description: string }> } } }
  }
  const node = document.components.schemas.Node.properties
  assert.deepEqual(TRANSPORT_LISTENERS.udp, [{ setting: "listen", port: 5300 }])
  for (const [key, listeners] of Object.entries(TRANSPORT_LISTENERS)) {
    const facts = TRANSPORT_LOOKS[key as keyof typeof TRANSPORT_LISTENERS].facts ?? []
    assert.ok(facts.length > 0, key)
    const texts = facts.map((fact) => english(fact.key) as string)
    for (const text of texts) assert.equal(typeof text, "string", key)
    // Decision 241: how the transport works, then an example of a device that uses it.
    assert.deepEqual(
      facts.slice(0, 2).map((fact) => fact.key),
      [`overview.transportParts.${key}.about`, `overview.transportParts.${key}.example`],
    )
    assert.match(texts[1] ?? "", /^For example, /, key)
    for (const { setting, port } of listeners) {
      const description = node[setting]?.description.replaceAll("\n", " ") ?? ""
      assert.match(description, new RegExp(`default to ${port}\\b`), setting)
      const text = texts.find((each) => each.includes(`{{${setting}}}`)) ?? ""
      assert.ok(text.includes(`"${english(`settingsFields.node.${setting}.label`) as string}"`), setting)
      for (const fact of facts) assert.equal(fact.values[setting], String(port), setting)
    }
  }
  assert.equal(TRANSPORT_LOOKS.other.facts, undefined)
  // DoH3 has the HTTP/3 listener, and DoH keeps HTTPS and plain HTTP.
  assert.deepEqual(TRANSPORT_LISTENERS.h3, [{ setting: "http3_listen", port: 443 }])
  assert.deepEqual(
    TRANSPORT_LISTENERS.https.map(({ setting }) => setting),
    ["https_listen", "http_listen"],
  )
})

// The words of DoH3, and the line of DoH that says where an older release counted HTTP/3.
test("DoH3 has its words, and DoH says that an older release counted HTTP/3 in it", () => {
  assert.equal(english("overview.transportParts.h3.meaning"), "DNS over HTTPS on HTTP/3, encrypted")
  assert.deepEqual(
    (TRANSPORT_LOOKS.h3.facts ?? []).map((fact) => fact.key.split(".").at(-1)),
    ["about", "example", "fact"],
  )
  assert.equal(
    english("overview.transportParts.h3.fact"),
    'An address of "DNS over HTTP/3 addresses" in This node that names no port takes UDP port {{http3_listen}}.',
  )
  const doh = (TRANSPORT_LOOKS.https.facts ?? []).map((fact) => fact.key.split(".").at(-1))
  assert.deepEqual(doh, ["about", "example", "fact", "proxyFact", "olderFact"])
  assert.equal(
    english("overview.transportParts.https.olderFact"),
    "An hour that an older Tadoru release counted holds its queries over HTTP/3 here too, and none in DoH3.",
  )
})

// A transport that a later server adds goes to Other, with its name in the popover, so the page
// never hides what it cannot name. Its queries are not missing.
test("transportsDonut puts a transport that it does not know in Other, with its name", () => {
  const later = { udp: 5, tcp: 0, tls: 0, https: 0, h3: 0, quic: 0, odoh: 3, oblivious: 1 }
  const donut = transportsDonut([hour(0, { queries: 10, transports: later })])
  assert.deepEqual(
    donut.parts.map(({ key, count }) => [key, count]),
    [
      ["udp", 5],
      ["other", 4],
    ],
  )
  assert.equal(donut.missing, 1)
  assert.deepEqual(donut.groups?.other, [
    { label: "odoh", count: 3 },
    { label: "oblivious", count: 1 },
  ])
  assert.equal(english("overview.transportParts.other.meaning"), "A transport that this console does not know yet")
  const quiet = { ...later, odoh: 0, oblivious: 0 }
  assert.equal(transportsDonut([hour(0, { queries: 5, transports: quiet })]).groups, undefined)
})

// Each donut of categories keeps its looks and the key of its line of missing queries together, so
// the page cannot give a donut the words of another.
test("each donut of categories gives its own line of the queries with no part", () => {
  assert.equal(TRANSPORT_DONUT.looks, TRANSPORT_LOOKS)
  assert.equal(TYPES_DONUT.looks, TYPE_LOOKS)
  const transports = missingPhrase(TRANSPORT_DONUT.missingKey, 3)
  assert.ok(transports)
  assert.match(english(transports.key) as string, /queries have no transport/)
  assert.match(english(`${transports.key}_one`) as string, /query has no transport/)
  const types = missingPhrase(TYPES_DONUT.missingKey, 3)
  assert.ok(types)
  assert.match(english(types.key) as string, /queries have no record type/)
})

// Decision 140 of the maintainer: "How answered" has six parts by source that add up to the
// queries, and Failed is a line under the ring.
const BY_SOURCE: Partial<Hour> = {
  queries: 90,
  cached: 30,
  stale: 2,
  synthesized: 3,
  authoritative: 10,
  local: 14,
  recursed: 20,
  forwarded: 16,
  blocked: 5,
  failed: 4,
}

test("sourcesDonut gives six parts by source, in the order of the ring, that add up to the queries", () => {
  const donut = sourcesDonut([hour(0, BY_SOURCE)])
  assert.deepEqual(
    donut.parts.map(({ key, count }) => [key, count]),
    [
      ["cached", 35],
      ["authoritative", 10],
      ["written", 4],
      ["blocked", 5],
      ["forwarded", 16],
      ["resolved", 20],
    ],
  )
  assert.equal(donut.total, 90)
  assert.equal(donut.total, overviewCards([hour(0, BY_SOURCE)]).queries)
  assert.equal(donut.missing, 0)
  assert.equal(tenthsOf(donut.parts), 1000)
})

test("sourcesDonut keeps Failed out of the ring, and sums it for the line under it", () => {
  const donut = sourcesDonut([hour(0, BY_SOURCE), hour(1, { ...BY_SOURCE, failed: 1 })])
  assert.ok(donut.parts.every((part) => (part.key as string) !== "failed"))
  assert.equal(donut.failed, 5)
  assert.equal(donut.total, 180)
})

// An hour that an older build counted has no sources. Its cached and blocked queries have their
// parts, and the rest has none.
test("sourcesDonut counts the queries of an hour of an older build that have no source apart", () => {
  const donut = sourcesDonut([hour(0, { queries: 50, cached: 20, blocked: 5, failed: 2 }), hour(1, BY_SOURCE)])
  assert.equal(donut.parts.find((part) => part.key === "cached")?.count, 55)
  assert.equal(donut.parts.find((part) => part.key === "blocked")?.count, 10)
  assert.equal(donut.total, 115)
  assert.equal(donut.missing, 25)
  assert.equal(donut.failed, 6)
  assert.deepEqual(sourcesDonut([]), { parts: [], total: 0, missing: 0, failed: 0, failures: 0 })
  assert.equal(donutSummary(donut, SOURCE_LOOKS, donut.missing, "en")?.total.key, "overview.donut.counted")
})

test("sourcesDonut never gives a part below 0, where local is less than authoritative", () => {
  const donut = sourcesDonut([hour(0, { ...BY_SOURCE, queries: 86, local: 8, authoritative: 10 })])
  assert.equal(
    donut.parts.find((part) => part.key === "written"),
    undefined,
  )
})

// `failures` counts every code of a failure, and `failed` SERVFAIL alone. An hour that an older build
// counted has no `failures`, so the range then has none, and the line counts SERVFAIL alone.
test("sourcesDonut sums the failures of the range, or gives null where an hour has none", () => {
  const counted = sourcesDonut([hour(0, { ...BY_SOURCE, failures: 7 }), hour(1, { ...BY_SOURCE, failures: 0 })])
  assert.equal(counted.failures, 7)
  assert.equal(counted.failed, 8)
  const older = sourcesDonut([hour(0, { ...BY_SOURCE, failures: 7 }), hour(1, BY_SOURCE)])
  assert.equal(older.failures, null)
  assert.equal(older.failed, 8)
  assert.equal(sourcesDonut([hour(0, BY_SOURCE), hour(1, { ...BY_SOURCE, failures: 7 })]).failures, null)
  assert.equal(sourcesDonut([hour(0, { ...BY_SOURCE, failures: null })]).failures, null)
})

test("failedPhrase counts every failure where the range has them, and SERVFAIL alone where not", () => {
  assert.deepEqual(failedPhrase({ failed: 4, failures: 12 }), { key: "overview.parts.failures", values: { count: 12 } })
  assert.equal(failedPhrase({ failed: 0, failures: 0 }), null)
  assert.deepEqual(failedPhrase({ failed: 4, failures: null }), { key: "overview.parts.failed", values: { count: 4 } })
  assert.equal(
    english("overview.parts.failures_one"),
    "{{count, number}} query failed, so its device got no records, only the code of an error, such as SERVFAIL or REFUSED.",
  )
  assert.equal(
    english("overview.parts.failures"),
    "{{count, number}} queries failed, so their devices got no records, only the code of an error, such as SERVFAIL or REFUSED.",
  )
  assert.equal(english("overview.parts.showFailed"), "Show failed queries")
})

test("failedPhrase gives the line of the failed queries only where some failed", () => {
  assert.equal(failedPhrase({ failed: 0, failures: null }), null)
  assert.deepEqual(failedPhrase({ failed: 3, failures: null }), { key: "overview.parts.failed", values: { count: 3 } })
  assert.equal(
    english("overview.parts.failed_one"),
    "{{count, number}} query failed with SERVFAIL, so its device got no records, only the code of an error.",
  )
  assert.equal(
    english("overview.parts.failed"),
    "{{count, number}} queries failed with SERVFAIL, so their devices got no records, only the code of an error.",
  )
  const missing = missingPhrase(SOURCES_DONUT.missingKey, 2)
  assert.ok(missing)
  assert.match(english(missing.key) as string, /queries have no source/)
})

// Cached and Blocked keep their words and colors of the chart. The other parts take colors of the
// neutral categories (ADR-060), and no color of a state.
test("the parts by source keep the looks of the chart for Cached and Blocked, and have their own words", () => {
  assert.deepEqual(Object.keys(SOURCE_LOOKS), [
    "cached",
    "authoritative",
    "written",
    "blocked",
    "forwarded",
    "resolved",
  ])
  assert.equal(SOURCE_LOOKS.cached.color, ANSWER_LOOKS.cached.color)
  assert.deepEqual(SOURCE_LOOKS.cached.label, ANSWER_LOOKS.cached.label)
  // Blocked keeps the look of the chart, and adds the fact of its popover.
  assert.deepEqual(SOURCE_LOOKS.blocked, { ...ANSWER_LOOKS.blocked, facts: SOURCE_LOOKS.blocked.facts })
  assert.deepEqual(
    [SOURCE_LOOKS.authoritative, SOURCE_LOOKS.written, SOURCE_LOOKS.forwarded, SOURCE_LOOKS.resolved].map(
      (look) => look.color,
    ),
    ["var(--category-1)", "var(--category-2)", "var(--category-5)", "var(--category-4)"],
  )
  // A part that the chart above does not have takes no color of the chart, so no color means two
  // things on one page.
  const chartColors = new Set(SERIES.map((series) => series.color))
  for (const [key, look] of Object.entries(SOURCE_LOOKS)) {
    if (key === "cached" || key === "blocked") continue
    assert.ok(!chartColors.has(look.color), key)
  }
  const source = readFileSync(new URL("../../../features/overview/donuts.ts", import.meta.url), "utf8")
  for (const look of Object.values(SOURCE_LOOKS)) {
    if (typeof look.label !== "string") assert.equal(typeof english(look.label.key), "string", look.label.key)
    assert.equal(typeof english(look.meaning.key), "string", look.meaning.key)
    assert.ok(
      source.includes(`swatch: "${look.swatch}"`) || look === SOURCE_LOOKS.cached || look === SOURCE_LOOKS.blocked,
    )
  }
  assert.equal(english("overview.parts.written.label"), "Written by this server")
})

// The donut's Cached also holds the stale and the synthesized answers, so it can be more than the
// cached answers of the card and of the chart.
test("the Cached part of the donut by source is more than the cached answers of the chart", () => {
  const hours = [hour(0, BY_SOURCE)]
  const cached = sourcesDonut(hours).parts.find((part) => part.key === "cached")?.count ?? 0
  const chart = answeredDonut(hours).parts.find((part) => part.key === "cached")?.count ?? 0
  assert.equal(chart, 30)
  assert.equal(cached, 35)
})

// Decision 216: each row of the legend opens a popover with the meaning of its part and more facts.
// Decision 241: a part by source says what it means, then gives an example of when it happens.
// Written by this server gives each of its three codes with an example.
test("each part by source has its facts and an example for its popover, and the four parts of the chart have none", () => {
  const names = (key: string) => (SOURCE_LOOKS[key as keyof typeof SOURCE_LOOKS].facts ?? []).map((fact) => fact.key)
  for (const [key, look] of Object.entries(SOURCE_LOOKS)) {
    for (const fact of look.facts ?? []) assert.equal(typeof english(fact.key), "string", fact.key)
    if (key === "written") continue
    assert.equal(names(key).at(0), `overview.parts.${key}.fact`, key)
    assert.equal(names(key).at(-1), `overview.parts.${key}.example`, key)
    assert.match(english(`overview.parts.${key}.example`) as string, /^For example, /, key)
  }
  assert.deepEqual(names("written"), [
    "overview.parts.written.fact",
    "overview.parts.written.refused",
    "overview.parts.written.servfail",
    "overview.parts.written.formerr",
  ])
  for (const code of ["REFUSED", "SERVFAIL", "FORMERR"]) {
    const text = english(`overview.parts.written.${code.toLowerCase()}`) as string
    assert.ok(text.startsWith(`${code}: `), code)
    assert.ok(text.includes("For example, "), code)
  }
  assert.deepEqual(partDetail({ key: "cached", count: 3, percent: 50 }, SOURCE_LOOKS.cached, "en").facts, [
    { key: "overview.parts.cached.fact", values: {} },
    { key: "overview.parts.cached.kinds", values: {} },
    { key: "overview.parts.cached.example", values: {} },
  ])
  for (const look of Object.values(ANSWER_LOOKS)) {
    assert.deepEqual(partDetail({ key: "answered", count: 3, percent: 50 }, look, "en").facts, [])
  }
})

// The popover of Cached says what it holds: the answers in their time to live, the stale ones and
// the synthesized ones. An hour of an older build has its cached answers alone.
test("sourcesDonut gives the rows of Cached, which add up to its part", () => {
  const donut = sourcesDonut([hour(0, { queries: 50, cached: 20, blocked: 5 }), hour(1, BY_SOURCE)])
  const rows = donut.groups?.cached ?? []
  assert.deepEqual(
    rows.map(({ label, count }) => [label, count]),
    [
      [{ key: "overview.parts.cachedKinds.fresh", values: {} }, 50],
      [{ key: "overview.parts.cachedKinds.stale", values: {} }, 2],
      [{ key: "overview.parts.cachedKinds.synthesized", values: {} }, 3],
    ],
  )
  const cached = donut.parts.find((part) => part.key === "cached")?.count
  assert.equal(
    rows.reduce((sum, row) => sum + row.count, 0),
    cached,
  )
  for (const { label } of rows) if (typeof label !== "string") assert.equal(typeof english(label.key), "string")
})

test("sourcesDonut gives no rows of Cached where no hour has sources, or where nothing is cached", () => {
  assert.equal(sourcesDonut([hour(0, { queries: 50, cached: 20, blocked: 5 })]).groups, undefined)
  const none = { ...BY_SOURCE, cached: 0, stale: 0, synthesized: 0, queries: 55 }
  assert.equal(sourcesDonut([hour(0, none)]).groups, undefined)
})

// One popover is open at a time. A second row takes the place of the first, whether the close of
// the first or the open of the second comes first.
test("openedAfter opens a part, closes it, and gives the place to a second row", () => {
  assert.equal(openedAfter(null, "cached", true), "cached")
  assert.equal(openedAfter("cached", "cached", false), null)
  assert.equal(openedAfter(openedAfter("cached", "cached", false), "blocked", true), "blocked")
  assert.equal(openedAfter(openedAfter("cached", "blocked", true), "cached", false), "blocked")
})

// A part that leaves the ring at a poll closes its popover and lights nothing, so the other parts
// do not fade.
test("openPart and litPart light the part of the open popover only while it is a part", () => {
  const parts = sourcesDonut([hour(0, BY_SOURCE)]).parts
  assert.equal(openPart(parts, "blocked"), "blocked")
  assert.equal(litPart(parts, null, "blocked"), "blocked")
  // The part under the pointer wins over the part of the popover.
  assert.equal(litPart(parts, "cached", "blocked"), "cached")
  assert.equal(litPart(parts, null, null), null)
  const gone = sourcesDonut([hour(0, { ...BY_SOURCE, blocked: 0, queries: 85 })]).parts
  assert.equal(openPart(gone, "blocked"), null)
  assert.equal(litPart(gone, null, "blocked"), null)
})

// The page asks howAnswered which donut to show, from the probe of the sources and the hours.
test("howAnswered shows gray bars while the OpenAPI document loads", () => {
  assert.deepEqual(howAnswered("loading", [hour(0, BY_SOURCE)]), { kind: "loading" })
})

test("howAnswered keeps the four parts of the chart, with the line of the parts that wait, on an older server", () => {
  const view = howAnswered("waiting", [hour(0, BY_SOURCE)])
  assert.equal(view.kind, "chart")
  if (view.kind !== "chart") return
  assert.deepEqual(view.donut, answeredDonut([hour(0, BY_SOURCE)]))
  assert.equal(view.looks, ANSWER_LOOKS)
  assert.deepEqual(view.note, { key: "overview.donut.waitingParts", values: {} })
  assert.equal(howAnswered("waiting", undefined).kind, "chart")
})

test("howAnswered gives the parts by source, with the line of the failed queries where some failed", () => {
  const failing = howAnswered("ready", [hour(0, BY_SOURCE)])
  assert.equal(failing.kind, "sources")
  if (failing.kind !== "sources") return
  assert.deepEqual(failing.donut, sourcesDonut([hour(0, BY_SOURCE)]))
  assert.equal(failing.looks, SOURCE_LOOKS)
  assert.equal(failing.missingKey, SOURCES_DONUT.missingKey)
  assert.deepEqual(failing.note, { key: "overview.parts.failed", values: { count: 4 } })
  // Without `failures`, the line counts SERVFAIL alone, and no link goes to the failed queries.
  assert.equal(failing.failedLink, false)
  const fine = howAnswered("ready", [hour(0, { ...BY_SOURCE, failed: 0 })])
  assert.equal(fine.kind === "sources" ? fine.note : "no", null)
  assert.equal(fine.kind === "sources" ? fine.failedLink : "no", false)
  // Before the hours are read, the donut has no data and shows its gray bars.
  const unread = howAnswered("ready", undefined)
  assert.equal(unread.kind === "sources" ? unread.donut : "no", undefined)
})

// Where every hour counts `failures`, the line counts every failure, and a link opens the failed
// queries in the query log.
test("howAnswered links to the failed queries where the line counts every failure", () => {
  const failing = howAnswered("ready", [hour(0, { ...BY_SOURCE, failures: 12 })])
  assert.equal(failing.kind, "sources")
  if (failing.kind !== "sources") return
  assert.deepEqual(failing.note, { key: "overview.parts.failures", values: { count: 12 } })
  assert.equal(failing.failedLink, true)
  const fine = howAnswered("ready", [hour(0, { ...BY_SOURCE, failed: 0, failures: 0 })])
  assert.equal(fine.kind === "sources" ? fine.note : "no", null)
  assert.equal(fine.kind === "sources" ? fine.failedLink : "no", false)
  const unread = howAnswered("ready", undefined)
  assert.equal(unread.kind === "sources" ? unread.failedLink : "no", false)
})

// The response codes of the range: NOERROR, NXDOMAIN, SERVFAIL, REFUSED and FORMERR, and Other for
// the rest, in this order, so each code keeps its color and its place on the ring.
test("codesDonut sums the response codes of the hours, in a fixed order with Other last", () => {
  const donut = codesDonut([
    hour(0, { queries: 100, rcodes: { NOERROR: 70, NXDOMAIN: 20, SERVFAIL: 6, NOTIMP: 1, other: 1, REFUSED: 2 } }),
    hour(1, { queries: 20, rcodes: { NOERROR: 15, FORMERR: 1, RCODE23: 4 } }),
  ])
  assert.deepEqual(
    donut.parts.map(({ key, count }) => [key, count]),
    [
      ["NOERROR", 85],
      ["NXDOMAIN", 20],
      ["SERVFAIL", 6],
      ["REFUSED", 2],
      ["FORMERR", 1],
      ["other", 6],
    ],
  )
  assert.equal(tenthsOf(donut.parts), 1000)
  assert.equal(donut.total, 120)
  assert.equal(donut.missing, 0)
})

// An hour that an older build counted has no `rcodes`. Its queries are in no part, and the
// donut says how many.
test("codesDonut counts the queries of the hours without response codes apart", () => {
  const donut = codesDonut([hour(0, { queries: 40 }), hour(1, { queries: 10, rcodes: { NOERROR: 10 } }), hour(2, {})])
  assert.deepEqual(donut.parts, [{ key: "NOERROR", count: 10, percent: 100 }])
  assert.equal(donut.total, 10)
  assert.equal(donut.missing, 40)
  assert.deepEqual(codesDonut([]), { parts: [], total: 0, missing: 0 })
  assert.equal(CODES_DONUT.missingKey, "overview.codeParts.missing")
  assert.match(english("overview.codeParts.missing") as string, /no response code/)
  assert.equal(typeof english("overview.codeParts.missing_one"), "string")
})

test("each part of the response codes has words, a meaning, its facts and a neutral category color", () => {
  assert.deepEqual(Object.keys(CODE_LOOKS), ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR", "other"])
  for (const look of Object.values(CODE_LOOKS)) {
    if (typeof look.label !== "string") assert.equal(typeof english(look.label.key), "string", look.label.key)
    assert.equal(typeof english(look.meaning.key), "string", look.meaning.key)
    assert.ok((look.facts ?? []).length > 0)
    for (const fact of look.facts ?? []) assert.equal(typeof english(fact.key), "string", fact.key)
  }
  // A code shows as it is, with the plain description of the query log beside it.
  assert.equal(CODE_LOOKS.NXDOMAIN.label, "NXDOMAIN")
  assert.equal(english(CODE_LOOKS.NXDOMAIN.meaning.key), "The name does not exist.")
  // The donut of codes takes the same shades as the donut of record types, in the same order.
  assert.deepEqual(
    Object.values(CODE_LOOKS).map((look) => [look.color, look.swatch]),
    Object.values(TYPE_LOOKS).map((look) => [look.color, look.swatch]),
  )
  // A code with an example in the query log gives it as its last fact.
  for (const code of ["NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"] as const) {
    assert.deepEqual(CODE_LOOKS[code].facts?.at(-1), { key: `queries.path.rcodeExample.${code}`, values: {} }, code)
  }
  // SERVFAIL is the one code that the chart of queries counts as Failed.
  assert.ok(CODE_LOOKS.SERVFAIL.facts?.some((fact) => fact.key === "overview.codeParts.facts.SERVFAIL"))
  assert.match(english("overview.codeParts.facts.SERVFAIL") as string, /Failed/)
  assert.match(english("overview.codeParts.otherExample") as string, /^For example, /)
})

test("codesDonut gives the rows of Other: its codes, the rest, and the rarer codes of the server", () => {
  const donut = codesDonut([
    hour(0, { queries: 30, rcodes: { NOERROR: 10, NOTIMP: 6, YXDOMAIN: 5, other: 2, NOTAUTH: 4, NOTZONE: 1 } }),
    hour(1, { queries: 6, rcodes: { NOTIMP: 2, NXRRSET: 1, RCODE23: 1, BADCOOKIE: 1, NOERROR: 1 } }),
  ])
  assert.deepEqual(donut.groups?.other, [
    { label: "NOTIMP", count: 8, info: { key: "queries.path.rcodeInfo.NOTIMP", values: {} } },
    { label: "YXDOMAIN", count: 5, info: { key: "queries.path.rcodeInfo.YXDOMAIN", values: {} } },
    { label: "NOTAUTH", count: 4, info: { key: "queries.path.rcodeInfo.NOTAUTH", values: {} } },
    { label: "BADCOOKIE", count: 1, info: { key: "overview.codeParts.unknown", values: {} } },
    { label: "NOTZONE", count: 1, info: { key: "queries.path.rcodeInfo.NOTZONE", values: {} } },
    { label: { key: "overview.codeParts.more", values: { count: 2 } }, count: 2 },
    {
      label: { key: "overview.codeParts.serverOther", values: {} },
      count: 2,
      info: { key: "overview.codeParts.serverOtherInfo", values: {} },
    },
  ])
  for (const key of ["more_one", "more", "serverOther", "serverOtherInfo", "numbered", "unknown", "other"]) {
    assert.equal(typeof english(`overview.codeParts.${key}`), "string", key)
  }
  assert.equal(codesDonut([hour(0, { queries: 10, rcodes: { NOERROR: 10 } })]).groups, undefined)
})

// A code that a later server names, or a number with no name, still gets a plain line.
test("codeInfo gives the description of a code, or a plain line for a code that it does not know", () => {
  assert.deepEqual(codeInfo("NOTIMP"), { key: "queries.path.rcodeInfo.NOTIMP", values: {} })
  assert.deepEqual(codeInfo("RCODE23"), { key: "overview.codeParts.numbered", values: {} })
  assert.deepEqual(codeInfo("BADVERS"), { key: "queries.path.rcodeInfo.BADVERS", values: {} })
  // The server writes 23 as RCODE23, so a name for it can come only from a later server.
  assert.deepEqual(codeInfo("BADCOOKIE"), { key: "overview.codeParts.unknown", values: {} })
})
