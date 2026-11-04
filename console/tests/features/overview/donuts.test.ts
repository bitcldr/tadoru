import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Hour } from "../../../lib/api/stats.ts"
import {
  ANSWER_LOOKS,
  answeredDonut,
  type DonutPart,
  donutParts,
  donutSummary,
  missingPhrase,
  partDetail,
  TRANSPORT_DONUT,
  TRANSPORT_LOOKS,
  transportsDonut,
  TYPES_DONUT,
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

test("each part of the record types has words, a meaning and a color of ADR-058", () => {
  for (const look of Object.values(TYPE_LOOKS)) {
    if (typeof look.label !== "string") assert.equal(typeof english(look.label.key), "string", look.label.key)
    assert.equal(typeof english(look.meaning.key), "string", look.meaning.key)
    assert.match(look.color, /^var\(--category-(1|2|3|4|5|other)\)$/)
    assert.equal(look.swatch, `bg-${look.color.slice(6, -1)}`)
  }
  // The record types are codes, shown as they are, with their plain description beside them.
  assert.equal(TYPE_LOOKS.AAAA.label, "AAAA")
  assert.equal(english(TYPE_LOOKS.AAAA.meaning.key), "IPv6 address")
  // Each donut gives its parts the colors in the order of ADR-058, Other last.
  assert.deepEqual(
    Object.values(TYPE_LOOKS).map((look) => look.color),
    ["1", "2", "3", "4", "5", "other"].map((slot) => `var(--category-${slot})`),
  )
  const css = readFileSync(new URL("../../../app/globals.css", import.meta.url), "utf8")
  for (const slot of ["1", "2", "3", "4", "5", "other"]) {
    assert.equal(css.match(new RegExp(`--category-${slot}: #[0-9a-f]{6};`, "g"))?.length, 2, slot)
    assert.match(css, new RegExp(`--color-category-${slot}: var\\(--category-${slot}\\);`))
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
    "{{count, number}} query has no record type. An older Tadoru release counted it.",
  )
  assert.equal(
    english("overview.typeParts.missing"),
    "{{count, number}} queries have no record type. An older Tadoru release counted them.",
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

test("the meaning of each record type is its description in the query log", () => {
  for (const key of ["A", "AAAA", "HTTPS", "PTR", "TXT"] as const) {
    assert.equal(TYPE_LOOKS[key].meaning.key, recordTypeInfoKey(key))
  }
})

// The transports of the range: UDP, TCP, DoT, DoH and DoQ, in this order, so each transport
// keeps its color and its place on the ring.
test("transportsDonut sums the transports of the hours, in a fixed order", () => {
  const donut = transportsDonut([
    hour(0, { queries: 100, transports: { udp: 70, tcp: 5, tls: 20, https: 5, quic: 0 } }),
    hour(1, { queries: 10, transports: { udp: 4, tcp: 0, tls: 0, https: 6, quic: 0 } }),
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

// A question of an older build, or one written with store_clients off, has no transport. So the
// transports of an hour can sum to less than its queries, and an older hour has none.
test("transportsDonut counts the queries with no transport apart", () => {
  const donut = transportsDonut([
    hour(0, { queries: 50, transports: { udp: 30, tcp: 0, tls: 0, https: 0, quic: 0 } }),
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

test("each transport has its words, its meaning and a color of ADR-058, in the order of the ring", () => {
  assert.deepEqual(
    Object.entries(TRANSPORT_LOOKS).map(([key, look]) => [key, english(look.label.key), look.color]),
    [
      ["udp", "UDP", "var(--category-1)"],
      ["tcp", "TCP", "var(--category-2)"],
      ["tls", "DoT", "var(--category-3)"],
      ["https", "DoH", "var(--category-4)"],
      ["quic", "DoQ", "var(--category-5)"],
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
    "{{count, number}} query has no transport. An older Tadoru release or the privacy settings left it out.",
  )
  assert.equal(
    english("overview.transportParts.missing"),
    "{{count, number}} queries have no transport. An older Tadoru release or the privacy settings left it out.",
  )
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
