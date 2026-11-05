import assert from "node:assert/strict"
import { test } from "node:test"

import { probeView } from "../../../lib/api/capabilities.ts"
import { parseSearch, stringifySearch } from "../../../lib/nav-target.ts"
import {
  FILTER_PROBES,
  type LogFilters,
  logHref,
  logSearch,
  logSpan,
  newestFirst,
  nextSort,
  parseFilters,
  type WaitingFilter,
} from "../../../lib/polling/log-filters.ts"
import { readFixture, withProbe } from "../../helpers.ts"

const fixture = readFixture()
const filters = Object.keys(FILTER_PROBES) as WaitingFilter[]

test("the query log has the three waiting filters of the plan", () => {
  assert.deepEqual(filters.toSorted(), ["name", "result", "type"])
})

test("the probes look for the parameters of the plan on GET /api/queries", () => {
  assert.deepEqual(FILTER_PROBES.name, { kind: "parameter", method: "GET", path: "/api/queries", name: "name" })
  assert.deepEqual(FILTER_PROBES.type, { kind: "parameter", method: "GET", path: "/api/queries", name: "qtype" })
  assert.deepEqual(FILTER_PROBES.result, { kind: "parameter", method: "GET", path: "/api/queries", name: "rcode" })
})

for (const filter of filters) {
  // The server of the fixture has the filters of D4 now, so a copy without the parameter waits.
  test(`the filter ${filter} waits for a server without its parameter`, () => {
    const probe = FILTER_PROBES[filter]
    const spec = structuredClone(fixture)
    const operation = spec.paths?.["/api/queries"]?.get as { parameters?: { name?: string }[] }
    operation.parameters = operation.parameters?.filter(
      (each) => probe.kind !== "parameter" || each.name !== probe.name,
    )
    assert.equal(probeView({ kind: "ready", spec }, probe), "waiting")
  })

  test(`the filter ${filter} is ready when the server has its parameter`, () => {
    const spec = withProbe(fixture, FILTER_PROBES[filter])
    assert.equal(probeView({ kind: "ready", spec }, FILTER_PROBES[filter]), "ready")
  })
}

const NOW = 1_760_000_000_000

// The page reads the search that the route gives, as the address holds it.
const read = (query: string) => parseFilters(logSearch(parseSearch(query)))

test("a 30 day overview link keeps its range and slowest first order in the query log", () => {
  const filters = read("range=30d&sort=duration")
  assert.equal(filters.range, "30d")
  assert.equal(filters.sort, "duration")
  assert.equal(filters.order, "desc")
  assert.deepEqual(logSpan(filters.range, Date.UTC(2026, 10, 4, 17, 35)), {
    from: Date.UTC(2026, 9, 5, 17),
    to: Date.UTC(2026, 10, 4, 17, 35),
  })
  assert.equal(`${logHref(filters).to}${stringifySearch(logHref(filters).search)}`, "/queries/?range=30d&sort=duration")
})

test("parseFilters reads the range and the device of the query string", () => {
  assert.deepEqual(read("range=7d&device=192.168.1.20"), {
    range: "7d",
    device: "192.168.1.20",
    sort: "time",
    order: "desc",
    size: 100,
  })
})

test("parseFilters gives the last hour and any device by default", () => {
  assert.deepEqual(read(""), { range: "1h", device: null, sort: "time", order: "desc", size: 100 })
})

test("logSearch leaves out a key that the address does not hold, and an unknown range", () => {
  assert.deepEqual(logSearch({}), {})
  assert.deepEqual(logSearch({ range: "90d", device: "" }), {})
  assert.deepEqual(logSearch({ range: "24h", other: "x" }), { range: "24h" })
})

test("parseFilters gives the last hour for an unknown range", () => {
  for (const text of ["90d", "1H", "", "all "]) {
    assert.equal(read(`range=${encodeURIComponent(text)}`).range, "1h", text)
  }
  assert.equal(read("range=all").range, "all")
})

test("parseFilters keeps a device that is not an address, so the field can name it", () => {
  assert.deepEqual(read("device=laptop"), { range: "1h", device: "laptop", sort: "time", order: "desc", size: 100 })
  assert.equal(read("device=").device, null)
})

// The server counts whole hours, from the bucket that starts at or after
// `from`. So `from` goes down to the start of its UTC hour, and the counts
// hold the whole range.
test("logSpan gives the range from the start of its first hour up to now", () => {
  const hour = 3_600_000
  const floor = (at: number) => Math.floor(at / hour) * hour
  assert.deepEqual(logSpan("1h", NOW), { from: floor(NOW - hour), to: NOW })
  assert.deepEqual(logSpan("24h", NOW), { from: floor(NOW - 86_400_000), to: NOW })
  assert.deepEqual(logSpan("7d", NOW), { from: floor(NOW - 604_800_000), to: NOW })
  assert.deepEqual(logSpan("all", NOW), { from: 0, to: NOW })
  assert.ok(logSpan("1h", NOW).from < NOW - hour)
})

test("logHref keeps the filters in the query string, and leaves out the defaults", () => {
  const address = (filters: LogFilters) => {
    const { to, search } = logHref(filters)
    return `${to}${stringifySearch(search)}`
  }
  assert.equal(address({ range: "1h", device: null, sort: "time", order: "desc", size: 100 }), "/queries/")
  assert.equal(address({ range: "24h", device: null, sort: "time", order: "desc", size: 100 }), "/queries/?range=24h")
  assert.equal(
    address({ range: "1h", device: "10.0.0.7", sort: "time", order: "desc", size: 100 }),
    "/queries/?device=10.0.0.7",
  )
  assert.equal(
    address({ range: "all", device: "fd00::1", sort: "time", order: "desc", size: 100 }),
    "/queries/?range=all&device=fd00%3A%3A1",
  )
})

test("logHref gives back the filters that parseFilters reads", () => {
  const filters = { range: "7d", device: "2001:db8::7", sort: "time", order: "desc", size: 250 } as const
  assert.deepEqual(read(stringifySearch(logHref(filters).search)), filters)
})

// ADR-053. The router keeps `?size=250` as text, and a size that the pager
// does not offer gives 100.
test("the size of a page lives in the query string, and 100 stays out", () => {
  assert.equal(read("size=50").size, 50)
  assert.equal(read("size=250").size, 250)
  for (const text of ["", "10", "1000", "100.5", "big", "true"]) {
    assert.equal(read(`size=${text}`).size, 100, text)
  }
  assert.deepEqual(logSearch({ size: "250" }), { size: "250" })
  assert.deepEqual(logSearch({ size: 250 }), {})
  const big = read("range=24h&size=250")
  assert.equal(stringifySearch(logHref(big).search), "?range=24h&size=250")
  assert.equal(stringifySearch(logHref({ ...big, size: 100 }).search), "?range=24h")
  assert.equal(stringifySearch(logHref({ ...big, device: "10.0.0.7" }).search), "?range=24h&device=10.0.0.7&size=250")
})

test("the sort and the order live in the query string, and the defaults stay out", () => {
  const slowest = read("sort=duration&order=desc")
  assert.deepEqual(slowest, { range: "1h", device: null, sort: "duration", order: "desc", size: 100 })
  assert.equal(stringifySearch(logHref(slowest).search), "?sort=duration")
  assert.equal(stringifySearch(logHref({ ...slowest, order: "asc" }).search), "?sort=duration&order=asc")
  assert.equal(stringifySearch(logHref({ ...slowest, sort: "time" }).search), "")
  assert.deepEqual(logSearch({ sort: "name", order: "up" }), {})
  assert.equal(read("order=asc").sort, "time")
  assert.equal(newestFirst(read("")), true)
  assert.equal(newestFirst(read("order=asc")), false)
})

test("a click on the column that sorts turns its order round, and another column sorts from the top", () => {
  assert.deepEqual(nextSort({ sort: "time", order: "desc" }, "time"), { sort: "time", order: "asc" })
  assert.deepEqual(nextSort({ sort: "time", order: "asc" }, "time"), { sort: "time", order: "desc" })
  assert.deepEqual(nextSort({ sort: "time", order: "asc" }, "duration"), { sort: "duration", order: "desc" })
})
