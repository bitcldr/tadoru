import assert from "node:assert/strict"
import { test } from "node:test"

import { parseSearch, stringifySearch } from "../../../lib/nav-target.ts"
import {
  isNamePart,
  LOG_CODES,
  LOG_POLICIES,
  type LogFilters,
  logHref,
  logSearch,
  logSpan,
  nameOf,
  newestFirst,
  nextSort,
  parseFilters,
} from "../../../lib/polling/log-filters.ts"
import { QUERY_TYPES, recordTypeInfoKey } from "../../../lib/query-rows.ts"

// The filters of a page that names none but the parts given.
const DEFAULTS = parseFilters({})
const withParts = (parts: Partial<LogFilters>): LogFilters => ({ ...DEFAULTS, ...parts })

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
  assert.deepEqual(read("range=7d&device=192.168.1.20"), withParts({ range: "7d", device: "192.168.1.20" }))
})

test("parseFilters gives the last hour, any device, name, type and result by default", () => {
  assert.deepEqual(read(""), {
    range: "1h",
    device: null,
    name: null,
    type: null,
    result: null,
    code: null,
    policy: null,
    group: null,
    sort: "time",
    order: "desc",
    size: 100,
  })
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
  assert.deepEqual(read("device=laptop"), withParts({ device: "laptop" }))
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
  assert.equal(address(DEFAULTS), "/queries/")
  assert.equal(address(withParts({ range: "24h" })), "/queries/?range=24h")
  assert.equal(address(withParts({ device: "10.0.0.7" })), "/queries/?device=10.0.0.7")
  assert.equal(address(withParts({ range: "all", device: "fd00::1" })), "/queries/?range=all&device=fd00%3A%3A1")
})

test("logHref gives back the filters that parseFilters reads", () => {
  const filters = withParts({ range: "7d", device: "2001:db8::7", size: 250 })
  assert.deepEqual(read(stringifySearch(logHref(filters).search)), filters)
  const named = withParts({ name: "ads", type: "AAAA", result: "blocked", sort: "duration" })
  assert.deepEqual(read(stringifySearch(logHref(named).search)), named)
  const coded = withParts({ code: "NXDOMAIN", policy: "group-off", group: "kids" })
  assert.deepEqual(read(stringifySearch(logHref(coded).search)), coded)
  assert.deepEqual(read(stringifySearch(logHref(named).search)), named)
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
  assert.deepEqual(slowest, withParts({ sort: "duration" }))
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

test("the part of the name, the type and the result live in the query string", () => {
  const filters = read("name=ads&type=AAAA&result=failed")
  assert.deepEqual(filters, withParts({ name: "ads", type: "AAAA", result: "failed" }))
  assert.equal(stringifySearch(logHref(filters).search), "?name=ads&type=AAAA&result=failed")
})

// The defaults stay out, so a link never writes them.
test("any name, type and result stay out of the query string", () => {
  assert.equal(stringifySearch(logHref(withParts({ name: null, type: null, result: null })).search), "")
})

// The box of the names under a name went with the match of a part of the
// name, so an old address with ?subtree= reads the part alone.
test("an old subtree in the address is dropped", () => {
  assert.deepEqual(logSearch({ name: "example.com", subtree: "true" }), { name: "example.com" })
  assert.equal("subtree" in read("name=example.com&subtree=true"), false)
  assert.equal(stringifySearch(logHref(read("name=example.com&subtree=true")).search), "?name=example.com")
})

test("a type or a result that the page does not offer gives any", () => {
  for (const text of ["aaaa", "OPT", "TYPE65", "", "AAAA "]) {
    assert.equal(read(`type=${encodeURIComponent(text)}`).type, null, text)
  }
  for (const text of ["update", "Blocked", "", "failed:SERVFAIL"]) {
    assert.equal(read(`result=${encodeURIComponent(text)}`).result, null, text)
  }
  assert.deepEqual(logSearch({ type: "AAAA", result: "stale", name: "" }), { type: "AAAA", result: "stale" })
})

// The table of types names each type once, by the IANA name, and OPT is no
// question.
test("the type filter offers the named types in the order of the alphabet, without OPT", () => {
  assert.deepEqual(QUERY_TYPES, QUERY_TYPES.toSorted())
  assert.equal(new Set(QUERY_TYPES).size, QUERY_TYPES.length)
  for (const type of ["A", "AAAA", "HTTPS", "MX", "PTR", "TXT"]) assert.ok(QUERY_TYPES.includes(type), type)
  assert.ok(!QUERY_TYPES.includes("OPT"))
  // Each offered type has the plain description that shows under the choice.
  for (const type of QUERY_TYPES) assert.ok(recordTypeInfoKey(type) !== null, type)
})

// The rules of name_contains on the server: 1 to 255 characters from ! to ~.
test("a part of a name keeps its text, and the page checks it by the rules of the server", () => {
  assert.equal(read("name=Example.COM.").name, "Example.COM.")
  assert.equal(nameOf("  example.com "), "example.com")
  assert.equal(nameOf("   "), null)
  for (const part of ["ads", "xn--bcher-kva", ".", "_dmarc", "a-b.c", "\\195\\188", "%_~!", "a".repeat(255)]) {
    assert.ok(isNamePart(part), part)
  }
  for (const part of ["b\u00fccher", "two words", "tab\there", "", "a".repeat(256), "line\n", "\u007f"]) {
    assert.ok(!isNamePart(part), part)
  }
})

test("the code, the policy and the group live in the query string", () => {
  const filters = read("code=SERVFAIL&policy=bypassed&group=kids")
  assert.deepEqual(filters, withParts({ code: "SERVFAIL", policy: "bypassed", group: "kids" }))
  assert.equal(stringifySearch(logHref(filters).search), "?code=SERVFAIL&policy=bypassed&group=kids")
  assert.equal(stringifySearch(logHref(withParts({ code: null, policy: null, group: null })).search), "")
})

test("a code or a policy that the page does not offer gives any, and an empty group gives any group", () => {
  for (const text of ["nxdomain", "RCODE23", "3", ""]) assert.equal(read(`code=${text}`).code, null, text)
  for (const text of ["blocked", "Applied", "group_off", ""]) assert.equal(read(`policy=${text}`).policy, null, text)
  assert.equal(read("group=").group, null)
  assert.equal(read("group=Kids%20Room").group, "Kids Room")
})

test("the code filter offers the codes that the server names, in their order", () => {
  assert.deepEqual(LOG_CODES, [
    "NOERROR",
    "FORMERR",
    "SERVFAIL",
    "NXDOMAIN",
    "NOTIMP",
    "REFUSED",
    "YXDOMAIN",
    "YXRRSET",
    "NXRRSET",
    "NOTAUTH",
    "NOTZONE",
    "BADVERS",
  ])
  assert.deepEqual(LOG_POLICIES, ["applied", "bypassed", "disabled", "group-off"])
})
