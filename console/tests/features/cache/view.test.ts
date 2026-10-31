import assert from "node:assert/strict"
import { test } from "node:test"

import type { CacheView, FlushCounts } from "../../../lib/api/cache.ts"
import type { Problem } from "../../../lib/api/problem.ts"
import {
  appendBelow,
  busyRetryMs,
  cacheHref,
  childName,
  crumbsOf,
  rootHelp,
  entryPart,
  entryWhat,
  flushQuestion,
  flushSummary,
  flushedMessage,
  isBusy,
  serverName,
  toAsciiName,
  validationOf,
} from "../../../features/cache/view.ts"
import { stringifySearch } from "../../../lib/nav-target.ts"

const INVALID = { ok: false, error: { key: "cache.nameInvalid", values: {} } }

test("toAsciiName gives the A-label of a Unicode name", () => {
  assert.deepEqual(toAsciiName("bücher.example"), { ok: true, name: "xn--bcher-kva.example" })
})

test("toAsciiName keeps an ASCII name, in lower case and with no spaces around it", () => {
  assert.deepEqual(toAsciiName("example.com"), { ok: true, name: "example.com" })
  assert.deepEqual(toAsciiName("  Example.COM "), { ok: true, name: "example.com" })
  assert.deepEqual(toAsciiName("xn--bcher-kva.example"), { ok: true, name: "xn--bcher-kva.example" })
})

test("toAsciiName refuses an empty name", () => {
  assert.deepEqual(toAsciiName(""), INVALID)
  assert.deepEqual(toAsciiName("   "), INVALID)
})

test("toAsciiName keeps a label that starts with an underscore", () => {
  assert.deepEqual(toAsciiName("_dns.resolver.arpa"), { ok: true, name: "_dns.resolver.arpa" })
})

test("toAsciiName keeps a trailing dot", () => {
  assert.deepEqual(toAsciiName("example.com."), { ok: true, name: "example.com." })
  assert.deepEqual(toAsciiName("bücher.example."), { ok: true, name: "xn--bcher-kva.example." })
})

test("toAsciiName keeps the root as the root", () => {
  assert.deepEqual(toAsciiName("."), { ok: true, name: "." })
  assert.deepEqual(toAsciiName(" . "), { ok: true, name: "." })
})

// The URL API reads a host with a last label of digits only as an IPv4
// address: it refuses "example.123", and turns "0x7f.1" into "127.0.0.1".
// The helper refuses such a name, so it never reads a name that the user did
// not type.
test("toAsciiName refuses a last label that the URL API reads as a number", () => {
  assert.deepEqual(toAsciiName("example.123"), INVALID)
  assert.deepEqual(toAsciiName("example.123."), INVALID)
  assert.deepEqual(toAsciiName("0x7f.1"), INVALID)
  assert.deepEqual(toAsciiName("example.0x1f"), INVALID)
  assert.deepEqual(toAsciiName("192.0.2.1"), INVALID)
})

test("toAsciiName keeps a label of digits only that is not the last", () => {
  assert.deepEqual(toAsciiName("1.example.com"), { ok: true, name: "1.example.com" })
})

test("toAsciiName refuses a name that the URL API would cut or change", () => {
  for (const text of ["example.com/path", "a b.com", "user@example.com", "example.com:53", "ex%41.com", "[::1]"]) {
    assert.deepEqual(toAsciiName(text), INVALID, text)
  }
})

test("toAsciiName refuses an empty label and a label that is too long", () => {
  assert.deepEqual(toAsciiName("a..b"), INVALID)
  assert.deepEqual(toAsciiName(".example.com"), INVALID)
  assert.deepEqual(toAsciiName("example.com.."), INVALID)
  assert.deepEqual(toAsciiName(`${"a".repeat(64)}.com`), INVALID)
  assert.deepEqual(toAsciiName(`${"a".repeat(63)}.com`), { ok: true, name: `${"a".repeat(63)}.com` })
  const long = Array.from({ length: 5 }, () => "a".repeat(63)).join(".")
  assert.deepEqual(toAsciiName(long), INVALID)
})

test("toAsciiName keeps a name of 253 octets and refuses one of 254", () => {
  // Three labels of 63 and one of 61, with the dots: 3 * 64 + 61 = 253.
  const longest = [...Array.from({ length: 3 }, () => "a".repeat(63)), "a".repeat(61)].join(".")
  assert.equal(longest.length, 253)
  assert.deepEqual(toAsciiName(longest), { ok: true, name: longest })
  assert.deepEqual(toAsciiName(`${longest}.`), { ok: true, name: `${longest}.` })
  assert.deepEqual(toAsciiName(`a${longest}`), INVALID)
})

// The server writes a label in the presentation form of DNS, where a byte
// that is not printable is an escape such as \032. toAsciiName refuses such a
// name, but a link from the list of the server still opens it.
test("serverName keeps a name of the server as it is", () => {
  assert.deepEqual(serverName("a\\032b.example."), { ok: true, name: "a\\032b.example." })
  assert.deepEqual(serverName("50%.example."), { ok: true, name: "50%.example." })
  assert.deepEqual(serverName("Example.COM."), { ok: true, name: "Example.COM." })
})

test("serverName refuses an empty name, a space, a byte that is not ASCII, and a name that is too long", () => {
  for (const text of ["", "a b.example.", "bücher.example.", "a..b.", "\u0000.example.", `${"a".repeat(254)}.`]) {
    assert.deepEqual(serverName(text), INVALID, text)
  }
})

test("crumbsOf gives the labels from the root down, each with its own name", () => {
  assert.deepEqual(crumbsOf("www.example.com."), [
    { label: ".", name: "." },
    { label: "com", name: "com." },
    { label: "example", name: "example.com." },
    { label: "www", name: "www.example.com." },
  ])
})

test("crumbsOf gives the same crumbs for a name with no trailing dot", () => {
  assert.deepEqual(crumbsOf("example.com"), crumbsOf("example.com."))
})

test("crumbsOf of the root gives the root only", () => {
  assert.deepEqual(crumbsOf("."), [{ label: ".", name: "." }])
  assert.deepEqual(crumbsOf(""), [{ label: ".", name: "." }])
})

test("entryWhat gives the key of each entry kind", () => {
  assert.deepEqual(entryWhat("records"), { key: "cache.records", values: {} })
  assert.deepEqual(entryWhat("no-records"), { key: "cache.noRecords", values: {} })
  assert.deepEqual(entryWhat("failed"), { key: "cache.failed", values: {} })
})

test("entryWhat names a kind that a newer server sends", () => {
  assert.deepEqual(entryWhat("something-new" as never), { key: "cache.kindOther", values: { kind: "something-new" } })
})

test("validationOf gives the key and the color of each validation state", () => {
  assert.deepEqual(validationOf("secure"), { key: "cache.validation.secure", values: {}, color: "pine" })
  assert.deepEqual(validationOf("bogus"), { key: "cache.validation.bogus", values: {}, color: "crimson" })
  assert.deepEqual(validationOf("insecure"), { key: "cache.validation.insecure", values: {}, color: null })
  assert.deepEqual(validationOf("unchecked"), { key: "cache.validation.unchecked", values: {}, color: null })
  assert.deepEqual(validationOf("indeterminate"), {
    key: "cache.validation.indeterminate",
    values: {},
    color: null,
  })
})

test("validationOf names a state that a newer server sends", () => {
  assert.deepEqual(validationOf("something-new" as never), {
    key: "cache.validation.other",
    values: { state: "something-new" },
    color: null,
  })
})

function view(names: number): CacheView {
  return {
    name: "example.com.",
    entries: [],
    below: [],
    tailored: [],
    names_hidden: false,
    totals: {
      answers: { names, bytes: 3_200_000, older: 0 },
    } as CacheView["totals"],
  }
}

test("flushQuestion gives the question and the key of the button of each target", () => {
  assert.deepEqual(flushQuestion({ kind: "name", name: "example.com." }, view(4_120)), {
    question: { key: "cache.askName", values: { name: "example.com." } },
    button: "cache.flushName",
  })
  assert.deepEqual(flushQuestion({ kind: "below", name: "example.com." }, view(4_120)), {
    question: { key: "cache.askBelow", values: { name: "example.com." } },
    button: "cache.flushBelow",
  })
  assert.deepEqual(flushQuestion({ kind: "all" }, view(4_120)), {
    question: { key: "cache.askAll", values: { count: 4_120 } },
    button: "cache.flushAll",
  })
})

function counts(parts: Partial<FlushCounts>): FlushCounts {
  return { answers: 0, tailored: 0, delegations: 0, links: 0, spans: 0, ...parts }
}

test("flushSummary gives one part for each store, in the order of the server", () => {
  assert.deepEqual(flushSummary(counts({ answers: 3, tailored: 1, delegations: 1, links: 2, spans: 1 })), [
    { key: "cache.flushedPart.answers", values: { count: 3 } },
    { key: "cache.flushedPart.tailored", values: { count: 1 } },
    { key: "cache.flushedPart.delegations", values: { count: 1 } },
    { key: "cache.flushedPart.links", values: { count: 2 } },
    { key: "cache.flushedPart.spans", values: { count: 1 } },
  ])
})

test("flushSummary leaves out the parts of 0", () => {
  assert.deepEqual(flushSummary(counts({ answers: 3, delegations: 1 })), [
    { key: "cache.flushedPart.answers", values: { count: 3 } },
    { key: "cache.flushedPart.delegations", values: { count: 1 } },
  ])
  assert.deepEqual(flushSummary(counts({})), [])
})

// The address that a link target of the cache page gives, as the router writes it.
const cacheAddress = (name: string, fromServer?: boolean) => {
  const { to, search } = cacheHref(name, fromServer)
  return `${to}${stringifySearch(search)}`
}

test("cacheHref opens the root with no query string, and a name with one", () => {
  assert.equal(cacheAddress("."), "/cache/")
  assert.equal(cacheAddress("example.com."), "/cache/?name=example.com.")
  assert.equal(cacheAddress("_dns.resolver.arpa"), "/cache/?name=_dns.resolver.arpa")
})

test("cacheHref marks a name of the server that the field would refuse", () => {
  assert.equal(cacheAddress("a\\032b.example.", true), "/cache/?name=a%5C032b.example.&server=1")
  assert.equal(cacheAddress("example.com.", true), "/cache/?name=example.com.")
  assert.equal(cacheAddress(".", true), "/cache/")
})

test("childName puts a label in front of its name", () => {
  assert.equal(childName(".", "com"), "com.")
  assert.equal(childName("example.com.", "www"), "www.example.com.")
  assert.equal(childName("example.com", "www"), "www.example.com")
})

test("appendBelow adds the next page of labels, and takes its more", () => {
  const first = { ...view(10), below: [{ label: "a", names: 1 }], more: "a" }
  const next = { ...view(12), below: [{ label: "b", names: 2 }], more: null }
  const joined = appendBelow(first, next)
  assert.deepEqual(joined.below, [
    { label: "a", names: 1 },
    { label: "b", names: 2 },
  ])
  assert.equal(joined.more, null)
  assert.equal(joined.totals.answers.names, 10)
})

test("appendBelow takes names_hidden from the next page, and a missing more as null", () => {
  const first = { ...view(10), below: [{ label: "a", names: 1 }], more: "a", names_hidden: false }
  const next = { ...view(10), below: [], names_hidden: true } as CacheView
  delete (next as { more?: unknown }).more
  const joined = appendBelow(first, next)
  assert.equal(joined.names_hidden, true)
  assert.equal(joined.more, null)
})

test("appendBelow keeps the view when the next page is of another name", () => {
  const first = { ...view(10), below: [{ label: "a", names: 1 }], more: "a" }
  const other = { ...view(10), name: "other.example.", below: [{ label: "b", names: 2 }], more: null }
  assert.equal(appendBelow(first, other), first)
})

function problem(status: number): Problem {
  return { type: "about:blank", title: "", status }
}

test("isBusy is true for a 429 only", () => {
  assert.equal(isBusy(problem(429)), true)
  assert.equal(isBusy(problem(500)), false)
  assert.equal(isBusy(problem(503)), false)
})

// A stopped browse still runs on the server, so the next browse can get a
// 429. The page waits one second and reads once more.
test("busyRetryMs waits one second after the first 429 only", () => {
  assert.equal(busyRetryMs(problem(429), 0), 1000)
  assert.equal(busyRetryMs(problem(429), 1), null)
  assert.equal(busyRetryMs(problem(500), 0), null)
})

// A stub of i18next: the key and its values, so a test sees what the page asks for.
function stubT(key: string, options?: Record<string, unknown>): string {
  return options && Object.keys(options).length > 0 ? `${key} ${JSON.stringify(options)}` : key
}

test("flushedMessage joins the parts of the flush in one line", () => {
  const message = flushedMessage(counts({ answers: 3, links: 2 }), stubT, "en")
  assert.equal(
    message,
    `cache.flushed ${JSON.stringify({
      parts: 'cache.flushedPart.answers {"count":3} and cache.flushedPart.links {"count":2}',
    })}`,
  )
})

test("flushedMessage gives one part alone, and joins three parts in a list", () => {
  assert.equal(
    flushedMessage(counts({ spans: 1 }), stubT, "en"),
    `cache.flushed ${JSON.stringify({ parts: 'cache.flushedPart.spans {"count":1}' })}`,
  )
  const three = flushedMessage(counts({ answers: 3, tailored: 1, links: 2 }), stubT, "en")
  assert.ok(three.includes('cache.flushedPart.answers {\\"count\\":3}, cache.flushedPart.tailored'), three)
  assert.ok(three.includes(", and cache.flushedPart.links"), three)
})

test("flushedMessage says that nothing was flushed when each part is 0", () => {
  assert.equal(flushedMessage(counts({}), stubT, "en"), "cache.flushedNone")
})

test("entryPart names the part of an entry only where the name is in another part", () => {
  assert.equal(entryPart({}, {}), null)
  assert.equal(entryPart({ forward: "" }, {}), null)
  assert.deepEqual(entryPart({ forward: "corp.example." }, {}), { kind: "forward", name: "corp.example." })
  assert.equal(entryPart({ forward: "corp.example." }, { forward: "corp.example." }), null)
  assert.deepEqual(entryPart({ forward: "lab.example." }, { forward: "corp.example." }), {
    kind: "forward",
    name: "lab.example.",
  })
  assert.deepEqual(entryPart({ forward: null }, { forward: "corp.example." }), { kind: "main" })
  assert.deepEqual(entryPart({}, { forward: "corp.example." }), { kind: "main" })
})

test("rootHelp names the list below only when the page shows it", () => {
  const below = [{ label: "com", names: 3 }]
  assert.equal(rootHelp({ below, names_hidden: false }), "cache.rootHelp")
  assert.equal(rootHelp({ below: [], names_hidden: true }), "cache.rootHelp")
  assert.equal(rootHelp({ below: [], names_hidden: false }), "cache.rootHelpAlone")
})
