import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import i18next from "i18next"

import type { CacheView, FlushCounts } from "../../../lib/api/cache.ts"
import {
  appendBelow,
  cacheHref,
  cacheSearch,
  childName,
  crumbsAbove,
  crumbsOf,
  rootHelp,
  entryPart,
  entryWhat,
  flushQuestion,
  flushSummary,
  flushedMessage,
  nameFlushes,
  serverName,
  spanPhrases,
  spanText,
  validationOf,
} from "../../../features/cache/view.ts"
import { parseSearch, stringifySearch } from "../../../lib/nav-target.ts"

const INVALID = { ok: false }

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

// The router replaces the whole query string with the search of a link. So a
// link of the list of names below, or of the breadcrumb, opens its name on
// the default tab of that name, not on the tab of the name that was open.
test("cacheHref carries no tab, so a link to a name below opens its default tab", () => {
  for (const [name, fromServer] of [
    [childName("example.com.", "www"), true],
    [childName("example.com.", "a\\032b"), true],
    ["example.com.", false],
    [".", true],
  ] as const) {
    const { search } = cacheHref(name, fromServer)
    assert.ok(!("tab" in search), name)
    assert.deepEqual(
      Object.keys(search).filter((key) => key !== "name" && key !== "server"),
      [],
      name,
    )
  }
})

test("cacheSearch keeps the name, the mark of the server and the tab, as text", () => {
  assert.deepEqual(cacheSearch(parseSearch("?name=example.com.&server=1&tab=cut&next=/x")), {
    name: "example.com.",
    server: "1",
    tab: "cut",
  })
  // A bad tab stays as text, and the page gives the default in its place
  // (activeTab of features/cache/tabs.ts).
  assert.deepEqual(cacheSearch(parseSearch("?tab=nothing")), { tab: "nothing" })
  assert.deepEqual(cacheSearch({ tab: 3, name: ["a"] }), {})
  assert.deepEqual(cacheSearch({}), {})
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

test("spanPhrases gives a key of common.json for each part of a time left", () => {
  assert.deepEqual(spanPhrases(86_200), [
    { key: "cache.span.hour", values: { n: 23 } },
    { key: "cache.span.minute", values: { n: 56 } },
  ])
  assert.deepEqual(spanPhrases(90_061), [
    { key: "cache.span.day", values: { n: 1 } },
    { key: "cache.span.hour", values: { n: 1 } },
  ])
  assert.deepEqual(spanPhrases(30), [{ key: "cache.span.second", values: { n: 30 } }])
})

test("spanText gives the time left in the words of the screen", async () => {
  const messages = JSON.parse(readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"))
  const i18n = i18next.createInstance()
  await i18n.init({ lng: "en", resources: { en: { common: messages } }, defaultNS: "common" })
  const t = (key: string, values?: Record<string, unknown>) => i18n.t(key, values)
  assert.equal(spanText(86_200, t), "23 h 56 min")
  assert.equal(spanText(518_390, t), "5 d 23 h")
  assert.equal(spanText(212, t), "3 min 32 s")
  assert.equal(spanText(45, t), "45 s")
  assert.equal(spanText(1_209_600, t), "14 d")
})

// The breadcrumb is the way up, so it gives the names above the name. The
// heading under it names the name itself (decision 502).
test("crumbsAbove gives the names above the name, from the root down", () => {
  assert.deepEqual(crumbsAbove("www.example.com."), [
    { label: ".", name: "." },
    { label: "com", name: "com." },
    { label: "example", name: "example.com." },
  ])
  assert.deepEqual(crumbsAbove("com."), [{ label: ".", name: "." }])
})

test("crumbsAbove of the root gives nothing, so the page shows no breadcrumb", () => {
  assert.deepEqual(crumbsAbove("."), [])
})

// "Flush all" sits beside the title. At the root, "Flush with below" would
// flush the whole cache too, so only "Flush this name" shows there
// (decision 504).
test("nameFlushes gives both flushes of a name, and only Flush this name at the root", () => {
  assert.deepEqual(nameFlushes("."), ["name"])
  assert.deepEqual(nameFlushes("com."), ["name", "below"])
  assert.deepEqual(nameFlushes("www.example.com."), ["name", "below"])
})
