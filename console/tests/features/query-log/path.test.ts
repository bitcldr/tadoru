import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import i18next from "i18next"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import type { Query } from "../../../lib/api/queries.ts"
import {
  answerMeaning,
  extendedErrorName,
  markValues,
  pathOf,
  rcodeInfoKey,
  splitMarks,
  typeInfoKey,
} from "../../../features/query-log/path.ts"
import { laterWord } from "../../helpers.ts"

function row(parts: Partial<Query> = {}): Query {
  return {
    at: 1_760_000_000_000,
    id: 1,
    kind: "query",
    name: "example.com",
    qtype: 1,
    rcode: 0,
    answers: 2,
    elapsed_us: 14_213,
    source: "forwarded",
    policy: "applied",
    client: "192.168.1.20",
    client_name: "laptop",
    extended_errors: [],
    ...parts,
  }
}

function group(name: string): DevicePolicy["groups"][number] {
  return { name, allows: 0, blocks: 0, blocking: true } as DevicePolicy["groups"][number]
}

const devices: DevicePolicy = {
  clients: [
    { name: "default", group: "default", addresses: [], subnets: [], arrived_on: [] },
    { name: "laptop", group: "family", addresses: ["192.168.1.40"], subnets: [], arrived_on: [] },
  ],
  file: {
    client: [{ name: "laptop", group: "family", addresses: ["192.168.1.40"], subnets: null, arrived_on: null }],
    group: [{ name: "family", sources: "all", blocking: null }],
  },
  groups: [group("default"), group("family")],
}

test("a blocked row gives the rule, the list, the origin and the alias chain", () => {
  const path = pathOf(
    row({
      source: "blocked",
      rcode: 3,
      answers: 0,
      name: "cdn.example.com",
      block_group: "kids",
      block_origin: "source",
      block_list: "oisd",
      block_rule: "*.tracker.net",
      block_name: "ads.tracker.net",
      chain: ["cdn.example.com", "edge.example.net", "ads.tracker.net"],
      extended_errors: [15],
    }),
    devices,
    "en",
  )
  assert.deepEqual(path.decision, {
    key: "queries.path.decision.blocked",
    values: {},
    details: [
      { key: "queries.path.origin.source", values: {} },
      { key: "queries.path.rule", values: { rule: "*.tracker.net" } },
      { key: "queries.path.list", values: { list: "oisd" } },
      { key: "queries.path.blockName", values: { name: "ads.tracker.net" } },
      { key: "queries.path.chain", values: { chain: "cdn.example.com → edge.example.net → ads.tracker.net" } },
    ],
  })
})

test("a blocked row leaves out each part that the log does not hold", () => {
  const path = pathOf(row({ source: "blocked", block_origin: "regex", block_rule: "^ads\\." }), devices, "en")
  assert.deepEqual(path.decision.details, [
    { key: "queries.path.origin.regex", values: {} },
    { key: "queries.path.rule", values: { rule: "^ads\\." } },
  ])
})

test("each built-in origin has its own key, and an unknown origin gives its word", () => {
  for (const origin of ["source", "baseline", "group", "regex", "canary", "private-relay"] as const) {
    const path = pathOf(row({ source: "blocked", block_origin: origin }), devices, "en")
    assert.deepEqual(path.decision.details, [{ key: `queries.path.origin.${origin}`, values: {} }], origin)
  }
  const later = pathOf(row({ source: "blocked", block_origin: laterWord("feed") }), devices, "en")
  assert.deepEqual(later.decision.details, [{ key: "queries.path.origin.other", values: { origin: "feed" } }])
  const old = pathOf(row({ source: "blocked" }), devices, "en")
  assert.deepEqual(old.decision, { key: "queries.path.decision.blocked", values: {}, details: [] })
})

test("a cached, a stale, a forwarded, a recursed and a local row each give their decision", () => {
  const cases: [Query["source"], string][] = [
    ["cache", "queries.path.decision.cache"],
    ["stale", "queries.path.decision.stale"],
    ["forwarded", "queries.path.decision.forwarded"],
    ["recursed", "queries.path.decision.recursed"],
    ["local", "queries.path.decision.local"],
    ["synthesized", "queries.path.decision.synthesized"],
  ]
  for (const [source, key] of cases) {
    assert.deepEqual(pathOf(row({ source }), devices, "en").decision, { key, values: {}, details: [] }, source)
  }
})

test("a recursed row ends at resolved, with no stop after the decision but the answer", () => {
  const path = pathOf(row({ source: "recursed" }), devices, "en")
  assert.deepEqual(Object.keys(path), ["device", "group", "decision", "answer"])
  assert.equal(path.decision.key, "queries.path.decision.recursed")
  assert.deepEqual(path.decision.details, [])
})

test("a source that a later server adds gives its word", () => {
  assert.deepEqual(pathOf(row({ source: laterWord("prefetched") }), devices, "en").decision, {
    key: "queries.path.decision.other",
    values: { source: "prefetched" },
    details: [],
  })
})

test("an update gives its own decision, and its group has no policy", () => {
  const path = pathOf(row({ kind: "update", source: "local", qtype: 6 }), devices, "en")
  assert.equal(path.decision.key, "queries.path.decision.update")
  assert.deepEqual(path.group, { key: "queries.path.group.update", values: { group: "family" }, details: [] })
})

test("a row with upstream names it in the decision", () => {
  const path = pathOf(row({ source: "forwarded", upstream: "9.9.9.9:53" }), devices, "en")
  assert.deepEqual(path.decision.details, [{ key: "queries.path.upstream", values: { upstream: "9.9.9.9:53" } }])
})

test("a row without upstream does not name one", () => {
  for (const upstream of [undefined, null, ""]) {
    const path = pathOf(row({ source: "forwarded", upstream }), devices, "en")
    assert.deepEqual(path.decision.details, [], String(upstream))
  }
})

test("the group comes from block_group first", () => {
  const path = pathOf(row({ source: "blocked", block_group: "kids" }), devices, "en")
  assert.deepEqual(path.group, { key: "queries.path.group.applied", values: { group: "kids" }, details: [] })
})

test("without block_group, the group comes from the devices", () => {
  const path = pathOf(row(), devices, "en")
  assert.deepEqual(path.group, { key: "queries.path.group.applied", values: { group: "family" }, details: [] })
  const unnamed = pathOf(row({ client_name: "default" }), devices, "en")
  assert.deepEqual(unnamed.group.values, { group: "default" })
})

test("a group that the console cannot find gives the policy alone", () => {
  for (const [parts, list] of [
    [{ client_name: "printer" }, devices],
    [{ client_name: undefined }, devices],
    [{}, null],
  ] as [Partial<Query>, DevicePolicy | null][]) {
    const path = pathOf(row(parts), list, "en")
    assert.deepEqual(path.group, { key: "queries.path.groupUnknown.applied", values: {}, details: [] })
  }
})

test("each policy gives its key, and an unknown policy gives its word", () => {
  for (const policy of ["applied", "bypassed", "disabled", "group-off"] as const) {
    assert.equal(pathOf(row({ policy }), devices, "en").group.key, `queries.path.group.${policy}`)
  }
  assert.deepEqual(pathOf(row({ policy: laterWord("paused") }), devices, "en").group, {
    key: "queries.path.group.other",
    values: { group: "family", policy: "paused" },
    details: [],
  })
  assert.deepEqual(pathOf(row({ policy: laterWord("paused") }), null, "en").group, {
    key: "queries.path.groupUnknown.other",
    values: { policy: "paused" },
    details: [],
  })
})

test("the device stop names the device, and its address", () => {
  assert.deepEqual(pathOf(row(), devices, "en").device, {
    key: "queries.path.device.named",
    values: { device: "laptop", address: "192.168.1.20" },
    details: [],
  })
  assert.deepEqual(pathOf(row({ client_name: "default" }), devices, "en").device, {
    key: "queries.path.device.address",
    values: { address: "192.168.1.20" },
    details: [],
  })
  assert.deepEqual(pathOf(row({ client: undefined }), devices, "en").device, {
    key: "queries.path.device.name",
    values: { device: "laptop" },
    details: [],
  })
})

test("a relayed query names its proxy", () => {
  const path = pathOf(row({ via: "10.0.0.2" }), devices, "en")
  assert.deepEqual(path.device.details, [{ key: "queries.path.via", values: { via: "10.0.0.2" } }])
  assert.deepEqual(pathOf(row(), devices, "en").device.details, [])
})

test("a device that a privacy setting cleared is hidden", () => {
  const path = pathOf(row({ client: undefined, client_name: undefined }), devices, "en")
  assert.deepEqual(path.device, { key: "queries.hidden", values: {}, details: [] })
})

test("the answer gives the code, the records, the time taken, what the code means and the extended errors", () => {
  const path = pathOf(row({ rcode: 2, answers: 0, elapsed_us: 1_200_000, extended_errors: [6, 22, 99] }), devices, "en")
  assert.deepEqual(path.answer, {
    key: "queries.path.answer",
    values: { code: "SERVFAIL", count: 0, elapsed: "1.2 s" },
    details: [
      { key: "queries.path.rcodeInfo.SERVFAIL", values: {} },
      { key: "queries.path.extendedError", values: { code: 6, name: "DNSSEC Bogus" } },
      { key: "queries.path.extendedError", values: { code: 22, name: "No Reachable Authority" } },
      { key: "queries.path.extendedErrorUnknown", values: { code: 99 } },
    ],
  })
})

test("an answer with no extended errors, or from an old build, says only what its code means", () => {
  for (const extended_errors of [[], undefined, null]) {
    const path = pathOf(row({ extended_errors }), devices, "en")
    assert.deepEqual(path.answer.details, [{ key: "queries.path.rcodeInfo.NOERROR", values: {} }])
    assert.deepEqual(path.answer.values, { code: "NOERROR", count: 2, elapsed: "14 ms" })
  }
})

test("an answer with a code that has no description gives no line for it", () => {
  const path = pathOf(row({ rcode: 23 }), devices, "en")
  assert.equal(path.answer.values.code, "RCODE23")
  assert.deepEqual(path.answer.details, [])
})

test("a blocked row never says that the name does not exist", () => {
  const nxdomain = row({ source: "blocked", rcode: 3, answers: 0, extended_errors: [15] })
  assert.deepEqual(answerMeaning(nxdomain), { key: "queries.path.meaning.blocked", values: {} })
  assert.deepEqual(pathOf(nxdomain, devices, "en").answer.details[0], {
    key: "queries.path.meaning.blocked",
    values: {},
  })
  // A block that answers with an empty address says nothing about the name.
  assert.equal(answerMeaning(row({ source: "blocked", rcode: 0, answers: 1 })), null)
})

test("an answer with an extended error of a filter names the upstream filter", () => {
  for (const code of [15, 16, 17]) {
    const filtered = row({ source: "forwarded", rcode: 3, answers: 0, extended_errors: [code] })
    assert.deepEqual(answerMeaning(filtered), { key: "queries.path.meaning.filtered", values: {} }, String(code))
  }
  assert.deepEqual(answerMeaning(row({ rcode: 3, answers: 0, extended_errors: [22] })), {
    key: "queries.path.rcodeInfo.NXDOMAIN",
    values: {},
  })
})

test("NOERROR with no record says that the name has no record of this type", () => {
  assert.deepEqual(answerMeaning(row({ rcode: 0, answers: 0 })), { key: "queries.path.meaning.noRecords", values: {} })
  assert.deepEqual(answerMeaning(row({ rcode: 0, answers: 2 })), { key: "queries.path.rcodeInfo.NOERROR", values: {} })
  for (const source of ["cache", "stale", "recursed", "local"] as const) {
    assert.deepEqual(answerMeaning(row({ source, rcode: 0, answers: 0 })), {
      key: "queries.path.meaning.noRecords",
      values: {},
    })
  }
  // An empty answer that this server made says nothing about the name: a
  // block in a null or nodata mode, the canary name, a synthesized answer and
  // a source that a later server adds.
  assert.equal(answerMeaning(row({ source: "blocked", rcode: 0, answers: 0 })), null)
  assert.equal(
    answerMeaning(
      row({ source: "blocked", block_origin: "canary", name: "use-application-dns.net", rcode: 0, answers: 0 }),
    ),
    null,
  )
  assert.equal(answerMeaning(row({ source: "synthesized", rcode: 0, answers: 0 })), null)
  assert.equal(answerMeaning(row({ source: laterWord("prefetched"), rcode: 0, answers: 0 })), null)
  // An update has no records to answer.
  assert.deepEqual(answerMeaning(row({ kind: "update", rcode: 0, answers: 0 })), {
    key: "queries.path.rcodeInfo.NOERROR",
    values: {},
  })
})

test("YXDOMAIN on a query is a name made too long, and on an update a name that exists", () => {
  assert.deepEqual(answerMeaning(row({ rcode: 6, answers: 0 })), {
    key: "queries.path.meaning.nameTooLong",
    values: {},
  })
  assert.deepEqual(answerMeaning(row({ kind: "update", rcode: 6, answers: 0 })), {
    key: "queries.path.rcodeInfo.YXDOMAIN",
    values: {},
  })
})

test("typeInfoKey and rcodeInfoKey give the key of a description, or null", () => {
  assert.equal(typeInfoKey(28), "queries.path.typeInfo.AAAA")
  assert.equal(typeInfoKey(1), "queries.path.typeInfo.A")
  // A known type with no description, and a type the console does not know.
  assert.equal(typeInfoKey(41), null)
  assert.equal(typeInfoKey(65280), null)
  assert.equal(rcodeInfoKey(3), "queries.path.rcodeInfo.NXDOMAIN")
  assert.equal(rcodeInfoKey(23), null)
})

test("extendedErrorName gives the name of the IANA registry, or null", () => {
  assert.equal(extendedErrorName(0), "Other Error")
  assert.equal(extendedErrorName(15), "Blocked")
  assert.equal(extendedErrorName(35), "Blocked by Upstream DNS Server")
  assert.equal(extendedErrorName(36), null)
})

test("markValues marks each name and address, and keeps numbers and words", () => {
  const values = { device: "laptop", address: "192.168.1.20", count: 2, code: "NOERROR", elapsed: "14 ms" }
  const marked = markValues({ key: "queries.path.device.named", values })
  assert.equal(marked.count, 2)
  assert.equal(marked.code, "NOERROR")
  assert.equal(marked.elapsed, "14 ms")
  assert.notEqual(marked.device, "laptop")
  assert.notEqual(marked.address, "192.168.1.20")
})

test("splitMarks gives the plain text and each marked value in the mono face", () => {
  const values = { device: "laptop", address: "192.168.1.20" }
  const marked = markValues({ key: "queries.path.device.named", values })
  // The text as i18next gives it for "{{device}} ({{address}})".
  const text = `${String(marked.device)} (${String(marked.address)})`
  assert.deepEqual(splitMarks(text, values), [
    { text: "laptop", mono: true },
    { text: " (", mono: false },
    { text: "192.168.1.20", mono: true },
    { text: ")", mono: false },
  ])
})

test("markValues keeps the name of an extended error as a word", () => {
  const values = { code: 4, name: "Forged Answer" }
  assert.deepEqual(markValues({ key: "queries.path.extendedError", values }), values)
  // The name that a rule matched is a domain name.
  assert.notEqual(markValues({ key: "queries.path.blockName", values: { name: "ads.example" } }).name, "ads.example")
})

test("splitMarks keeps a text with no mark as one plain part", () => {
  assert.deepEqual(splitMarks("Answered from the cache", {}), [{ text: "Answered from the cache", mono: false }])
})

test("splitMarks keeps a value that holds the characters of a text", () => {
  const values = { chain: "a.example → b.example", rule: "<b>" }
  const marked = markValues({ key: "queries.path.chain", values })
  const text = `Alias chain ${String(marked.chain)}, rule ${String(marked.rule)}`
  assert.deepEqual(splitMarks(text, values), [
    { text: "Alias chain ", mono: false },
    { text: "a.example → b.example", mono: true },
    { text: ", rule ", mono: false },
    { text: "<b>", mono: true },
  ])
})

// The text of i18next itself, with the settings of i18n/index.ts, so a mark
// survives the real interpolation.
async function english(): Promise<typeof i18next.t> {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  const instance = i18next.createInstance()
  await instance.init({
    lng: "en",
    resources: { en: { common: messages as Record<string, string> } },
    defaultNS: "common",
    interpolation: { escapeValue: false },
  })
  return instance.t
}

test("splitMarks finds the marks in a text of i18next", async () => {
  const t = await english()
  const line = { key: "queries.path.device.named", values: { device: "laptop", address: "192.168.1.20" } }
  const parts = splitMarks(t(line.key, markValues(line)), line.values)
  assert.deepEqual(
    parts.filter((part) => part.mono).map((part) => part.text),
    ["laptop", "192.168.1.20"],
  )
  assert.ok(parts.every((part) => !part.text.includes("\u0000")))
})

// A mark with a name that is not in the values can come only from a broken
// text. It stays out, and never shows as "undefined".
test("splitMarks leaves out a mark with no value", () => {
  assert.deepEqual(splitMarks("a\u0000missing\u0000b", {}), [
    { text: "a", mono: false },
    { text: "b", mono: false },
  ])
})
