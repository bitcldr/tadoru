import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../lib/api/queries.ts"
import {
  recordTypeInfoKey,
  deviceLabel,
  deviceName,
  HIDDEN_KEY,
  present,
  rcodeName,
  RESULT_WORDS,
  resultInfoKey,
  responseCodeInfoKey,
  resultOf,
  timeOf,
  typeName,
} from "../../lib/query-rows.ts"
import { english, laterWord, withZone } from "../helpers.ts"

function row(parts: Partial<Query> = {}): Query {
  return {
    at: 1_760_000_000_000,
    id: 1,
    kind: "query",
    name: "example.com",
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1200,
    source: "forwarded",
    policy: "applied",
    client: "192.168.1.20",
    client_name: "laptop",
    extended_errors: [],
    ...parts,
  }
}

test("each source gives its word and color", () => {
  const cases: [Query["source"], string, string | null][] = [
    ["blocked", "queries.result.blocked", "crimson"],
    ["stale", "queries.result.stale", "ochre"],
    ["cache", "queries.result.cached", "pine"],
    ["local", "queries.result.local", "pine"],
    ["synthesized", "queries.result.local", "pine"],
    ["forwarded", "queries.result.answered", "pine"],
    ["recursed", "queries.result.answered", "pine"],
  ]
  for (const [source, key, color] of cases) {
    assert.deepEqual(resultOf(row({ source })), { key, values: {}, color }, source)
  }
})

test("an update is an update, whatever its source and code", () => {
  assert.deepEqual(resultOf(row({ kind: "update", source: "local", qtype: 6, rcode: 5 })), {
    key: "queries.result.update",
    values: {},
    color: null,
  })
})

test("a SERVFAIL or a REFUSED is a failure that names its code", () => {
  assert.deepEqual(resultOf(row({ rcode: 2 })), {
    key: "queries.result.failed",
    values: { code: "SERVFAIL" },
    color: "crimson",
  })
  assert.deepEqual(resultOf(row({ source: "cache", rcode: 5 })), {
    key: "queries.result.failed",
    values: { code: "REFUSED" },
    color: "crimson",
  })
})

// The server counts every code but NOERROR and NXDOMAIN as failed, so the
// log does too.
test("any code but NOERROR and NXDOMAIN is a failure that names its code", () => {
  for (const [rcode, code] of [
    [1, "FORMERR"],
    [4, "NOTIMP"],
    [9, "NOTAUTH"],
    [23, "RCODE23"],
  ] as const) {
    assert.deepEqual(
      resultOf(row({ rcode })),
      { key: "queries.result.failed", values: { code }, color: "crimson" },
      code,
    )
  }
  assert.equal(resultOf(row({ rcode: 0 })).key, "queries.result.answered")
})

test("a blocked row is blocked before its code is read", () => {
  assert.equal(resultOf(row({ source: "blocked", rcode: 5 })).key, "queries.result.blocked")
})

test("a failure comes before a stale answer", () => {
  assert.equal(resultOf(row({ source: "stale", rcode: 2 })).key, "queries.result.failed")
})

test("an NXDOMAIN from upstream is an answer, not a failure", () => {
  assert.deepEqual(resultOf(row({ rcode: 3 })), { key: "queries.result.answered", values: {}, color: "pine" })
})

test("a source that the console does not know is an answer with no color", () => {
  assert.deepEqual(resultOf(row({ source: laterWord("prefetched") })), {
    key: "queries.result.answered",
    values: {},
    color: null,
  })
})

test("typeName gives the name of a known record type", () => {
  assert.equal(typeName(1), "A")
  assert.equal(typeName(28), "AAAA")
  assert.equal(typeName(15), "MX")
  assert.equal(typeName(65), "HTTPS")
  assert.equal(typeName(6), "SOA")
})

test("typeName gives TYPE and the number of an unknown record type", () => {
  assert.equal(typeName(65280), "TYPE65280")
})

test("rcodeName gives the name of a known response code", () => {
  assert.equal(rcodeName(0), "NOERROR")
  assert.equal(rcodeName(2), "SERVFAIL")
  assert.equal(rcodeName(3), "NXDOMAIN")
  assert.equal(rcodeName(5), "REFUSED")
})

test("rcodeName gives RCODE and the number of an unknown response code", () => {
  assert.equal(rcodeName(23), "RCODE23")
})

test("the device label is the name, with the address on hover", () => {
  assert.deepEqual(deviceLabel(row()), { text: "laptop", address: "192.168.1.20" })
})

test("a device with no name of its own shows its address", () => {
  const expected = { text: "192.168.1.20", address: null }
  assert.deepEqual(deviceLabel(row({ client_name: "default" })), expected)
  assert.deepEqual(deviceLabel(row({ client_name: undefined })), expected)
  assert.deepEqual(deviceLabel(row({ client_name: null })), expected)
  assert.deepEqual(deviceLabel(row({ client_name: "" })), expected)
})

// The path panel names the device with the same rule as the table.
test("deviceName leaves out the name default and an empty name", () => {
  assert.equal(deviceName(row()), "laptop")
  for (const client_name of ["default", "", null, undefined]) {
    assert.equal(deviceName(row({ client_name })), null, String(client_name))
  }
})

test("present takes text, and refuses an absent, null or empty value", () => {
  assert.equal(present("a"), true)
  assert.equal(present(""), false)
  assert.equal(present(null), false)
  assert.equal(present(undefined), false)
})

test("a name without an address shows the name only", () => {
  assert.deepEqual(deviceLabel(row({ client: undefined })), { text: "laptop", address: null })
})

test("a device that a privacy setting cleared has no label", () => {
  const cleared = row({ client: undefined, client_name: undefined, via: undefined })
  assert.equal(deviceLabel(cleared), null)
  assert.equal(deviceLabel(row({ client: "", client_name: undefined })), null)
  assert.equal(HIDDEN_KEY, "queries.hidden")
})

test("the time of a row in the last hour is the time of day", () => {
  withZone("UTC", () => {
    assert.equal(timeOf(Date.UTC(2026, 9, 18, 21, 40, 12), "1h"), "21:40:12")
  })
})

// A longer range holds rows of more than one day, so each row has its date.
test("the time of a row in a longer range has the month and the day", () => {
  withZone("UTC", () => {
    for (const range of ["24h", "7d", "all"] as const) {
      assert.equal(timeOf(Date.UTC(2026, 9, 18, 21, 40, 12), range), "10-18 21:40:12", range)
    }
  })
})

test("recordTypeInfoKey gives the key of the description of a type by its name, in any case", () => {
  assert.equal(recordTypeInfoKey("AAAA"), "queries.path.typeInfo.AAAA")
  assert.equal(recordTypeInfoKey("mx"), "queries.path.typeInfo.MX")
  assert.equal(recordTypeInfoKey("TYPE65280"), null)
  assert.equal(recordTypeInfoKey("OPT"), null)
})

// Decision 241: each result word has its plain description, which the path panel shows beside it
// and the tip of the column lists. RESULT_WORDS holds every word that resultOf gives.
test("each result word has its description, and the tip lists every word", () => {
  // Every source of the generated union, so a source that a newer server adds fails the type check
  // here until this list, and so the tip, has it.
  const sources = {
    blocked: true,
    stale: true,
    cache: true,
    local: true,
    synthesized: true,
    forwarded: true,
    recursed: true,
  } satisfies Record<Query["source"], true>
  const rows = [
    row({ kind: "update" }),
    row({ rcode: 2 }),
    ...(Object.keys(sources) as Query["source"][]).map((source) => row({ source })),
    row({ source: laterWord("something-new") }),
  ]
  const words = new Set(rows.map((each) => resultOf(each).key.replace("queries.result.", "")))
  assert.deepEqual([...words].sort(), [...RESULT_WORDS].sort())
  for (const word of RESULT_WORDS) {
    const key = resultInfoKey({ key: `queries.result.${word}`, values: {}, color: null })
    assert.equal(key, `queries.resultInfo.${word}`)
    assert.equal(typeof english(key), "string", key)
  }
  assert.equal(typeof english("queries.resultTip"), "string")
  assert.equal(typeof english("queries.resultTipFailed"), "string")
})

// The query log and the donut of response codes of the overview describe a code with one table.
test("responseCodeInfoKey gives a description for each code that rcodeName names", () => {
  for (let rcode = 0; rcode < 4096; rcode += 1) {
    const name = rcodeName(rcode)
    const key = responseCodeInfoKey(name)
    if (name.startsWith("RCODE")) assert.equal(key, null, name)
    else assert.equal(typeof english(key ?? ""), "string", name)
  }
  assert.equal(rcodeName(16), "BADVERS")
  assert.equal(responseCodeInfoKey("BADVERS"), "queries.path.rcodeInfo.BADVERS")
  // The server writes 23 as RCODE23, so a name for it can come only from a later server.
  assert.equal(rcodeName(23), "RCODE23")
  assert.equal(responseCodeInfoKey("BADCOOKIE"), null)
})
