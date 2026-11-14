// Holds the words of the query log to the table "Words on the screen" of
// docs/02-monitor/03-query-log.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import { pathOf, rcodeInfoKey } from "../../../features/query-log/path.ts"
import { typeInfoKey } from "../../../lib/path-line.ts"
import { english, laterWord, wordsTable } from "../../helpers.ts"

const FEATURE = "docs/02-monitor/03-query-log.md"

// The origins of a block, and one of a later server.
const ORIGINS: Query["block_origin"][] = [
  "source",
  "baseline",
  "group",
  "regex",
  "canary",
  "private-relay",
  laterWord("something-new"),
]

// The parts of the page that are built: the filters, the columns, the result
// words, the lines above the table, the line of new rows, the pager, the path
// panel, and the buttons of a rule in it.
const BUILT = [
  "queries.range.",
  "queries.device",
  "queries.name",
  "queries.type",
  "queries.resultLabel",
  "queries.resultAny",
  "queries.resultFailed",
  "queries.subtree",
  "queries.code",
  "queries.policy",
  "queries.group",
  "queries.result.",
  "queries.resultInfo.",
  "queries.resultTip",
  "queries.time",
  "queries.elapsed",
  "queries.hidden",
  "queries.dropped",
  "queries.empty",
  "queries.fresh.",
  "queries.pages.",
  // The words of the pager of the core (components/tables/pager.tsx).
  "pages.",
  "queries.offered.",
  "queries.sorted.",
  "queries.path.",
  "queries.rule.",
]

test("each key of the built parts has the text of the table", () => {
  // A key with "*" stands for a family of keys, which a test below checks.
  const rows = wordsTable(FEATURE).filter(
    ([key]) => !key.includes("*") && BUILT.some((prefix) => key.startsWith(prefix)),
  )
  assert.ok(rows.length >= 25, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// i18next cannot give a key both a text and keys below it. So the label of
// the result filter has a key of its own, apart from the result words.
test("no key of the table is both a text and the parent of other keys", () => {
  const keys = wordsTable(FEATURE).map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// "queries.path.groupUnknown.*" holds the texts of "queries.path.group.*"
// with no group. The update stop has nothing but its group, so its text says
// that the group is not known.
test("each text of a group has a text with no group", () => {
  const groups = english("queries.path.group") as Record<string, string>
  const unknown = english("queries.path.groupUnknown") as Record<string, string>
  assert.deepEqual(Object.keys(unknown).sort(), Object.keys(groups).sort())
  for (const [policy, text] of Object.entries(groups)) {
    const rest = text.replace(/^Group \{\{group\}\}(\. )?/, "")
    if (rest === "") {
      assert.equal(typeof unknown[policy], "string", policy)
      assert.ok(!unknown[policy]?.includes("{{group}}"), policy)
    } else {
      assert.equal(unknown[policy], rest.charAt(0).toUpperCase() + rest.slice(1), policy)
    }
  }
})

function logRow(parts: Partial<Query>): Query {
  return {
    at: 1_760_000_000_000,
    id: 1,
    kind: "query",
    name: "example.com",
    qtype: 1,
    rcode: 0,
    answers: 1,
    elapsed_us: 1_000,
    source: "forwarded",
    policy: "applied",
    client: "192.168.1.20",
    client_name: "laptop",
    via: "10.0.0.1",
    upstream: "9.9.9.9",
    extended_errors: [15, 99],
    ...parts,
  }
}

type Step = NonNullable<Query["path"]>["steps"][number]

function step(parts: Partial<Step>): Step {
  return {
    server: "192.0.2.1:53",
    protocol: "udp",
    for: "answer",
    name: "example.com",
    qtype: 1,
    answer: "answer",
    elapsed_us: 1_000,
    queries: 1,
    ...parts,
  }
}

// Every key that the path panel can show has a text.
test("each key of the path of one answer has a text", () => {
  const rows = [
    logRow({}),
    logRow({ client_name: "default", client: undefined, via: undefined }),
    logRow({ client: undefined, client_name: undefined }),
    logRow({ kind: "update" }),
    logRow({ kind: "update", client_name: undefined }),
    logRow({ policy: laterWord("something-new"), client_name: undefined }),
    logRow({ source: laterWord("something-new") }),
    ...(["cache", "stale", "recursed", "local", "synthesized"] as const).map((source) => logRow({ source })),
    ...(["applied", "bypassed", "disabled", "group-off"] as const).flatMap((policy) => [
      logRow({ policy }),
      logRow({ policy, client_name: undefined }),
    ]),
    // A path with each reply, each purpose, a zone, an exchange of two queries, and steps left out.
    logRow({
      source: "recursed",
      path: {
        left_out: 1,
        steps: [
          ...["answer", "referral", "nodata", "nxdomain", "unusable", "timeout", "failed", "lost"].map(
            (answer, index) => step({ answer, queries: 1 + (index % 2), zone: "com." }),
          ),
          ...["SERVFAIL", "RCODE23", "truncated"].map((answer) => step({ answer })),
          ...(["lookup", "chain", "probe", laterWord<Step["for"]>("prefetch")] as const).map((purpose) =>
            step({ for: purpose }),
          ),
        ],
      },
    }),
    logRow({ path: { left_out: 2, steps: [step({}), step({ protocol: "tls" })] } }),
    ...ORIGINS.map((origin) =>
      logRow({
        source: "blocked",
        block_group: "kids",
        block_origin: origin,
        block_rule: "||ads.example^",
        block_list: "ads",
        block_name: "ads.example",
        chain: ["a.example", "ads.example"],
      }),
    ),
  ]
  const devices = {
    clients: [{ name: "laptop", group: "family", addresses: ["192.168.1.40"], subnets: [], arrived_on: [] }],
    file: {
      client: [{ name: "laptop", group: "family", addresses: ["192.168.1.40"], subnets: null, arrived_on: null }],
    },
    groups: [],
  }
  for (const row of rows) {
    const path = pathOf(row, devices, "en")
    for (const stop of [path.device, path.group, path.decision, ...path.servers, path.answer]) {
      for (const line of [stop, ...stop.details]) {
        assert.equal(typeof english(line.key), "string", line.key)
      }
    }
  }
})

// Each description that the panel can give has a text, and each text of a
// description is one that the panel can give.
test("each description of a record type and a response code has a text", () => {
  const typeKeys = [...Array(65536).keys()].map(typeInfoKey).filter((key) => key !== null)
  const rcodeKeys = [...Array(4096).keys()].map(rcodeInfoKey).filter((key) => key !== null)
  for (const key of [...typeKeys, ...rcodeKeys]) {
    assert.equal(typeof english(key), "string", key)
  }
  const types = english("queries.path.typeInfo") as Record<string, string>
  const rcodes = english("queries.path.rcodeInfo") as Record<string, string>
  assert.deepEqual(
    Object.keys(types)
      .map((name) => `queries.path.typeInfo.${name}`)
      .sort(),
    [...typeKeys].sort(),
  )
  assert.deepEqual(
    Object.keys(rcodes)
      .map((name) => `queries.path.rcodeInfo.${name}`)
      .sort(),
    [...rcodeKeys].sort(),
  )
})
