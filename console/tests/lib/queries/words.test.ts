// Holds the words of the query log to the table "Words on the screen" of
// docs/02-monitor/03-query-log.md. The parts of the page that are built have
// their keys in common.json, with the text of the table.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { Query } from "../../../lib/api/queries.ts"
import { pathOf } from "../../../lib/queries/path.ts"

// The parts of the page that are built: the filters, the columns, the result
// words, the lines above the table, the line of new rows, and the path panel.
const BUILT = [
  "queries.range.",
  "queries.device",
  "queries.name",
  "queries.type",
  "queries.resultLabel",
  "queries.result.",
  "queries.time",
  "queries.elapsed",
  "queries.waiting",
  "queries.hidden",
  "queries.dropped",
  "queries.empty",
  "queries.newRows",
  "queries.older",
  "queries.path.",
]

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/02-monitor/03-query-log.md", import.meta.url), "utf8")
  const section = text.split("### Words on the screen")[1]?.split("\n## ")[0] ?? ""
  return section
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .slice(2)
    .map((line) => {
      const [key = "", english = ""] = line
        .split("|")
        .slice(1, 3)
        .map((cell) => cell.trim().replaceAll("`", ""))
      return [key, english]
    })
}

// The text of a key such as "queries.result.failed".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the built parts has the text of the table", () => {
  // A key with "*" stands for a family of keys, which a test below checks.
  const rows = tableRows().filter(([key]) => !key.includes("*") && BUILT.some((prefix) => key.startsWith(prefix)))
  assert.ok(rows.length >= 25, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

// i18next cannot give a key both a text and keys below it. So the label of
// the result filter has a key of its own, apart from the result words.
test("no key of the table is both a text and the parent of other keys", () => {
  const keys = tableRows().map(([key]) => key)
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

// Every key that the path panel can show has a text.
test("each key of the path of one answer has a text", () => {
  const rows = [
    logRow({}),
    logRow({ client_name: "default", client: undefined, via: undefined }),
    logRow({ client: undefined, client_name: undefined }),
    logRow({ kind: "update" }),
    logRow({ kind: "update", client_name: undefined }),
    logRow({ policy: "something-new", client_name: undefined }),
    logRow({ source: "something-new" }),
    ...["cache", "stale", "recursed", "local", "synthesized"].map((source) => logRow({ source })),
    ...["applied", "bypassed", "disabled", "group-off"].flatMap((policy) => [
      logRow({ policy }),
      logRow({ policy, client_name: undefined }),
    ]),
    ...["source", "baseline", "group", "regex", "canary", "private-relay", "something-new"].map((origin) =>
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
  const devices = { clients: [{ name: "laptop", group: "family" }], groups: [] }
  for (const row of rows) {
    const path = pathOf(row, devices, "en")
    for (const stop of [path.device, path.group, path.decision, path.answer]) {
      for (const line of [stop, ...stop.details]) {
        assert.equal(typeof english(line.key), "string", line.key)
      }
    }
  }
})
