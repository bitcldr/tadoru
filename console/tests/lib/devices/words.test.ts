// Holds the words of the devices page to the table "Words on the screen" of
// docs/03-filter/03-devices.md. Each key of the table has its text in
// common.json, and each key that the helpers of lib/devices/ can give has a
// text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { DevicePolicy } from "../../../lib/api/devices.ts"
import { deviceRows, groupRows } from "../../../lib/devices/view.ts"
import type { Phrase } from "../../../lib/phrase.ts"

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/03-filter/03-devices.md", import.meta.url), "utf8")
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

// The text of a key such as "devices.mode.zero".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the table has the text of the table", () => {
  const rows = tableRows()
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = tableRows().map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

// A text with a count has a form for one, in the key that ends in "_one".
test("each text with a count has a form for one", () => {
  for (const [key, text] of tableRows()) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

test("the empty page of the devices is gone", () => {
  assert.equal(english("emptyPage.devices"), undefined)
})

type Group = DevicePolicy["groups"][number]

function group(parts: Partial<Group>): Group {
  return { name: "default", sources: "all", resolved_sources: [], blocking: true, blocks: 0, allows: 0, ...parts }
}

test("each key that the helpers give has a text", () => {
  const policy: DevicePolicy = {
    clients: [
      { name: "default", group: "default" },
      { name: "laptop", group: "default" },
    ],
    groups: [
      group({}),
      group({ name: "a", sources: "named", blocking: false, blocks: 2, allows: 1, mode: "zero" }),
      group({ name: "b", mode: "nodata", cname_blocking: true, canary: true, private_relay: "block" }),
      group({ name: "c", mode: "nxdomain", cname_blocking: false, canary: false, private_relay: "allow" }),
      group({ name: "d", mode: "address", block_v4: "0.0.0.0", private_relay: "something-new" }),
      group({ name: "e", mode: "something-new" }),
    ],
  }
  // The row of every other device has a fixed key, which tables.tsx gives.
  const rows = deviceRows(policy)
  assert.equal(rows.at(-1)?.kind, "every-other")
  const phrases: Phrase[] = [{ key: "devices.everyOther", values: {} }]
  for (const row of groupRows(policy)) {
    phrases.push(row.blocking, row.rules, row.answer.mode, ...row.also)
    if (row.lists.label) phrases.push(row.lists.label)
  }
  const tables = readFileSync(new URL("../../../components/devices/tables.tsx", import.meta.url), "utf8")
  assert.ok(tables.includes('"devices.everyOther"'), "tables.tsx does not use devices.everyOther")
  assert.ok(phrases.length >= 20, `the helpers gave only ${phrases.length} phrases`)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})

// The page and its tables name the parts of the screen with these keys.
test("the page and the tables use the keys of the screen", () => {
  const source = ["page.tsx", "tables.tsx"]
    .map((file) => readFileSync(new URL(`../../../components/devices/${file}`, import.meta.url), "utf8"))
    .join("\n")
  for (const key of [
    "devices.title",
    "devices.intro",
    "devices.readAgain",
    "devices.unnamed",
    "devices.device",
    "devices.group",
    "devices.groups.devices",
    "devices.groups.blocking",
    "devices.groups.lists",
    "devices.groups.rules",
    "devices.groups.answer",
    "devices.also",
  ]) {
    assert.ok(source.includes(`"${key}"`), `the devices page does not use ${key}`)
  }
})
