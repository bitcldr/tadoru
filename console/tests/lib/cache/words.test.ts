// Holds the words of the cache page to the table "Words on the screen" of
// docs/02-monitor/04-cache.md. Each key of the table has its text in
// common.json, and each key that the helpers of lib/cache/view.ts can give
// has a text.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { CacheView } from "../../../lib/api/cache.ts"
import { entryWhat, flushQuestion, flushSummary, toAsciiName, validationOf } from "../../../lib/cache/view.ts"

function tableRows(): [string, string][] {
  const text = readFileSync(new URL("../../../docs/02-monitor/04-cache.md", import.meta.url), "utf8")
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

// The text of a key such as "cache.validation.secure".
function english(key: string): unknown {
  const messages: unknown = JSON.parse(
    readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  )
  return key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], messages)
}

test("each key of the table has the text of the table", () => {
  const rows = tableRows()
  assert.ok(rows.length >= 50, `the table gave only ${rows.length} rows`)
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

// A text with a count has a form for one, such as "1 name", in the key that
// ends in "_one". The form for one says the same with no plural.
test("each text with a count has a form for one", () => {
  for (const [key, text] of tableRows()) {
    if (!text.includes("{{count")) continue
    const one = english(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})

test("each key that the helpers give has a text", () => {
  const view = { name: "example.com.", totals: { answers: { names: 3 } } } as CacheView
  const phrases = [
    ...["records", "no-records", "failed", "something-new"].map((kind) => entryWhat(kind as never)),
    ...["unchecked", "secure", "insecure", "bogus", "indeterminate", "something-new"].map((state) =>
      validationOf(state as never),
    ),
    ...(["name", "below", "all"] as const).flatMap((kind) => {
      const { question, button } = flushQuestion({ kind, name: "example.com." }, view)
      return [question, { key: button, values: {} }]
    }),
    ...flushSummary({ answers: 1, tailored: 1, delegations: 1, links: 1, spans: 1 }),
  ]
  phrases.push({ key: "cache.flushed", values: {} }, { key: "cache.flushedNone", values: {} })
  const invalid = toAsciiName("")
  assert.ok(!invalid.ok)
  phrases.push(invalid.error)
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})
