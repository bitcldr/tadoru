import assert from "node:assert/strict"
import { test } from "node:test"

import { textOf } from "../../lib/phrase.ts"

// A stub of the i18next function that shows the key and its values.
function t(key: string, options?: Record<string, unknown>): string {
  return `${key}:${JSON.stringify(options ?? {})}`
}

test("textOf gives a text as it is, and asks t for a phrase", () => {
  assert.equal(textOf("dana", t), "dana")
  assert.equal(textOf({ key: "accounts.you", values: { name: "dana" } }, t), 'accounts.you:{"name":"dana"}')
})
