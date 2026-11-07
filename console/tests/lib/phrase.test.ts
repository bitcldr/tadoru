import assert from "node:assert/strict"
import { test } from "node:test"

import { errorKey, textOf } from "../../lib/phrase.ts"

// A stub of the i18next function that shows the key and its values.
function t(key: string, options?: Record<string, unknown>): string {
  return `${key}:${JSON.stringify(options ?? {})}`
}

test("textOf gives a text as it is, and asks t for a phrase", () => {
  assert.equal(textOf("dana", t), "dana")
  assert.equal(textOf({ key: "accounts.you", values: { name: "dana" } }, t), 'accounts.you:{"name":"dana"}')
})

test("errorKey gives a text itself, the key of a phrase, and null for no error", () => {
  assert.equal(errorKey("The server is busy."), "The server is busy.")
  assert.equal(errorKey({ key: "zones.file.needed", values: {} }), "zones.file.needed")
  assert.equal(errorKey(null), null)
})
