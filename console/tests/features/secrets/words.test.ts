// Holds the words of the page Secrets to SECRETS_WORDS, its table of words, in both directions.
import assert from "node:assert/strict"
import { test } from "node:test"

import { SECRETS_WORDS } from "../../fixtures/words/secrets.ts"
import { english } from "../../helpers.ts"

type Messages = { [key: string]: string | Messages }

const keysOf = (node: Messages, prefix: string): string[] =>
  Object.entries(node).flatMap(([key, value]) =>
    typeof value === "string" ? [`${prefix}${key}`] : keysOf(value, `${prefix}${key}.`),
  )

test("each key of the table has the text of the table", () => {
  assert.ok(SECRETS_WORDS.length >= 25, `the table gave only ${SECRETS_WORDS.length} rows`)
  for (const [key, text] of SECRETS_WORDS) assert.equal(english(key), text, key)
})

test("common.json has no key of the page that the table does not hold", () => {
  const table = new Set(SECRETS_WORDS.map(([key]) => key))
  for (const key of keysOf(english("secrets") as Messages, "secrets.")) assert.ok(table.has(key), key)
})
