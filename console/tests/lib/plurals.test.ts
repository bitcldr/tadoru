// A text with a count has a form for one, such as "1 name", in the key that
// ends in "_one". Without it, the screen says "1 days" or "1 queries".
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

type Messages = { [key: string]: string | Messages }

function texts(node: Messages, prefix = ""): [string, string][] {
  return Object.entries(node).flatMap(([key, value]) =>
    typeof value === "string" ? [[`${prefix}${key}`, value] as [string, string]] : texts(value, `${prefix}${key}.`),
  )
}

test("each text with a count in common.json has a form for one", () => {
  const messages = JSON.parse(
    readFileSync(new URL("../../i18n/locales/en/common.json", import.meta.url), "utf8"),
  ) as Messages
  const all = new Map(texts(messages))
  const counted = [...all].filter(([key, text]) => text.includes("{{count") && !key.endsWith("_one"))
  assert.ok(counted.length > 10, `only ${counted.length} texts with a count`)
  for (const [key, text] of counted) {
    const one = all.get(`${key}_one`)
    assert.equal(typeof one, "string", `${key}_one`)
    assert.notEqual(one, text, `${key}_one`)
  }
})
