import assert from "node:assert/strict"
import { test } from "node:test"

import { changesDefault, hasProvider, secretWords } from "../../../features/settings/sign-in-view.ts"
import { fieldsOf } from "../../../lib/drafts/fields.ts"
import { NO_RULES, rulesOf, withRules } from "../../../lib/drafts/rules.ts"
import { flatten } from "../../../lib/drafts/values.ts"
import { NO_PROVIDER, SIGN_IN } from "../../fixtures/sign-in.ts"
import { english, readFixture } from "../../helpers.ts"

test("one setting that names the provider is enough, and the defaults of the server name none", () => {
  assert.equal(hasProvider(flatten(SIGN_IN.settings)), true)
  const none = flatten(NO_PROVIDER.settings)
  assert.equal(hasProvider(none), false)
  for (const key of ["oidc.name", "oidc.issuer", "oidc.metadata_url", "oidc.client_id"]) {
    assert.equal(hasProvider({ ...none, [key]: "x" }), true, key)
  }
  assert.equal(hasProvider({ ...none, "oidc.enabled": true, "oidc.groups_claim": "roles" }), false)
})

test("the defaults of the server change nothing, and each other value does", () => {
  const rules = rulesOf(readFixture(), "signIn")
  const fields = fieldsOf("signIn").map((field) => withRules(field, rules))
  const none = flatten(NO_PROVIDER.settings)
  assert.ok(fields.every((field) => field.initial !== undefined))
  assert.equal(changesDefault(fields, none), false)
  for (const change of [{ "oidc.scopes": ["openid"] }, { "oidc.enabled": true }, { outside_login_days: 7 }]) {
    assert.equal(changesDefault(fields, { ...none, ...change }), true, JSON.stringify(change))
  }
  const bare = fieldsOf("signIn").map((field) => withRules(field, NO_RULES))
  assert.equal(changesDefault(bare, { ...none, outside_login_days: 7 }), false)
})

test("each word of the server for the client secret has a text of its own, and only two are wrong", () => {
  const { schemas } = (readFixture() as unknown as { components: { schemas: Record<string, SchemaOfWords> } })
    .components
  const states = wordsOf(schemas.ClientSecretState)
  assert.deepEqual([...states].sort(), ["absent", "other_provider", "ready", "unreadable"])
  const texts = states.map((state) => String(english(secretWords(state)?.key ?? "")))
  assert.equal(new Set(texts).size, 4)
  assert.deepEqual(states.filter((state) => secretWords(state)?.wrong).sort(), ["other_provider", "unreadable"])
})

type SchemaOfWords = { enum?: string[]; oneOf?: { enum?: string[] }[] }

function wordsOf(schema: SchemaOfWords | undefined): string[] {
  return schema?.enum ?? (schema?.oneOf ?? []).flatMap((part) => part.enum ?? [])
}

test("a word that the console does not know gives null, also one of an object", () => {
  for (const word of ["later", "", "toString", "__proto__"]) assert.equal(secretWords(word), null, word)
})

test("each closed word of a setting of the sign-in has its words", () => {
  const rules = rulesOf(readFixture(), "signIn")
  const closed = fieldsOf("signIn").filter((field) => field.kind === "choice")
  assert.deepEqual(
    closed.map((field) => field.key),
    ["oidc.client_auth", "oidc.sign_up"],
  )
  for (const { key } of closed) {
    const words = rules.get(key)?.choices ?? []
    assert.ok(words.length > 1, key)
    for (const word of words) {
      assert.equal(typeof english(`settingsFields.signIn.${key}.choices.${word}`), "string", `${key}: ${word}`)
    }
  }
})
