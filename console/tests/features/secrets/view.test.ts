// The rules of the page Secrets. A row never says "Set" of a secret that the server did not look at.
import assert from "node:assert/strict"
import { test } from "node:test"

import { ageOf, secretRow, secretState } from "../../../features/secrets/view.ts"
import type { ListedEntry } from "../../../lib/api/secret-list.ts"
import { LIST_AT, SECRET_LIST } from "../../fixtures/secret-list.ts"
import { english, laterWord, readFixture } from "../../helpers.ts"

const KEY: ListedEntry = { name: "tsig_keys", scope: "cluster", set: true, readable: true, changed_at: 1_796_000_000 }

const enumOf = (name: string): readonly string[] => {
  const schemas = readFixture().components?.schemas as Record<string, { enum?: string[] }>
  const words = schemas[name]?.enum ?? []
  assert.ok(words.length > 0, `the document has no words of ${name}`)
  return words
}

test("the state of each entry of the list", () => {
  assert.deepEqual(
    SECRET_LIST.map((entry) => [entry.name, secretState(entry)]),
    [
      ["tls_pkcs12_password", "set"],
      ["outbound_proxy_password", "notSet"],
      ["oidc_client_secret", "unreadable"],
      ["tsig_keys", "set"],
      ["acme_account_key", "set"],
      ["acme_certificate_key", "unreadable"],
      ["self_signed_key", "set"],
      ["transfer_identity_key", "set"],
      ["zone_signing_keys", "unknown"],
      ["setup_token", "notSet"],
    ],
  )
})

test("a look that did not end is never Set and never Not set, whatever the other fields say", () => {
  for (const set of [true, false]) {
    for (const readable of [true, false]) {
      assert.equal(secretState({ ...KEY, set, readable, reason: "unfinished" }), "unknown")
    }
  }
})

test("each other reason of the API document, and a reason of a newer server, is Not readable", () => {
  for (const reason of [...enumOf("ListedReason"), "melted"]) {
    if (reason === "unfinished") continue
    assert.equal(secretState({ ...KEY, readable: false, reason: laterWord(reason) }), "unreadable", reason)
  }
  assert.equal(secretState({ ...KEY, readable: false }), "unreadable")
})

test("each name and each scope of the API document has its words", () => {
  for (const name of enumOf("ListedSecret")) {
    const { label } = secretRow({ ...KEY, name: laterWord(name) })
    assert.ok(typeof label === "object", name)
    assert.equal(typeof english(label.key), "string", name)
  }
  for (const word of enumOf("SecretScope")) {
    const { scope } = secretRow({ ...KEY, scope: laterWord(word) })
    assert.ok(typeof scope === "object", word)
    assert.equal(typeof english(scope.key), "string", word)
  }
})

test("a name and a scope of a newer server show as they are", () => {
  // toString is a name that each object has.
  for (const word of ["cluster_seal_key", "toString"]) {
    const row = secretRow({ ...KEY, name: laterWord(word), scope: laterWord(word) })
    assert.equal(row.label, word)
    assert.equal(row.scope, word)
    assert.equal(row.state, "set")
  }
})

test("only a secret that is set and reads has an age", () => {
  const ages = SECRET_LIST.map((entry) => {
    const age = ageOf(secretRow(entry), LIST_AT, "en")
    return typeof age === "object" && age !== null ? age.key : age
  })
  assert.deepEqual(ages, [
    "12 days ago",
    null,
    null,
    "8 months ago",
    "3 years ago",
    null,
    "secrets.noTime",
    "1 day ago",
    null,
    null,
  ])
})

test("a row holds no field that the page does not know", () => {
  const row = secretRow({ ...KEY, value: "MARKED" } as ListedEntry)
  assert.equal(JSON.stringify(row).includes("MARKED"), false)
})
