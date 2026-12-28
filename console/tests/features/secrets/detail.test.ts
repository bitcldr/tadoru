// The detail of a secret: what is wrong with it, and how to change it.
import assert from "node:assert/strict"
import { test } from "node:test"

import { secretDetail } from "../../../features/secrets/detail.ts"
import { IDENTITY_ROW } from "../../../features/settings/transfer-identity.ts"
import type { ListedEntry } from "../../../lib/api/secret-list.ts"
import { findPage } from "../../../lib/navigation.ts"
import { settingAddress } from "../../../lib/places/table.ts"
import { SECRET_LIST } from "../../fixtures/secret-list.ts"
import { english, laterWord, readFixture } from "../../helpers.ts"

const enumOf = (name: string): readonly string[] => {
  const words = (readFixture().components?.schemas as Record<string, { enum?: string[] }>)[name]?.enum ?? []
  assert.ok(words.length > 0, name)
  return words
}
const NAMES = enumOf("ListedSecret")
const REASONS = enumOf("ListedReason")
const VALUES = ["tls_pkcs12_password", "outbound_proxy_password", "oidc_client_secret"]

const broken = (name: string, reason: string): ListedEntry => ({
  name: laterWord(name),
  scope: "node",
  set: true,
  readable: false,
  reason: laterWord(reason),
})
const text = (phrase: { key: string } | null) => (phrase === null ? null : String(english(phrase.key)))

test("each name with each reason of the API document has its words", () => {
  for (const name of NAMES) {
    for (const reason of REASONS) {
      const { about, wrong, fix, how } = secretDetail(broken(name, reason))
      for (const line of [about, wrong, how])
        assert.equal(typeof (line && english(line.key)), "string", `${name}: ${reason}`)
      if (fix !== null) assert.equal(typeof english(fix.key), "string", `${name}: ${reason}`)
    }
  }
})

test("a secret that reads has nothing to correct, and one that is not set says so", () => {
  const good: ListedEntry = { name: "tsig_keys", scope: "cluster", set: true, readable: true }
  assert.deepEqual([secretDetail(good).wrong, secretDetail(good).fix], [null, null])
  const none = secretDetail({ ...good, set: false })
  assert.deepEqual([text(none.wrong), none.fix], ["The server has none of this kind.", null])
})

test("a look that did not end says to read again, and corrects nothing", () => {
  for (const name of NAMES) {
    const { wrong, fix } = secretDetail(broken(name, "unfinished"))
    assert.equal(wrong?.key, "secrets.wrong.unfinished", name)
    assert.equal(fix, null, name)
  }
})

test("only one of the three values is set again, and a key comes from a backup", () => {
  for (const name of NAMES.filter((each) => each !== "setup_token")) {
    for (const reason of ["empty", "too_large", "not_utf8", "bad_character", "unsettled"]) {
      const { fix } = secretDetail(broken(name, reason))
      const expected = VALUES.includes(name) ? "value" : reason === "unsettled" ? "missing" : "key"
      assert.equal(fix?.key, `secrets.fix.${expected}`, `${name}: ${reason}`)
    }
  }
  assert.equal(secretDetail(broken("oidc_client_secret", "unsettled")).wrong?.key, "secrets.wrong.unsettled")
  assert.equal(secretDetail(broken("self_signed_key", "unsettled")).wrong?.key, "secrets.wrong.unsettledKey")
})

test("each correction of a file on the host ends with a restart", () => {
  for (const reason of REASONS.filter((each) => !["unsettled", "missing", "unfinished"].includes(each))) {
    const fix = text(secretDetail(broken("tsig_keys", reason)).fix)
    assert.equal(fix?.endsWith("Then restart the server."), true, reason)
  }
})

test("the setup token has no correction, because an administrator exists", () => {
  for (const reason of REASONS) assert.equal(secretDetail(broken("setup_token", reason)).fix, null, reason)
})

test("the key of the ACME account always says to stop the server", () => {
  const states: ListedEntry[] = [
    { name: "acme_account_key", scope: "node", set: false, readable: true },
    { name: "acme_account_key", scope: "node", set: true, readable: true },
    ...REASONS.map((reason) => broken("acme_account_key", reason)),
  ]
  for (const entry of states) assert.equal(text(secretDetail(entry).how)?.startsWith("Stop the server"), true)
})

test("each page of a secret is a page of the sidebar, and each setting is one of This node", () => {
  const pages = NAMES.map((name) => secretDetail(broken(name, "missing")).page)
  assert.deepEqual(
    pages.map((page) => page?.to ?? null),
    [
      "/settings/node/",
      "/settings/node/",
      null,
      "/settings/keys/",
      null,
      null,
      null,
      "/settings/node/",
      "/zones/",
      null,
    ],
  )
  for (const page of pages) {
    if (page === null) continue
    assert.equal(findPage(page.to)?.item.label, page.page)
    if (page.to !== "/settings/node/") continue
    assert.equal(page.setting === IDENTITY_ROW.key || settingAddress("node", page.setting) !== null, true, page.setting)
  }
})

test("the command is the one of the server, and a name of a newer server keeps its own", () => {
  for (const entry of SECRET_LIST) assert.equal(secretDetail(entry).command, entry.command ?? null)
  const later = secretDetail({ ...broken("cluster_seal_key", "melted"), command: "tadoru seal" })
  assert.equal(later.about.key, "secrets.is.other")
  assert.deepEqual(later.wrong, { key: "secrets.wrong.other", values: { reason: "melted" } })
  assert.deepEqual([later.fix, later.how, later.page, later.command], [null, null, null, "tadoru seal"])
  assert.equal(secretDetail({ ...broken("tsig_keys", "x"), reason: undefined }).wrong?.key, "secrets.wrong.noReason")
})
