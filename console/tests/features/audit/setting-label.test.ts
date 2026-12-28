// The words of a setting in the history, features/audit/setting-label.ts.
import assert from "node:assert/strict"
import { test } from "node:test"

import { settingLabelKey } from "../../../features/audit/setting-label.ts"
import { FIELDS } from "../../../lib/drafts/fields.ts"
import { english } from "../../helpers.ts"

const exists = (key: string) => typeof english(key) === "string"
const label = (file: string, setting: string) => {
  const key = settingLabelKey(file, setting, exists)
  return key === null ? null : english(key)
}

test("a setting has the words of its page, and a list of another page has words of its own", () => {
  assert.equal(label("server.toml", "max_retries"), "Retries after a failure")
  assert.equal(label("blocking.toml", "enabled"), "Blocking")
  assert.equal(label("blocking.toml", "block"), "Blocked names")
  assert.equal(label("clients.toml", "client"), "Devices")
  assert.equal(label("zones/home-arpa/zone.toml", "enabled"), "Zone on")
})

test("a setting or a file that the console does not know has no words", () => {
  assert.equal(label("server.toml", "later_setting"), null)
  assert.equal(label("zones/home-arpa/records.zone", "name"), null)
})

test("each setting of the settings pages has words in the history", () => {
  for (const field of FIELDS) {
    const file = field.file === "signIn" ? "sign-in.toml" : `${field.file}.toml`
    assert.notEqual(label(file, field.key), null, `${file} ${field.key}`)
  }
})
