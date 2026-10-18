// Holds the words of the settings forms to the tables "Words on the screen"
// of docs/04-server/01-forms.md (the frame of the form) and
// docs/04-server/02-dns.md (the DNS page). Each field of server.toml in
// lib/settings/fields.ts has a label and a help in common.json. The tables
// do not hold the label and the help, so the test checks them by key.
import assert from "node:assert/strict"
import { test } from "node:test"

import { fieldsOf, SECTIONS } from "../../../lib/settings/fields.ts"
import { english, wordsTable } from "../../helpers.ts"

const FORMS = "docs/04-server/01-forms.md"
const DNS = "docs/04-server/02-dns.md"

// The keys of the frame that later tasks of the plan add: the review and
// the save (task 14), the field in conflict (task 15) and the who of the
// header (task 18). Each task removes its keys from this list when it adds
// their texts.
const LATER = new Set([
  "settings.header.byActor",
  "settings.header.byFile",
  "settings.header.byCluster",
  "settings.header.byOther",
  "settings.review",
  "settings.reviewTitle",
  "settings.reviewSetting",
  "settings.reviewOld",
  "settings.reviewNew",
  "settings.restartRow",
  "settings.restartLine_one",
  "settings.restartLine_other",
  "settings.save",
  "settings.saving",
  "settings.savedAs",
  "settings.showInHistory",
  "settings.stillStored.name_one",
  "settings.stillStored.name_other",
  "settings.stillStored.nameSome",
  "settings.stillStored.client_one",
  "settings.stillStored.client_other",
  "settings.stillStored.clientSome",
  "settings.stillStored.other",
  "settings.unknown",
  "settings.pickFirst_one",
  "settings.pickFirst_other",
  "settings.yourValue",
  "settings.theirValue",
])

test("each key of the frame has the text of the table", () => {
  const rows = wordsTable(FORMS)
  assert.ok(rows.length >= 60, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    if (LATER.has(key)) continue
    assert.equal(english(key), text, key)
  }
})

test("each key of the DNS page has the text of the table", () => {
  const rows = wordsTable(DNS)
  assert.ok(rows.length >= 12, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the tables is both a text and the parent of other keys", () => {
  const keys = [...wordsTable(FORMS), ...wordsTable(DNS)].map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("each section of server.toml has a name", () => {
  for (const section of SECTIONS.server) {
    const name = english(`settingsSections.server.${section}`)
    assert.equal(typeof name, "string", section)
    assert.notEqual(name, "", section)
  }
})

test("each field of server.toml has a label and a help that are not empty", () => {
  const fields = fieldsOf("server")
  assert.equal(fields.length, 54)
  for (const field of fields) {
    for (const part of ["label", "help"]) {
      const text = english(`settingsFields.server.${field.key}.${part}`)
      assert.equal(typeof text, "string", `${field.key}.${part}`)
      assert.notEqual((text as string).trim(), "", `${field.key}.${part}`)
    }
  }
})

test("the empty page of the DNS settings is gone", () => {
  assert.equal(english("emptyPage.dns"), undefined)
})
