import { readFileSync } from "node:fs"
// Holds the words of the settings forms to the tables "Words on the screen"
// of docs/04-server/01-forms.md (the frame of the form) and
// docs/04-server/02-dns.md (the DNS page) and docs/04-server/03-this-node.md
// (the This node page). Each field of server.toml and node.toml in
// lib/drafts/fields.ts has a label and a help in common.json. The tables
// do not hold the label and the help, so the test checks them by key.
import assert from "node:assert/strict"
import { test } from "node:test"

import { fieldsOf, SECTIONS, type SettingsFile } from "../../../lib/drafts/fields.ts"
import { TABLE_MEMBERS } from "../../../lib/drafts/tables.ts"
import { english, wordsTable } from "../../helpers.ts"

const FORMS = "docs/04-server/01-forms.md"
const DNS = "docs/04-server/02-dns.md"
const NODE = "docs/04-server/03-this-node.md"
const BLOCKING = "docs/03-filter/05-blocking-settings.md"

test("each key of the frame has the text of the table", () => {
  const rows = wordsTable(FORMS)
  assert.ok(rows.length >= 60, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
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

test("each key of the This node page has the text of the table", () => {
  const rows = wordsTable(NODE)
  assert.ok(rows.length >= 14, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each key of the Blocking page has the text of the table", () => {
  const rows = wordsTable(BLOCKING)
  assert.ok(rows.length >= 14, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the tables is both a text and the parent of other keys", () => {
  const keys = [...wordsTable(FORMS), ...wordsTable(DNS), ...wordsTable(NODE), ...wordsTable(BLOCKING)].map(
    ([key]) => key,
  )
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

const COUNTS: Record<SettingsFile, number> = { server: 55, node: 44, blocking: 17 }

for (const file of ["server", "node", "blocking"] as const) {
  test(`each section of ${file}.toml has a name`, () => {
    for (const section of SECTIONS[file]) {
      const name = english(`settingsSections.${file}.${section}`)
      assert.equal(typeof name, "string", section)
      assert.notEqual(name, "", section)
    }
  })

  test(`each field of ${file}.toml has a label and a help that are not empty`, () => {
    const fields = fieldsOf(file)
    assert.equal(fields.length, COUNTS[file])
    for (const field of fields) {
      for (const part of ["label", "help"]) {
        const text = english(`settingsFields.${file}.${field.key}.${part}`)
        assert.equal(typeof text, "string", `${field.key}.${part}`)
        assert.notEqual((text as string).trim(), "", `${field.key}.${part}`)
      }
    }
  })
}

test("the empty pages of the DNS and This node settings are gone", () => {
  assert.equal(english("emptyPage.dns"), undefined)
  assert.equal(english("emptyPage.node"), undefined)
})

test("each member of an entry of a list of tables has a label and a help that are not empty", () => {
  for (const [table, members] of Object.entries(TABLE_MEMBERS)) {
    for (const member of members) {
      for (const part of ["label", "help"]) {
        const text = english(`settingsTableMembers.${table}.${member.key}.${part}`)
        assert.equal(typeof text, "string", `${table}.${member.key}.${part}`)
        assert.notEqual((text as string).trim(), "", `${table}.${member.key}.${part}`)
      }
    }
  }
})

// The labels of the header (01-shell.md, the labels of the values): each key is in
// the source and in the words table.
test("the labels of the values use keys of the table", () => {
  const source = ["features/settings/form.tsx"]
    .map((path) => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"))
    .join("\n")
  const table = new Set(wordsTable(FORMS).map(([key]) => key))
  for (const key of ["settings.fileLabel"]) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
    assert.ok(table.has(key), `the words table has no ${key}`)
  }
})
