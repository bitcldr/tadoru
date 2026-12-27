import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import i18next from "i18next"

import type { Changes, Revision } from "../../../lib/api/revisions.ts"
import { lineParts, MARKS, SHOWN_FILES, SHOWN_SETTINGS, type What, whatOf } from "../../../features/audit/changes.ts"
import { revisionRows } from "../../../features/audit/revision-view.ts"

type FileChange = Changes["files"][number]

// The What of a `changed` that names something.
function some(changed: Changes): What {
  const what = whatOf(changed)
  assert.ok(what)
  return what
}

function names(prefix: string, count: number): string[] {
  return Array.from({ length: count }, (_, index) => `${prefix}${index + 1}`)
}

function files(count: number): FileChange[] {
  return Array.from({ length: count }, (_, index) => ({ file: `zones/z${index + 1}/zone.toml`, change: "added" }))
}

test("a changed file with settings names the file and the settings", () => {
  const what = some({
    files: [{ file: "server.toml", change: "replaced", settings: ["max_retries", "failure_ttl"] }],
  })
  assert.deepEqual(what, {
    short: {
      lines: [
        {
          text: {
            key: "revisions.change.replacedSettings",
            values: { file: "server.toml", settings: "max_retries, failure_ttl" },
          },
          more: null,
        },
      ],
      more: null,
    },
    all: null,
  })
})

test("each change has its word, and a file without settings names the file alone", () => {
  const what = some({
    files: [
      { file: "zones/a/records.zone", change: "added" },
      { file: "zones/b/records.zone", change: "removed" },
      { file: "zones/c/records.zone", change: "replaced" },
    ],
  })
  assert.deepEqual(
    what.short.lines.map((line) => line.text),
    [
      { key: "revisions.change.added", values: { file: "zones/a/records.zone" } },
      { key: "revisions.change.removed", values: { file: "zones/b/records.zone" } },
      { key: "revisions.change.replaced", values: { file: "zones/c/records.zone" } },
    ],
  )
})

test("an added and a removed file with settings name them", () => {
  const what = some({
    files: [
      { file: "zones/a/zone.toml", change: "added", settings: ["kind", "name"] },
      { file: "zones/b/zone.toml", change: "removed", settings: ["kind"] },
    ],
  })
  assert.deepEqual(
    what.short.lines.map((line) => line.text.key),
    ["revisions.change.addedSettings", "revisions.change.removedSettings"],
  )
})

test("a change that a newer server sends shows as it comes", () => {
  const change = "renamed" as FileChange["change"]
  const what = some({
    files: [
      { file: "a.toml", change },
      { file: "b.toml", change, settings: ["x"] },
    ],
  })
  assert.deepEqual(
    what.short.lines.map((line) => line.text),
    [
      { key: "revisions.change.other", values: { file: "a.toml", change: "renamed" } },
      { key: "revisions.change.otherSettings", values: { file: "b.toml", change: "renamed", settings: "x" } },
    ],
  )
})

test("an empty list of settings of a changed file says only comments or layout", () => {
  const what = some({ files: [{ file: "server.toml", change: "replaced", settings: [] }] })
  assert.deepEqual(what.short.lines[0], {
    text: { key: "revisions.change.layout", values: { file: "server.toml" } },
    more: null,
  })
})

test("an added file with an empty list of settings names the file alone", () => {
  const what = some({ files: [{ file: "node.toml", change: "added", settings: [] }] })
  assert.deepEqual(what.short.lines[0]?.text, { key: "revisions.change.added", values: { file: "node.toml" } })
})

test("settings that only the server counts say the count", () => {
  const what = some({ files: [{ file: "server.toml", change: "replaced", more_settings: 3 }] })
  assert.deepEqual(what.short.lines[0], {
    text: { key: "revisions.change.replaced", values: { file: "server.toml" } },
    more: { key: "revisions.change.settingsCount", values: { count: 3 } },
  })
  // Names over 256 bytes are counted and not named, so the list can be empty.
  const empty = some({ files: [{ file: "server.toml", change: "replaced", settings: [], more_settings: 1 }] })
  assert.equal(empty.short.lines[0]?.more?.key, "revisions.change.settingsCount")
})

test("the short form shows the first settings, and counts the rest with those of the server", () => {
  const settings = names("s", SHOWN_SETTINGS + 2)
  const what = some({ files: [{ file: "server.toml", change: "replaced", settings, more_settings: 4 }] })
  assert.deepEqual(what.short.lines[0], {
    text: {
      key: "revisions.change.replacedSettings",
      values: { file: "server.toml", settings: settings.slice(0, SHOWN_SETTINGS).join(", ") },
    },
    more: { key: "revisions.change.moreSettings", values: { count: 6 } },
  })
  assert.deepEqual(what.all?.lines[0], {
    text: { key: "revisions.change.replacedSettings", values: { file: "server.toml", settings: settings.join(", ") } },
    more: { key: "revisions.change.moreSettings", values: { count: 4 } },
  })
})

test("the short form shows the first files, and counts the rest with those of the server", () => {
  const what = some({ files: files(SHOWN_FILES + 1), more: 2 })
  assert.equal(what.short.lines.length, SHOWN_FILES)
  assert.deepEqual(what.short.more, { key: "revisions.change.moreFiles", values: { count: 3 } })
  assert.equal(what.all?.lines.length, SHOWN_FILES + 1)
  assert.deepEqual(what.all?.more, { key: "revisions.change.moreFiles", values: { count: 2 } })
})

test("a list that the short form shows whole offers no full form", () => {
  const settings = names("s", SHOWN_SETTINGS)
  const what = some({ files: [...files(SHOWN_FILES - 1), { file: "server.toml", change: "replaced", settings }] })
  assert.equal(what.all, null)
  assert.equal(what.short.more, null)
  assert.ok(what.short.lines.every((line) => line.more === null))
})

test("the counts of the server alone offer no full form", () => {
  const what = some({
    files: [...files(SHOWN_FILES - 1), { file: "server.toml", change: "replaced", settings: ["a"], more_settings: 31 }],
    more: 64,
  })
  assert.equal(what.all, null)
  assert.deepEqual(what.short.more, { key: "revisions.change.moreFiles", values: { count: 64 } })
  assert.deepEqual(what.short.lines.at(-1)?.more, { key: "revisions.change.moreSettings", values: { count: 31 } })
})

test("a row with changed gives its what, and a row without it gives none", () => {
  const base: Revision = {
    revision: 42,
    command: "c-42",
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    actor: "dana",
    state: "activated",
    at: 1,
    running: true,
    restorable: false,
  }
  const changed: Changes = { files: [{ file: "server.toml", change: "replaced", settings: ["max_retries"] }] }
  const [withChanged, without] = revisionRows([
    { ...base, changed },
    { ...base, revision: 41, running: false },
  ])
  assert.deepEqual(withChanged?.what, whatOf(changed))
  assert.equal(withChanged?.summary, "set max_retries to 4 in server.toml")
  assert.equal(without?.what, null)
  assert.equal(without?.summary, "set max_retries to 4 in server.toml")
})

test("a changed with no file and no count gives no what", () => {
  assert.equal(whatOf({ files: [] }), null)
  assert.equal(whatOf({ files: [], more: 0 }), null)
})

test("a changed with no file and a count says the count alone", () => {
  assert.deepEqual(some({ files: [], more: 70 }), {
    short: { lines: [], more: { key: "revisions.change.filesCount", values: { count: 70 } } },
    all: null,
  })
})

// The text of a line goes through i18next with the marks in place of the
// names, as the component does. A name that looks like markup stays as it is.
test("a name that looks like markup stays as it is", async () => {
  const messages = JSON.parse(readFileSync(new URL("../../../i18n/locales/en/common.json", import.meta.url), "utf8"))
  const i18n = i18next.createInstance()
  await i18n.init({
    lng: "en",
    resources: { en: { common: messages } },
    defaultNS: "common",
    interpolation: { escapeValue: false },
  })
  const file = "<0>zones/a</0>/<file>x</file>.toml"
  const what = some({ files: [{ file, change: "replaced", settings: ["<names>a</names>", "b&amp;c"] }] })
  const line = what.short.lines[0]
  assert.ok(line)
  const marked = i18n.t(line.text.key, { ...line.text.values, ...MARKS })
  assert.deepEqual(lineParts(marked, line.text.values), [
    { kind: "text", text: "Changed " },
    { kind: "file", text: file },
    { kind: "text", text: ": " },
    { kind: "settings", text: "<names>a</names>, b&amp;c" },
  ])
})
