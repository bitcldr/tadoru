// The values that the audit kept of one change: each kind of a setting, each reason why a file has no
// values, and what the record says of the whole change.
import assert from "node:assert/strict"
import { test } from "node:test"

import { keptFiles, keptNote, namesLeft } from "../../../features/audit/kept.ts"
import type { KeptChanges } from "../../../lib/api/audit.ts"
import { enT as t } from "./audit-row.ts"

const text = (phrase: { key: string; values: Record<string, unknown> } | null | undefined) =>
  phrase ? t(phrase.key, phrase.values) : null

const kept = (settings: object[], unknown?: number) =>
  ({ files: [{ file: "server.toml", values: { settings, unknown } }] }) as unknown as KeptChanges

const change = (setting: object) => keptFiles(kept([setting]))[0]?.settings?.[0]?.change

test("a value shows before and after, and a side with no value is the default", () => {
  const both = change({ setting: "max_retries", value: { before: 3, after: 4 } })
  assert.deepEqual(both, { kind: "values", before: "3", after: "4" })
  const fresh = change({ setting: "max_retries", value: { before: null, after: 4 } })
  assert.equal(fresh?.kind === "values" && typeof fresh.before !== "string" && text(fresh.before), "Default")
})

test("a list shows what came and what went, and says where only its order differs", () => {
  const list = change({ setting: "listen", list: { removed: ["192.0.2.1:53"], added: ["192.0.2.2:53"] } })
  assert.equal(list?.kind, "entries")
  const order = change({ setting: "listen", list: { removed: [], added: [] } })
  assert.equal(order?.kind === "note" && text(order.note), "Only the order of its entries changed.")
})

test("a setting with no kept value says that it changed, and why it has no value", () => {
  const hidden = change({ setting: "path", hidden: true })
  assert.match(String(hidden?.kind === "note" && text(hidden.note)), /^It changed\. The audit does not keep this value/)
})

test("a file with no values says why", () => {
  const files = keptFiles({
    files: [
      { file: "zones/example.zone", lines: { added: 3, removed: 1 } },
      { file: "a.toml", unread: true },
      { file: "b.toml", too_large: true },
    ],
  } as unknown as KeptChanges)
  assert.deepEqual(
    files.map(({ settings, note }) => [settings, text(note)]),
    [
      [null, "Lines added: 3. Lines removed: 1."],
      [null, "The server could not compare this with the version before, so what changed is not known."],
      [null, "The change is too large, so the audit keeps no values of it."],
    ],
  )
  assert.equal(text(keptFiles(kept([], 1))[0]?.note), "1 more setting changed that this server does not know.")
})

test("a file says whether it came or went, from the names of the change", () => {
  const line = (change: "added" | "removed") =>
    keptFiles(kept([]), { files: [{ file: "server.toml", change }] })[0]?.line.text.key
  assert.notEqual(line("added"), line("removed"))
})

test("a record that did not read and files with no room say so", () => {
  assert.match(String(text(keptNote({ unread: true } as unknown as KeptChanges))), /could not compare/)
  assert.equal(text(keptNote({ more: 2 })), "2 more files changed. The audit had no room for their values.")
  assert.equal(keptNote({}), null)
})

test("two entries that look the same show as the server gives them, with no count of equal ones", () => {
  const url = "https://dns.example/"
  const list = change({
    setting: "forwarders",
    list: { removed: [{ url }], added: [{ url }, { url: "https://dns2.example/" }] },
  })
  assert.ok(list?.kind === "entries")
  assert.deepEqual([list.removed.length, list.added.length, list.changed.length, list.same], [1, 2, 0, 0])
  const same = change({ setting: "sources", list: { removed: [{ id: "a", url }], added: [{ id: "a", url }] } })
  assert.ok(same?.kind === "entries")
  assert.deepEqual([same.removed.length, same.added.length, same.changed.length], [1, 1, 0])
})

test("each file with no values keeps its name", () => {
  const changed = {
    files: ["server.toml", "blocking.toml"].map((file) => ({ file, change: "replaced" as const })),
  }
  const names = (values: KeptChanges) => namesLeft(values, changed)?.short.lines.map((line) => line.text.values.file)
  assert.deepEqual(names({ more: 2 }), ["server.toml", "blocking.toml"])
  assert.deepEqual(names(kept([])), ["blocking.toml"])
  assert.equal(namesLeft({ more: 2 }, undefined), null)
})
