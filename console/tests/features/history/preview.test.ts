import assert from "node:assert/strict"
import { test } from "node:test"

import type { Problem } from "../../../lib/api/problem.ts"
import type { Difference, Revision } from "../../../lib/api/revisions.ts"
import {
  afterPage,
  comparedPhrase,
  listedRunning,
  nextPage,
  type Preview,
  PREVIEW_PAGE,
  previewFiles,
  previewOf,
  previewTag,
  staleList,
  READING,
} from "../../../features/history/preview.ts"

const PAGE: Difference = {
  revision: 38,
  running: 43,
  tag: '"43.4f1c"',
  files: [{ file: "server.toml", change: "replaced", settings: [{ setting: "max_retries", running: 4, restored: 2 }] }],
  next: "server.toml",
}

const LAST: Difference = {
  revision: 38,
  running: 43,
  tag: '"43.4f1c"',
  files: [{ file: "zones/lab/records.zone", change: "added" }],
}

function problemOf(status: number, type: string): Problem {
  return { type, title: `a ${status}`, status }
}

type Ready = Preview & { kind: "ready" }

function ready(page: Difference = PAGE): Ready {
  const preview = previewOf({ ok: true, data: page })
  assert.equal(preview.kind, "ready")
  return preview as Ready
}

test("the first page asks for 200 files", () => {
  assert.deepEqual(PREVIEW_PAGE, { limit: 200 })
})

test("a first page gives the files, the running revision, its tag and the next page", () => {
  assert.deepEqual(ready(), {
    kind: "ready",
    running: 43,
    tag: '"43.4f1c"',
    files: PAGE.files,
    next: "server.toml",
    problem: null,
  })
  assert.deepEqual(nextPage(ready()), { limit: 200, after: "server.toml" })
  assert.equal(nextPage(ready(LAST)), null)
})

test("a 404 or a 405 is a server that shows no preview, with the detail of the server", () => {
  const gone = { ...problemOf(404, "/problems/not-found"), detail: "revision 38 is not kept" }
  assert.deepEqual(previewOf({ ok: false, problem: gone }), { kind: "unknown", detail: "revision 38 is not kept" })
  assert.deepEqual(previewOf({ ok: false, problem: problemOf(405, "about:blank") }), { kind: "unknown", detail: null })
})

test("a 422, a 503 and a 500 keep the problem of the server", () => {
  for (const [status, type] of [
    [422, "/problems/invalid-configuration"],
    [503, "/problems/busy-comparing"],
    [500, "/problems/storage"],
  ] as const) {
    const problem = problemOf(status, type)
    assert.deepEqual(previewOf({ ok: false, problem }), { kind: "failed", problem })
  }
})

const LISTED = { revision: 43, tag: '"43.4f1c"' }
const OLD_LIST = { revision: 42, tag: '"42.old"' }

test("the rollback sends the tag where the preview and the list name the same running revision", () => {
  assert.equal(previewTag(ready(), LISTED), '"43.4f1c"')
  assert.equal(staleList(ready(), LISTED), null)
})

test("a preview of a newer running revision than the list sends nothing, and asks to read the list again", () => {
  assert.equal(previewTag(ready(), OLD_LIST), null)
  assert.deepEqual(staleList(ready(), OLD_LIST), {
    key: "revisions.preview.staleList",
    values: { running: 43, listed: 42 },
  })
  assert.equal(previewTag(ready(), null), null)
})

test("a preview of the same running revision with another tag says only that the list is out of date", () => {
  const restored = { revision: 43, tag: '"43.before-restore"' }
  assert.equal(previewTag(ready(), restored), null)
  assert.deepEqual(staleList(ready(), restored), { key: "revisions.preview.outOfDate", values: {} })
})

test("the tag of the list goes only where the server shows no preview", () => {
  const unknown: Preview = { kind: "unknown", detail: null }
  assert.equal(previewTag(unknown, OLD_LIST), '"42.old"')
  assert.equal(previewTag(unknown, null), null)
  assert.equal(staleList(unknown, OLD_LIST), null)
  assert.equal(previewTag(READING, LISTED), null)
  assert.equal(previewTag({ kind: "failed", problem: problemOf(503, "/problems/busy-comparing") }, LISTED), null)
})

test("a next page adds its files under the files read", () => {
  const after = afterPage(ready(), { ok: true, data: LAST })
  assert.deepEqual(after, { ...ready(), files: [...PAGE.files, ...LAST.files], next: null })
})

test("a next page of another running revision starts the preview again", () => {
  assert.deepEqual(afterPage(ready(), { ok: true, data: { ...LAST, running: 44, tag: '"44.9a"' } }), { kind: "again" })
  assert.deepEqual(afterPage(ready(), { ok: true, data: { ...LAST, tag: '"43.other"' } }), { kind: "again" })
})

test("a next page of 503 unavailable starts again, and 503 busy-comparing keeps the files", () => {
  const unavailable = problemOf(503, "/problems/unavailable")
  assert.deepEqual(afterPage(ready(), { ok: false, problem: unavailable }), { kind: "again" })
  const busy = problemOf(503, "/problems/busy-comparing")
  assert.deepEqual(afterPage(ready(), { ok: false, problem: busy }), { ...ready(), problem: busy })
})

test("a failed next page keeps the files with its problem, and the next page works after it", () => {
  const problem = problemOf(503, "/problems/busy-comparing")
  const failed = afterPage(ready(), { ok: false, problem })
  assert.deepEqual(failed, { ...ready(), problem })
  assert.deepEqual(afterPage(failed as Ready, { ok: true, data: LAST }), {
    ...ready(),
    files: [...PAGE.files, ...LAST.files],
    next: null,
  })
})

test("each file gives its line in the words of the What column, and each setting its two values", () => {
  const moved = "moved" as Difference["files"][number]["change"]
  const files = previewFiles([
    {
      file: "server.toml",
      change: "replaced",
      settings: [
        { setting: "max_retries", running: 4, restored: 2 },
        { setting: "rebind_allow", running: ["nas.example.com", "nas.lan"] },
        { setting: "zones.default_ttl", restored: 3600 },
        { setting: "upstream.name", running: "dns.example", restored: false },
      ],
    },
    { file: "node.toml", change: "replaced", settings: [] },
    { file: "zones/lab/records.zone", change: "removed" },
    { file: "zones/lab/zone.toml", change: "added", settings: [{ setting: "serial", restored: 7 }] },
    { file: "x.toml", change: moved },
  ])
  const DEFAULT = { key: "revisions.preview.default", values: {} }
  assert.deepEqual(files, [
    {
      line: { text: { key: "revisions.change.replaced", values: { file: "server.toml" } }, more: null },
      settings: [
        { setting: "max_retries", now: "4", after: "2" },
        { setting: "rebind_allow", now: '["nas.example.com", "nas.lan"]', after: DEFAULT },
        { setting: "zones.default_ttl", now: DEFAULT, after: "3600" },
        { setting: "upstream.name", now: '"dns.example"', after: "false" },
      ],
    },
    { line: { text: { key: "revisions.change.layout", values: { file: "node.toml" } }, more: null }, settings: [] },
    {
      line: { text: { key: "revisions.change.removed", values: { file: "zones/lab/records.zone" } }, more: null },
      settings: null,
    },
    {
      line: { text: { key: "revisions.change.added", values: { file: "zones/lab/zone.toml" } }, more: null },
      settings: [{ setting: "serial", now: DEFAULT, after: "7" }],
    },
    {
      line: { text: { key: "revisions.change.other", values: { file: "x.toml", change: "moved" } }, more: null },
      settings: null,
    },
  ])
})

test("a table value shows as its JSON on one line, with a space after each comma", () => {
  const [file] = previewFiles([
    {
      file: "server.toml",
      change: "replaced",
      settings: [{ setting: "update.aging", running: {}, restored: { a: 1, b: ["x", "y"] } }],
    },
  ])
  assert.deepEqual(file?.settings, [{ setting: "update.aging", now: "{}", after: '{ "a": 1, "b": ["x", "y"] }' }])
})

test("the line under the title names the running revision of the preview", () => {
  assert.deepEqual(comparedPhrase(ready()), { key: "revisions.preview.compared", values: { running: 43 } })
})

function row(revision: number, parts: Partial<Revision> = {}): Revision {
  return {
    revision,
    command: `c-${revision}`,
    summary: "set max_retries to 4 in server.toml",
    origin: "api",
    state: "activated",
    at: 1,
    running: false,
    restorable: false,
    ...parts,
  }
}

test("the list names its running revision with its tag, or nothing without one", () => {
  assert.deepEqual(listedRunning([row(44, { state: "failed" }), row(43, { running: true, tag: '"43.a"' }), row(42)]), {
    revision: 43,
    tag: '"43.a"',
  })
  assert.equal(listedRunning([row(43, { running: true })]), null)
  assert.equal(listedRunning([row(43), row(42)]), null)
})
