import assert from "node:assert/strict"
import { test } from "node:test"

import { downloadBlob, type DownloadWorld, downloadText } from "../../lib/download.ts"

test("downloadText saves the text under its name, and frees the URL only after the click", async () => {
  const events: string[] = []
  const blobs: Blob[] = []
  const link = { href: "", download: "", click: () => events.push(`click ${link.href} ${link.download}`) }
  const waiting: (() => void)[] = []
  const world: DownloadWorld = {
    page: { createElement: () => link },
    urls: {
      createObjectURL: (blob) => {
        blobs.push(blob as Blob)
        return "blob:one"
      },
      revokeObjectURL: (url) => events.push(`revoke ${url}`),
    },
    later: (run) => waiting.push(run),
  }
  downloadText("a 1 IN A 192.0.2.1\n", "home.arpa.zone", world)
  assert.deepEqual(events, ["click blob:one home.arpa.zone"])
  assert.equal(blobs.length, 1)
  assert.equal(blobs[0]?.type, "text/plain")
  assert.equal(await blobs[0]?.text(), "a 1 IN A 192.0.2.1\n")
  assert.equal(waiting.length, 1)
  for (const run of waiting) run()
  assert.deepEqual(events, ["click blob:one home.arpa.zone", "revoke blob:one"])
})

test("downloadBlob saves the bytes as they are", async () => {
  const blobs: Blob[] = []
  const link = { href: "", download: "", click: () => undefined }
  const world: DownloadWorld = {
    page: { createElement: () => link },
    urls: {
      createObjectURL: (blob) => {
        blobs.push(blob as Blob)
        return "blob:two"
      },
      revokeObjectURL: () => undefined,
    },
    later: (run) => run(),
  }
  const bytes = new Uint8Array([0x61, 0xff, 0xfe, 0x0a])
  downloadBlob(new Blob([bytes]), "ours.txt", world)
  assert.equal(link.download, "ours.txt")
  assert.deepEqual(new Uint8Array(await (blobs[0] as Blob).arrayBuffer()), bytes)
})
