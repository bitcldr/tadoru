import assert from "node:assert/strict"
import { join } from "node:path"
import { test } from "node:test"

import { filesUnder } from "../../scripts/files.ts"

const PAGES = join(import.meta.dirname, "..", "fixtures", "pages")

test("filesUnder finds each file at any depth, and no folder", () => {
  assert.deepEqual(filesUnder(PAGES).sort(), [
    join(PAGES, "404.html"),
    join(PAGES, "assets", "index-a1b2.js"),
    join(PAGES, "index.html"),
  ])
})
